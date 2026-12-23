// SPDX-License-Identifier: Apache-2.0
//! Keyboards that were not here before (`vigil-keyboards.service`). A USB
//! stick can say it is a keyboard and type commands as whoever sits there.
//! The service tells of every keyboard it does not know, and with
//! `new_keyboard = "hold"` switches it off until the owner allows it.
//! It never reads what is typed.

use crate::client::Client;
use crate::render::escape_untrusted;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use vigil_proto::ipc::{FromCore, KeyboardNews, Mode, ToCore};

pub const DATA: &str = "/var/lib/vigil-keyboards";
const INPUT: &str = "/sys/class/input";
const USB: &str = "/sys/bus/usb/devices";
/// Uevents wake the watch; this is for the ones that got lost.
const LOOK: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    /// The name of the USB device (`1-2.3`).
    Usb(String),
    Bluetooth,
    /// Built in, or a plug that is not USB.
    Inside,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keyboard {
    pub place: Place,
    pub id: String,
    pub name: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct Known {
    name: String,
    /// So many of these were attached at once.
    count: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    known: BTreeMap<String, Known>,
    /// Switched off, by the name of the USB device.
    held: BTreeMap<String, (String, String)>,
}

fn read(p: impl AsRef<Path>) -> String {
    // Descriptors come from the device: not always text.
    std::fs::read(p).map(|b| String::from_utf8_lossy(&b).trim().to_string()).unwrap_or_default()
}

/// Has the device keys to write words with? `capabilities/key`: hexadecimal
/// words of 64 bits, the highest first.
fn types(keys: &str) -> bool {
    let words: Vec<u64> = keys.split_whitespace().rev().map(|w| u64::from_str_radix(w, 16).unwrap_or(0)).collect();
    let letters = (16..=25).chain(30..=38).chain(44..=50).filter(|k| words.first().is_some_and(|w| w >> k & 1 == 1)).count();
    letters >= 5
}

/// What the device says about itself, shortened. Not a proof: a copy of a
/// known keyboard says the same.
fn usb_id(dev: &Path) -> String {
    let mut h = Sha256::new();
    for f in ["idVendor", "idProduct", "bcdDevice", "serial", "manufacturer", "product"] {
        h.update(read(dev.join(f)).as_bytes());
        h.update([0]);
    }
    let mut found: Vec<Vec<u8>> = Vec::new();
    for i in std::fs::read_dir(dev).into_iter().flatten().flatten() {
        for j in std::fs::read_dir(i.path()).into_iter().flatten().flatten() {
            found.extend(std::fs::read(j.path().join("report_descriptor")));
        }
    }
    found.sort();
    found.iter().for_each(|d| h.update(Sha256::digest(d)));
    let hex: String = h.finalize().iter().take(6).map(|b| format!("{b:02x}")).collect();
    hex
}

pub fn attached(input: &Path) -> Vec<Keyboard> {
    let mut all: Vec<Keyboard> = Vec::new();
    for e in std::fs::read_dir(input).into_iter().flatten().flatten() {
        if !e.file_name().to_string_lossy().starts_with("input") || !types(&read(e.path().join("capabilities/key"))) {
            continue;
        }
        let Ok(real) = e.path().canonicalize() else { continue };
        let own = read(real.join("name"));
        let usb = real.ancestors().find(|a| a.join("idVendor").exists());
        let k = match usb {
            Some(d) => {
                let said = [read(d.join("manufacturer")), read(d.join("product"))].join(" ");
                let name = if said.trim().is_empty() { own } else { said.trim().into() };
                let name = format!("{name} ({}:{})", read(d.join("idVendor")), read(d.join("idProduct")));
                Keyboard { place: Place::Usb(d.file_name().unwrap_or_default().to_string_lossy().into()), id: usb_id(d), name }
            }
            None if read(real.join("id/bustype")) == "0005" => {
                let mac = read(real.join("uniq"));
                let hex: String = Sha256::digest(&mac).iter().take(6).map(|b| format!("{b:02x}")).collect();
                Keyboard { place: Place::Bluetooth, id: hex, name: format!("{own} (Bluetooth {mac})") }
            }
            // Made by a program (key remapping): not a device.
            None if real.starts_with("/sys/devices/virtual") => continue,
            None => Keyboard { place: Place::Inside, id: String::new(), name: own },
        };
        // One device can have several inputs.
        if !all.contains(&k) {
            all.push(k);
        }
    }
    all.sort_by(|a, b| (&a.id, format!("{:?}", a.place)).cmp(&(&b.id, format!("{:?}", b.place))));
    all
}

/// What is attached once it holds still: a device that comes or goes is read
/// in pieces, and half of a known one looks like a new one.
fn settled(seen: &[Keyboard], look: impl Fn() -> Vec<Keyboard>, pause: Duration) -> Vec<Keyboard> {
    let mut a = look();
    for _ in 0..10 {
        if a.iter().all(|k| seen.contains(k)) {
            break;
        }
        std::thread::sleep(pause);
        let b = look();
        if a == b {
            break;
        }
        a = b;
    }
    a
}

#[derive(Default)]
struct Watch {
    /// Attached and looked at already.
    seen: Vec<Keyboard>,
}

impl Watch {
    /// The keyboards that were not here before, and whether each may be
    /// switched off: only while another one is left to type with.
    fn new_ones(&mut self, now: &[Keyboard], st: &mut State) -> Vec<(Keyboard, bool)> {
        self.seen.retain(|k| now.contains(k));
        let mut new = Vec::new();
        for k in now.iter().filter(|k| k.place != Place::Inside) {
            if self.seen.contains(k) {
                continue;
            }
            let same = self.seen.iter().filter(|s| s.id == k.id).count();
            if st.known.get(&k.id).is_none_or(|n| n.count <= same) {
                new.push(k.clone());
            }
            self.seen.push(k.clone());
        }
        let left = now.iter().any(|k| k.place != Place::Bluetooth && !new.contains(k));
        new.into_iter().map(|k| (left && matches!(k.place, Place::Usb(_)), k)).map(|(h, k)| (k, h)).collect()
    }
}

impl State {
    fn learn(&mut self, k: &Keyboard, count: usize) {
        let e = self.known.entry(k.id.clone()).or_insert(Known { name: k.name.clone(), count: 0 });
        e.count = e.count.max(count);
    }

    fn load(dir: &Path) -> Option<State> {
        serde_json::from_slice(&std::fs::read(dir.join("known.json")).ok()?).ok()
    }

    fn save(&self, dir: &Path) -> Result<()> {
        let tmp = dir.join(".known.json");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(&tmp, dir.join("known.json")).context("known.json")
    }
}

/// The service and `vigil keyboards allow` both change the file.
fn locked(dir: &Path) -> Result<std::fs::File> {
    let f = std::fs::File::create(dir.join(".lock"))?;
    f.lock()?;
    Ok(f)
}

fn switch(device: &str, on: bool) -> Result<()> {
    ensure!(!device.is_empty() && device.bytes().all(|b| b.is_ascii_digit() || b == b'-' || b == b'.'), "{device:?} is no USB device");
    std::fs::write(Path::new(USB).join(device).join("authorized"), if on { "1" } else { "0" }).with_context(|| format!("switching USB device {device}"))
}

/// Does the owner want new keyboards held?
fn hold_wanted(c: &Client) -> bool {
    c.request(&ToCore::Status).unwrap_or_default().into_iter().any(|m| matches!(m, FromCore::Status { status } if status.mode == Mode::Enforce && status.options.get("new_keyboard").is_some_and(|v| v == "hold")))
}

fn tell(c: &Client, what: KeyboardNews, k: &str) -> bool {
    let r = c.request(&ToCore::Keyboard { what, name: k.chars().take(200).collect() });
    r.is_ok_and(|r| r.iter().any(|m| matches!(m, FromCore::Ok)))
}

/// Uevents of the kernel; None when the socket cannot be had.
fn uevents() -> Option<i32> {
    // SAFETY: plain system calls; the address is a valid sockaddr_nl.
    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::NETLINK_KOBJECT_UEVENT);
        let mut a: libc::sockaddr_nl = std::mem::zeroed();
        a.nl_family = libc::AF_NETLINK as u16;
        a.nl_groups = 1;
        (fd >= 0 && libc::bind(fd, (&raw const a).cast(), size_of_val(&a) as u32) == 0).then_some(fd)
    }
}

/// Returns after `LOOK`, or as soon as something about inputs happened.
fn wait(fd: Option<i32>) {
    let Some(fd) = fd else { return std::thread::sleep(Duration::from_secs(1)) };
    let until = std::time::Instant::now() + LOOK;
    let mut buf = [0u8; 8192];
    loop {
        let left = until.saturating_duration_since(std::time::Instant::now());
        let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd, and a buffer of the length given.
        let n = unsafe {
            if libc::poll(&mut p, 1, left.as_millis() as i32) <= 0 {
                return;
            }
            libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT)
        };
        // An overrun: look, whatever it was.
        if n < 0 || buf[..n as usize].split(|b| *b == 0).any(|l| l == b"SUBSYSTEM=input") {
            return;
        }
    }
}

pub fn watch(c: &Client, dir: &Path) -> Result<()> {
    let fd = uevents();
    let mut w = Watch::default();
    // What core has not taken yet.
    let mut news: Vec<(KeyboardNews, String)> = Vec::new();
    if State::load(dir).is_none() {
        let mut st = State::default();
        for k in attached(Path::new(INPUT)).iter().filter(|k| k.place != Place::Inside) {
            let n = st.known.get(&k.id).map_or(0, |n| n.count);
            st.learn(k, n + 1);
        }
        st.save(dir)?;
        println!("vigil-keyboards: {} keyboards are known from now on", st.known.len());
    }
    loop {
        let now = settled(&w.seen, || attached(Path::new(INPUT)), Duration::from_millis(50));
        {
            let _lock = locked(dir)?;
            let mut st = State::load(dir).context("known.json cannot be read")?;
            let before = st.clone();
            st.held.retain(|d, _| Path::new(USB).join(d).exists());
            let new = w.new_ones(&now, &mut st);
            let hold = !new.is_empty() && hold_wanted(c);
            for (k, may) in new {
                let held = match &k.place {
                    Place::Usb(d) if hold && may => match switch(d, false) {
                        Ok(()) => {
                            st.held.insert(d.clone(), (k.id.clone(), k.name.clone()));
                            true
                        }
                        Err(e) => {
                            eprintln!("vigil-keyboards: {e:#}");
                            false
                        }
                    },
                    _ => false,
                };
                println!("vigil-keyboards: new: {} [{}]{}", escape_untrusted(&k.name), k.id, if held { ", held" } else { "" });
                if held {
                    news.push((KeyboardNews::Held, format!("{} [{}]", k.name, k.id)));
                } else {
                    let same = w.seen.iter().filter(|s| s.id == k.id).count();
                    st.learn(&k, same);
                    news.push((KeyboardNews::New, k.name));
                }
            }
            if st != before {
                st.save(dir)?;
            }
        }
        while news.first().is_some_and(|(what, k)| tell(c, *what, k)) {
            news.remove(0);
        }
        news.truncate(50);
        wait(fd);
    }
}

pub fn list(dir: &Path) -> Vec<String> {
    let st = State::load(dir).unwrap_or_default();
    let mut out: Vec<String> = attached(Path::new(INPUT)).iter().map(|k| match k.place {
        Place::Inside => format!("built in      {}", escape_untrusted(&k.name)),
        _ => format!("{}  {}", k.id, escape_untrusted(&k.name)),
    }).collect();
    out.extend(st.held.values().map(|(id, name)| format!("{id}  {}  HELD: sudo vigil keyboards allow {id}", escape_untrusted(name))));
    out
}

pub fn allow(c: &Client, dir: &Path, id: &str) -> Result<String> {
    let _lock = locked(dir).context("run as root; is vigil-keyboards.service installed?")?;
    let mut st = State::load(dir).context("no keyboards are known yet")?;
    let held: Vec<(String, (String, String))> = st.held.iter().filter(|(_, (i, _))| i == id).map(|(d, k)| (d.clone(), k.clone())).collect();
    let Some((_, (_, name))) = held.first().cloned() else { bail!("no keyboard {id:?} is held (see: vigil keyboards)") };
    let place = Place::Usb(String::new());
    st.learn(&Keyboard { place, id: id.into(), name: name.clone() }, held.len());
    st.held.retain(|_, (i, _)| i != id);
    st.save(dir)?;
    for (d, _) in &held {
        switch(d, true)?;
    }
    if !tell(c, KeyboardNews::Allowed, &name) {
        eprintln!("vigil: vigil-core did not take this into its log");
    }
    Ok(name)
}

/// The directory systemd made for the service, or the usual one.
pub fn data() -> PathBuf {
    std::env::var_os("STATE_DIRECTORY").map_or_else(|| DATA.into(), PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kb(place: Place, id: &str) -> Keyboard {
        Keyboard { place, id: id.into(), name: format!("name of {id}") }
    }
    fn usb(d: &str, id: &str) -> Keyboard {
        kb(Place::Usb(d.into()), id)
    }

    #[test]
    fn what_can_write_words_is_a_keyboard() {
        assert!(types("402000000 3803078f800d001 feffffdfffefffff fffffffffffffffe"), "a laptop's");
        assert!(!types("1f0000 0 0 0 0"), "a mouse");
        assert!(!types("10000000000000 0") && !types("0") && !types(""), "a power button");
        assert!(!types("3f000301ff 0 0 0 0 1000000000000 0 20 0"), "media keys");
    }

    #[test]
    fn only_new_ones_are_told_and_one_is_left_to_type_with() {
        let (mut w, mut st) = (Watch::default(), State::default());
        let mine = usb("1-1", "aa");
        st.learn(&mine, 1);
        assert_eq!(w.new_ones(&[mine.clone()], &mut st), []);
        let stick = usb("1-2", "bb");
        assert_eq!(w.new_ones(&[mine.clone(), stick.clone()], &mut st), [(stick.clone(), true)]);
        assert_eq!(w.new_ones(&[mine.clone(), stick.clone()], &mut st), [], "told once");
        // A stick that says it is the keyboard already in use.
        let copy = usb("1-3", "aa");
        assert_eq!(w.new_ones(&[mine.clone(), copy.clone()], &mut st), [(copy, true)]);
        // The same keyboard in another socket is no news.
        assert_eq!(w.new_ones(&[usb("2-1", "aa")], &mut st), []);
        // The only keyboard is never switched off, nor for a Bluetooth one.
        let mut w = Watch::default();
        assert_eq!(w.new_ones(&[kb(Place::Bluetooth, "cc"), stick.clone()], &mut st), [(kb(Place::Bluetooth, "cc"), false), (stick.clone(), false)]);
        let mut w = Watch::default();
        assert_eq!(w.new_ones(&[kb(Place::Inside, ""), stick.clone()], &mut st), [(stick, true)]);
    }

    #[test]
    fn a_device_that_is_leaving_is_not_a_new_one() {
        let mine = usb("1-1", "aa");
        let looks = std::cell::RefCell::new(vec![vec![], vec![], vec![usb("1-1", "half")]]);
        let look = || looks.borrow_mut().pop().unwrap_or_default();
        assert_eq!(settled(&[mine.clone()], look, Duration::ZERO), []);
        // One that never says the same twice is still looked at.
        let n = std::cell::Cell::new(0);
        let look = || { n.set(n.get() + 1); vec![usb("1-1", &n.get().to_string())] };
        assert_eq!(settled(&[], look, Duration::ZERO).len(), 1);
    }

    #[test]
    fn only_a_usb_device_can_be_switched() {
        for bad in ["", "../../x", "1-1/../..", "usb1"] {
            assert!(format!("{:#}", switch(bad, false).unwrap_err()).contains("no USB device"), "{bad}");
        }
    }
}
