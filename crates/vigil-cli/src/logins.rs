// SPDX-License-Identifier: Apache-2.0
//! Reads logins from the journal (`vigil logins --watch`, vigil-logins.service)
//! and tells core about guessed passwords and logins from new networks. Core
//! decides; this process has no other power.
//!
//! Log lines are written by whoever has the socket: only lines of a process
//! that ran as root count for SSH, and an address is read from the end of the
//! line, because the user name before it is typed by the attacker.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vigil_proto::ipc::{LoginNews, ToCore};

pub const DATA: &str = "/var/lib/vigil-logins";
const KNOWN: &str = "known";
const JOURNALCTL: &str = "/usr/bin/journalctl";
const MINUTE: u64 = 60;
const DAY: u64 = 24 * 3600;
/// Failures in ten minutes, and in a day for those who take their time.
const FAST: usize = 10;
const SLOW: usize = 40;
/// So many failures before a login make it worth a look.
const BEFORE_LOGIN: usize = 5;
const LOCAL: usize = 6;
/// Somebody logged in from there: the owner may have forgotten a password.
const TRUST: u64 = 30 * DAY;
/// Networks a user logs in from are remembered this long.
const REMEMBER: u64 = 180 * DAY;
const MAX_SOURCES: usize = 20_000;
const MAX_KNOWN: usize = 5_000;
/// A journal line longer than this is not a login.
const MAX_LINE: u64 = 64 << 10;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// `port` tells the connections of one address apart.
    Failed { user: String, addr: IpAddr, port: u16, password: bool },
    Accepted { user: String, addr: IpAddr },
    Local { user: String, count: u32 },
}

#[derive(Deserialize)]
struct Entry {
    #[serde(rename = "MESSAGE")]
    message: serde_json::Value,
    #[serde(rename = "SYSLOG_IDENTIFIER")]
    ident: Option<String>,
    #[serde(rename = "_UID")]
    uid: Option<String>,
    #[serde(rename = "_EXE")]
    exe: Option<String>,
    #[serde(rename = "__REALTIME_TIMESTAMP")]
    time: Option<String>,
}

/// `… from <address> port <n>[ ssh2][: …][ [preauth]]`, read from the end.
fn peer(m: &str) -> Option<(&str, IpAddr, u16)> {
    let (rest, port) = m.rsplit_once(" port ")?;
    let port = port.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()?;
    let (rest, addr) = rest.rsplit_once(' ')?;
    // A link-local address has its interface behind a `%`.
    let addr: IpAddr = addr.split('%').next()?.parse().ok()?;
    Some((rest.strip_suffix(" from").unwrap_or(rest), addr.to_canonical(), port))
}

fn sshd(m: &str) -> Option<Line> {
    let m = m.trim_end().trim_end_matches("[preauth]").trim_end();
    if let Some(r) = m.strip_prefix("Accepted ") {
        // "publickey for ann from …"; the name of an account that exists.
        // The key's fingerprint behind the port holds no " port ".
        let (r, addr, _) = peer(r)?;
        let (_, user) = r.split_once(" for ")?;
        return Some(Line::Accepted { user: user.into(), addr });
    }
    let (kind, r) = [
        ("Failed ", true),
        ("Invalid user ", false),
        ("Connection closed by authenticating user ", false),
        ("Connection reset by authenticating user ", false),
        ("Disconnected from authenticating user ", false),
        ("Connection closed by invalid user ", false),
        ("Connection reset by invalid user ", false),
        ("Disconnected from invalid user ", false),
    ]
    .iter()
    .find_map(|(p, pw)| m.strip_prefix(p).map(|r| (*pw, r)))?;
    let (user, addr, port) = peer(r)?;
    let user = if kind {
        // "password for [invalid user ]x"; "none for" is only a question.
        if user.starts_with("none for ") {
            return None;
        }
        let u = user.split_once(" for ")?.1;
        u.strip_prefix("invalid user ").unwrap_or(u)
    } else {
        user
    };
    Some(Line::Failed { user: user.into(), addr, port, password: kind })
}

fn local(ident: &str, m: &str) -> Option<Line> {
    if ident == "sudo" {
        // "    ann : 3 incorrect password attempts ; TTY=…"
        let (user, r) = m.trim_start().split_once(" : ")?;
        let count = r.split_once(" incorrect password attempt")?.0.parse().ok()?;
        return Some(Line::Local { user: user.into(), count });
    }
    // "FAILED SU (to root) ann on pts/1"
    let r = m.strip_prefix("FAILED SU (to ")?.split_once(") ")?.1;
    Some(Line::Local { user: r.rsplit_once(" on ").map_or(r, |(u, _)| u).into(), count: 1 })
}

/// One line of `journalctl -o json`: when (Unix seconds) and what.
pub fn parse(json: &str) -> Option<(u64, Line)> {
    let e: Entry = serde_json::from_str(json).ok()?;
    let m = match &e.message {
        serde_json::Value::String(s) => s.clone(),
        // Bytes that are no text: somebody typed them as a name.
        serde_json::Value::Array(v) => String::from_utf8_lossy(&v.iter().filter_map(|b| b.as_u64()?.try_into().ok()).collect::<Vec<u8>>()).into_owned(),
        _ => return None,
    };
    let time = e.time?.parse::<u64>().ok()? / 1_000_000;
    let ident = e.ident.as_deref()?;
    let line = match ident {
        "sshd" | "sshd-session" | "sshd-auth" => {
            if e.uid.as_deref() != Some("0") {
                return None;
            }
            sshd(&m)?
        }
        // They run with the uid of their caller: known by the program.
        "sudo" | "su" => {
            let exe = e.exe.as_deref()?;
            let (dir, name) = exe.rsplit_once('/')?;
            if !["/usr/bin", "/bin", "/usr/lib/cargo/bin"].contains(&dir) || !["sudo", "su", "sudo-rs"].contains(&name) {
                return None;
            }
            local(ident, &m)?
        }
        _ => return None,
    };
    Some((time, line))
}

/// Attackers move within an IPv6 /64.
fn host(a: IpAddr) -> IpAddr {
    match a {
        IpAddr::V6(v) => IpAddr::V6((u128::from(v) & !u128::from(u64::MAX)).into()),
        v => v,
    }
}

/// The network a home or office keeps while its address changes: /16, /32.
fn network(a: IpAddr) -> IpAddr {
    match a {
        IpAddr::V4(v) => IpAddr::V4((u32::from(v) & 0xffff_0000).into()),
        IpAddr::V6(v) => IpAddr::V6((u128::from(v) & !(u128::MAX >> 32)).into()),
    }
}

#[derive(Default)]
struct Source {
    /// Time and connection of each failure.
    failures: VecDeque<(u64, u16, bool)>,
    /// Failures when core was last told.
    told: usize,
}

impl Source {
    /// One connection counts once, or once per wrong password.
    fn count(&self, since: u64) -> usize {
        let mut ports: HashMap<u16, (usize, usize)> = HashMap::new();
        for (_, port, password) in self.failures.iter().filter(|(t, ..)| *t >= since) {
            let e = ports.entry(*port).or_default();
            if *password { e.0 += 1 } else { e.1 = 1 }
        }
        ports.values().map(|(p, other)| (*p).max(*other)).sum()
    }
}

#[derive(Default)]
pub struct Logins {
    sources: HashMap<IpAddr, Source>,
    local: HashMap<String, VecDeque<(u64, u32)>>,
    /// (user, address) → last login.
    known: BTreeMap<(String, IpAddr), u64>,
    pub changed: bool,
}

impl Logins {
    pub fn load(text: &str) -> Logins {
        let known = text.lines().filter_map(|l| {
            let mut f = l.splitn(3, ' ');
            let (t, a, u) = (f.next()?.parse().ok()?, f.next()?.parse().ok()?, f.next()?);
            Some(((u.to_string(), a), t))
        });
        Logins { known: known.take(MAX_KNOWN).collect(), ..Default::default() }
    }

    pub fn save(&self) -> String {
        self.known.iter().map(|((u, a), t)| format!("{t} {a} {u}\n")).collect()
    }

    fn remember(&mut self, user: &str, addr: IpAddr, now: u64) {
        let k = (user.replace('\n', " "), host(addr));
        // Once a day is enough for the file.
        if self.known.get(&k).is_none_or(|t| now >= t + DAY) {
            self.known.retain(|_, t| now < *t + REMEMBER);
            if self.known.len() < MAX_KNOWN {
                self.known.insert(k, now);
                self.changed = true;
            }
        }
    }

    /// Logins of the past, before the service existed: nothing to tell.
    pub fn learn(&mut self, time: u64, l: &Line) {
        if let Line::Accepted { user, addr } = l {
            self.remember(user, *addr, time);
        }
    }

    pub fn on(&mut self, now: u64, l: Line) -> Option<ToCore> {
        match l {
            Line::Failed { user, addr, port, password } => {
                if addr.is_loopback() {
                    return None;
                }
                if self.sources.len() >= MAX_SOURCES && !self.sources.contains_key(&host(addr)) {
                    self.sources.retain(|_, s| s.failures.back().is_some_and(|f| f.0 + 10 * MINUTE > now));
                    if self.sources.len() >= MAX_SOURCES {
                        return None;
                    }
                }
                let s = self.sources.entry(host(addr)).or_default();
                s.failures.push_back((now, port, password));
                while s.failures.len() > 1000 || s.failures.front().is_some_and(|f| f.0 + DAY < now) {
                    s.failures.pop_front();
                }
                let (fast, slow) = (s.count(now.saturating_sub(10 * MINUTE)), s.count(0));
                if slow < s.told {
                    s.told = 0;
                }
                let due = fast >= FAST || slow >= SLOW;
                // Again after as many more: core may have been too busy.
                if !due || s.told > 0 && slow < s.told + FAST {
                    return None;
                }
                s.told = slow;
                let known = self.known.iter().any(|((_, a), t)| *a == host(addr) && now < t + TRUST);
                Some(ToCore::Login { what: LoginNews::BruteForce { known }, user, addr: Some(addr), failures: slow as u32 })
            }
            Line::Accepted { user, addr } => {
                let failures = self.sources.remove(&host(addr)).map_or(0, |s| s.count(now.saturating_sub(60 * MINUTE)));
                let seen = |net: bool| self.known.keys().any(|(u, a)| *u == user && (!net || network(*a) == network(addr)));
                let new = seen(false) && !seen(true) && !private(addr);
                self.remember(&user, addr, now);
                let what = if failures >= BEFORE_LOGIN {
                    LoginNews::AfterFailures
                } else if new {
                    LoginNews::NewSource
                } else {
                    return None;
                };
                Some(ToCore::Login { what, user, addr: Some(addr), failures: failures as u32 })
            }
            Line::Local { user, count } => {
                if self.local.len() > 1000 {
                    self.local.clear();
                }
                let v = self.local.entry(user.clone()).or_default();
                v.push_back((now, count));
                while v.front().is_some_and(|f| f.0 + 10 * MINUTE < now) {
                    v.pop_front();
                }
                let n: u32 = v.iter().map(|x| x.1).sum();
                if (n as usize) < LOCAL {
                    return None;
                }
                v.clear();
                Some(ToCore::Login { what: LoginNews::Local, user, addr: None, failures: n })
            }
        }
    }
}

fn private(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local() || (u32::from(v) >> 22) == (0x6440_0000 >> 22),
        IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn journal(args: &[&str]) -> Result<std::process::Child> {
    Command::new(JOURNALCTL)
        .args(["--no-pager", "--quiet", "-o", "json", "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_UID,_EXE"])
        .args(["-t", "sshd", "-t", "sshd-session", "-t", "sshd-auth", "-t", "sudo", "-t", "su"])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {JOURNALCTL}"))
}

/// Calls `f` for every line; an endless one is cut, not collected.
fn lines(r: impl Read, mut f: impl FnMut(&str) -> bool) {
    let mut r = BufReader::new(r);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match (&mut r).take(MAX_LINE).read_until(b'\n', &mut buf) {
            Ok(n) if n > 0 => {}
            _ => return,
        }
        if !f(&String::from_utf8_lossy(&buf)) {
            return;
        }
    }
}

/// The service. Returns when journalctl ends; systemd starts it again.
pub fn watch(socket: PathBuf, data: &Path) -> Result<()> {
    let file = data.join(KNOWN);
    let mut l = Logins::load(&std::fs::read_to_string(&file).unwrap_or_default());
    if !file.exists() {
        let mut past = journal(&["--since=-30d", "-n", "50000"])?;
        lines(past.stdout.take().expect("piped"), |t| {
            if let Some((time, line)) = parse(t) {
                l.learn(time, &line);
            }
            true
        });
        let _ = past.wait();
        crate::feeds::write(data, KNOWN, &l.save())?;
    }
    println!("vigil-logins: {} known login sources", l.known.len());
    l.changed = false;
    let mut child = journal(&["-f", "-n", "0"])?;
    let out = child.stdout.take().expect("piped");
    let (tx, rx) = sync_channel::<Line>(1024);
    let reader = std::thread::spawn(move || lines(out, |t| parse(t).is_none_or(|(_, l)| tx.send(l).is_ok())));
    // What core refused for now.
    let mut waiting: VecDeque<ToCore> = VecDeque::new();
    let mut tried = Instant::now();
    loop {
        let wait = if waiting.is_empty() { Duration::from_secs(3600) } else { Duration::from_secs(60).saturating_sub(tried.elapsed()) };
        match rx.recv_timeout(wait) {
            Ok(line) => {
                // The clock now, not the line's: both only measure distances.
                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                if let Some(req) = l.on(now, line) {
                    if let Err(e) = crate::scan::send(&socket, &req) {
                        // Guessing goes on, and is told again by itself.
                        if !matches!(req, ToCore::Login { what: LoginNews::BruteForce { .. }, .. }) && waiting.len() < 100 {
                            waiting.push_back(req);
                            tried = Instant::now();
                        }
                        eprintln!("vigil-logins: not told: {e:#}");
                    }
                }
                if l.changed {
                    l.changed = false;
                    crate::feeds::write(data, KNOWN, &l.save())?;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if !waiting.is_empty() && tried.elapsed() >= Duration::from_secs(60) {
            tried = Instant::now();
            if crate::scan::send(&socket, &waiting[0]).is_ok() {
                waiting.pop_front();
            }
        }
    }
    let _ = reader.join();
    let _ = child.kill();
    let _ = child.wait();
    anyhow::bail!("journalctl ended")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(ident: &str, uid: &str, exe: &str, m: &str) -> Option<Line> {
        parse(&serde_json::json!({ "MESSAGE": m, "SYSLOG_IDENTIFIER": ident, "_UID": uid, "_EXE": exe, "__REALTIME_TIMESTAMP": "1700000000000000" }).to_string()).map(|x| x.1)
    }

    fn ssh(m: &str) -> Option<Line> {
        entry("sshd-session", "0", "/usr/lib/ssh/sshd-session", m)
    }

    fn ip(a: &str) -> IpAddr {
        a.parse().unwrap()
    }

    #[test]
    fn sshd_lines_are_read() {
        let failed = |user: &str, a: &str, port, password| Some(Line::Failed { user: user.into(), addr: ip(a), port, password });
        for (m, want) in [
            ("Failed password for root from 203.0.113.9 port 4022 ssh2", failed("root", "203.0.113.9", 4022, true)),
            ("Failed password for invalid user admin from 2001:db8::9 port 4022 ssh2", failed("admin", "2001:db8::9", 4022, true)),
            ("Failed none for invalid user admin from 203.0.113.9 port 4022 ssh2", None),
            ("Invalid user test from 203.0.113.9 port 4022", failed("test", "203.0.113.9", 4022, false)),
            ("Invalid user  from 203.0.113.9 port 4022", failed("", "203.0.113.9", 4022, false)),
            ("Connection closed by authenticating user root 203.0.113.9 port 4022 [preauth]", failed("root", "203.0.113.9", 4022, false)),
            ("Disconnected from invalid user x ::ffff:203.0.113.9 port 1 [preauth]", failed("x", "203.0.113.9", 1, false)),
            ("Accepted publickey for ann from 203.0.113.9 port 4022 ssh2: ED25519 SHA256:abc/def", Some(Line::Accepted { user: "ann".into(), addr: ip("203.0.113.9") })),
            ("Accepted password for ann from fe80::1%eth0 port 4022 ssh2", Some(Line::Accepted { user: "ann".into(), addr: ip("fe80::1") })),
            ("Server listening on 0.0.0.0 port 22.", None),
            ("Connection closed by 203.0.113.9 port 4022 [preauth]", None),
            ("pam_unix(sshd:session): session opened for user ann", None),
        ] {
            assert_eq!(ssh(m), want, "{m}");
        }
    }

    #[test]
    fn names_and_strangers_cannot_put_an_address_into_the_log() {
        // Typed as a user name to get 198.51.100.1 blocked.
        let l = ssh("Invalid user x from 198.51.100.1 port 22 from 203.0.113.9 port 4022");
        assert!(matches!(l, Some(Line::Failed { addr, .. }) if addr == ip("203.0.113.9")), "{l:?}");
        let l = ssh("Failed password for invalid user a from 198.51.100.1 port 22 ssh2 from 203.0.113.9 port 4022 ssh2");
        assert!(matches!(l, Some(Line::Failed { addr, .. }) if addr == ip("203.0.113.9")), "{l:?}");
        // `logger -t sshd …` by a user.
        assert_eq!(entry("sshd", "1000", "/usr/bin/logger", "Failed password for root from 198.51.100.1 port 1 ssh2"), None);
        assert_eq!(entry("sudo", "1000", "/usr/bin/logger", "bob : 3 incorrect password attempts ; TTY=x"), None);
        assert_eq!(entry("sudo", "1000", "/usr/bin/sudo", "    bob : 3 incorrect password attempts ; TTY=x"), Some(Line::Local { user: "bob".into(), count: 3 }));
        assert_eq!(entry("sudo", "1000", "/tmp/sudo", "bob : 3 incorrect password attempts ; TTY=x"), None);
        assert_eq!(entry("su", "1000", "/usr/bin/su", "FAILED SU (to root) ann on pts/1"), Some(Line::Local { user: "ann".into(), count: 1 }));
        for junk in ["", "{", "[]", "{\"MESSAGE\":null}", "{\"MESSAGE\":[300,-1,\"a\"],\"SYSLOG_IDENTIFIER\":\"sshd\",\"_UID\":\"0\",\"__REALTIME_TIMESTAMP\":\"1\"}"] {
            assert!(parse(junk).is_none());
        }
    }

    fn fail(l: &mut Logins, now: u64, a: &str, port: u16) -> Option<(LoginNews, u32)> {
        // What one connection with one wrong password writes.
        let mut out = None;
        for m in [format!("Invalid user x from {a} port {port}"), format!("Failed password for invalid user x from {a} port {port} ssh2"), format!("Connection closed by invalid user x {a} port {port} [preauth]")] {
            if let Some(ToCore::Login { what, failures, .. }) = l.on(now, ssh(&m).unwrap()) {
                out = Some((what, failures));
            }
        }
        out
    }

    #[test]
    fn guessing_is_told_once_and_again_when_it_goes_on() {
        let mut l = Logins::default();
        let told: Vec<_> = (0..25).filter_map(|i| fail(&mut l, 1000 + i, "203.0.113.9", 4000 + i as u16)).collect();
        let b = LoginNews::BruteForce { known: false };
        assert_eq!(told, [(b, 10), (b, 20)], "one connection is one failure");
        // Slowly, over a day.
        let told: Vec<_> = (0..45).filter_map(|i| fail(&mut l, 100_000 + i * 1000, "203.0.113.10", i as u16)).collect();
        assert_eq!(told, [(b, 40)]);
        assert!((0..30).all(|i| fail(&mut l, 1_000_000 + i * 7200, "203.0.113.11", i as u16).is_none()), "a wrong password now and then");
        // From one /64.
        let told: Vec<_> = (0..12).filter_map(|i| fail(&mut l, 5_000_000 + i, &format!("2001:db8:1:2::{i:x}"), i as u16)).collect();
        assert_eq!(told, [(b, 10)]);
        assert!((0..20).all(|i| fail(&mut l, 6_000_000, "127.0.0.1", i).is_none()));
    }

    #[test]
    fn logins_are_judged_by_what_was_before() {
        let mut l = Logins::default();
        let ok = |a: &str| Line::Accepted { user: "ann".into(), addr: ip(a) };
        let what = |r: Option<ToCore>| r.map(|r| if let ToCore::Login { what, .. } = r { what } else { unreachable!() });
        l.learn(1000, &ok("198.51.100.7"));
        assert_eq!(what(l.on(2000, ok("198.51.7.7"))), None, "the same network");
        assert_eq!(what(l.on(2000, ok("192.168.1.5"))), None);
        assert_eq!(what(l.on(2000, ok("203.0.113.9"))), Some(LoginNews::NewSource));
        assert_eq!(what(l.on(2001, ok("203.0.113.9"))), None);
        assert_eq!(what(l.on(2000, Line::Accepted { user: "new".into(), addr: ip("203.0.113.77") })), None, "a first login is no news");
        for i in 0..6 {
            fail(&mut l, 3000, "203.0.114.9", i);
        }
        assert_eq!(what(l.on(3001, ok("203.0.114.9"))), Some(LoginNews::AfterFailures));
        // The owner forgot the password at home.
        let told: Vec<_> = (0..12).filter_map(|i| fail(&mut l, 3100, "198.51.100.7", i)).collect();
        assert_eq!(told, [(LoginNews::BruteForce { known: true }, 10)]);
        let again = Logins::load(&l.save());
        assert!(again.known == l.known && again.known.len() >= 5);
        let n: Vec<_> = (0..3).filter_map(|i| l.on(4000 + i, Line::Local { user: "ann".into(), count: 3 })).collect();
        assert!(matches!(n[..], [ToCore::Login { what: LoginNews::Local, failures: 6, addr: None, .. }]), "{n:?}");
    }
}
