// SPDX-License-Identifier: Apache-2.0
//! USB sticks, memory cards and disk images: the programs, scripts and
//! archives on one are scanned when it is mounted (`media` in scan.toml).
//! A thread of vigil-scan.service.

use crate::scan::{self, Filter, Scanner};
use std::io::{Read, Seek};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use vigil_proto::ipc::ToCore;

/// A stick cannot be taken out while a file on it is open. What is not
/// reached in this time is still looked at when it runs.
const AT_MOST: Duration = Duration::from_secs(60);
/// A desktop mounts first and opens its file manager then.
const SETTLE: Duration = Duration::from_secs(1);
const NAMED: usize = 10;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Mount {
    id: u64,
    source: String,
    at: PathBuf,
}

/// `\040` and the like in /proc/<pid>/mountinfo.
fn unescape(s: &str) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        let code = b.get(i + 1..i + 4).filter(|_| b[i] == b'\\').and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 8).ok());
        out.push(code.unwrap_or(b[i]));
        i += if code.is_some() { 4 } else { 1 };
    }
    std::ffi::OsString::from_vec(out).into()
}

/// The mounts of block devices.
fn mounts(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|l| {
            let (a, b) = l.split_once(" - ")?;
            let a: Vec<&str> = a.split(' ').collect();
            let source = b.split(' ').nth(1).filter(|s| s.starts_with("/dev/"))?;
            Some(Mount { id: a.first()?.parse().ok()?, source: source.into(), at: unescape(a.get(4)?) })
        })
        .collect()
}

/// Came from outside: mounted where desktops mount what a person plugs in or
/// opens, or a device that can be taken out.
fn from_outside(m: &Mount, sys: &Path) -> bool {
    if m.at.starts_with("/run/media") || m.at.starts_with("/media") {
        return true;
    }
    let Some(name) = Path::new(&m.source).file_name() else { return false };
    let Ok(dev) = std::fs::canonicalize(sys.join("class/block").join(name)) else { return false };
    // `removable` belongs to the disk, one above its partitions.
    let removable = [Some(dev.as_path()), dev.parent()].into_iter().flatten().any(|d| std::fs::read_to_string(d.join("removable")).is_ok_and(|t| t.trim() == "1"));
    removable || dev.components().any(|c| c.as_os_str().to_str().is_some_and(|c| c.strip_prefix("usb").is_some_and(|n| n.parse::<u32>().is_ok())))
}

fn look(s: &Scanner, m: &Mount, skip: &[String]) -> (scan::Totals, Vec<(String, String)>) {
    let mut found = Vec::new();
    // FAT and NTFS have no rights: there every photo is "executable".
    let filter = Filter { programs: true, by_content: true, until: Some(Instant::now() + AT_MOST), skip: skip.to_vec(), ..Default::default() };
    let t = scan::scan_paths(
        s,
        std::slice::from_ref(&m.at),
        &filter,
        &mut |p, v| {
            if found.len() < NAMED {
                found.push((p.to_string_lossy().into_owned(), v.matches.iter().map(|m| m.title.as_str()).collect::<Vec<_>>().join(", ")));
            }
        },
        &mut |_, _| {},
    );
    (t, found)
}

/// Returns only when /proc cannot be read.
pub fn watch(s: Arc<Scanner>, socket: PathBuf, skip: Vec<String>) -> std::io::Result<()> {
    // Poll tells about changes since this was opened, then since the last poll.
    let f = std::fs::File::open("/proc/self/mountinfo")?;
    let now = || -> std::io::Result<Vec<Mount>> {
        let mut t = Vec::new();
        (&f).rewind()?;
        (&f).read_to_end(&mut t)?;
        Ok(mounts(&String::from_utf8_lossy(&t)))
    };
    // What is there already is not new: this service starts again now and then.
    let mut known = now()?;
    println!("vigil-scan: media are scanned when they are mounted");
    loop {
        let mut p = libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLPRI, revents: 0 };
        // SAFETY: one valid pollfd.
        unsafe { libc::poll(&mut p, 1, -1) };
        // Taken out and plugged in again: the same names, but new.
        let still = now()?;
        known.retain(|k| still.contains(k));
        std::thread::sleep(SETTLE);
        let seen = now()?;
        // One device is often mounted in several places; the first will do.
        let mut devices: Vec<&str> = known.iter().filter(|k| seen.contains(k)).map(|m| m.source.as_str()).collect();
        for m in seen.iter().filter(|m| !known.contains(m)) {
            if devices.contains(&m.source.as_str()) || !from_outside(m, Path::new("/sys")) {
                continue;
            }
            devices.push(&m.source);
            let (t, files) = look(&s, m, &skip);
            println!("vigil-scan: {} on {}: {} files looked at, {} matched", m.source, m.at.display(), t.files, t.infected);
            if t.infected > 0 {
                if let Err(e) = scan::send(&socket, &ToCore::ScanReport { count: t.infected, files, arrived: true }) {
                    eprintln!("vigil-scan: matches on {} could not be reported: {e:#}", m.at.display());
                }
            }
        }
        known = seen;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_person_plugged_in_is_told_from_the_machines_own_disks() {
        let text = "29 1 0:26 /@ / rw,noatime shared:1 - btrfs /dev/nvme0n1p2 rw\n\
                    40 29 0:5 / /proc rw - proc proc rw\n\
                    90 29 8:17 / /run/media/u/MY\\040STICK rw,nosuid shared:9 master:2 - vfat /dev/sdb1 rw\n\
                    91 29 8:33 / /mnt/x rw - ext4 /dev/sdc1 rw\n\
                    92 29 8:49 / /mnt/card rw - vfat /dev/sdd1 rw\n\
                    93 29 0:90 / /run/media/u/net rw - fuse.sshfs u@h:/ rw\n\
                    94 29 7:0 / /media/iso ro - iso9660 /dev/loop0 ro\n";
        let m = mounts(text);
        assert_eq!(m.iter().map(|m| m.at.to_str().unwrap()).collect::<Vec<_>>(), ["/", "/run/media/u/MY STICK", "/mnt/x", "/mnt/card", "/media/iso"]);
        let sys = std::env::temp_dir().join(format!("vigil-media-{}", std::process::id()));
        for (name, dir, removable) in [("nvme0n1p2", "devices/pci0/nvme/nvme0n1", "0"), ("sdc1", "devices/pci0/usb3/3-1/block/sdc", "0"), ("sdd1", "devices/pci0/mmc/block/sdd", "1")] {
            let part = sys.join(dir).join(name);
            std::fs::create_dir_all(&part).unwrap();
            std::fs::write(sys.join(dir).join("removable"), removable).unwrap();
            std::fs::create_dir_all(sys.join("class/block")).unwrap();
            std::os::unix::fs::symlink(&part, sys.join("class/block").join(name)).unwrap();
        }
        let outside: Vec<bool> = m.iter().map(|m| from_outside(m, &sys)).collect();
        std::fs::remove_dir_all(&sys).unwrap();
        assert_eq!(outside, [false, true, true, true, true]);
    }
}
