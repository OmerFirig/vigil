// SPDX-License-Identifier: Apache-2.0
//! The boot-chain manifest (phase 2F): what the next boot runs. Read by
//! the sensor, which can read root-only files (CAP_DAC_READ_SEARCH); core
//! compares it with the accepted baseline. Bounded, never follows symlinks
//! (their targets are recorded), and re-hashes only files whose inode,
//! size, mtime or ctime changed.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use vigil_proto::ipc::{BootFile, BootManifest};

const MAX_FILES: usize = 4000;
/// Larger files are recorded by size only.
const MAX_HASH: u64 = 512 << 20;

/// Single files of the boot chain (missing ones are skipped).
const FILES: &[&str] = &[
    "/boot/grub/grub.cfg",
    "/boot/grub2/grub.cfg",
    "/boot/loader/loader.conf",
    "/etc/default/grub",
    "/etc/kernel/cmdline",
    "/etc/mkinitcpio.conf",
    "/etc/dracut.conf",
    "/etc/initramfs-tools/initramfs.conf",
    "/etc/rc.local",
    "/etc/ld.so.preload",
];

/// Directories walked recursively (depth 4): the ESP (shim, bootloaders,
/// unified kernel images), GRUB's modules, initramfs build settings and
/// hooks, unit generators (review I6). `grubenv` is rewritten at boot and
/// left out.
const TREES: &[&str] = &[
    "/boot/EFI",
    "/boot/efi/EFI",
    "/efi/EFI",
    "/boot/grub",
    "/boot/grub2",
    "/etc/dracut.conf.d",
    "/etc/mkinitcpio.conf.d",
    "/etc/initramfs-tools/hooks",
    "/etc/initramfs-tools/scripts",
    "/etc/systemd/system-generators",
];
const SKIP_NAMES: &[&str] = &["grubenv"];

/// Directories whose entries count (depth 1; `*.wants`/`*.requires`
/// subdirectories and `*.d` drop-in directories of systemd's directory are
/// walked too).
const DIRS: &[&str] = &[
    "/boot",
    "/boot/loader/entries",
    "/boot/efi/loader/entries",
    "/efi/loader/entries",
    "/etc/modules-load.d",
    "/etc/modprobe.d",
    "/etc/systemd/system",
];

/// Start and login files (phase 3E), compared by core across the time
/// Vigil was off. What is in the boot chain is not repeated here.
const START_FILES: &[&str] = &[
    "/etc/crontab",
    "/etc/anacrontab",
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/bashrc",
    "/etc/environment",
    "/etc/zsh/zshenv",
    "/etc/zsh/zshrc",
    "/etc/zsh/zprofile",
    "/etc/sudoers",
    "/etc/doas.conf",
    "/etc/ssh/sshd_config",
    "/root/.ssh/authorized_keys",
    "/root/.bashrc",
    "/root/.profile",
];
const START_DIRS: &[&str] = &[
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/var/spool/cron",
    "/var/spool/cron/crontabs",
    "/etc/profile.d",
    "/etc/xdg/autostart",
    "/etc/udev/rules.d",
    "/etc/ld.so.conf.d",
    "/etc/sudoers.d",
    "/etc/pam.d",
    "/etc/polkit-1/rules.d",
    "/etc/ssh/sshd_config.d",
    "/etc/NetworkManager/dispatcher.d",
];

#[derive(Default)]
pub struct Scanner {
    cache: HashMap<PathBuf, ((u64, i64, i64, u64), String)>,
    hashed: usize,
}

/// `limine.conf` as it is digested. limine-snapper-sync rewrites its menu of
/// btrfs snapshots every hour; what counts there is how the entries start
/// (kernel names, command lines), not which snapshots exist: their dates,
/// numbers and checksums are left out and equal lines count once.
fn limine_text(text: &str) -> String {
    use std::collections::BTreeSet;
    let mut out = String::new();
    let mut inside: BTreeSet<String> = BTreeSet::new();
    let mut section = 0;
    for line in text.lines() {
        let l = line.trim();
        let depth = l.len() - l.trim_start_matches('/').len();
        if depth > 0 {
            if section > 0 && depth <= section {
                section = 0;
            }
            if section == 0 && depth > 1 && l[depth..].trim_start_matches('+').trim() == "Snapshots" {
                section = depth;
            }
        }
        if section == 0 {
            out.push_str(line);
            out.push('\n');
        } else if !l.is_empty() && !l.starts_with('#') && !l.starts_with("comment:") && depth != section + 1 {
            inside.insert(without_ids(l));
        }
    }
    for l in inside {
        out.push_str(&l);
        out.push('\n');
    }
    out
}

/// Without checksums (32 and more hex digits) and snapshot numbers.
fn without_ids(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(c) = rest.chars().next() {
        let run = rest.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(rest.len());
        let word = &rest[..run];
        if run >= 32 && word.bytes().all(|b| b.is_ascii_hexdigit()) || run > 0 && out.ends_with("/.snapshots/") && word.bytes().all(|b| b.is_ascii_digit()) {
            out.push('*');
        } else {
            out.push_str(word);
        }
        rest = &rest[run..];
        if run == 0 {
            out.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

/// Files larger than this are no boot menus.
const MAX_MENU: u64 = 1 << 20;

fn hash_file(p: &Path, size: u64) -> String {
    if size > MAX_HASH {
        return format!("big:{size}");
    }
    let Ok(mut f) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p) else {
        return "unreadable".into();
    };
    let mut h = Sha256::new();
    if size <= MAX_MENU && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("limine.conf")) {
        let mut text = Vec::new();
        if f.read_to_end(&mut text).is_err() {
            return "unreadable".into();
        }
        h.update(limine_text(&String::from_utf8_lossy(&text)));
        return h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    }
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(_) => return "unreadable".into(),
        }
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

impl Scanner {
    /// Files hashed so far (tests: unchanged files are not hashed again).
    pub fn hashed(&self) -> usize {
        self.hashed
    }

    fn entry(&mut self, root: &Path, rel: &str, out: &mut Vec<BootFile>) {
        if out.len() >= MAX_FILES {
            return;
        }
        let p = root.join(rel.trim_start_matches('/'));
        let Ok(m) = std::fs::symlink_metadata(&p) else { return };
        let digest = if m.file_type().is_symlink() {
            format!("link:{}", std::fs::read_link(&p).map(|t| t.display().to_string()).unwrap_or_default())
        } else if m.file_type().is_file() {
            let key = (m.ino(), m.mtime() * 1_000_000_000 + m.mtime_nsec(), m.ctime() * 1_000_000_000 + m.ctime_nsec(), m.size());
            match self.cache.get(&p) {
                Some((k, d)) if *k == key => d.clone(),
                _ => {
                    self.hashed += 1;
                    let d = hash_file(&p, m.size());
                    self.cache.insert(p.clone(), (key, d.clone()));
                    d
                }
            }
        } else {
            return;
        };
        out.push(BootFile { path: rel.to_string(), digest });
    }

    fn dir(&mut self, root: &Path, rel: &str, out: &mut Vec<BootFile>, subdirs: bool) {
        let p = root.join(rel.trim_start_matches('/'));
        // The directory itself must not be a symlink.
        if std::fs::symlink_metadata(&p).map(|m| !m.file_type().is_dir()).unwrap_or(true) {
            return;
        }
        let Ok(rd) = std::fs::read_dir(&p) else { return };
        let mut names: Vec<(String, bool)> = rd
            .flatten()
            .filter_map(|e| Some((e.file_name().to_str()?.to_string(), e.file_type().ok()?.is_dir())))
            .collect();
        names.sort();
        for (n, is_dir) in names {
            let child = format!("{}/{n}", rel.trim_end_matches('/'));
            if is_dir {
                if subdirs && (n.ends_with(".wants") || n.ends_with(".requires") || n.ends_with(".d")) {
                    self.dir(root, &child, out, false);
                }
            } else if !SKIP_NAMES.contains(&n.as_str()) {
                self.entry(root, &child, out);
            }
        }
    }

    fn tree(&mut self, root: &Path, rel: &str, out: &mut Vec<BootFile>, depth: usize) {
        if depth > 4 || out.len() >= MAX_FILES {
            return;
        }
        let p = root.join(rel.trim_start_matches('/'));
        if std::fs::symlink_metadata(&p).map(|m| !m.file_type().is_dir()).unwrap_or(true) {
            return;
        }
        let Ok(rd) = std::fs::read_dir(&p) else { return };
        let mut names: Vec<(String, bool)> = rd
            .flatten()
            .filter_map(|e| Some((e.file_name().to_str()?.to_string(), e.file_type().ok()?.is_dir())))
            .collect();
        names.sort();
        for (n, is_dir) in names {
            let child = format!("{}/{n}", rel.trim_end_matches('/'));
            if is_dir {
                self.tree(root, &child, out, depth + 1);
            } else if !SKIP_NAMES.contains(&n.as_str()) {
                self.entry(root, &child, out);
            }
        }
    }

    /// The boot chain of the system mounted at `root` ("/" normally).
    pub fn scan(&mut self, root: &Path) -> BootManifest {
        let cmdline = std::fs::read_to_string(root.join("proc/cmdline")).unwrap_or_default().trim().to_string();
        let mut files = Vec::new();
        for f in FILES {
            self.entry(root, f, &mut files);
        }
        for d in DIRS {
            self.dir(root, d, &mut files, *d == "/etc/systemd/system");
        }
        for t in TREES {
            self.tree(root, t, &mut files, 0);
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        files.dedup_by(|a, b| a.path == b.path);
        let mut start = Vec::new();
        for f in START_FILES {
            self.entry(root, f, &mut start);
        }
        for d in START_DIRS {
            self.dir(root, d, &mut start, false);
        }
        start.sort_by(|a, b| a.path.cmp(&b.path));
        BootManifest { cmdline, files, start }
    }
}

/// Scans in a thread of its own (hashing kernels and initramfs images can
/// take a second, which must not stall the event loop): once at start,
/// then every `every`. `latest()` gives the newest manifest and whether it
/// changed since the last call.
pub struct BootThread {
    latest: std::sync::Arc<std::sync::Mutex<(Option<BootManifest>, u64)>>,
    seen: u64,
}

impl BootThread {
    pub fn spawn(root: PathBuf, every: std::time::Duration) -> BootThread {
        let latest = std::sync::Arc::new(std::sync::Mutex::new((None, 0u64)));
        let t = std::sync::Arc::clone(&latest);
        let spawned = std::thread::Builder::new().name("boot".into()).spawn(move || {
            let mut s = Scanner::default();
            loop {
                let m = s.scan(&root);
                if let Ok(mut g) = t.lock() {
                    if g.0.as_ref() != Some(&m) {
                        g.0 = Some(m);
                        g.1 += 1;
                    }
                }
                std::thread::sleep(every);
            }
        });
        if let Err(e) = spawned {
            eprintln!("vigil-sensor: boot-chain monitoring is off: cannot start its thread: {e}");
        }
        BootThread { latest, seen: 0 }
    }

    /// The newest manifest when it changed since the last call, or always
    /// when `also_unchanged` (a new subscriber): no clone otherwise (review M6).
    pub fn take_new(&mut self, also_unchanged: bool) -> Option<BootManifest> {
        let g = self.latest.lock().ok()?;
        let changed = g.1 != self.seen;
        self.seen = g.1;
        if changed || also_unchanged {
            g.0.clone()
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn menu(cmdline: &str, snapshots: &[(u32, &str)]) -> String {
        let sum = |n: u32| format!("{n:064x}");
        let mut t = format!("timeout: 3\n\n/Linux\n  //linux\n  path: boot():/EFI/a.efi#{}\n  cmdline: {cmdline}\n\n     //Snapshots\n     comment: {} snapshots\n", sum(1), snapshots.len());
        for (n, opts) in snapshots {
            t += &format!("     ///2026-12-{n} 10:00:00\n     comment: x\n     ////linux\n     path: boot():/limine_history/a.efi_sha256_{0}#{0}\n     cmdline: root=UUID=ab-12 rootflags=subvol=/@/.snapshots/{n}/snapshot {opts}\n", sum(*n));
        }
        t + "\n/Windows\n  path: boot():/EFI/w.efi\n"
    }

    #[test]
    fn new_snapshots_do_not_change_the_boot_menu() {
        let a = limine_text(&menu("ro quiet", &[(10, "ro"), (11, "ro")]));
        assert_eq!(a, limine_text(&menu("ro quiet", &[(11, "ro"), (12, "ro"), (13, "ro")])));
        // What starts, and how, does.
        assert_ne!(a, limine_text(&menu("ro quiet init=/bin/sh", &[(10, "ro"), (11, "ro")])));
        assert_ne!(a, limine_text(&menu("ro quiet", &[(10, "ro"), (11, "ro init=/tmp/x")])));
        assert_ne!(a, limine_text(&menu("ro quiet", &[(10, "ro")]).replace("w.efi", "evil.efi")), "behind the snapshots");
        assert_ne!(a, limine_text(&menu("ro quiet", &[(10, "ro")]).replace("/EFI/a.efi#0", "/EFI/a.efi#1")), "a checksum outside of them");
        assert_ne!(a, limine_text(&menu("ro quiet", &[(10, "ro")]).replace("ab-12", "ab-13")));
        // A menu without snapshots is taken as it is.
        assert_eq!(limine_text("timeout: 3\n/Snapshots\n  path: x1\n"), "timeout: 3\n/Snapshots\n  path: x1\n");
    }
}
