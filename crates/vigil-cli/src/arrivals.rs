// SPDX-License-Identifier: Apache-2.0
//! Looks at files as they arrive, before anybody runs them: downloads,
//! temporary directories, web roots (`arrivals` in scan.toml). inotify tells
//! which files were written; programs, scripts and archives among them are
//! scanned. A thread of vigil-scan.service.

use crate::scan::{self, Scanner};
use anyhow::Result;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{CString, OsStr};
use std::io::Seek;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use vigil_proto::ipc::ToCore;

/// Directories watched in all, and below one entry of the list.
const MAX_DIRS: usize = 8192;
const MAX_BELOW: usize = 4096;
/// Written files waiting for their turn; more are left to the look at their
/// start and to the scheduled scan.
const MAX_WAITING: usize = 8192;
/// A file is read when nobody wrote to it for this long.
const SETTLE: Duration = Duration::from_millis(500);
/// Made but not closed yet: a long download, or a hard link.
const OPEN_YET: Duration = Duration::from_secs(10);
/// New users and directories are looked for this often.
const ROOTS_AGAIN: Duration = Duration::from_secs(300);
const TELL_AGAIN: Duration = Duration::from_secs(60);
const TOGETHER: Duration = Duration::from_secs(5);
const NAMED: usize = 10;
const MASK: u32 = libc::IN_CLOSE_WRITE | libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_MOVED_FROM | libc::IN_ONLYDIR | libc::IN_DONT_FOLLOW | libc::IN_EXCL_UNLINK;

pub fn default_places() -> Vec<String> {
    ["downloads", "/tmp", "/var/tmp", "/dev/shm", "/var/www", "/srv/http", "/srv/www", "/usr/share/nginx/html"].map(String::from).to_vec()
}

/// `XDG_DOWNLOAD_DIR="$HOME/İndirilenler"` in ~/.config/user-dirs.dirs. Only
/// a place below the home directory counts.
fn download_dir(home: &Path, text: &str) -> Option<PathBuf> {
    let v = text.lines().filter_map(|l| l.trim().strip_prefix("XDG_DOWNLOAD_DIR=")).next_back()?;
    let rel = v.trim().trim_matches('"').strip_prefix("$HOME/")?.trim_end_matches('/');
    let ok = !rel.is_empty() && Path::new(rel).components().all(|c| matches!(c, std::path::Component::Normal(_)));
    ok.then(|| home.join(rel))
}

fn homes(passwd: &str) -> Vec<PathBuf> {
    passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let uid: u32 = f.get(2)?.parse().ok()?;
            (uid == 0 || (1000..60000).contains(&uid)).then(|| PathBuf::from(f[5.min(f.len() - 1)])).filter(|h| h.is_absolute() && h != Path::new("/"))
        })
        .collect()
}

/// The directories `list` means on this machine.
fn places(list: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for p in list {
        if p != "downloads" {
            out.push(PathBuf::from(p));
            continue;
        }
        for h in homes(&std::fs::read_to_string("/etc/passwd").unwrap_or_default()) {
            out.push(h.join("Downloads"));
            let text = scan::read_small(&h.join(".config/user-dirs.dirs")).unwrap_or_default();
            out.extend(download_dir(&h, &text));
        }
    }
    out.retain(|p| p.is_absolute() && std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()) && !scan::foreign_fs(p, true));
    out.sort();
    out.dedup();
    out
}

struct Tree {
    fd: OwnedFd,
    dirs: HashMap<i32, PathBuf>,
    full: bool,
}

impl Tree {
    fn new() -> Result<Tree> {
        // SAFETY: a plain system call; the descriptor is owned from here on.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        anyhow::ensure!(fd >= 0, "inotify: {}", std::io::Error::last_os_error());
        Ok(Tree { fd: unsafe { OwnedFd::from_raw_fd(fd) }, dirs: HashMap::new(), full: false })
    }

    /// Watches `top` and what is below it. Files found in directories that
    /// were not watched before go to `found`.
    fn add(&mut self, top: PathBuf, found: &mut dyn FnMut(PathBuf)) {
        let mut todo = VecDeque::from([top]);
        let mut n = 0;
        while let Some(d) = todo.pop_front() {
            if n >= MAX_BELOW || self.dirs.len() >= MAX_DIRS {
                if !self.full {
                    self.full = true;
                    eprintln!("vigil-scan: too many directories, new files in some are only scanned when they run");
                }
                return;
            }
            let Ok(c) = CString::new(d.as_os_str().as_bytes()) else { continue };
            // SAFETY: a valid descriptor and C string.
            let wd = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), c.as_ptr(), MASK) };
            if wd < 0 {
                continue;
            }
            n += 1;
            let known = self.dirs.insert(wd, d.clone()).is_some();
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                match e.file_type() {
                    Ok(t) if t.is_dir() && !scan::foreign_fs(&e.path(), true) => todo.push_back(e.path()),
                    Ok(t) if t.is_file() && !known => found(e.path()),
                    _ => {}
                }
            }
        }
    }

    /// A directory went elsewhere: its paths are wrong now.
    fn forget(&mut self, top: &Path) {
        let fd = self.fd.as_raw_fd();
        self.dirs.retain(|wd, d| {
            let gone = d.starts_with(top);
            if gone {
                // SAFETY: a valid descriptor; a stale `wd` is only an error.
                unsafe { libc::inotify_rm_watch(fd, *wd) };
            }
            !gone
        });
    }

    fn wait(&self, t: Duration) {
        let mut p = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        unsafe { libc::poll(&mut p, 1, t.as_millis().min(3_600_000) as i32 + 1) };
    }

    /// Takes what happened: (path, closed). Returns false when the kernel
    /// lost events.
    fn read(&mut self, file: &mut dyn FnMut(PathBuf, bool)) -> bool {
        let mut buf = [0u64; 8192];
        let mut whole = true;
        loop {
            // SAFETY: `buf` is writable for its whole size.
            let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), std::mem::size_of_val(&buf)) };
            if n <= 0 {
                return whole;
            }
            // SAFETY: the kernel wrote `n` bytes there.
            let b = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n as usize) };
            for (wd, mask, name) in events(b) {
                if mask & libc::IN_Q_OVERFLOW != 0 {
                    whole = false;
                }
                if mask & libc::IN_IGNORED != 0 {
                    self.dirs.remove(&wd);
                }
                let Some(p) = self.dirs.get(&wd).filter(|_| !name.is_empty()).map(|d| d.join(OsStr::from_bytes(name))) else { continue };
                match (mask & libc::IN_ISDIR != 0, mask & libc::IN_MOVED_FROM != 0) {
                    (true, true) => self.forget(&p),
                    (true, false) => self.add(p, &mut |f| file(f, false)),
                    (false, false) => file(p, mask & libc::IN_CREATE == 0),
                    (false, true) => {}
                }
            }
        }
    }
}

/// (watch, mask, name) of each `struct inotify_event`.
fn events(mut b: &[u8]) -> Vec<(i32, u32, &[u8])> {
    let mut out = Vec::new();
    while b.len() >= 16 {
        let int = |o: usize| u32::from_ne_bytes(b[o..o + 4].try_into().expect("four bytes"));
        let end = 16 + int(12) as usize;
        let Some(name) = b.get(16..end) else { break };
        out.push((int(0) as i32, int(4), name.split(|c| *c == 0).next().unwrap_or_default()));
        b = &b[end..];
    }
    out
}

/// Findings core has not heard of yet.
#[derive(Default)]
struct Report {
    count: usize,
    files: Vec<(String, String)>,
    /// The first of them.
    since: Option<Instant>,
    tried: Option<Instant>,
}

impl Report {
    fn tell(&mut self, socket: &Path) {
        if self.count == 0 || self.tried.is_some_and(|t| t.elapsed() < TELL_AGAIN) {
            return;
        }
        match scan::send(socket, &ToCore::ScanReport { count: self.count, files: self.files.clone(), arrived: true }) {
            Ok(()) => *self = Report::default(),
            Err(_) => self.tried = Some(Instant::now()),
        }
    }
}

/// Never returns, except when inotify is not there.
pub fn watch(s: Arc<Scanner>, socket: PathBuf, list: Vec<String>, skip: Vec<String>) -> Result<()> {
    let mut tree = Tree::new()?;
    let mut roots = places(&list);
    // What lies there already is not new.
    for p in &roots {
        tree.add(p.clone(), &mut |_| {});
    }
    println!("vigil-scan: new files are scanned in {} directories", tree.dirs.len());
    let mut looked = Instant::now();
    let mut waiting: HashMap<PathBuf, Instant> = HashMap::new();
    let mut clean = HashSet::new();
    let mut report = Report::default();
    loop {
        let now = Instant::now();
        let next = waiting.values().min().map_or(ROOTS_AGAIN, |t| t.saturating_duration_since(now));
        tree.wait(if report.count > 0 { next.min(TELL_AGAIN) } else { next });
        let now = Instant::now();
        let mut file = |p: PathBuf, closed: bool| {
            if (waiting.len() < MAX_WAITING || waiting.contains_key(&p)) && !p.components().any(|c| skip.iter().any(|x| c.as_os_str() == x.as_str())) {
                waiting.insert(p, now + if closed { SETTLE } else { OPEN_YET });
            }
        };
        if !tree.read(&mut file) {
            eprintln!("vigil-scan: too many new files at once, some are only scanned when they run");
        }
        if looked.elapsed() >= ROOTS_AGAIN {
            looked = Instant::now();
            for p in places(&list) {
                if !roots.contains(&p) {
                    tree.add(p.clone(), &mut |_| {});
                    roots.push(p);
                }
            }
            roots.retain(|p| p.is_dir());
        }
        let due = waiting.iter().filter(|(_, t)| **t <= Instant::now()).min_by_key(|(_, t)| **t).map(|(p, _)| p.clone());
        if let Some(p) = due {
            waiting.remove(&p);
            let start = Instant::now();
            if let Some((title, listed)) = look(&s, &p, &mut clean) {
                if let Some((file, sha256)) = listed {
                    let req = ToCore::ListedFile { file, path: p.to_string_lossy().into_owned(), sha256, title: title.clone() };
                    if let Err(e) = scan::send(&socket, &req) {
                        eprintln!("vigil-scan: a listed file could not be reported: {e:#}");
                    }
                }
                if report.count == 0 {
                    report.since = Some(Instant::now());
                }
                report.count += 1;
                if report.files.len() < NAMED {
                    report.files.push((p.to_string_lossy().into_owned(), title));
                }
            }
            // At most half of one processor, however much is unpacked.
            std::thread::sleep(start.elapsed().min(Duration::from_secs(2)));
        }
        // Files that come together are told together.
        let since = *report.since.get_or_insert_with(Instant::now);
        if waiting.is_empty() || since.elapsed() >= TOGETHER {
            report.tell(&socket);
        }
    }
}

type Listed = (vigil_proto::FileKey, String);

/// What is wrong with the file; for one whose own hash is listed also its
/// key and hash.
fn look(s: &Scanner, p: &Path, clean: &mut HashSet<scan::FileId>) -> Option<(String, Option<Listed>)> {
    let f = scan::open_regular(p, false).ok()?;
    let id = scan::id_of(&f).ok()?;
    if clean.contains(&id) {
        return None;
    }
    if !scan::is_program(p, &f) {
        if !crate::webshell::worth_a_look(p, &f) {
            return None;
        }
        (&f).rewind().ok()?;
    }
    let key = vigil_runtime::filekey::of(&f);
    let v = s.scan_as(f, p, false).ok()?;
    if v.matches.is_empty() {
        if clean.len() >= 20_000 {
            clean.clear();
        }
        clean.insert(id);
        return None;
    }
    let title = v.matches.iter().map(|m| m.title.as_str()).collect::<Vec<_>>().join(", ");
    // Not an archive that only contains it.
    let listed = s.lists(&v.sha256).then(|| key.map_err(|e| eprintln!("vigil-scan: {}: {e:#}", p.display())).ok()).flatten().map(|k| (k, v.sha256));
    Some((title, listed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_directories_are_found_by_their_local_name() {
        let h = Path::new("/home/a");
        let d = |t: &str| download_dir(h, t);
        assert_eq!(d("# x\nXDG_DESKTOP_DIR=\"$HOME/Masaüstü\"\nXDG_DOWNLOAD_DIR=\"$HOME/İndirilenler\"\n"), Some("/home/a/İndirilenler".into()));
        for bad in ["XDG_DOWNLOAD_DIR=\"/etc\"", "XDG_DOWNLOAD_DIR=\"$HOME/../b\"", "XDG_DOWNLOAD_DIR=\"$HOME/\"", ""] {
            assert_eq!(d(bad), None, "{bad}");
        }
        assert_eq!(homes("root:x:0:0::/root:/bin/sh\nbin:x:1:1::/:/x\nbob:x:1000:1000::/home/bob:/bin/bash\nnobody:x:65534:65534::/:/x\nbad\n"), [PathBuf::from("/root"), "/home/bob".into()]);
    }

    #[test]
    fn written_moved_and_linked_files_are_seen_at_any_depth() {
        let d = std::env::temp_dir().join(format!("vigil-arrive-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("in/a")).unwrap();
        std::fs::write(d.join("in/old"), "x").unwrap();
        let mut t = Tree::new().unwrap();
        t.add(d.join("in"), &mut |_| {});
        let take = |t: &mut Tree| {
            t.wait(Duration::from_secs(2));
            let mut v = Vec::new();
            assert!(t.read(&mut |p, closed| v.push((p.strip_prefix(&d).unwrap().to_string_lossy().into_owned(), closed))));
            v
        };
        std::fs::write(d.join("in/a/w"), "x").unwrap();
        assert!(take(&mut t).contains(&("in/a/w".into(), true)));
        std::fs::write(d.join("m"), "x").unwrap();
        std::fs::rename(d.join("m"), d.join("in/a/m")).unwrap();
        assert_eq!(take(&mut t), [("in/a/m".into(), true)]);
        // A directory that comes with its files.
        std::fs::create_dir_all(d.join("n/deep")).unwrap();
        std::fs::write(d.join("n/deep/f"), "x").unwrap();
        std::fs::rename(d.join("n"), d.join("in/n")).unwrap();
        assert_eq!(take(&mut t), [("in/n/deep/f".into(), false)]);
        std::fs::write(d.join("in/n/deep/g"), "x").unwrap();
        assert!(take(&mut t).contains(&("in/n/deep/g".into(), true)));
        // Moved away: no longer ours.
        std::fs::rename(d.join("in/n"), d.join("out")).unwrap();
        assert!(take(&mut t).is_empty());
        assert_eq!(t.dirs.len(), 2);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
