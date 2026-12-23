// SPDX-License-Identifier: Apache-2.0
//! Sensitive-file watching (spec 1F §4.1–4.2): expands core's patterns in
//! every home directory, learns each file's kernel key synchronously
//! (`WATCH_IDENT`), fills the `WATCH` map and names `file_access` events.
//!
//! Homes belong to their users, who can swap any directory for a symbolic
//! link at any moment. The walk therefore never resolves a path: it opens
//! one component at a time below an open directory with `openat2`
//! (`RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH | RESOLVE_NO_XDEV`), lists
//! directories through the open descriptor, and keeps only objects the
//! home's owner owns. It runs on its own thread, so a hanging filesystem in
//! a home cannot stall the sensor's event loop.
//!
//! Absolute patterns name system files (spec 3A): the same walk from `/`,
//! for objects root owns, across mounts. Patterns with `write` watch
//! changes; for a single file that means its name in its directory, because
//! files are usually replaced, and because it may not exist yet.

use crate::Sensor;
use anyhow::{Context, Result};
use aya::maps::{Array, HashMap as BpfHashMap, Map, MapData};
use std::collections::{HashMap, HashSet};
use std::ffi::{CString, OsStr, OsString};
use std::fs::Metadata;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex, RwLock};
use vigil_ebpf_common::{
    RawIdent, RawInodeKey, RawWatchName, RawWatchValue, MAP_WATCH, MAP_WATCH_IDENT, MAP_WATCH_NAMES, WATCH_CAMERA, WATCH_CAPS, WATCH_DIR, WATCH_DISK, WATCH_INPUT, WATCH_KNOBS, WATCH_LIBRARY, WATCH_NAMES, WATCH_NAME_MAX, WATCH_SETUID,
    WATCH_WRITE,
};
use vigil_proto::ipc::WatchPattern;
use vigil_proto::{Event, EventKind, FileOp};

/// Most watched objects (the `WATCH` map's size).
pub const MAX_WATCH: usize = 16384;
/// Most objects one pattern may contribute in one home. Decoys (thousands
/// of fake browser profiles) must not crowd out the other classes.
pub const MAX_PER_PATTERN: usize = 64;
/// Most objects one home may contribute.
pub const MAX_PER_HOME: usize = 1024;
/// Most files watched by inode inside one watched directory.
pub const MAX_CHILDREN: usize = 64;
/// Most watched names (the `WATCH_NAMES` map's size).
pub const MAX_NAMES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Home {
    pub path: PathBuf,
    pub uid: u32,
}

/// Home directories: `/root` and users with uid ≥ 1000 whose home is under
/// `/home` or `/var/home` (system accounts are skipped).
pub fn homes(passwd: &str) -> Vec<Home> {
    let mut out = vec![Home { path: PathBuf::from("/root"), uid: 0 }];
    for line in passwd.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 7 {
            continue;
        }
        let Ok(uid) = f[2].parse::<u32>() else { continue };
        let home = Path::new(f[5]);
        if (1000..65534).contains(&uid) && (home.starts_with("/home") || home.starts_with("/var/home")) && !out.iter().any(|h| h.path == home) {
            out.push(Home { path: home.to_path_buf(), uid });
        }
    }
    out
}

fn component_matches(pat: &[u8], s: &[u8]) -> bool {
    match pat.first() {
        None => s.is_empty(),
        Some(b'*') => (0..=s.len()).any(|i| component_matches(&pat[1..], &s[i..])),
        Some(&c) => s.first() == Some(&c) && component_matches(&pat[1..], &s[1..]),
    }
}

/// One watched object; [`Ids`] gives it the id the kernel reports.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Entry {
    pub path: PathBuf,
    pub class: String,
    pub dir: bool,
    /// Only changes count.
    pub write: bool,
    /// Stands for a watched directory that does not exist yet: when this
    /// path appears, the watch list is out of date.
    pub missing: bool,
    /// A directory on the way to what is watched.
    pub above: bool,
}

/// An object found below a home, held open (`O_PATH`) until its key is learned.
pub struct Found {
    pub entry: Entry,
    pub fd: OwnedFd,
}

/// A name that counts in an open directory, whether it exists or not.
pub struct FoundName {
    pub entry: Entry,
    pub dir: OwnedFd,
    pub name: OsString,
}

#[derive(Default)]
pub struct Collected {
    pub found: Vec<Found>,
    pub names: Vec<FoundName>,
    /// `home: pattern` for every cap that was hit (decoys may hide files).
    pub overflow: Vec<String>,
}

/// Every watched file is held open during a walk, and there can be thousands;
/// programs start with 1024. Returns the limit now.
pub fn raise_file_limit() -> u64 {
    // SAFETY: plain system calls with a valid struct.
    unsafe {
        let mut l: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) != 0 {
            return 0;
        }
        let want = l.rlim_max.min(65536).max(l.rlim_cur);
        let new = libc::rlimit { rlim_cur: want, ..l };
        if libc::setrlimit(libc::RLIMIT_NOFILE, &new) == 0 { want } else { l.rlim_cur }
    }
}

const RESOLVE_NO_XDEV: u64 = 0x01;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Opens one directory entry below `dir` (`O_PATH`), refusing symbolic
/// links, other mounts (unless `xdev`) and anything but regular files and
/// directories.
fn open_beneath(dir: &OwnedFd, name: &OsStr, xdev: bool) -> Option<(OwnedFd, Metadata)> {
    if name.is_empty() || name == "." || name == ".." || name.as_bytes().contains(&b'/') {
        return None;
    }
    let c = CString::new(name.as_bytes()).ok()?;
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH | if xdev { 0 } else { RESOLVE_NO_XDEV },
    };
    // SAFETY: valid descriptor, C string and open_how of the size passed.
    let fd = unsafe { libc::syscall(libc::SYS_openat2, dir.as_raw_fd(), c.as_ptr(), &how as *const OpenHow, std::mem::size_of::<OpenHow>()) };
    if fd < 0 {
        return None;
    }
    // SAFETY: the kernel returned a new descriptor we own.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let md = std::fs::File::from(fd.try_clone().ok()?).metadata().ok()?;
    (md.is_file() || md.is_dir()).then_some((fd, md))
}

/// Names in an open directory, sorted (read through the descriptor, not a path).
fn list(dir: &OwnedFd) -> Vec<OsString> {
    let Ok(rd) = std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())) else { return Vec::new() };
    let mut v: Vec<OsString> = rd.flatten().map(|e| e.file_name()).collect();
    v.sort();
    v
}

fn open_home(path: &Path) -> Option<OwnedFd> {
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: valid C string.
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    // SAFETY: a new descriptor we own.
    (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Objects below `home` matching `pattern` (`*` within one component), as
/// (path, descriptor, metadata). `..` matches nothing.
fn expand(home: &Path, home_fd: &OwnedFd, pattern: &str, xdev: bool) -> Vec<(PathBuf, OwnedFd, Metadata)> {
    let parts: Vec<&str> = pattern.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    if parts.is_empty() || Path::new(pattern).components().any(|c| matches!(c, Component::ParentDir)) {
        return Vec::new();
    }
    let Ok(start) = home_fd.try_clone() else { return Vec::new() };
    let mut cur: Vec<(PathBuf, OwnedFd, Option<Metadata>)> = vec![(home.to_path_buf(), start, None)];
    for (i, part) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        let mut next = Vec::new();
        for (path, fd, _) in &cur {
            let names: Vec<OsString> = if part.contains('*') {
                list(fd).into_iter().filter(|n| component_matches(part.as_bytes(), n.as_bytes())).collect()
            } else {
                vec![OsString::from(part)]
            };
            for n in names {
                if let Some((f, md)) = open_beneath(fd, &n, xdev) {
                    if last || md.is_dir() {
                        next.push((path.join(&n), f, Some(md)));
                    }
                }
            }
        }
        cur = next;
    }
    cur.into_iter().filter_map(|(p, f, md)| Some((p, f, md?))).collect()
}

/// Names to watch for a `write` pattern: every literal component of it in
/// its directory. The last one shows the file or directory appearing. The
/// ones above it (`missing`) show a directory on the way being created, or
/// swapped for another (`mv autostart x; mkdir autostart`): such an event
/// also asks for a new walk.
fn names_for(home: &Home, home_fd: &OwnedFd, p: &WatchPattern, xdev: bool) -> Vec<FoundName> {
    let parts: Vec<&str> = p.pattern.split('/').filter(|c| !c.is_empty() && *c != ".").collect();
    let mut out = Vec::new();
    for n in (0..parts.len()).rev() {
        let name = parts[n];
        if name.contains('*') || name.len() >= WATCH_NAME_MAX {
            continue;
        }
        let parents: Vec<(PathBuf, OwnedFd, u32)> = if n == 0 {
            home_fd.try_clone().ok().map(|fd| (home.path.clone(), fd, home.uid)).into_iter().collect()
        } else {
            expand(&home.path, home_fd, &parts[..n].join("/"), xdev).into_iter().filter(|(_, _, md)| md.is_dir()).map(|(q, fd, md)| (q, fd, md.uid())).collect()
        };
        let missing = p.dir || n + 1 < parts.len();
        out.extend(parents.into_iter().filter(|(_, _, uid)| *uid == home.uid).map(|(path, dir, _)| FoundName {
            entry: Entry { path: path.join(name), class: p.class.clone(), dir: false, write: true, missing, above: n + 1 < parts.len() },
            dir,
            name: OsString::from(name),
        }));
    }
    out
}

/// Expands every pattern: relative ones in every home, absolute ones from
/// `/` for objects root owns.
pub fn collect(homes: &[Home], patterns: &[WatchPattern]) -> Collected {
    collect_from(&Home { path: PathBuf::from("/"), uid: 0 }, homes, patterns)
}

/// [`collect`] with another system root (tests). Only objects owned by the
/// home's user count; caps per pattern, home and directory keep decoys from
/// pushing real files out, and every cap hit is reported.
pub fn collect_from(system: &Home, homes: &[Home], patterns: &[WatchPattern]) -> Collected {
    let mut out = Collected::default();
    let mut seen = HashSet::new();
    let mut seen_names = HashSet::new();
    let mut push = |out: &mut Collected, entry: Entry, fd: OwnedFd, md: &Metadata| -> bool {
        if out.found.len() >= MAX_WATCH || !seen.insert((md.dev(), md.ino())) {
            return false;
        }
        out.found.push(Found { entry, fd });
        true
    };
    // The system's own files come first: no home can crowd them out.
    for (home, xdev) in std::iter::once((system, true)).chain(homes.iter().map(|h| (h, false))) {
        let Some(home_fd) = open_home(&home.path) else { continue };
        let mut per_home = 0;
        for p in patterns.iter().filter(|p| p.pattern.starts_with('/') == xdev) {
            let mut per_pattern = 0;
            let mut capped = false;
            if p.write {
                // Patterns share the directories on their way.
                let names: Vec<FoundName> = names_for(home, &home_fd, p, xdev).into_iter().filter(|n| seen_names.insert(n.entry.path.clone())).collect();
                let room = MAX_PER_PATTERN.min(MAX_NAMES.saturating_sub(out.names.len()));
                capped = names.len() > room;
                out.names.extend(names.into_iter().take(room));
            }
            for (path, fd, md) in expand(&home.path, &home_fd, &p.pattern, xdev) {
                if md.uid() != home.uid || md.is_dir() != p.dir {
                    continue;
                }
                if per_pattern >= MAX_PER_PATTERN || per_home >= MAX_PER_HOME || out.found.len() >= MAX_WATCH {
                    capped = true;
                    break;
                }
                let children = if p.dir { list(&fd) } else { Vec::new() };
                let dir_fd = if p.dir { fd.try_clone().ok() } else { None };
                if push(&mut out, Entry { path: path.clone(), class: p.class.clone(), dir: p.dir, write: p.write, missing: false, above: false }, fd, &md) {
                    per_pattern += 1;
                    per_home += 1;
                }
                // Files of a watched directory are also watched by inode:
                // `ln` or `mv` out of the directory keeps the inode.
                let Some(dir_fd) = dir_fd else { continue };
                let mut kids = 0;
                for n in children {
                    let Some((cf, cmd)) = open_beneath(&dir_fd, &n, xdev) else { continue };
                    if !cmd.is_file() || cmd.uid() != home.uid {
                        continue;
                    }
                    if kids >= MAX_CHILDREN || out.found.len() >= MAX_WATCH {
                        // Changes inside a directory are seen through the
                        // directory itself; only reads through links are not.
                        capped |= !p.write;
                        break;
                    }
                    if push(&mut out, Entry { path: path.join(&n), class: p.class.clone(), dir: false, write: p.write, missing: false, above: false }, cf, &cmd) {
                        kids += 1;
                    }
                }
            }
            if capped {
                out.overflow.push(format!("{}: {}", home.path.display(), p.pattern));
            }
        }
    }
    // Without a descriptor a file looks as if it were not there.
    let spare: Vec<_> = (0..8).map(|_| std::fs::File::open("/dev/null")).collect();
    if spare.iter().any(Result::is_err) {
        out.overflow.push("the limit of open files".into());
    }
    out
}

/// Stable entry ids: an id keeps naming its entry for the sensor's life,
/// so events still in flight after a refresh are named correctly.
#[derive(Default)]
pub struct Ids {
    by_entry: HashMap<Entry, u16>,
    names: Vec<Entry>,
}

impl Ids {
    pub fn id(&mut self, e: &Entry) -> u16 {
        if let Some(&i) = self.by_entry.get(e) {
            return i;
        }
        if self.names.len() >= usize::from(WATCH_KNOBS) {
            eprintln!("vigil-sensor: watch ids exhausted; starting over");
            self.by_entry.clear();
            self.names.clear();
        }
        let i = self.names.len() as u16;
        self.names.push(e.clone());
        self.by_entry.insert(e.clone(), i);
        i
    }

    pub fn name(&self, id: u16) -> Option<&Entry> {
        self.names.get(usize::from(id))
    }
}

/// Pseudo-files that name a program the kernel starts as root, in the order
/// of `kernel_knob` in vigil.bpf.c. A cgroup v1 file has no fixed place.
const KNOBS: &[&str] = &[
    "/proc/sys/kernel/core_pattern",
    "/proc/sys/kernel/modprobe",
    "/proc/sys/kernel/hotplug",
    "/sys/kernel/uevent_helper",
    "release_agent",
    "/proc/sys/fs/binfmt_misc/register",
];

/// Whether an input device has letters, by what the kernel says of it. One it
/// says nothing about counts as a keyboard.
pub fn types_words(sys: &Path, name: &str) -> bool {
    if !name.strip_prefix("event").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
        return true;
    }
    let Ok(t) = std::fs::read_to_string(sys.join(name).join("device/capabilities/key")) else { return true };
    // Words of 64 bits, the lowest last. Enter, A, Z and the space bar.
    const WORDS: u64 = 1 << 28 | 1 << 30 | 1 << 44 | 1 << 57;
    t.split_whitespace().last().and_then(|w| u64::from_str_radix(w, 16).ok()).is_none_or(|w| w & WORDS == WORDS)
}

/// Does this disk, one of its partitions, or a volume made of them (LVM,
/// LUKS, RAID) hold a mounted file system or swap?
pub fn disk_in_use(sys: &Path, mountinfo: &str, swaps: &str, dev: u32) -> bool {
    let sources: HashSet<&str> = mountinfo
        .lines()
        .filter_map(|l| l.split_once(" - ")?.1.split(' ').nth(1))
        .chain(swaps.lines().skip(1).filter_map(|l| l.split_whitespace().next()))
        .filter_map(|s| s.strip_prefix("/dev/"))
        .collect();
    fn used(dir: &Path, sources: &HashSet<&str>, deep: u8) -> bool {
        let Some(name) = dir.file_name().map(|n| n.to_string_lossy().into_owned()) else { return false };
        let mapped = std::fs::read_to_string(dir.join("dm/name")).map(|n| format!("mapper/{}", n.trim())).unwrap_or_default();
        if sources.contains(name.as_str()) || sources.contains(mapped.as_str()) {
            return true;
        }
        let below = |p: PathBuf| std::fs::read_dir(p).into_iter().flatten().flatten().map(|e| e.path());
        let parts = below(dir.to_path_buf()).filter(|p| p.join("partition").exists());
        deep > 0 && parts.chain(below(dir.join("holders"))).filter_map(|p| p.canonicalize().ok()).any(|p| used(&p, sources, deep - 1))
    }
    let link = sys.join(format!("{}:{}", dev >> 20, dev & 0xf_ffff));
    link.canonicalize().is_ok_and(|d| used(&d, &sources, 6))
}

/// The path of a file that the kernel named from the root of its file system
/// (`/@home/x` on btrfs). `dev` is the kernel's number (12 bits, 20 bits).
pub fn below_mount(mountinfo: &str, dev: u32, path: &str) -> String {
    let want = format!("{}:{}", dev >> 20, dev & 0xf_ffff);
    let unescape = |s: &str| s.replace("\\040", " ").replace("\\011", "\t").replace("\\134", "\\");
    let mut best: Option<(usize, String)> = None;
    for l in mountinfo.lines() {
        let mut f = l.split(' ').skip(2);
        let (Some(d), Some(root), Some(at)) = (f.next(), f.next(), f.next()) else { continue };
        if d != want {
            continue;
        }
        let (root, at) = (unescape(root), unescape(at));
        let Some(rest) = path.strip_prefix(root.trim_end_matches('/')).filter(|r| r.starts_with('/')) else { continue };
        if best.as_ref().is_none_or(|(n, _)| root.len() > *n) {
            best = Some((root.len(), format!("{}{rest}", at.trim_end_matches('/'))));
        }
    }
    best.map_or_else(|| path.to_string(), |(_, p)| p)
}

/// Fills in the path and class of a `file_access` event (the kernel
/// reports the entry id in `class` and, for directories, the name in `path`).
/// True when the event makes the watch list out of date.
pub fn enrich(ids: &Ids, ev: &mut Event) -> bool {
    if let EventKind::FileAccess(f) = &mut ev.kind {
        let id = f.class.strip_prefix('#').and_then(|n| n.parse::<u16>().ok());
        if let Some(p) = id.and_then(|i| i.checked_sub(WATCH_KNOBS)).and_then(|i| KNOBS.get(usize::from(i))) {
            f.class = "kernel_helper".into();
            f.path = (*p).into();
            return false;
        }
        if let Some(i @ (WATCH_INPUT | WATCH_CAMERA)) = id {
            let input = i == WATCH_INPUT;
            // Games look at every input device for a controller.
            f.class = if !input { "camera" } else if types_words(Path::new("/sys/class/input"), &f.path) { "keyboard" } else { "input_device" }.into();
            f.path = format!("/dev/{}{}", if input { "input/" } else { "" }, f.path);
            return false;
        }
        if id == Some(WATCH_LIBRARY) {
            f.class = "temp_library".into();
            return false;
        }
        if let Some(i @ (WATCH_SETUID | WATCH_CAPS)) = id {
            if i == WATCH_CAPS {
                f.path = below_mount(&std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default(), f.file.dev, &f.path);
            }
            f.class = if i == WATCH_SETUID { "setuid_file" } else { "file_capabilities" }.into();
            return false;
        }
        if id == Some(WATCH_DISK) {
            let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
            let used = disk_in_use(Path::new("/sys/dev/block"), &read("/proc/self/mountinfo"), &read("/proc/swaps"), f.file.dev);
            f.class = if used { "disk_in_use" } else { "disk" }.into();
            f.path = format!("/dev/{}", f.path);
            return false;
        }
        let Some(e) = id.and_then(|i| ids.name(i)) else {
            f.class = "unknown".into();
            return false;
        };
        f.path = if e.dir { e.path.join(&f.path).display().to_string() } else { e.path.display().to_string() };
        f.class = e.class.clone();
        // An empty directory above a watched one starts nothing (a program
        // that makes the first `~/.local`); it is only a reason to look again.
        if e.above && f.op == FileOp::Mkdir {
            f.class = "parent_dir".into();
        }
        // A file renamed onto a watched one is another file: learn it.
        return e.missing || (!e.dir && f.op == FileOp::Rename);
    }
    false
}

/// What the last refresh watched, for core.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub watched: u64,
    pub overflow: Vec<String>,
}

enum Request {
    Watch(Vec<WatchPattern>),
    /// A missing directory is being created: walk again with the same patterns.
    Again,
}

/// The watch thread's handle, kept by the serve loop.
pub struct WatchHandle {
    tx: Sender<Request>,
    ids: Arc<RwLock<Ids>>,
    status: Arc<Mutex<Option<Status>>>,
}

impl WatchHandle {
    /// Asks for a refresh with these patterns (the latest request wins).
    pub fn request(&self, patterns: Vec<WatchPattern>) -> Result<()> {
        self.tx.send(Request::Watch(patterns)).map_err(|_| anyhow::anyhow!("the watch thread stopped"))
    }

    pub fn enrich(&self, ev: &mut Event) {
        if matches!(ev.kind, EventKind::FileAccess(_)) {
            if enrich(&self.ids.read().unwrap_or_else(|e| e.into_inner()), ev) {
                let _ = self.tx.send(Request::Again);
            }
        }
    }

    /// The status of a refresh finished since the last call.
    pub fn take_status(&self) -> Option<Status> {
        self.status.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

/// Opens an object again through its descriptor so `file_open` sees a real
/// open (FIFOs and devices were refused when it was found).
fn reopen(fd: &OwnedFd) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut o, libc::O_NONBLOCK | libc::O_NOCTTY);
    o.open(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

struct Kernel {
    watch: BpfHashMap<MapData, RawInodeKey, RawWatchValue>,
    ident: Array<MapData, RawIdent>,
    names: BpfHashMap<MapData, RawWatchName, RawWatchValue>,
    keys: HashSet<RawInodeKey>,
    name_keys: HashSet<RawWatchName>,
}

fn flags(e: &Entry) -> u16 {
    (if e.dir { WATCH_DIR } else { 0 }) | (if e.write { WATCH_WRITE } else { 0 })
}

impl Kernel {
    fn learn(&mut self, fd: &OwnedFd) -> Result<RawInodeKey> {
        // SAFETY: gettid has no preconditions.
        let tid = unsafe { libc::gettid() } as u32;
        self.ident.set(0, RawIdent { tid, ..Default::default() }, 0)?;
        let opened = reopen(fd);
        let got = self.ident.get(&0, 0)?;
        self.ident.set(0, RawIdent::default(), 0)?;
        let _file = opened?;
        anyhow::ensure!(got.done == 1 && got.tid == tid, "no key learned");
        Ok(RawInodeKey { dev: got.key.dev, generation: got.key.generation, ino: got.key.ino, subvol: got.key.subvol, _pad: 0 })
    }

    fn refresh(&mut self, ids: &RwLock<Ids>, patterns: &[WatchPattern]) -> Status {
        let homes = homes(&std::fs::read_to_string("/etc/passwd").unwrap_or_default());
        let c = collect(&homes, patterns);
        let mut next: HashMap<RawInodeKey, RawWatchValue> = HashMap::new();
        for f in &c.found {
            match self.learn(&f.fd) {
                Ok(k) => {
                    let class = ids.write().unwrap_or_else(|e| e.into_inner()).id(&f.entry);
                    next.entry(k).or_insert(RawWatchValue { class, flags: flags(&f.entry) });
                }
                Err(e) => eprintln!("vigil-sensor: not watching {}: {e:#}", f.entry.path.display()),
            }
        }
        let mut next_names: HashMap<RawWatchName, RawWatchValue> = HashMap::new();
        for n in &c.names {
            match self.learn(&n.dir) {
                Ok(dir) => {
                    let class = ids.write().unwrap_or_else(|e| e.into_inner()).id(&n.entry);
                    let mut name = [0; WATCH_NAME_MAX];
                    name[..n.name.len()].copy_from_slice(n.name.as_bytes());
                    next.entry(dir).or_default().flags |= WATCH_NAMES;
                    next_names.entry(RawWatchName { dir, name }).or_insert(RawWatchValue { class, flags: WATCH_WRITE });
                }
                Err(e) => eprintln!("vigil-sensor: not watching {}: {e:#}", n.entry.path.display()),
            }
        }
        // Names first: a directory marked for them must find them.
        for old in &self.name_keys {
            if !next_names.contains_key(old) {
                let _ = self.names.remove(old);
            }
        }
        for (k, v) in &next_names {
            if let Err(e) = self.names.insert(k, *v, 0) {
                eprintln!("vigil-sensor: WATCH_NAMES insert failed: {e}");
            }
        }
        self.name_keys = next_names.keys().copied().collect();
        for old in &self.keys {
            if !next.contains_key(old) {
                let _ = self.watch.remove(old);
            }
        }
        for (k, v) in &next {
            if let Err(e) = self.watch.insert(k, *v, 0) {
                eprintln!("vigil-sensor: WATCH insert failed: {e}");
            }
        }
        self.keys = next.keys().copied().collect();
        for o in &c.overflow {
            eprintln!("vigil-sensor: watch cap reached in {o}; some files there are not watched");
        }
        Status { watched: (self.keys.len() + self.name_keys.len()) as u64, overflow: c.overflow }
    }
}

/// Moves the `WATCH` and `WATCH_IDENT` maps to a new watch thread.
pub fn spawn(sensor: &mut Sensor) -> Result<WatchHandle> {
    let watch: Map = sensor.ebpf.take_map(MAP_WATCH).context("WATCH map missing")?;
    let ident: Map = sensor.ebpf.take_map(MAP_WATCH_IDENT).context("WATCH_IDENT map missing")?;
    let names: Map = sensor.ebpf.take_map(MAP_WATCH_NAMES).context("WATCH_NAMES map missing")?;
    let mut k = Kernel {
        watch: BpfHashMap::try_from(watch)?,
        ident: Array::try_from(ident)?,
        names: BpfHashMap::try_from(names)?,
        keys: HashSet::new(),
        name_keys: HashSet::new(),
    };
    let (tx, rx) = channel::<Request>();
    let ids = Arc::new(RwLock::new(Ids::default()));
    let status = Arc::new(Mutex::new(None));
    let (t_ids, t_status) = (Arc::clone(&ids), Arc::clone(&status));
    std::thread::Builder::new().name("watch".into()).spawn(move || {
        let mut patterns = Vec::new();
        while let Ok(first) = rx.recv() {
            if matches!(first, Request::Again) {
                // The event precedes the directory, and `mkdir -p` makes several.
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            for r in std::iter::once(first).chain(rx.try_iter()) {
                if let Request::Watch(p) = r {
                    patterns = p;
                }
            }
            let s = k.refresh(&t_ids, &patterns);
            *t_status.lock().unwrap_or_else(|e| e.into_inner()) = Some(s);
        }
    })?;
    Ok(WatchHandle { tx, ids, status })
}
