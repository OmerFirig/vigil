// SPDX-License-Identifier: Apache-2.0
//! File quarantine (phase 2G): a file in a user-writable directory is
//! copied into the responder's store (root-only, read-only, never
//! executable) and removed from its place; undo puts it back with its mode
//! and owner, never over a file that is there now.
//!
//! The path is resolved beneath its user-writable root with `openat2`
//! (`RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV | RESOLVE_BENEATH`): no symlink
//! anywhere on the way. The file is identified by inode and device before it
//! is copied and again just before it is removed; a restore goes only into
//! the directory it came from (same device and inode).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Directories a quarantine may take files from (never system paths, never
/// root's home: review M4). Each is also the anchor a path is resolved
/// beneath.
const ROOTS: &[&str] = &["/tmp", "/var/tmp", "/dev/shm", "/home", "/var/home", "/run/user", "/dev/mqueue"];

/// Largest file quarantined (a bigger "payload" is refused, not truncated).
const MAX_SIZE: u64 = 256 << 20;
/// Store budget (all quarantined files together) and space always left free.
const DEFAULT_BUDGET: u64 = 1 << 30;
const KEEP_FREE: u64 = 64 << 20;

fn root_of(path: &str) -> Option<&'static str> {
    ROOTS.iter().copied().find(|r| path.strip_prefix(r).is_some_and(|rest| rest.starts_with('/') && rest.len() > 1))
}

pub fn allowed(path: &str) -> bool {
    path.starts_with('/') && !path.split('/').any(|c| c == ".." || c == ".") && root_of(path).is_some()
}

/// What the store keeps about one quarantined file.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Stored {
    pub path: String,
    pub stored: PathBuf,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub sha256: String,
    /// The process whose mount namespace the path was resolved in (a
    /// service with PrivateTmp: review I2); None: the host's.
    #[serde(default)]
    pub ns_pid: Option<u32>,
    /// Identity of the directory the file was taken from: a restore goes
    /// only there (review C1).
    #[serde(default)]
    pub parent_dev: u64,
    #[serde(default)]
    pub parent_ino: u64,
}

pub struct Quarantine {
    dir: PathBuf,
    budget: u64,
}

fn cstr(s: &str) -> Result<CString> {
    Ok(CString::new(s)?)
}

/// `openat2` with `RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV | RESOLVE_BENEATH`:
/// no symlink anywhere on the way, no mount crossing, never above `dir`.
fn openat2_beneath(dir: &File, rel: &str, flags: i32) -> Result<File> {
    openat2_how(dir, rel, flags, libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV | libc::RESOLVE_BENEATH)
}

fn openat2_how(dir: &File, rel: &str, flags: i32, resolve: u64) -> Result<File> {
    let path = cstr(if rel.is_empty() { "." } else { rel })?;
    // SAFETY: open_how is plain data; zero is a valid value for every field.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = resolve;
    // SAFETY: valid dir fd, NUL-terminated path, and an open_how of the size passed.
    let fd = unsafe { libc::syscall(libc::SYS_openat2, dir.as_raw_fd(), path.as_ptr(), &how as *const libc::open_how, std::mem::size_of::<libc::open_how>()) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("resolving {rel} (no symlinks, no mount crossing)"));
    }
    // SAFETY: the syscall returned a new fd owned here.
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

fn fstat(f: &File) -> Result<libc::stat> {
    // SAFETY: zeroed stat is a valid out-buffer; f is open.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error()).context("fstat");
    }
    Ok(st)
}

/// Whether `/proc/<pid>/cgroup` text places the process in a system
/// service (`/system.slice/<name>.service`, also its sub-cgroups).
pub fn service_cgroup(text: &str) -> bool {
    text.lines().filter_map(|l| l.strip_prefix("0::")).any(service_path)
}

fn service_path(p: &str) -> bool {
    p.strip_prefix("/system.slice/").and_then(|r| r.split('/').next()).is_some_and(|unit| unit.ends_with(".service") && unit.len() > ".service".len())
}

/// What the responder knows about cgroups when it attests a service
/// sandbox. Paths are relative to the cgroup root.
#[derive(Clone, Debug, Default)]
pub struct CgroupView {
    /// The responder's quarantine cgroup (frozen processes live below it).
    pub quarantine: String,
    /// The responder's own unit when it runs as one.
    pub own_unit: Option<String>,
    /// Processes the responder froze: pid and the cgroup it came from.
    pub origins: Vec<(u32, String)>,
}

fn under(p: &str, base: &str) -> bool {
    !base.is_empty() && (p == base || p.strip_prefix(base).is_some_and(|r| r.starts_with('/')))
}

/// Is `pid` (whose `/proc/<pid>/cgroup` is `text`) a system service? A
/// process Vigil froze is judged by the cgroup it came from, never by the
/// quarantine cgroup; the responder's own unit is never a service sandbox.
pub fn attested_service(view: &CgroupView, pid: u32, text: &str) -> bool {
    let Some(cur) = text.lines().find_map(|l| l.strip_prefix("0::")) else { return false };
    let path = if under(cur, &view.quarantine) {
        match view.origins.iter().find(|(p, _)| *p == pid) {
            Some((_, o)) => o.as_str(),
            None => return false,
        }
    } else {
        cur
    };
    if view.own_unit.as_deref().is_some_and(|u| under(path, u)) {
        return false;
    }
    service_path(path)
}

fn same_inode(a: &libc::stat, b: &libc::stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

/// `root` as seen by `pid`, a trusted service sandbox (PrivateTmp): the
/// responder checks this itself and never trusts core's word (audit I-3).
/// Everything is read through one `/proc/<pid>` handle, so a reused pid
/// cannot slip in between the checks.
fn ns_anchor(pid: u32, root: &str, view: &CgroupView) -> Result<File> {
    let open = |p: &str, flags: i32| std::fs::OpenOptions::new().read(true).custom_flags(flags | libc::O_CLOEXEC).open(p).with_context(|| format!("opening {p}"));
    let proc = open(&format!("/proc/{pid}"), libc::O_PATH | libc::O_DIRECTORY)?;
    let at = |rel: &str, flags: i32| -> Result<File> {
        let c = cstr(rel)?;
        // SAFETY: valid dir fd and NUL-terminated name.
        let fd = unsafe { libc::openat(proc.as_raw_fd(), c.as_ptr(), flags | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| format!("/proc/{pid}/{rel}"));
        }
        // SAFETY: a new fd owned here.
        Ok(unsafe { File::from_raw_fd(fd) })
    };
    let mut cg = String::new();
    std::io::Read::read_to_string(&mut at("cgroup", libc::O_RDONLY)?, &mut cg)?;
    if !attested_service(view, pid, &cg) {
        bail!("pid {pid} is not a system service; only a service's private /tmp is resolved in its namespace");
    }
    let user_ns = fstat(&at("ns/user", libc::O_RDONLY)?)?;
    let init_ns = fstat(&open("/proc/1/ns/user", libc::O_RDONLY)?)?;
    if !same_inode(&user_ns, &init_ns) {
        bail!("pid {pid} is not a system service: it runs in its own user namespace");
    }
    let proot = at("root", libc::O_PATH | libc::O_DIRECTORY)?;
    if !same_inode(&fstat(&proot)?, &fstat(&open("/", libc::O_PATH | libc::O_DIRECTORY)?)?) {
        bail!("pid {pid} is not a system service: its root directory is not the system's");
    }
    // The private /tmp is a bind mount (no RESOLVE_NO_XDEV here); `..` and
    // absolute links stay inside the process's root, and no link is followed.
    openat2_how(&proot, root.trim_start_matches('/'), libc::O_PATH | libc::O_DIRECTORY, libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_SYMLINKS)
}

/// The anchor directory for `root` (in `ns_pid`'s mount namespace when
/// given), and the parent directory of `path` resolved beneath it.
fn open_parent(path: &str, ns_pid: Option<u32>, view: &CgroupView) -> Result<(File, CString)> {
    let root = root_of(path).with_context(|| format!("{path}: not in a user-writable directory; system files are never quarantined"))?;
    let rest = &path[root.len() + 1..];
    let (rel_parent, name) = match rest.rsplit_once('/') {
        Some((p, n)) => (p, n),
        None => ("", rest),
    };
    if name.is_empty() {
        bail!("{path}: no file name");
    }
    let base = match ns_pid {
        Some(pid) => ns_anchor(pid, root, view)?,
        None => std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(root)
            .with_context(|| format!("opening {root}"))?,
    };
    let parent = openat2_beneath(&base, rel_parent, libc::O_PATH | libc::O_DIRECTORY)?;
    Ok((parent, cstr(name)?))
}

fn lstat_at(dir: &File, name: &CString) -> Result<libc::stat> {
    // SAFETY: zeroed stat is a valid out-buffer; dir fd and name are valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    if unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(std::io::Error::last_os_error()).context("stat");
    }
    Ok(st)
}

impl Quarantine {
    pub fn new(dir: &Path) -> Result<Quarantine> {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).with_context(|| format!("creating {}", dir.display()))?;
        Ok(Quarantine { dir: dir.to_path_buf(), budget: DEFAULT_BUDGET })
    }

    /// Bytes all quarantined files may take together.
    pub fn with_budget(mut self, bytes: u64) -> Self {
        self.budget = bytes;
        self
    }

    fn used(&self) -> u64 {
        std::fs::read_dir(&self.dir).map(|rd| rd.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum()).unwrap_or(0)
    }

    fn free_space(&self) -> u64 {
        let Ok(p) = CString::new(self.dir.as_os_str().as_encoded_bytes()) else { return 0 };
        // SAFETY: zeroed statvfs is a valid out-buffer; p is NUL-terminated.
        let mut v: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        if unsafe { libc::statvfs(p.as_ptr(), &mut v) } != 0 {
            return 0;
        }
        v.f_bavail as u64 * v.f_frsize as u64
    }

    /// Takes the file at `path` if it still is inode `ino`, resolving the
    /// path in `ns_pid`'s mount namespace when given (PrivateTmp services).
    pub fn take(&self, id: &str, path: &str, ino: u64, ns_pid: Option<u32>, view: &CgroupView) -> Result<Stored> {
        if !allowed(path) {
            bail!("{path}: not in a user-writable directory; system files are never quarantined");
        }
        let (dir, name) = open_parent(path, ns_pid, view)?;
        let pst = fstat(&dir)?;
        // SAFETY: valid dir fd and NUL-terminated name.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| format!("opening {path} (a symlink is never followed)"));
        }
        // SAFETY: fd was just opened and is owned here.
        let src = unsafe { File::from_raw_fd(fd) };
        let m = src.metadata()?;
        // Same inode on the parent's filesystem (inode numbers repeat across
        // filesystems: review C1).
        if !m.file_type().is_file() || m.ino() != ino || m.dev() != pst.st_dev {
            bail!("{path} is no longer the file the action named");
        }
        if m.size() > MAX_SIZE {
            bail!("{path}: {} bytes, larger than the quarantine takes", m.size());
        }
        if self.used().saturating_add(m.size()) > self.budget || self.free_space() < m.size().saturating_add(KEEP_FREE) {
            bail!("{path}: the quarantine store is full (budget {} bytes, or the disk is nearly full)", self.budget);
        }
        let stored = self.dir.join(id.replace('/', "_"));
        let mut dst = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&stored)
            .with_context(|| format!("creating {}", stored.display()))?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 16];
        // At most the size seen: a writer that keeps appending cannot make
        // the copy endless (review I1).
        let mut limited = src.take(m.size());
        loop {
            let n = limited.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            dst.write_all(&buf[..n])?;
        }
        dst.sync_all()?;
        // The name must still be that inode at the moment it is removed.
        let now = lstat_at(&dir, &name)?;
        if now.st_ino != ino || now.st_dev != pst.st_dev {
            let _ = std::fs::remove_file(&stored);
            bail!("{path} changed while it was being quarantined");
        }
        // SAFETY: valid dir fd and name.
        if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            let e = std::io::Error::last_os_error();
            let _ = std::fs::remove_file(&stored);
            return Err(e).with_context(|| format!("removing {path}"));
        }
        Ok(Stored {
            path: path.to_string(),
            stored,
            mode: m.mode() & 0o7777,
            uid: m.uid(),
            gid: m.gid(),
            size: m.size(),
            sha256: h.finalize().iter().map(|b| format!("{b:02x}")).collect(),
            ns_pid,
            parent_dev: pst.st_dev,
            parent_ino: pst.st_ino,
        })
    }

    /// Puts the file back into the directory it was taken from (same
    /// identity, reached without symlinks); fails, keeping the stored copy,
    /// when that directory is gone or something is at the path now.
    pub fn restore(&self, s: &Stored, view: &CgroupView) -> Result<()> {
        let mut src = File::open(&s.stored).with_context(|| format!("reading {} (the stored copy)", s.stored.display()))?;
        let (dir, name) = open_parent(&s.path, s.ns_pid, view)?;
        let pst = fstat(&dir)?;
        if (pst.st_dev, pst.st_ino) != (s.parent_dev, s.parent_ino) {
            bail!("{}: the directory it was taken from is gone or was replaced; the file stays in {}", s.path, s.stored.display());
        }
        // Mode bits other than permissions (setuid) are not restored.
        let mode = s.mode & 0o777;
        // SAFETY: valid dir fd and name; O_EXCL never replaces an entry.
        let fd = unsafe {
            libc::openat(dir.as_raw_fd(), name.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o600)
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| format!("restoring {} (something is there now?)", s.path));
        }
        // SAFETY: fd was just opened and is owned here.
        let mut out = unsafe { File::from_raw_fd(fd) };
        let mut write = || -> Result<()> {
            std::io::copy(&mut src, &mut out)?;
            // SAFETY: plain syscalls on an owned fd.
            unsafe {
                if libc::geteuid() == 0 && libc::fchown(out.as_raw_fd(), s.uid, s.gid) != 0 {
                    return Err(std::io::Error::last_os_error()).context("fchown");
                }
                if libc::fchmod(out.as_raw_fd(), mode) != 0 {
                    return Err(std::io::Error::last_os_error()).context("fchmod");
                }
            }
            out.sync_all()?;
            Ok(())
        };
        if let Err(e) = write() {
            // Never leave an empty or half-written file behind (review M1).
            // SAFETY: valid dir fd and name.
            unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
            return Err(e.context(format!("restoring {}", s.path)));
        }
        std::fs::remove_file(&s.stored)?;
        Ok(())
    }
}

use std::os::unix::fs::DirBuilderExt;
