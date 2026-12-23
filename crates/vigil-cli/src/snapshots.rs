// SPDX-License-Identifier: Apache-2.0
//! Read-only btrfs snapshots of the user's data (spec 3D): what a program
//! destroyed before Vigil froze it can be taken back. Taken by a systemd
//! timer; off unless the owner turns them on.
//!
//! Everything lives in `<path>/.vigil-snapshots/<UTC time>`, a directory
//! only root can enter. A restore never writes over anything: it puts the
//! files into a new directory beside the data.

use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

pub const CONFIG: &str = "/etc/vigil/snapshots.toml";
const DIR: &str = ".vigil-snapshots";
const BTRFS_MAGIC: i64 = 0x9123_683E;
/// Inode number of every btrfs subvolume's root.
const SUBVOL_ROOT_INO: u64 = 256;

#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct SnapshotConfig {
    /// btrfs subvolumes to protect.
    pub paths: Vec<PathBuf>,
    /// The newest snapshot of each of this many hours is kept,
    pub hourly: usize,
    /// and of each of this many days.
    pub daily: usize,
    /// Below this much free space the oldest snapshot goes first.
    pub min_free_percent: u64,
}

impl Default for SnapshotConfig {
    fn default() -> Self {
        SnapshotConfig { paths: vec!["/home".into()], hourly: 24, daily: 7, min_free_percent: 10 }
    }
}

pub fn load_config(path: &Path) -> Result<SnapshotConfig> {
    let c: SnapshotConfig = match std::fs::read_to_string(path) {
        Ok(s) => toml::from_str(&s).with_context(|| format!("{}", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SnapshotConfig::default(),
        Err(e) => return Err(e).with_context(|| format!("{}", path.display())),
    };
    ensure!(c.paths.iter().all(|p| p.is_absolute()), "snapshots.toml: paths must be absolute");
    ensure!(c.hourly >= 1, "snapshots.toml: hourly must be at least 1");
    Ok(c)
}

/// `2026-12-22T02-00-05Z`: sorts by time, safe as a file name.
fn name_of(t: SystemTime) -> String {
    let s = vigil_store::decision::rfc3339_utc(t);
    format!("{}Z", s.get(..19).unwrap_or(&s).replace(':', "-"))
}

fn is_name(n: &str) -> bool {
    n.len() == 20 && n.ends_with('Z') && n.bytes().enumerate().all(|(i, b)| match i {
        4 | 7 | 13 | 16 => b == b'-',
        10 => b == b'T',
        19 => b == b'Z',
        _ => b.is_ascii_digit(),
    })
}

/// Names to delete, given all of them: the newest of each hour and of each
/// day is kept, for the configured number of hours and days that have one.
pub fn expired(names: &[String], hourly: usize, daily: usize) -> Vec<String> {
    let mut all: Vec<&String> = names.iter().collect();
    all.sort();
    let (mut hours, mut days) = (HashSet::new(), HashSet::new());
    let mut out = Vec::new();
    for n in all.into_iter().rev() {
        let hour = hours.len() < hourly && hours.insert(&n[..13]);
        let day = days.len() < daily && days.insert(&n[..10]);
        if !hour && !day {
            out.push(n.clone());
        }
    }
    out
}

fn cstr(p: &Path) -> Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(p.as_os_str().as_bytes()).context("NUL in path")
}

fn statfs(p: &Path) -> Result<libc::statfs> {
    let c = cstr(p)?;
    // SAFETY: a zeroed statfs is valid; the kernel fills it.
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: valid C string and out pointer.
    ensure!(unsafe { libc::statfs(c.as_ptr(), &mut s) } == 0, "{}: {}", p.display(), std::io::Error::last_os_error());
    Ok(s)
}

fn open_dir(p: &Path) -> Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(p)
        .with_context(|| format!("{}", p.display()))
}

/// The subvolume, opened after checking that it can be snapshotted.
fn open_subvolume(p: &Path) -> Result<File> {
    #[allow(clippy::unnecessary_cast)]
    let magic = statfs(p)?.f_type as i64;
    ensure!(magic == BTRFS_MAGIC, "{} is not on btrfs: no snapshots, use a backup instead", p.display());
    let f = open_dir(p)?;
    let m = f.metadata()?;
    ensure!(m.ino() == SUBVOL_ROOT_INO, "{} is a plain directory, not a btrfs subvolume", p.display());
    ensure!(m.uid() == 0, "{} does not belong to root", p.display());
    Ok(f)
}

/// The directory of the snapshots: root's, and closed to everyone else.
fn open_store(subvol: &Path, create: bool) -> Result<File> {
    let p = subvol.join(DIR);
    if create {
        match std::fs::DirBuilder::new().mode(0o700).create(&p) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e).with_context(|| format!("{}", p.display())),
            _ => {}
        }
    }
    let f = open_dir(&p)?;
    let m = f.metadata()?;
    ensure!(m.uid() == 0 && m.mode() & 0o077 == 0, "{} is not private to root", p.display());
    Ok(f)
}

pub fn list(subvol: &Path) -> Result<Vec<String>> {
    let p = subvol.join(DIR);
    let mut v: Vec<String> = match std::fs::read_dir(&p) {
        Ok(d) => d.filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| is_name(n)).collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e).with_context(|| format!("{}", p.display())),
    };
    v.sort();
    Ok(v)
}

const fn iow(nr: u64) -> u64 {
    // _IOW(0x94, nr, 4096 bytes)
    (1 << 30) | (4096 << 16) | (0x94 << 8) | nr
}
const SNAP_CREATE_V2: u64 = iow(23);
const SNAP_DESTROY: u64 = iow(15);
const SUBVOL_RDONLY: u64 = 1 << 1;

#[repr(C)]
struct VolArgsV2 {
    fd: i64,
    transid: u64,
    flags: u64,
    unused: [u64; 4],
    name: [u8; 4040],
}

#[repr(C)]
struct VolArgs {
    fd: i64,
    name: [u8; 4088],
}

const _: () = assert!(std::mem::size_of::<VolArgsV2>() == 4096 && std::mem::size_of::<VolArgs>() == 4096);

fn create(subvol: &File, store: &File, name: &str) -> Result<()> {
    let mut a = VolArgsV2 { fd: i64::from(subvol.as_raw_fd()), transid: 0, flags: SUBVOL_RDONLY, unused: [0; 4], name: [0; 4040] };
    a.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: the ioctl reads one 4096-byte argument, which `a` is.
    let r = unsafe { libc::ioctl(store.as_raw_fd(), SNAP_CREATE_V2 as _, &a) };
    ensure!(r == 0, "snapshot {name}: {}", std::io::Error::last_os_error());
    Ok(())
}

fn destroy(store: &File, name: &str) -> Result<()> {
    let mut a = VolArgs { fd: 0, name: [0; 4088] };
    a.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: as in `create`.
    let r = unsafe { libc::ioctl(store.as_raw_fd(), SNAP_DESTROY as _, &a) };
    ensure!(r == 0, "deleting snapshot {name}: {}", std::io::Error::last_os_error());
    Ok(())
}

/// Takes one snapshot of `subvol` and deletes what is no longer kept.
/// Returns the new name and the deleted ones.
pub fn take(subvol: &Path, cfg: &SnapshotConfig, now: SystemTime) -> Result<(String, Vec<String>)> {
    let src = open_subvolume(subvol)?;
    let store = open_store(subvol, true)?;
    let fs = statfs(subvol)?;
    let low = fs.f_bavail as u128 * 100 < u128::from(cfg.min_free_percent) * fs.f_blocks as u128;
    let name = name_of(now);
    create(&src, &store, &name)?;
    let names = list(subvol)?;
    let mut gone = expired(&names, cfg.hourly, cfg.daily);
    if low {
        // Never the last one before today's: it may be the only good copy.
        if let Some(oldest) = names.iter().find(|n| !gone.contains(n)).filter(|_| names.len() - gone.len() > 2) {
            gone.push(oldest.clone());
        }
    }
    for n in &gone {
        destroy(&store, n)?;
    }
    Ok((name, gone))
}

/// `path` relative to the configured subvolume that holds it.
fn locate<'a>(cfg: &'a SnapshotConfig, path: &Path) -> Result<(&'a Path, PathBuf)> {
    ensure!(path.is_absolute() && path.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_))), "give an absolute path without ..");
    let sub = cfg.paths.iter().filter(|p| path.starts_with(p)).max_by_key(|p| p.components().count()).with_context(|| format!("{} is under none of the configured paths", path.display()))?;
    let rel = path.strip_prefix(sub).expect("a prefix").to_path_buf();
    ensure!(!rel.starts_with(DIR), "that is a snapshot already");
    Ok((sub, rel))
}

/// Whether snapshot directory `snap` has `rel`, without following a
/// symlink on the way: one the user planted would lead a root copy out of
/// the snapshot.
fn holds(snap: &Path, rel: &Path) -> Option<std::fs::Metadata> {
    let dir = open_dir(snap).ok()?;
    if let Some(parent) = rel.parent().filter(|p| !p.as_os_str().is_empty()) {
        let c = cstr(parent).ok()?;
        // SAFETY: a zeroed open_how is valid.
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64;
        how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS;
        // SAFETY: valid descriptor, C string and open_how of the size passed.
        let fd = unsafe { libc::syscall(libc::SYS_openat2, dir.as_raw_fd(), c.as_ptr(), &how as *const libc::open_how, std::mem::size_of::<libc::open_how>()) };
        if fd < 0 {
            return None;
        }
        // SAFETY: a new descriptor nobody else closes.
        drop(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) });
    }
    // The snapshot is read-only: what was checked cannot change.
    snap.join(rel).symlink_metadata().ok()
}

/// Copies `path` as it was in snapshot `at` (default: the newest that has
/// it) into a new directory beside the data, and returns that directory.
/// The copy is built where only root can enter, so nobody can plant a link
/// in its way; when complete, it is given to the owner of the data.
pub fn restore(cfg: &SnapshotConfig, path: &Path, at: Option<&str>) -> Result<PathBuf> {
    let (sub, rel) = locate(cfg, path)?;
    open_subvolume(sub)?;
    open_store(sub, false)?;
    let names = list(sub)?;
    let has = |n: &String| holds(&sub.join(DIR).join(n), &rel).is_some();
    let name = match at {
        Some(a) => names.iter().find(|n| n.as_str() == a).with_context(|| format!("no snapshot {a}"))?,
        None => names.iter().rev().find(|n| has(n)).with_context(|| format!("no snapshot has {}", path.display()))?,
    };
    let md = holds(&sub.join(DIR).join(name), &rel).with_context(|| format!("snapshot {name} has no {}", path.display()))?;
    let dst = sub.join(format!("vigil-restored-{}", name_of(SystemTime::now())));
    std::fs::DirBuilder::new().mode(0o700).create(&dst).with_context(|| format!("{}", dst.display()))?;
    let st = std::process::Command::new("cp")
        .env("PATH", "/usr/bin:/bin")
        .args(["-a", "--reflink=auto", "--"])
        .arg(sub.join(DIR).join(name).join(&rel))
        .arg(&dst)
        .status()
        .context("cp")?;
    if !st.success() {
        bail!("cp failed; what was copied is in {}", dst.display());
    }
    // Only for the owner of the data: what kept others out may have been a
    // directory above it. Changed last, through the directory itself.
    let d = open_dir(&dst)?;
    std::os::unix::fs::fchown(&d, Some(md.uid()), Some(md.gid())).with_context(|| format!("{}", dst.display()))?;
    Ok(dst)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn names_sort_by_time_and_are_recognised() {
        let n = name_of(SystemTime::UNIX_EPOCH + Duration::from_secs(1_797_900_000));
        assert!(is_name(&n), "{n}");
        assert!(!is_name("2026-12-22T02:00:05Z") && !is_name("../2-22T02-00-05Z") && !is_name("x"));
    }

    #[test]
    fn hours_and_days_are_kept() {
        // One every 30 minutes for ten days.
        let names: Vec<String> = (0..480u64).map(|i| name_of(SystemTime::UNIX_EPOCH + Duration::from_secs(1_797_897_600 + i * 1800))).collect();
        let gone = expired(&names, 24, 7);
        let kept: Vec<&String> = names.iter().filter(|n| !gone.contains(n)).collect();
        assert!(kept.contains(&names.last().unwrap()));
        // 24 hours, then the last of each earlier day out of seven.
        assert!((29..=31).contains(&kept.len()), "{kept:?}");
        let days: HashSet<&str> = kept.iter().map(|n| &n[..10]).collect();
        assert_eq!(days.len(), 7);
        assert!(expired(&names[..3], 24, 7).len() == 1, "two in one hour");
    }

    #[test]
    fn a_path_is_found_below_its_subvolume() {
        let cfg = SnapshotConfig { paths: vec!["/home".into(), "/home/u/data".into()], ..Default::default() };
        assert_eq!(locate(&cfg, Path::new("/home/u/data/x")).unwrap(), (Path::new("/home/u/data"), "x".into()));
        assert_eq!(locate(&cfg, Path::new("/home/u/y")).unwrap(), (Path::new("/home"), "u/y".into()));
        for bad in ["/etc/passwd", "/home/../etc", "home/u", "/home/.vigil-snapshots/x"] {
            assert!(locate(&cfg, Path::new(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_plain_directory_is_refused() {
        let d = std::env::temp_dir();
        assert!(take(&d, &SnapshotConfig::default(), SystemTime::now()).is_err());
    }
}
