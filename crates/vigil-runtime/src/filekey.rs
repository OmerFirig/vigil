// SPDX-License-Identifier: Apache-2.0
//! The kernel's name of a file ([`FileKey`]) without the sensor: `stat` shows
//! other device numbers on btrfs and never the generation, but file handles
//! carry inode, generation and subvolume, and mountinfo the device.

use anyhow::{bail, ensure, Context, Result};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use vigil_proto::FileKey;

const ROOM: usize = 128;

#[repr(C)]
struct Handle {
    bytes: u32,
    kind: i32,
    data: [u8; ROOM],
}

/// (inode, generation, btrfs subvolume)
fn read_handle(kind: i32, d: &[u8]) -> Result<(u64, u32, u32)> {
    let u32_at = |o: usize| Some(u32::from_ne_bytes(d.get(o..o + 4)?.try_into().ok()?));
    let u64_at = |o: usize| Some(u64::from_ne_bytes(d.get(o..o + 8)?.try_into().ok()?));
    let r = match (kind, d.len()) {
        // tmpfs: generation, then the inode in two halves.
        (1, 12) => u32_at(0).zip(u32_at(4)).zip(u32_at(8)).map(|((g, lo), hi)| (u64::from(hi) << 32 | u64::from(lo), g, 0)),
        (1, 8) => u32_at(0).zip(u32_at(4)).map(|(i, g)| (i.into(), g, 0)),
        // xfs with 64-bit inodes.
        (0x81, 12) => u64_at(0).zip(u32_at(8)).map(|(i, g)| (i, g, 0)),
        (0x4d, n) if n >= 20 => u64_at(0).zip(u64_at(8)).zip(u32_at(16)).map(|((i, root), g)| (i, g, root as u32)),
        _ => bail!("file handles of kind {kind:#x} ({} bytes) are not known", d.len()),
    };
    r.context("short file handle")
}

/// `36 35 98:0 /mnt1 …` → the device of mount 36.
fn device(mountinfo: &str, id: i32) -> Option<u32> {
    let l = mountinfo.lines().find(|l| l.split(' ').next().is_some_and(|x| x.parse() == Ok(id)))?;
    let (major, minor) = l.split(' ').nth(2)?.split_once(':')?;
    Some(major.parse::<u32>().ok()? << 20 | minor.parse::<u32>().ok()?)
}

pub fn of(f: &File) -> Result<FileKey> {
    of_seen_by(f, &["/proc/self/mountinfo"])
}

/// A file opened through a mount of another namespace: `views` are the
/// mountinfo files that may know that mount, the best first.
pub fn of_seen_by(f: &File, views: &[&str]) -> Result<FileKey> {
    let mut h = Handle { bytes: ROOM as u32, kind: 0, data: [0; ROOM] };
    let mut mount = 0i32;
    // SAFETY: the handle has room for `bytes`, the empty path means `f` itself.
    let rc = unsafe { libc::syscall(libc::SYS_name_to_handle_at, f.as_raw_fd(), c"".as_ptr(), &mut h as *mut Handle, &mut mount as *mut i32, libc::AT_EMPTY_PATH) };
    ensure!(rc == 0, "no file handle: {}", std::io::Error::last_os_error());
    let (ino, generation, subvol) = read_handle(h.kind, h.data.get(..h.bytes as usize).context("file handle too long")?)?;
    let m = f.metadata()?;
    ensure!(m.ino() == ino, "the file handle names another inode");
    let dev = views.iter().find_map(|v| device(&std::fs::read_to_string(v).ok()?, mount)).context("mount not found")?;
    Ok(FileKey { dev, ino, generation, ctime_sec: m.ctime(), ctime_nsec: m.ctime_nsec() as u32, subvol })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_are_read() {
        let b = |v: &[u32]| v.iter().flat_map(|x| x.to_ne_bytes()).collect::<Vec<u8>>();
        assert_eq!(read_handle(1, &b(&[7, 9])).unwrap(), (7, 9, 0));
        assert_eq!(read_handle(1, &b(&[9, 7, 1])).unwrap(), (1 << 32 | 7, 9, 0));
        let mut btrfs = [300u64, 256].iter().flat_map(|x| x.to_ne_bytes()).collect::<Vec<u8>>();
        assert!(read_handle(0x4d, &btrfs).is_err());
        btrfs.extend(5u32.to_ne_bytes());
        assert_eq!(read_handle(0x4d, &btrfs).unwrap(), (300, 5, 256));
        assert!(read_handle(0xf8, &[0; 40]).is_err());
        assert_eq!(device("35 1 0:30 / / rw\n36 35 98:7 /mnt1 /mnt2 rw", 36), Some(98 << 20 | 7));
    }

    #[test]
    fn a_real_file_has_a_key() {
        let p = std::env::temp_dir().join(format!("vigil-key-{}", std::process::id()));
        std::fs::write(&p, "x").unwrap();
        let f = File::open(&p).unwrap();
        std::fs::remove_file(&p).unwrap();
        let k = of(&f).unwrap();
        assert_eq!(k.ino, f.metadata().unwrap().ino());
        assert_eq!(k, of(&f).unwrap());
    }
}
