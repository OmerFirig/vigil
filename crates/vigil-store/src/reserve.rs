// SPDX-License-Identifier: Apache-2.0
//! A pre-allocated file that is deleted when the disk is full, so the
//! record that hit `ENOSPC` (and the alarm about it) can still be written.

use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

pub struct Reserve {
    path: PathBuf,
    bytes: u64,
    held: bool,
}

impl Reserve {
    /// Creates (or resizes) the reserve file. A failure (e.g. the disk is
    /// already full) is reported and leaves no reserve; 0 bytes removes an
    /// old reserve file.
    pub fn create(path: &Path, bytes: u64) -> Reserve {
        let mut r = Reserve { path: path.to_path_buf(), bytes, held: false };
        if bytes == 0 {
            r.remove();
            return r;
        }
        match allocate(path, bytes) {
            Ok(()) => r.held = true,
            Err(e) => {
                eprintln!("vigil: cannot reserve {bytes} bytes in {}: {e}", path.display());
                r.remove();
            }
        }
        r
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Deletes the reserve file; true when space was released.
    pub fn release(&mut self) -> bool {
        if !self.held {
            return false;
        }
        self.held = false;
        match std::fs::remove_file(&self.path) {
            Ok(()) => true,
            Err(e) => {
                eprintln!("vigil: cannot release the reserve {}: {e}", self.path.display());
                false
            }
        }
    }

    fn remove(&mut self) {
        self.held = false;
        match std::fs::remove_file(&self.path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => eprintln!("vigil: cannot remove {}: {e}", self.path.display()),
            _ => {}
        }
    }
}

fn allocate(path: &Path, bytes: u64) -> std::io::Result<()> {
    let mut f = OpenOptions::new().create(true).write(true).truncate(false).mode(0o600).open(path)?;
    let len = i64::try_from(bytes).map_err(|_| std::io::Error::from_raw_os_error(libc::EFBIG))?;
    if f.metadata()?.len() > bytes {
        f.set_len(bytes)?;
    }
    // SAFETY: fallocate on an owned, open descriptor; no memory is passed.
    if unsafe { libc::fallocate(f.as_raw_fd(), 0, 0, len) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EOPNOTSUPP) {
            return Err(e);
        }
        // No fallocate on this filesystem: write zeros.
        use std::io::{Seek, SeekFrom, Write};
        let zeros = vec![0u8; 1 << 20];
        f.seek(SeekFrom::Start(0))?;
        let mut left = bytes;
        while left > 0 {
            let n = left.min(zeros.len() as u64) as usize;
            f.write_all(&zeros[..n])?;
            left -= n as u64;
        }
    }
    f.sync_all()
}
