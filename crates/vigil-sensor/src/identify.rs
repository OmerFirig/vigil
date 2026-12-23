// SPDX-License-Identifier: Apache-2.0
//! Learns a file's kernel key by opening it while the `file_open` program
//! watches this process.

use crate::Sensor;
use anyhow::{bail, Context, Result};
use aya::maps::Array;
use vigil_ebpf_common::MAP_IDENTIFY_TGID;
use vigil_proto::{EventKind, FileKey};
use std::path::Path;
use std::time::{Duration, Instant};

fn set_identify_tgid(sensor: &mut Sensor, tgid: u32) -> Result<()> {
    let map = sensor.ebpf.map_mut(MAP_IDENTIFY_TGID).context("IDENTIFY_TGID map missing")?;
    let mut arr = Array::<_, u32>::try_from(map)?;
    arr.set(0, tgid, 0)?;
    Ok(())
}

/// Only regular files have an executable identity; opening a FIFO or a
/// device could block or have side effects.
pub fn check_identifiable(path: &Path) -> Result<()> {
    let md = std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if !md.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    Ok(())
}

/// Returns the kernel key of `path`. Unrelated events read while waiting are discarded.
pub fn identify(sensor: &mut Sensor, path: &Path, timeout: Duration) -> Result<FileKey> {
    check_identifiable(path)?;
    let me = std::process::id();
    set_identify_tgid(sensor, me)?;
    let opened = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()));
    let result = opened.and_then(|_file| {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            for ev in sensor.next_events(Duration::from_millis(50)) {
                if let EventKind::FileIdentity(id) = ev.kind {
                    if ev.process.pid == me {
                        return Ok(id.file);
                    }
                }
            }
        }
        bail!("no identity event for {} within {:?}", path.display(), timeout)
    });
    set_identify_tgid(sensor, 0)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_regular_files_can_be_identified() {
        let d = std::env::temp_dir().join(format!("vigil-ident-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let fifo = d.join("fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: valid path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(check_identifiable(&fifo).is_err(), "opening a FIFO would block forever");
        assert!(check_identifiable(&d).is_err());
        std::fs::write(d.join("f"), b"x").unwrap();
        assert!(check_identifiable(&d.join("f")).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }
}
