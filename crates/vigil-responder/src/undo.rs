// SPDX-License-Identifier: Apache-2.0
//! Undo records: one JSON file per action in a root-only directory.

use crate::cgroup::FrozenState;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use vigil_proto::ipc::Action;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum UndoState {
    Frozen(FrozenState),
    /// Irreversible: the process tree was killed.
    Killed,
    /// A kernel deny entry (exec or bind) held by the sensor.
    Denied,
    /// A port in Vigil's nftables sets.
    Blocked,
    /// A file taken into the quarantine store.
    Quarantined(crate::quarantine::Stored),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UndoRecord {
    pub action_id: String,
    pub case: u64,
    pub action: Action,
    pub state: UndoState,
    /// `/proc/sys/kernel/random/boot_id` when the action ran: process ids
    /// and start ticks mean nothing after a reboot.
    #[serde(default)]
    pub boot_id: String,
    /// Wall-clock second (Unix time) after which the action is undone by
    /// itself (address blocks, phase 2D). Wall clock, not boot time: the
    /// record and its block outlive reboots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_unix: Option<u64>,
    /// The same deadline on `CLOCK_BOOTTIME` (ns), used while `boot_id` is
    /// the current boot: changing the wall clock cannot end a block early.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_boot_ns: Option<u64>,
}

/// The current boot's id (empty if unreadable).
pub fn current_boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map(|s| s.trim().to_string()).unwrap_or_default()
}

impl UndoRecord {
    /// Error when the action cannot be undone.
    pub fn reversible(&self) -> Result<()> {
        match self.state {
            UndoState::Killed => bail!("irreversible: the process tree of action {} was killed", self.action_id),
            _ => Ok(()),
        }
    }
}

pub struct UndoStore {
    dir: PathBuf,
}

fn valid_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        bail!("invalid action id {id:?}");
    }
    Ok(())
}

impl UndoStore {
    /// The directory must be a real directory (not a symlink) owned by us:
    /// the responder runs as root and must not be redirected into writing
    /// elsewhere.
    pub fn open(dir: &Path) -> Result<UndoStore> {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).with_context(|| format!("creating {}", dir.display()))?;
        let md = std::fs::symlink_metadata(dir)?;
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        if !md.file_type().is_dir() || md.uid() != me {
            bail!("{} must be a directory owned by uid {me}, not a symlink", dir.display());
        }
        if md.permissions().mode() & 0o777 != 0o700 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(UndoStore { dir: dir.to_path_buf() })
    }

    fn path(&self, id: &str) -> Result<PathBuf> {
        valid_id(id)?;
        Ok(self.dir.join(format!("{id}.json")))
    }

    pub fn put(&self, rec: &UndoRecord) -> Result<()> {
        let path = self.path(&rec.action_id)?;
        let tmp = self.dir.join(format!(".{}.tmp", rec.action_id));
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        f.write_all(&serde_json::to_vec(rec)?)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    pub fn get(&self, id: &str) -> Result<Option<UndoRecord>> {
        let path = self.path(id)?;
        match std::fs::read(&path) {
            Ok(b) => Ok(Some(serde_json::from_slice(&b).with_context(|| format!("parsing {}", path.display()))?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        match std::fs::remove_file(self.path(id)?) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Every record that can still be undone (not undone, not killed).
    pub fn active(&self) -> Result<Vec<UndoRecord>> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(&self.dir)?.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(id) = name.strip_suffix(".json") else { continue };
            if let Ok(Some(r)) = self.get(id) {
                if r.state != UndoState::Killed {
                    out.push(r);
                }
            }
        }
        out.sort_by(|a, b| a.action_id.cmp(&b.action_id));
        Ok(out)
    }
}
