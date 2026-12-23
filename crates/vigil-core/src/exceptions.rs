// SPDX-License-Identifier: Apache-2.0
//! The owner's exceptions: "do not act on rule R for program P".
//!
//! An exception names one rule and one program by its kernel-resolved path.
//! It never matches an image from a private mount namespace, a deleted file
//! or a memfd (all of them can carry any name). A program in a user-writable
//! directory is pinned to its file `(dev, ino, generation)`: a user who
//! replaces it gets nothing. Generic launchers (shells, interpreters, `env`,
//! netcat) are refused: an exception for them would silence the rule for
//! every script they run.

use anyhow::{bail, Context, Result};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use vigil_proto::ipc::ExceptionEntry;
pub use vigil_proto::launcher::is_launcher;
use vigil_proto::Image;

/// Directories a normal user can write to: programs there are pinned.
const USER_WRITABLE: &[&str] =
    &["/home/", "/var/home/", "/root/", "/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/dev/mqueue/", "/media/", "/run/media/", "/mnt/"];

/// True when anyone but root could replace the file at `path`: a path
/// component (or the file) that is not root-owned, or a root-owned
/// directory or file with group or other write permission. A missing file counts by its
/// parent (creating it needs write access there). Unreadable paths count
/// as writable.
pub fn writable_by_others(path: &str) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mut cur = std::path::PathBuf::from("/");
    let parts: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    for (i, c) in parts.iter().enumerate() {
        let parent_ok = match std::fs::symlink_metadata(&cur) {
            // A root-owned symlink (/usr/sbin -> bin on merged-/usr systems)
            // can only be changed by root; its mode bits mean nothing.
            Ok(m) => m.uid() == 0 && (m.file_type().is_symlink() || m.permissions().mode() & 0o022 == 0),
            Err(_) => false,
        };
        if !parent_ok {
            return true;
        }
        cur.push(c);
        if i + 1 == parts.len() {
            return match std::fs::symlink_metadata(&cur) {
                Ok(m) => m.uid() != 0 || (!m.file_type().is_symlink() && m.permissions().mode() & 0o022 != 0),
                Err(e) => e.kind() != std::io::ErrorKind::NotFound,
            };
        }
    }
    true
}

pub fn user_writable(path: &str) -> bool {
    USER_WRITABLE.iter().any(|d| path.starts_with(d))
}

/// Why `exe` cannot be excepted, if it cannot.
pub fn refuse(exe: &str, pinned: bool) -> Option<String> {
    if !exe.starts_with('/') || exe.contains("/../") || exe.contains("/./") {
        return Some(format!("{exe}: not an absolute path"));
    }
    if is_launcher(exe) {
        return Some(format!(
            "{exe} runs whatever it is given (shell, interpreter or launcher): an exception would cover every script it runs; write a rule with argv conditions in /etc/vigil/rules.d instead"
        ));
    }
    if (user_writable(exe) || writable_by_others(exe)) && !pinned {
        return Some(format!("{exe} can be replaced by someone other than root: add the exception from a case so it is pinned to that file"));
    }
    None
}

pub struct Exceptions {
    path: PathBuf,
    list: Vec<ExceptionEntry>,
    next_id: u64,
    /// Hit counters changed since the last save.
    dirty: bool,
    last_flush: std::time::Instant,
}

/// Hit counters are written at most this often (and on shutdown).
pub const FLUSH_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

impl Exceptions {
    /// Loads `path`, or sets a corrupt file aside (`.corrupt`) and starts
    /// empty: a corrupt file must not keep core, and so all of Vigil, from
    /// starting (review M7). The second value names what was set aside, for
    /// an alarm.
    pub fn load_or_set_aside(path: &Path) -> (Exceptions, Option<String>) {
        match Exceptions::load(path) {
            Ok(e) => (e, None),
            Err(err) => {
                let aside = path.with_extension("json.corrupt");
                let _ = std::fs::rename(path, &aside);
                eprintln!("vigil-core: {err:#}; set aside as {}", aside.display());
                (Exceptions { path: path.to_path_buf(), list: Vec::new(), next_id: 1, dirty: false, last_flush: std::time::Instant::now() }, Some(aside.display().to_string()))
            }
        }
    }

    /// Loads `path`; a missing file is an empty list, a corrupt one an error.
    pub fn load(path: &Path) -> Result<Exceptions> {
        let list: Vec<ExceptionEntry> = match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b).with_context(|| format!("parsing {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let next_id = list.iter().map(|e| e.id).max().unwrap_or(0) + 1;
        Ok(Exceptions { path: path.to_path_buf(), list, next_id, dirty: false, last_flush: std::time::Instant::now() })
    }

    pub fn list(&self) -> &[ExceptionEntry] {
        &self.list
    }

    fn save(&self) -> Result<()> {
        let tmp = self.path.with_extension("json.tmp");
        let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(&self.list)?)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// Adds an exception for `rule` and `image` (pinned when user-writable).
    pub fn add_for_image(&mut self, rule: &str, image: &Image, note: &str, added: String, by_uid: u32) -> Result<ExceptionEntry> {
        if image.flags.other_mnt_ns || image.flags.unlinked || image.flags.memfd || image.path_truncated {
            bail!("{}: the program's path is not trustworthy (private mount namespace, deleted or memory file)", image.path);
        }
        let pin = (user_writable(&image.path) || writable_by_others(&image.path)).then_some((u64::from(image.file.dev), image.file.ino, image.file.generation));
        let ctime = pin.map(|_| (image.file.ctime_sec, image.file.ctime_nsec));
        self.add_pinned(rule, &image.path, pin, image.file.subvol, ctime, note, added, by_uid)
    }

    pub fn add(&mut self, rule: &str, exe: &str, file: Option<(u64, u64, u32)>, note: &str, added: String, by_uid: u32) -> Result<ExceptionEntry> {
        self.add_pinned(rule, exe, file, 0, None, note, added, by_uid)
    }

    #[allow(clippy::too_many_arguments)]
    fn add_pinned(
        &mut self,
        rule: &str,
        exe: &str,
        file: Option<(u64, u64, u32)>,
        subvol: u32,
        ctime: Option<(i64, u32)>,
        note: &str,
        added: String,
        by_uid: u32,
    ) -> Result<ExceptionEntry> {
        if let Some(why) = refuse(exe, file.is_some()) {
            bail!(why);
        }
        if let Some(e) = self.list.iter().find(|e| e.rule == rule && e.exe == exe && e.file == file && (file.is_none() || e.subvol == subvol) && e.ctime == ctime) {
            return Ok(e.clone());
        }
        let e = ExceptionEntry {
            id: self.next_id,
            rule: rule.into(),
            exe: exe.into(),
            file,
            subvol: if file.is_some() { subvol } else { 0 },
            ctime,
            note: note.chars().take(200).collect(),
            added,
            by_uid,
            hits: 0,
            last_hit: None,
        };
        self.list.push(e.clone());
        if let Err(err) = self.save() {
            self.list.pop();
            return Err(err).context("saving exceptions");
        }
        self.next_id += 1;
        Ok(e)
    }

    pub fn remove(&mut self, id: u64) -> Result<Option<ExceptionEntry>> {
        let Some(i) = self.list.iter().position(|e| e.id == id) else { return Ok(None) };
        let e = self.list.remove(i);
        if let Err(err) = self.save() {
            self.list.insert(i, e);
            return Err(err).context("saving exceptions");
        }
        Ok(Some(e))
    }

    /// The exception covering `rule` for a process running `image`.
    pub fn matching(&self, rule: &str, image: &Image) -> Option<u64> {
        if image.flags.other_mnt_ns || image.flags.unlinked || image.flags.memfd || image.path_truncated {
            return None;
        }
        self.list
            .iter()
            .find(|e| {
                e.rule == rule
                    && e.exe == image.path
                    && e.file.is_none_or(|(d, i, g)| (u64::from(image.file.dev), image.file.ino, image.file.generation) == (d, i, g))
                    && (e.subvol == 0 || e.subvol == image.file.subvol)
                    && e.ctime.is_none_or(|(s, n)| (image.file.ctime_sec, image.file.ctime_nsec) == (s, n))
            })
            .map(|e| e.id)
    }

    /// Counts a hit in memory; [`Exceptions::flush`] writes it (a lost
    /// count is harmless, a write per finding was a slowdown lever).
    pub fn hit(&mut self, id: u64, at: String) {
        if let Some(e) = self.list.iter_mut().find(|e| e.id == id) {
            e.hits += 1;
            e.last_hit = Some(at);
            self.dirty = true;
        }
    }

    /// Writes changed hit counters.
    pub fn flush(&mut self) {
        if self.dirty && self.save().is_ok() {
            self.dirty = false;
        }
        self.last_flush = std::time::Instant::now();
    }

    /// Flushes when [`FLUSH_EVERY`] has passed.
    pub fn maybe_flush(&mut self) {
        if self.dirty && self.last_flush.elapsed() >= FLUSH_EVERY {
            self.flush();
        }
    }
}
