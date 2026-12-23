// SPDX-License-Identifier: Apache-2.0
//! Records privacy-filtered events as rotated zstd JSON Lines:
//! `<dir>/events-<unix seconds>-<n>.jsonl.zst`, a new file every 64 MiB of JSON.
//! A rolling budget (default 5 GiB) removes the oldest files at rotation.

use crate::privacy::Privacy;
use anyhow::{bail, Context, Result};
use ruzstd::encoding::{compress_to_vec, CompressionLevel};
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use vigil_proto::Event;

const ROTATE_BYTES: u64 = 64 << 20;
pub const DEFAULT_BUDGET_BYTES: u64 = 5120 << 20;
/// JSON bytes buffered before they are compressed into one zstd frame.
/// Files are sequences of frames; zstd tools read across frames.
const FRAME_BYTES: usize = 1 << 20;

/// (unix seconds, index) of `events-<secs>-<n>.jsonl.zst`: oldest first.
fn recording_key(p: &Path) -> Option<(u64, u64)> {
    let (secs, n) = p.file_name()?.to_str()?.strip_prefix("events-")?.strip_suffix(".jsonl.zst")?.split_once('-')?;
    Some((secs.parse().ok()?, n.parse().ok()?))
}

pub struct Recorder {
    dir: PathBuf,
    privacy: Privacy,
    rotate_bytes: u64,
    budget_bytes: u64,
    frame_bytes: usize,
    current: Option<File>,
    buf: Vec<u8>,
    written: u64,
    index: u32,
}

impl Recorder {
    pub fn open(dir: &Path) -> Result<Recorder> {
        Self::open_with_limits(dir, ROTATE_BYTES, DEFAULT_BUDGET_BYTES)
    }

    /// `budget_bytes`: finished recordings kept, oldest removed first.
    pub fn open_with_budget(dir: &Path, budget_bytes: u64) -> Result<Recorder> {
        Self::open_with_limits(dir, ROTATE_BYTES, budget_bytes)
    }

    pub fn open_with_rotation(dir: &Path, rotate_bytes: u64) -> Result<Recorder> {
        Self::open_with_limits(dir, rotate_bytes, DEFAULT_BUDGET_BYTES)
    }

    pub fn open_with_limits(dir: &Path, rotate_bytes: u64, budget_bytes: u64) -> Result<Recorder> {
        match std::fs::metadata(dir) {
            Ok(meta) => {
                // Never take over (or chmod) an existing shared directory such as /tmp.
                let mode = meta.permissions().mode() & 0o777;
                // SAFETY: geteuid has no preconditions.
                let me = unsafe { libc::geteuid() };
                if !meta.is_dir() || mode != 0o700 || meta.uid() != me {
                    bail!(
                        "refusing to record into {}: must be a directory owned by uid {me} with mode 0700 (found {mode:o}, uid {}); use a new path",
                        dir.display(),
                        meta.uid()
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
                    .with_context(|| format!("creating {}", dir.display()))?;
            }
            Err(e) => return Err(e).with_context(|| format!("checking {}", dir.display())),
        }
        let privacy = Privacy::load(dir)?;
        let frame_bytes = FRAME_BYTES.min(rotate_bytes as usize);
        Ok(Recorder { dir: dir.to_path_buf(), privacy, rotate_bytes, budget_bytes, frame_bytes, current: None, buf: Vec::new(), written: 0, index: 0 })
    }

    /// Compresses the buffered JSON into one frame and appends it.
    pub fn flush(&mut self) -> Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let frame = compress_to_vec(&self.buf[..], CompressionLevel::Fastest);
        if let Some(f) = self.current.as_mut() {
            f.write_all(&frame)?;
        }
        self.buf.clear();
        Ok(())
    }

    fn rotate(&mut self) -> Result<()> {
        self.flush()?;
        if let Err(e) = self.enforce_budget() {
            eprintln!("vigil: recording budget: {e:#}");
        }
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        self.index += 1;
        let path = self.dir.join(format!("events-{secs}-{}.jsonl.zst", self.index));
        self.current = Some(File::create(&path).with_context(|| format!("creating {}", path.display()))?);
        self.written = 0;
        Ok(())
    }

    /// Removes the oldest recordings while they exceed the budget; the
    /// newest one is kept.
    fn enforce_budget(&self) -> Result<()> {
        let mut files: Vec<((u64, u64), PathBuf, u64)> = Vec::new();
        for e in std::fs::read_dir(&self.dir)? {
            let p = e?.path();
            if let Some(key) = recording_key(&p) {
                let len = std::fs::symlink_metadata(&p)?.len();
                files.push((key, p, len));
            }
        }
        files.sort();
        let mut total: u64 = files.iter().map(|(_, _, len)| len).sum();
        files.pop();
        for (_, p, len) in files {
            if total <= self.budget_bytes {
                break;
            }
            std::fs::remove_file(&p).with_context(|| format!("removing {}", p.display()))?;
            total -= len;
        }
        Ok(())
    }

    pub fn write(&mut self, ev: &Event) -> Result<()> {
        if self.current.is_none() || self.written >= self.rotate_bytes {
            self.rotate()?;
        }
        let mut ev = ev.clone();
        self.privacy.redact_event(&mut ev);
        let before = self.buf.len();
        serde_json::to_writer(&mut self.buf, &ev)?;
        self.buf.push(b'\n');
        self.written += (self.buf.len() - before) as u64;
        if self.buf.len() >= self.frame_bytes {
            self.flush()?;
        }
        Ok(())
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        if let Err(e) = self.flush() {
            eprintln!("vigil-sensor: recorder flush failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::PermissionsExt;
    use vigil_proto::*;

    fn exec(i: u64) -> Event {
        Event {
            schema: SCHEMA_VERSION.into(),
            seq: i,
            boot_ns: i,
            process: ProcessRef { pid: 1, tid: 1, start_time_ns: 1, uid: 1000, gid: 1000, cgroup_id: 1, comm: "sh".into() },
            kind: EventKind::Exec(ExecEvent {
                filename: format!("/home/alice/bin/tool{i}"),
                image: Image {
                    path: format!("/home/alice/bin/tool{i}"),
                    path_truncated: false,
                    file: FileKey { dev: 1, ino: i, generation: 0, ctime_sec: 0, ctime_nsec: 0, subvol: 0 },
                    flags: FileFlags::default(),
                },
                interpreter: None,
                argv: vec![format!("/home/alice/bin/tool{i}")],
                argv_truncated: false,
                parent: ProcessKey { pid: 1, start_time_ns: 0 },
                verdict: Verdict::Allowed,
            stdin: Default::default(), stdout: Default::default(),
        }),
        }
    }

    #[test]
    fn refuses_existing_directory_that_is_not_private() {
        let dir = std::env::temp_dir().join(format!("vigil-rec-shared-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Recorder::open(&dir).is_err(), "must not take over a shared directory");
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "permissions of an existing directory must not change");
    }

    #[test]
    fn recorder_rotates_and_round_trips() {
        let dir = std::env::temp_dir().join(format!("vigil-rec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let mut r = Recorder::open_with_rotation(&dir, 1024).unwrap();
            for i in 0..50 {
                r.write(&exec(i)).unwrap();
            }
        }
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_string_lossy().ends_with(".jsonl.zst"))
            .collect();
        files.sort();
        assert!(files.len() > 1, "expected rotation, got {files:?}");
        let mut seqs = Vec::new();
        for f in files {
            let bytes = std::fs::read(f).unwrap();
            let mut src = &bytes[..];
            let mut json = Vec::new();
            while !src.is_empty() {
                let mut dec = ruzstd::decoding::StreamingDecoder::new(&mut src).unwrap();
                std::io::Read::read_to_end(&mut dec, &mut json).unwrap();
            }
            for line in BufReader::new(&json[..]).lines() {
                let line = line.unwrap();
                assert!(!line.contains("alice"), "not redacted: {line}");
                let ev: Event = serde_json::from_str(&line).unwrap();
                seqs.push(ev.seq);
            }
        }
        seqs.sort();
        assert_eq!(seqs, (0..50).collect::<Vec<_>>());
    }

    fn recordings(dir: &Path) -> Vec<(u64, u64, PathBuf)> {
        let mut v: Vec<(u64, u64, PathBuf)> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter_map(|p| {
                let name = p.file_name()?.to_str()?.to_string();
                let (secs, idx) = name.strip_prefix("events-")?.strip_suffix(".jsonl.zst")?.split_once('-')?;
                Some((secs.parse().ok()?, idx.parse().ok()?, p))
            })
            .collect();
        v.sort();
        v
    }

    fn seqs_in(f: &Path) -> Vec<u64> {
        let bytes = std::fs::read(f).unwrap();
        let mut src = &bytes[..];
        let mut json = Vec::new();
        while !src.is_empty() {
            let mut dec = ruzstd::decoding::StreamingDecoder::new(&mut src).unwrap();
            std::io::Read::read_to_end(&mut dec, &mut json).unwrap();
        }
        BufReader::new(&json[..]).lines().map(|l| serde_json::from_str::<Event>(&l.unwrap()).unwrap().seq).collect()
    }

    #[test]
    fn recording_budget_removes_the_oldest_files() {
        let dir = std::env::temp_dir().join(format!("vigil-rec-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let mut r = Recorder::open_with_limits(&dir, 1024, 2048).unwrap();
            for i in 0..200 {
                r.write(&exec(i)).unwrap();
            }
        }
        let files = recordings(&dir);
        assert!(files.len() > 1, "{files:?}");
        let (_, finished) = files.split_last().unwrap();
        let kept: u64 = finished.iter().map(|(_, _, f)| std::fs::metadata(f).unwrap().len()).sum();
        assert!(kept <= 2048, "finished recordings within the budget: {kept} bytes in {} files", files.len());
        let mut seqs: Vec<u64> = files.iter().flat_map(|(_, _, f)| seqs_in(f)).collect();
        seqs.sort();
        assert!(seqs[0] > 0, "the oldest recordings were removed");
        assert_eq!(seqs, (seqs[0]..200).collect::<Vec<_>>(), "the newest events are all kept");
        assert!(dir.join("salt").exists(), "other files are left alone");
    }
}
