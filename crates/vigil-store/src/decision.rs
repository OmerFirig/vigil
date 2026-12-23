// SPDX-License-Identifier: Apache-2.0
//! The decision log (DESIGN §11): JSON Lines, schema `vigil.decision/1`,
//! each record holding the SHA-256 of the previous record's line. A chain
//! alone cannot stop a root attacker from rewriting everything (or the last
//! record); off-host anchoring arrives in phase 2.
//!
//! Segments: `decisions-N.jsonl` is the live segment; finished segments are
//! compressed to `decisions-N.jsonl.zst` (one or more zstd frames).

use crate::reserve::Reserve;
use crate::summary::{alarm_phrase, Summary};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use vigil_proto::ipc::Mode;

pub const DECISION_SCHEMA: &str = "vigil.decision/1";
const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    Decision,
    ActionResult,
    Undo,
    ModeChange,
    /// Vigil's own health (lost events, lag, full disk); never proposes actions.
    Alarm,
    /// The owner added or removed an exception.
    Exception,
    /// The owner accepted the boot chain as the new baseline.
    Boot,
    /// The profile (desktop or server) changed at runtime.
    ProfileChange,
    /// The rule files were read again (`ReloadRules`).
    RulesReload,
    /// The ceiling changed at runtime.
    CeilingChange,
    /// One of `ipc::OPTIONS` changed at runtime.
    OptionChange,
    /// The owner approved held actions.
    Approval,
    /// An address that guesses passwords is kept out.
    LoginBlock,
    /// A file listed as malware was written; it cannot be started.
    FileDeny,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DecisionRecord {
    pub kind: RecordKind,
    pub time: String,
    pub boot_ns: u64,
    pub host: String,
    pub mode: Mode,
    pub profile: String,
    pub case_id: Option<u64>,
    pub summary: Summary,
    /// Kind-specific fields, written at the top level of the record.
    pub body: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    pub records: u64,
    pub first_bad: Option<u64>,
    /// The first kept segment when older segments were removed (budget).
    pub removed_before: Option<u64>,
    /// Segments are missing before the first kept one, but no kept
    /// `log_segments_removed` alarm names the segment just before it: they
    /// were removed by something other than the budget.
    pub unrecorded_removal: bool,
}

/// Size limits of the decision log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogLimits {
    /// A new segment starts when the live one would grow past this.
    pub rotate_bytes: u64,
    /// After a rotation, the oldest segments are removed while all segments
    /// together are larger than this. The live segment and the newest
    /// finished one are always kept.
    pub budget_bytes: u64,
    /// Size of the `reserve` file released when the disk is full; 0 for none.
    pub reserve_bytes: u64,
}

pub const DEFAULT_BUDGET_BYTES: u64 = 500 << 20;
pub const DEFAULT_RESERVE_BYTES: u64 = 64 << 20;

/// Header fields copied from the record that caused an alarm.
struct AlarmContext {
    boot_ns: u64,
    host: String,
    mode: Mode,
    profile: String,
}

/// "1-3, 5" for [1, 2, 3, 5].
fn ranges(nums: &[u64]) -> String {
    let mut parts = Vec::new();
    let mut i = 0;
    while i < nums.len() {
        let start = nums[i];
        while i + 1 < nums.len() && nums[i + 1] == nums[i] + 1 {
            i += 1;
        }
        parts.push(if nums[i] == start { start.to_string() } else { format!("{start}-{}", nums[i]) });
        i += 1;
    }
    parts.join(", ")
}

/// RFC 3339 UTC with milliseconds, without a date library.
pub fn rfc3339_utc(t: SystemTime) -> String {
    let d = t.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil-from-days (Howard Hinnant).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        d.subsec_millis()
    )
}

fn hash_line(line: &[u8]) -> String {
    Sha256::digest(line).iter().map(|b| format!("{b:02x}")).collect()
}

/// Segment number and whether the segment is plain (not compressed).
fn segment_of(p: &Path) -> Option<(u64, bool)> {
    let rest = p.file_name()?.to_str()?.strip_prefix("decisions-")?;
    if let Some(n) = rest.strip_suffix(".jsonl.zst") {
        return Some((n.parse().ok()?, false));
    }
    Some((rest.strip_suffix(".jsonl")?.parse().ok()?, true))
}

/// Every segment file as (number, plain, path), in number order; a
/// compressed file sorts before a plain one with the same number.
fn segment_files(dir: &Path) -> Result<Vec<(u64, bool, PathBuf)>> {
    let mut v: Vec<(u64, bool, PathBuf)> = std::fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter_map(|p| segment_of(&p).map(|(n, plain)| (n, plain, p)))
        .collect();
    v.sort();
    Ok(v)
}

/// One file per segment. When both forms exist (a crash between the rename
/// of the compressed file and the removal of the plain one), the compressed
/// file is complete: it was synced before the rename.
fn log_files(dir: &Path) -> Result<Vec<(u64, PathBuf)>> {
    let mut v = segment_files(dir)?;
    v.dedup_by_key(|(n, _, _)| *n);
    Ok(v.into_iter().map(|(n, _, p)| (n, p)).collect())
}

fn file_name(n: u64) -> String {
    format!("decisions-{n}.jsonl")
}

fn zst_name(n: u64) -> String {
    format!("decisions-{n}.jsonl.zst")
}

/// The content of a plain or compressed segment.
fn read_segment(path: &Path) -> Result<Vec<u8>> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    if !path.to_string_lossy().ends_with(".zst") {
        return Ok(bytes);
    }
    unzstd(&bytes).with_context(|| format!("decompressing {}", path.display()))
}

/// Decodes a sequence of zstd frames.
fn unzstd(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut src = bytes;
    let mut out = Vec::new();
    while !src.is_empty() {
        let mut dec = ruzstd::decoding::StreamingDecoder::new(&mut src).map_err(|e| anyhow::anyhow!("{e}"))?;
        dec.read_to_end(&mut out)?;
    }
    Ok(out)
}

fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// Compresses a finished plain segment: temp file, fsync, rename, then the
/// plain file is removed. The compressed copy is checked before that.
fn compress_segment(dir: &Path, n: u64) -> Result<()> {
    let plain = dir.join(file_name(n));
    let bytes = std::fs::read(&plain).with_context(|| format!("reading {}", plain.display()))?;
    let zst = dir.join(zst_name(n));
    let tmp = dir.join(format!("{}.tmp", zst_name(n)));
    let frame = ruzstd::encoding::compress_to_vec(&bytes[..], ruzstd::encoding::CompressionLevel::Fastest);
    let result = (|| -> Result<()> {
        let mut f = OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(&frame)?;
        f.sync_all()?;
        drop(f);
        anyhow::ensure!(unzstd(&std::fs::read(&tmp)?)? == bytes, "compressed copy of {} does not match", plain.display());
        std::fs::rename(&tmp, &zst)?;
        sync_dir(dir)
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.context(format!("compressing {}", plain.display())));
    }
    std::fs::remove_file(&plain)?;
    sync_dir(dir)
}

/// Removes temp files and plain copies left by an interrupted compression.
fn clean_segments(dir: &Path) -> Result<()> {
    for e in std::fs::read_dir(dir)? {
        let p = e?.path();
        if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("decisions-") && n.ends_with(".jsonl.zst.tmp")) {
            std::fs::remove_file(&p)?;
        }
    }
    let files = segment_files(dir)?;
    for w in files.windows(2) {
        if w[0].0 == w[1].0 && !w[0].1 && w[1].1 {
            std::fs::remove_file(&w[1].2)?;
        }
    }
    Ok(())
}

/// Lines kept in memory.
const RECENT: usize = 256;

pub struct DecisionLog {
    dir: PathBuf,
    limits: LogLimits,
    n: u64,
    file: File,
    size: u64,
    seq: u64,
    prev_hash: String,
    reserve: Reserve,
    syncer: crate::syncer::Syncer,
    /// The newest lines written by this process: core hands every new record
    /// to its followers, and a segment is megabytes long.
    recent: VecDeque<Vec<u8>>,
    /// Test hook: replaces a write when it returns `Some` (simulated ENOSPC).
    #[cfg(test)]
    fault: Option<WriteFault>,
}

#[cfg(test)]
type WriteFault = Box<dyn FnMut(&mut File, &[u8]) -> Option<std::io::Result<()>>>;

fn is_enospc(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<std::io::Error>().is_some_and(|io| io.raw_os_error() == Some(libc::ENOSPC)))
}

impl DecisionLog {
    /// Opens (or creates) the log in `dir` without a budget or reserve.
    pub fn open(dir: &Path, rotate_bytes: u64) -> Result<DecisionLog> {
        Self::open_with(dir, LogLimits { rotate_bytes, budget_bytes: u64::MAX, reserve_bytes: 0 })
    }

    /// Opens (or creates) the log in `dir` and resumes the chain.
    pub fn open_with(dir: &Path, limits: LogLimits) -> Result<DecisionLog> {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).with_context(|| format!("creating {}", dir.display()))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        clean_segments(dir)?;
        let files = log_files(dir)?;
        // The live segment is the newest plain one; when the newest segment
        // is compressed, a new live segment follows it.
        let n = match files.last() {
            None => 1,
            Some((n, p)) if segment_of(p).is_some_and(|(_, plain)| plain) => {
                drop_torn_tail(p)?;
                *n
            }
            Some((n, _)) => n + 1,
        };
        // Resume from the newest valid record, looking into older files when
        // the newest is empty (a crash right after rotation): sequence
        // numbers, and the case and action ids derived from them, must never
        // repeat.
        let mut resume: Option<(u64, String)> = None;
        for (_, path) in files.iter().rev() {
            let text = read_segment(path)?;
            resume = text.split(|&b| b == b'\n').filter(|l| !l.is_empty()).rev().find_map(|line| {
                let v: serde_json::Value = serde_json::from_slice(line).ok()?;
                Some((v["seq"].as_u64()?, hash_line(line)))
            });
            if resume.is_some() {
                break;
            }
        }
        let (seq, prev_hash) = resume.unwrap_or((0, ZERO_HASH.to_string()));
        let path = dir.join(file_name(n));
        let file = OpenOptions::new().create(true).append(true).mode(0o600).open(&path)?;
        let size = file.metadata()?.len();
        let reserve = Reserve::create(&dir.join("reserve"), limits.reserve_bytes);
        let log = DecisionLog {
            dir: dir.to_path_buf(),
            limits,
            n,
            file,
            size,
            seq,
            prev_hash,
            reserve,
            syncer: crate::syncer::Syncer::start(),
            recent: VecDeque::new(),
            #[cfg(test)]
            fault: None,
        };
        log.compress_finished();
        Ok(log)
    }

    /// Compresses every plain segment older than the live one. A failure is
    /// reported and leaves the plain segment in place (it is still read).
    fn compress_finished(&self) {
        let files = match log_files(&self.dir) {
            Ok(f) => f,
            Err(e) => return eprintln!("vigil: cannot list the decision log: {e:#}"),
        };
        for (n, p) in files {
            if n < self.n && segment_of(&p).is_some_and(|(_, plain)| plain) {
                if let Err(e) = compress_segment(&self.dir, n) {
                    eprintln!("vigil: {e:#}");
                }
            }
        }
    }

    pub fn last_seq(&self) -> u64 {
        self.seq
    }

    /// Waits until everything written so far is on the disk. Before an action
    /// is carried out: its id comes from the sequence number, and after a
    /// power cut a number must not be given twice.
    pub fn sync(&self) -> std::io::Result<()> {
        self.file.sync_data()
    }

    /// Appends a record; returns its sequence number. It is in the file when
    /// this returns and on the disk a moment later ([`crate::syncer`]).
    /// When the disk is full, the reserve is released and the write retried
    /// once. Alarms caused by the append (full disk, budget) follow it in
    /// the chain.
    pub fn append(&mut self, rec: DecisionRecord) -> Result<u64> {
        let ctx = AlarmContext { boot_ns: rec.boot_ns, host: rec.host.clone(), mode: rec.mode, profile: rec.profile.clone() };
        let live = self.n;
        let line = self.encode(rec)?;
        let seq = match self.write_line(&line) {
            Ok(seq) => seq,
            Err(e) if is_enospc(&e) && self.reserve.release() => {
                let seq = self.write_line(&line).context("the disk is still full after releasing the reserve")?;
                let b = self.reserve.bytes();
                let detail = if b >= 1 << 20 { format!("{} MiB reserve released", b >> 20) } else { format!("{} KiB reserve released", b >> 10) };
                if let Err(e) = self.alarm(&ctx, "disk_full", &detail, serde_json::json!({ "released_bytes": self.reserve.bytes() })) {
                    eprintln!("vigil: cannot record the disk_full alarm: {e:#}");
                }
                seq
            }
            Err(e) => return Err(e),
        };
        if self.n != live {
            self.compress_finished();
            if let Err(e) = self.enforce_budget(&ctx) {
                eprintln!("vigil: decision log budget: {e:#}");
            }
        }
        Ok(seq)
    }

    fn alarm(&mut self, ctx: &AlarmContext, kind: &str, detail: &str, extra: serde_json::Value) -> Result<u64> {
        let mut body = serde_json::json!({ "alarm": kind, "detail": detail });
        if let (Some(b), serde_json::Value::Object(x)) = (body.as_object_mut(), extra) {
            b.extend(x);
        }
        self.write_record(DecisionRecord {
            kind: RecordKind::Alarm,
            time: rfc3339_utc(SystemTime::now()),
            boot_ns: ctx.boot_ns,
            host: ctx.host.clone(),
            mode: ctx.mode,
            profile: ctx.profile.clone(),
            case_id: None,
            summary: alarm_phrase(kind, detail),
            body,
        })
    }

    /// Removes the oldest segments while the log is over its budget. The
    /// alarm naming them is written (and synced) before anything is removed.
    fn enforce_budget(&mut self, ctx: &AlarmContext) -> Result<()> {
        let mut sized = Vec::new();
        for (n, p) in log_files(&self.dir)? {
            sized.push((n, std::fs::metadata(&p)?.len()));
        }
        let mut total: u64 = sized.iter().map(|(_, len)| len).sum();
        let Some(newest_finished) = sized.iter().map(|(n, _)| *n).filter(|n| *n < self.n).max() else {
            return Ok(());
        };
        let mut remove = Vec::new();
        for (n, len) in sized {
            if total <= self.limits.budget_bytes || n >= newest_finished {
                break;
            }
            remove.push(n);
            total -= len;
        }
        if remove.is_empty() {
            return Ok(());
        }
        let live = self.n;
        self.alarm(ctx, "log_segments_removed", &ranges(&remove), serde_json::json!({ "segments": remove }))?;
        self.sync()?;
        if self.n != live {
            self.compress_finished();
        }
        for n in remove {
            for name in [zst_name(n), file_name(n)] {
                match std::fs::remove_file(self.dir.join(name)) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                    _ => {}
                }
            }
        }
        sync_dir(&self.dir)
    }

    fn write_record(&mut self, rec: DecisionRecord) -> Result<u64> {
        let line = self.encode(rec)?;
        self.write_line(&line)
    }

    /// The JSON line of the next record (sequence number and hash link).
    fn encode(&self, rec: DecisionRecord) -> Result<Vec<u8>> {
        let seq = self.seq + 1;
        let mut obj = serde_json::Map::new();
        obj.insert("schema".into(), DECISION_SCHEMA.into());
        obj.insert("seq".into(), seq.into());
        obj.insert("prev_hash".into(), self.prev_hash.clone().into());
        obj.insert("kind".into(), serde_json::to_value(rec.kind)?);
        obj.insert("time".into(), rec.time.into());
        obj.insert("boot_ns".into(), rec.boot_ns.into());
        obj.insert("host".into(), rec.host.into());
        obj.insert("mode".into(), serde_json::to_value(rec.mode)?);
        obj.insert("profile".into(), rec.profile.into());
        obj.insert("case_id".into(), serde_json::to_value(rec.case_id)?);
        obj.insert("summary".into(), serde_json::to_value(rec.summary)?);
        match rec.body {
            serde_json::Value::Object(m) => {
                for (k, v) in m {
                    if obj.contains_key(&k) {
                        bail!("decision body field {k} collides with a header field");
                    }
                    obj.insert(k, v);
                }
            }
            serde_json::Value::Null => {}
            _ => bail!("decision body must be an object"),
        }
        Ok(serde_json::to_vec(&serde_json::Value::Object(obj))?)
    }

    /// Writes an encoded line (rotating first when needed) and advances the
    /// chain. A failed write is cut off again: a partial line would break
    /// the chain for every later record.
    fn write_line(&mut self, line: &[u8]) -> Result<u64> {
        if self.size > 0 && self.size + line.len() as u64 + 1 > self.limits.rotate_bytes {
            self.file = OpenOptions::new().create(true).append(true).mode(0o600).open(self.dir.join(file_name(self.n + 1)))?;
            self.syncer.new_file();
            self.n += 1;
            self.size = 0;
        }
        let mut buf = line.to_vec();
        buf.push(b'\n');
        if let Err(e) = self.write_and_sync(&buf) {
            if let Err(t) = self.file.set_len(self.size) {
                eprintln!("vigil: cannot cut off a failed decision-log write: {t}");
            }
            return Err(e.into());
        }
        self.size += buf.len() as u64;
        self.prev_hash = hash_line(line);
        self.seq += 1;
        if self.recent.len() >= RECENT {
            self.recent.pop_front();
        }
        self.recent.push_back(line.to_vec());
        Ok(self.seq)
    }

    fn write_and_sync(&mut self, buf: &[u8]) -> std::io::Result<()> {
        #[cfg(test)]
        if let Some(r) = self.fault.as_mut().and_then(|f| f(&mut self.file, buf)) {
            return r;
        }
        self.file.write_all(buf)?;
        self.syncer.written(&self.file)
    }

    /// The records of one case, oldest first: from the newest segment that
    /// has any, and the one before it (a case may cross a rotation).
    pub fn of_case(&self, case: u64) -> Result<Vec<serde_json::Value>> {
        // Compact JSON written by `append`: a cheap filter before parsing.
        let needle = format!("\"case_id\":{case}");
        let mut out: Vec<serde_json::Value> = Vec::new();
        for (_, path) in log_files(&self.dir)?.into_iter().rev() {
            let found = !out.is_empty();
            let text = read_segment(&path)?;
            let mut recs: Vec<serde_json::Value> = text
                .split(|&b| b == b'\n')
                .filter(|l| l.windows(needle.len()).any(|w| w == needle.as_bytes()))
                .filter_map(|l| serde_json::from_slice::<serde_json::Value>(l).ok())
                .filter(|r| r["case_id"] == case)
                .collect();
            recs.append(&mut out);
            out = recs;
            if found {
                break;
            }
        }
        Ok(out)
    }

    /// The last `n` records, oldest first.
    pub fn tail(&self, n: usize) -> Result<Vec<serde_json::Value>> {
        // Newest first.
        let mut out: Vec<serde_json::Value> = Vec::new();
        if n <= self.recent.len() {
            out.extend(self.recent.iter().rev().take(n).filter_map(|l| serde_json::from_slice(l).ok()));
        } else {
            for (_, path) in log_files(&self.dir)?.into_iter().rev() {
                let text = read_segment(&path)?;
                let lines = text.rsplit(|&b| b == b'\n').filter(|l| !l.is_empty()).filter_map(|l| serde_json::from_slice(l).ok());
                out.extend(lines.take(n - out.len()));
                if out.len() >= n {
                    break;
                }
            }
        }
        out.reverse();
        Ok(out)
    }
}

impl Drop for DecisionLog {
    fn drop(&mut self) {
        let _ = self.sync();
    }
}

/// A segment by number, plain or compressed: it may be compressed or removed
/// while another thread reads the log. None: gone.
fn read_numbered(dir: &Path, n: u64) -> Result<Option<Vec<u8>>> {
    // Plain once more: a compression that failed leaves it in place.
    for name in [file_name(n), zst_name(n), file_name(n)] {
        match read_segment(&dir.join(name)) {
            Ok(t) => return Ok(Some(t)),
            Err(e) if e.chain().any(|c| c.downcast_ref::<std::io::Error>().is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// Hands the last `n` records to `each`, oldest first, until it returns
/// false. Reads the files only, for a thread beside the one that writes, and
/// holds one segment at a time. `gentle`: rests as long as it worked.
pub fn read_tail(dir: &Path, n: usize, gentle: bool, mut each: impl FnMut(serde_json::Value) -> bool) -> Result<()> {
    let mut start = std::time::Instant::now();
    let mut rest = || {
        if gentle {
            std::thread::sleep(start.elapsed());
            start = std::time::Instant::now();
        }
    };
    let lines = |t: &[u8]| t.iter().filter(|&&b| b == b'\n').count();
    // Which segments, and how many lines of the first are too many.
    let (mut wanted, mut have) = (Vec::new(), 0);
    for (s, _) in log_files(dir)?.into_iter().rev() {
        if have >= n {
            break;
        }
        have += read_numbered(dir, s)?.map_or(0, |t| lines(&t));
        wanted.push(s);
        rest();
    }
    let mut skip = have.saturating_sub(n);
    for s in wanted.into_iter().rev() {
        let Some(text) = read_numbered(dir, s)? else { continue };
        // A line without its end is being written.
        for l in text.split_inclusive(|&b| b == b'\n').filter(|l| l.ends_with(b"\n")) {
            if skip > 0 {
                skip -= 1;
                continue;
            }
            if let Ok(v) = serde_json::from_slice(l) {
                if !each(v) {
                    return Ok(());
                }
            }
        }
        rest();
    }
    Ok(())
}

/// Removes an incomplete last line (power loss during a write).
fn drop_torn_tail(path: &Path) -> Result<()> {
    let bytes = std::fs::read(path)?;
    if bytes.is_empty() || bytes.last() == Some(&b'\n') {
        return Ok(());
    }
    let keep = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    let f = OpenOptions::new().write(true).open(path)?;
    f.set_len(keep as u64)?;
    f.sync_all()?;
    eprintln!("vigil: dropped an incomplete last record from {}", path.display());
    Ok(())
}

/// Checks sequence numbers and hash links over every segment in order.
/// When older segments were removed (budget), the first kept record starts
/// the chain and the report names the first kept segment.
pub fn verify(dir: &Path) -> Result<VerifyReport> {
    let files = log_files(dir)?;
    let mut records = 0;
    let mut prev: Option<(u64, String)> = None;
    let starts_at_one = files.first().is_some_and(|(n, _)| *n == 1);
    let removed_before = files.first().map(|(n, _)| *n).filter(|n| *n != 1);
    let mut recorded = false;
    for (_, path) in files {
        let text = read_segment(&path)?;
        for line in text.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let expected_seq = prev.as_ref().map_or(1, |(s, _)| s + 1);
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(line) else {
                return Ok(VerifyReport { records, first_bad: Some(expected_seq), removed_before, unrecorded_removal: false });
            };
            let seq = v["seq"].as_u64();
            let ph = v["prev_hash"].as_str().unwrap_or("");
            let ok = match &prev {
                Some((ps, ph_expected)) => seq == Some(ps + 1) && ph == ph_expected,
                None => !starts_at_one || (seq == Some(1) && ph == ZERO_HASH),
            };
            if !ok {
                return Ok(VerifyReport { records, first_bad: Some(seq.unwrap_or(expected_seq)), removed_before, unrecorded_removal: false });
            }
            records += 1;
            if let Some(k) = removed_before {
                if v["kind"] == "alarm" && v["alarm"] == "log_segments_removed" {
                    recorded |= v["segments"].as_array().is_some_and(|a| a.iter().any(|n| n.as_u64() == Some(k - 1)));
                }
            }
            prev = Some((seq.unwrap_or(expected_seq), hash_line(line)));
        }
    }
    Ok(VerifyReport { records, first_bad: None, removed_before, unrecorded_removal: removed_before.is_some() && !recorded })
}

/// What became of a record whose hash somebody kept elsewhere.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Anchor {
    Same,
    Changed,
    /// The log ends before it.
    Missing,
    /// Its segment was removed (see `VerifyReport::unrecorded_removal`).
    Removed,
}

/// Compares record `seq` with the beginning of its hash. A chain that is
/// intact proves nothing against somebody who wrote all of it anew: only a
/// hash kept on another machine does.
pub fn check_anchor(dir: &Path, seq: u64, hash: &str) -> Result<Anchor> {
    let mut first = None;
    for (_, path) in log_files(dir)? {
        for line in read_segment(&path)?.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let Some(n) = serde_json::from_slice::<serde_json::Value>(line).ok().and_then(|v| v["seq"].as_u64()) else { continue };
            first.get_or_insert(n);
            if n == seq {
                return Ok(if hash_line(line).starts_with(hash) { Anchor::Same } else { Anchor::Changed });
            }
        }
    }
    Ok(if first.is_some_and(|f| seq < f) { Anchor::Removed } else { Anchor::Missing })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vigil-dlog-unit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn rec(i: u64) -> DecisionRecord {
        DecisionRecord {
            kind: RecordKind::Decision,
            time: "2026-12-07T00:00:00Z".into(),
            boot_ns: i,
            host: "h".into(),
            mode: Mode::Shadow,
            profile: "desktop".into(),
            case_id: Some(i),
            summary: Summary { en: "e".into(), tr: "t".into() },
            body: serde_json::json!({ "n": i }),
        }
    }

    /// The next `fail` writes put half the line on disk, then fail with ENOSPC.
    fn disk_full_for(log: &mut DecisionLog, fail: u32) -> Rc<Cell<u32>> {
        let calls = Rc::new(Cell::new(0));
        let c = calls.clone();
        log.fault = Some(Box::new(move |f: &mut File, buf: &[u8]| {
            c.set(c.get() + 1);
            if c.get() > fail {
                return None;
            }
            f.write_all(&buf[..buf.len() / 2]).unwrap();
            Some(Err(std::io::Error::from_raw_os_error(libc::ENOSPC)))
        }));
        calls
    }

    fn limits(reserve: u64) -> LogLimits {
        LogLimits { rotate_bytes: 1 << 20, budget_bytes: u64::MAX, reserve_bytes: reserve }
    }

    #[test]
    fn enospc_releases_the_reserve_retries_and_records_disk_full() {
        let d = dir("enospc");
        let mut log = DecisionLog::open_with(&d, limits(8192)).unwrap();
        log.append(rec(1)).unwrap();
        assert!(d.join("reserve").exists());
        let calls = disk_full_for(&mut log, 1);
        assert_eq!(log.append(rec(2)).unwrap(), 2, "the decision is not lost");
        assert_eq!(calls.get(), 3, "one failed write, one retry, one alarm");
        assert!(!d.join("reserve").exists(), "the reserve was released");
        let t = log.tail(3).unwrap();
        assert_eq!(t[1]["seq"], 2);
        assert_eq!(t[1]["kind"], "decision");
        assert_eq!(t[2]["kind"], "alarm");
        assert_eq!(t[2]["alarm"], "disk_full");
        assert!(t[2]["summary"]["en"].as_str().unwrap().contains(t[2]["detail"].as_str().unwrap()));
        assert_eq!(verify(&d).unwrap(), VerifyReport { records: 3, first_bad: None, removed_before: None, unrecorded_removal: false });
    }

    #[test]
    fn enospc_without_a_reserve_fails_once_and_leaves_no_torn_line() {
        let d = dir("enospc-none");
        let mut log = DecisionLog::open_with(&d, limits(8192)).unwrap();
        let calls = disk_full_for(&mut log, u32::MAX);
        assert!(log.append(rec(1)).is_err(), "still full after the reserve was released");
        assert_eq!(calls.get(), 2, "the append is retried once");
        assert!(log.append(rec(2)).is_err(), "no reserve left: no retry");
        assert_eq!(calls.get(), 3);
        log.fault = None;
        assert_eq!(log.append(rec(3)).unwrap(), 1, "failed records take no sequence number");
        assert_eq!(verify(&d).unwrap(), VerifyReport { records: 1, first_bad: None, removed_before: None, unrecorded_removal: false });
        drop(log);
        let mut log = DecisionLog::open_with(&d, limits(0)).unwrap();
        assert_eq!(log.append(rec(4)).unwrap(), 2);
        assert_eq!(verify(&d).unwrap().first_bad, None);
    }

    #[test]
    fn the_newest_records_come_from_memory_and_older_ones_from_the_files() {
        let d = dir("tail");
        let mut log = DecisionLog::open_with(&d, LogLimits { rotate_bytes: 20_000, budget_bytes: u64::MAX, reserve_bytes: 0 }).unwrap();
        for i in 1..=600 {
            log.append(rec(i)).unwrap();
        }
        let seqs = |log: &DecisionLog, n: usize| log.tail(n).unwrap().iter().map(|r| r["seq"].as_u64().unwrap()).collect::<Vec<_>>();
        for n in [1, 255, 256, 257, 599, 600, 5000] {
            assert_eq!(seqs(&log, n), (601 - n.min(600) as u64..=600).collect::<Vec<_>>(), "{n}");
            let mut beside = Vec::new();
            read_tail(&d, n, false, |r| {
                beside.push(r["seq"].as_u64().unwrap());
                true
            })
            .unwrap();
            assert_eq!(beside, seqs(&log, n), "{n}");
        }
        assert!(log.tail(0).unwrap().is_empty());
        let mut some = 0;
        read_tail(&d, 100, true, |_| {
            some += 1;
            some < 7
        })
        .unwrap();
        assert_eq!(some, 7, "ends when the reader is gone");
        // A new record costs its followers the same however long the log is.
        for (_, p) in log_files(&d).unwrap() {
            std::fs::remove_file(p).unwrap();
        }
        assert_eq!(seqs(&log, 3), [598, 599, 600]);
        drop(log);
    }

    #[test]
    fn many_records_share_a_sync() {
        let d = dir("sync");
        let mut log = DecisionLog::open_with(&d, LogLimits { rotate_bytes: 20_000, budget_bytes: u64::MAX, reserve_bytes: 0 }).unwrap();
        let start = std::time::Instant::now();
        for i in 0..300 {
            log.append(rec(i)).unwrap();
        }
        assert_eq!(log.tail(1).unwrap()[0]["seq"], 300, "in the file at once");
        while !log.syncer.idle() && start.elapsed().as_secs() < 60 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // One per segment, and one per second.
        let most = log.n + 2 + start.elapsed().as_secs();
        assert!(log.syncer.idle() && (1..=most).contains(&log.syncer.syncs()), "{} syncs, at most {most}", log.syncer.syncs());
        assert_eq!(verify(&d).unwrap().records, 300);
    }

    #[test]
    fn a_hash_kept_elsewhere_shows_a_log_written_anew() {
        let write = |name: &str, from: u64, n: u64| {
            let d = dir(name);
            let mut log = DecisionLog::open_with(&d, limits(0)).unwrap();
            for i in from..from + n {
                log.append(rec(i)).unwrap();
            }
            let hash = log.tail(1).unwrap()[0]["prev_hash"].as_str().unwrap()[..16].to_string();
            (d, hash)
        };
        let (d, hash) = write("anchor", 1, 4);
        assert_eq!(check_anchor(&d, 3, &hash).unwrap(), Anchor::Same);
        assert_eq!(check_anchor(&d, 9, &hash).unwrap(), Anchor::Missing);
        // Another history, with a chain that is just as good.
        let (d, _) = write("anchor2", 7, 4);
        assert_eq!(verify(&d).unwrap().first_bad, None);
        assert_eq!(check_anchor(&d, 3, &hash).unwrap(), Anchor::Changed);
    }

    #[test]
    fn ranges_compact_consecutive_numbers() {
        assert_eq!(ranges(&[1, 2, 3, 5, 7, 8]), "1-3, 5, 7-8");
        assert_eq!(ranges(&[4]), "4");
    }
}
