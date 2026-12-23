// SPDX-License-Identifier: Apache-2.0
//! File scanner: SHA-256 list, byte signatures and YARA rules, also inside
//! archives. `vigil scan PATH` checks
//! files by hand; `vigil scan --watch` (vigil-scan.service) checks every
//! program that runs from outside the system's own directories, the scripts
//! given to interpreters and the libraries programs load; `vigil scan
//! --scheduled` (vigil-scan-files.timer) checks changed programs on the disk.
//! Matches are reported to core, which only notifies.

use crate::client::open_one_shot;
use aho_corasick::AhoCorasick;
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use vigil_runtime::hashlist::HashList;
use std::fs::File;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, RecvTimeoutError, TryRecvError, TrySendError};
use std::sync::Arc;
use std::time::{Duration, Instant};
use vigil_proto::ipc::{read_msg, FromCore, ToCore};
use vigil_proto::{Event, EventKind, ProcessKey, Verdict};

pub const ETC: &str = "/etc/vigil";
/// Larger files are not scanned.
const MAX_BYTES: u64 = 256 << 20;
/// After a rush the running programs are looked at again, at most this often.
const LOOK_AGAIN: Duration = Duration::from_secs(10);
const CHUNK: usize = 1 << 20;
/// YARA rules and archives need the file in memory: its first bytes.
const DEEP: usize = 32 << 20;
/// Unpacked bytes of one file, over all levels of archives in archives.
const UNPACK: usize = 256 << 20;
const NESTED: usize = 3;
/// Rules that name one file; the first say enough.
const RULES_NAMED: usize = 3;
/// Matches told of one archive (a collection of samples or of rules).
const ARCHIVE_NAMED: usize = 8;
/// The owner's rules, below `ETC`.
pub const OWN_RULES: &str = "yara";
/// The signature of a file whose SHA-256 is in a list.
pub(crate) const LISTED: &str = "listed_hash";
const MAX_PATTERN: usize = 256;
/// Waiting programs; more are dropped (and counted) rather than slow core.
const QUEUE: usize = 1024;
const MAX_CACHE: usize = 20_000;
/// The same file is reported again at most this often.
const REPORT_AGAIN: Duration = Duration::from_secs(3600);
/// Written only by root through the package manager.
const SYSTEM_DIRS: &[&str] = &["/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/nix/store/"];

#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
enum FileType {
    Elf,
    Script,
    #[default]
    Any,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSignature {
    id: String,
    title: String,
    #[serde(default)]
    file: FileType,
    severity: String,
    #[serde(default)]
    all: Vec<String>,
    #[serde(default)]
    any: Vec<String>,
    any_min: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[serde(default)]
    signature: Vec<RawSignature>,
}

struct Signature {
    id: String,
    title: String,
    file: FileType,
    severity: String,
    all: Vec<usize>,
    any: Vec<usize>,
    any_min: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Match {
    pub signature: String,
    pub title: String,
    pub severity: String,
}

pub struct Scanner {
    signatures: Vec<Signature>,
    patterns: AhoCorasick,
    count: usize,
    overlap: usize,
    /// Files that are malware, and those the owner said are fine, whatever
    /// matches them.
    hashes: HashList,
    /// Bytes read of one file.
    limit: u64,
    /// Changes with the signatures.
    fingerprint: String,
    /// The owner's YARA rules and the downloaded ones.
    rules: Vec<vigil_yara::Rules>,
    /// The owner's rules that cannot be used.
    pub skipped: Vec<vigil_yara::Skipped>,
    unpacking: std::sync::Mutex<()>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdicts {
    /// Of the whole file; what was read of a larger one has no useful hash.
    pub sha256: String,
    /// False: larger than the limit, only the start was read.
    pub whole: bool,
    /// False: an archive with parts that were not read (too large, encrypted,
    /// a method Vigil does not know).
    pub unpacked: bool,
    pub matches: Vec<Match>,
}

/// Downloaded YARA rules worth having here: not about Windows programs only,
/// and not marked by their authors as weak hints (`score` of signature-base,
/// `severity` of Elastic; both 0 to 100).
pub fn worth(r: &vigil_yara::Rule) -> bool {
    !vigil_yara::windows_only(&r.condition) && weight(r) >= 50
}

fn weight(r: &vigil_yara::Rule) -> i64 {
    r.int("score").or(r.int("severity")).unwrap_or(75)
}

fn rule_match(r: &vigil_yara::Rule) -> Match {
    let title = r.text("threat_name").or(r.text("description")).unwrap_or(&r.name);
    let title: String = title.chars().map(|c| if c.is_control() { '?' } else { c }).take(150).collect();
    Match { signature: format!("yara:{}", r.name.chars().take(100).collect::<String>()), title, severity: if weight(r) >= 70 { "high" } else { "medium" }.into() }
}

fn pattern_bytes(s: &str) -> Result<Vec<u8>> {
    let b = match s.strip_prefix("hex:") {
        Some(h) => {
            ensure!(h.is_ascii() && h.len() % 2 == 0, "odd or non-ASCII hex string {s}");
            (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).with_context(|| format!("bad hex {s}"))).collect::<Result<_>>()?
        }
        None => s.as_bytes().to_vec(),
    };
    // Short strings are in every program.
    ensure!((5..=MAX_PATTERN).contains(&b.len()), "a string must have 5 to {MAX_PATTERN} bytes: {s}");
    Ok(b)
}

impl Scanner {
    pub fn parse(signatures: &str, hashes: &str) -> Result<Scanner> {
        let raw: RawFile = toml::from_str(signatures).context("signatures")?;
        let mut pats: Vec<Vec<u8>> = Vec::new();
        let mut out = Vec::new();
        for r in raw.signature {
            ensure!(matches!(r.severity.as_str(), "medium" | "high"), "{}: severity must be medium or high", r.id);
            ensure!(!r.all.is_empty() || !r.any.is_empty(), "{}: no strings", r.id);
            let any_min = r.any_min.unwrap_or(usize::from(!r.any.is_empty()));
            ensure!(any_min <= r.any.len() && (any_min > 0 || r.any.is_empty()), "{}: any_min does not fit `any`", r.id);
            let mut ids = |v: &[String]| -> Result<Vec<usize>> {
                v.iter()
                    .map(|s| {
                        let b = pattern_bytes(s).with_context(|| r.id.clone())?;
                        Ok(pats.iter().position(|p| *p == b).unwrap_or_else(|| {
                            pats.push(b);
                            pats.len() - 1
                        }))
                    })
                    .collect()
            };
            let (all, any) = (ids(&r.all)?, ids(&r.any)?);
            out.push(Signature { id: r.id, title: r.title, file: r.file, severity: r.severity, all, any, any_min });
        }
        Ok(Scanner {
            signatures: out,
            count: pats.len(),
            overlap: pats.iter().map(Vec::len).max().unwrap_or(1) - 1,
            patterns: AhoCorasick::new(&pats).context("signatures")?,
            hashes: HashList::parse(hashes)?,
            unpacking: Default::default(),
            limit: MAX_BYTES,
            fingerprint: hex(&Sha256::digest(format!("{signatures}\n{hashes}"))),
            rules: Vec::new(),
            skipped: Vec::new(),
        })
    }

    /// Adds YARA rules: the owner's texts, all of them, and downloaded ones.
    pub fn with_rules(mut self, own: &[String], lists: &[String]) -> Result<Scanner> {
        let mut all = Sha256::new();
        all.update(&self.fingerprint);
        own.iter().chain(lists).for_each(|t| all.update(t));
        let (r, skipped) = vigil_yara::Rules::new(own.iter().map(String::as_str), &|_| true)?;
        self.skipped = skipped;
        let (l, _) = vigil_yara::Rules::new(lists.iter().map(String::as_str), &worth)?;
        self.rules = [r, l].into_iter().filter(|r| !r.is_empty()).collect();
        self.fingerprint = hex(&all.finalize());
        Ok(self)
    }

    pub fn load(etc: &Path, data: &Path) -> Result<Scanner> {
        let read = |n: &str| std::fs::read_to_string(etc.join(n)).with_context(|| format!("reading {}", etc.join(n).display()));
        // The owner's names win over the downloaded ones: they come last.
        let mut own = Vec::new();
        if let Ok(d) = std::fs::read_dir(etc.join(OWN_RULES)) {
            let mut files: Vec<PathBuf> = d.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "yar" || x == "yara")).collect();
            files.sort();
            for f in files {
                own.push(String::from_utf8_lossy(&std::fs::read(&f).with_context(|| format!("reading {}", f.display()))?).into_owned());
            }
        }
        Scanner::parse(&read("signatures.toml")?, &HashList::text(etc, data)?)?.with_rules(&own, &crate::feeds::rules(data))
    }

    /// Signatures and rules, hashes.
    pub fn size(&self) -> (usize, usize) {
        (self.signatures.len() + self.rules.iter().map(vigil_yara::Rules::len).sum::<usize>(), self.hashes.len())
    }

    /// Is this the hash of a listed file?
    pub fn lists(&self, sha256: &str) -> bool {
        self.hashes.name(sha256).is_some()
    }

    pub fn scan(&self, r: impl Read) -> Result<Verdicts> {
        self.scan_as(r, Path::new(""), false)
    }

    /// Reads at most `limit` bytes, one chunk at a time, and keeps the first
    /// `DEEP` for rules and archives. `script`: an interpreter runs it,
    /// whatever its first line says.
    pub fn scan_as(&self, r: impl Read, path: &Path, script: bool) -> Result<Verdicts> {
        let mut r = r.take(self.limit + 1);
        let mut hash = Sha256::new();
        let mut seen = vec![false; self.count];
        let mut buf = vec![0u8; self.overlap + CHUNK];
        let (mut keep, mut total) = (0usize, 0u64);
        let mut body: Vec<u8> = Vec::new();
        loop {
            // Fill the chunk: short reads would only cost time.
            let mut end = keep;
            while end < buf.len() {
                match r.read(&mut buf[end..])? {
                    0 => break,
                    n => end += n,
                }
            }
            let new = end - keep;
            if new == 0 {
                break;
            }
            hash.update(&buf[keep..end]);
            if body.len() < DEEP {
                body.reserve_exact(new);
                body.extend_from_slice(&buf[keep..end.min(keep + DEEP - body.len())]);
            }
            total += new as u64;
            for m in self.patterns.find_overlapping_iter(&buf[..end]) {
                seen[m.pattern().as_usize()] = true;
            }
            // A string may cross into the next chunk.
            keep = end.min(self.overlap);
            buf.copy_within(end - keep..end, 0);
        }
        // Padding a file past the limit must not hide it: its start counts.
        let whole = total <= self.limit;
        let sha256 = if whole { hex(&hash.finalize()) } else { format!("none (larger than {} MiB)", self.limit >> 20) };
        drop(buf);
        if self.hashes.allows(&sha256) {
            return Ok(Verdicts { sha256, whole, unpacked: true, matches: Vec::new() });
        }
        let mut matches = self.judge(&seen, &sha256, &body, total, path, script);
        let mut budget = crate::archive::Budget::new(UNPACK);
        {
            // Two threads scan; only one of them unpacks at a time.
            let _one = self.unpacking.lock();
            self.inside(&body, path, "", NESTED, &mut budget, &mut matches);
        }
        Ok(Verdicts { sha256, whole, unpacked: budget.complete, matches })
    }

    /// The files in an archive, each judged like a file of its own.
    fn inside(&self, d: &[u8], path: &Path, within: &str, depth: usize, b: &mut crate::archive::Budget, out: &mut Vec<Match>) {
        if depth == 0 {
            return;
        }
        crate::archive::members(d, b, &mut |name, body, b| {
            let name: String = name.chars().map(|c| if c.is_control() { '?' } else { c }).take(200).collect();
            let place = if within.is_empty() || name.is_empty() { format!("{within}{name}") } else { format!("{within}/{name}") };
            if out.len() >= ARCHIVE_NAMED {
                b.members = 0;
                return;
            }
            let sha256 = hex(&Sha256::digest(body));
            if self.hashes.allows(&sha256) {
                return;
            }
            let mut seen = vec![false; self.count];
            for m in self.patterns.find_overlapping_iter(body) {
                seen[m.pattern().as_usize()] = true;
            }
            // `x.gz`: what is in it has the name without the ending.
            let named = if name.is_empty() { path.with_extension("") } else { PathBuf::from(&name) };
            let script = named.extension().and_then(|e| e.to_str()).is_some_and(|e| SCRIPT_ENDINGS.contains(&e));
            for mut m in self.judge(&seen, &sha256, body, body.len() as u64, &named, script) {
                // Once per archive: a hundred copies say nothing new.
                if !out.iter().any(|o| o.signature == m.signature) {
                    if !place.is_empty() {
                        m.title = format!("{} (in {place})", m.title);
                    }
                    out.push(m);
                }
            }
            self.inside(body, &named, &place, depth - 1, b, out);
        });
    }

    fn judge(&self, seen: &[bool], sha256: &str, body: &[u8], total: u64, path: &Path, script: bool) -> Vec<Match> {
        let kind = if body.starts_with(b"\x7fELF") {
            FileType::Elf
        } else if script || body.starts_with(b"#!") {
            FileType::Script
        } else {
            FileType::Any
        };
        let mut matches = Vec::new();
        if let Some(name) = self.hashes.name(sha256) {
            matches.push(Match { signature: LISTED.into(), title: name.to_string(), severity: "high".into() });
        }
        for s in &self.signatures {
            if (s.file == FileType::Any || s.file == kind) && s.all.iter().all(|&i| seen[i]) && s.any.iter().filter(|&&i| seen[i]).count() >= s.any_min {
                matches.push(Match { signature: s.id.clone(), title: s.title.clone(), severity: s.severity.clone() });
            }
        }
        if let Some(h) = crate::webshell::look(path, body).filter(|_| kind != FileType::Elf) {
            matches.push(Match { signature: "web_shell".into(), title: h.title().into(), severity: h.severity().into() });
        }
        if !self.rules.is_empty() {
            let text = |s: Option<&std::ffi::OsStr>| s.map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            let ext = text(path.extension());
            let vars = vigil_yara::Vars {
                filename: text(path.file_name()),
                filepath: path.parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
                extension: if ext.is_empty() { ext } else { format!(".{ext}") },
                ..Default::default()
            };
            let hits = self.rules.iter().flat_map(|r| r.scan(body, total, &vars));
            matches.extend(hits.take(RULES_NAMED).map(rule_match));
        }
        matches
    }
}

/// Opens a regular file for reading. Users choose these paths and the
/// scanner is root: opening a device can already do harm (/dev/watchdog
/// restarts the machine), so the file is looked at through an O_PATH handle,
/// which opens nothing, and then that very file is opened.
pub(crate) fn open_regular(p: &Path, follow: bool) -> Result<File> {
    let flags = libc::O_PATH | libc::O_CLOEXEC | if follow { 0 } else { libc::O_NOFOLLOW };
    let handle = std::fs::OpenOptions::new().read(true).custom_flags(flags).open(p)?;
    ensure!(handle.metadata()?.is_file(), "not a regular file");
    Ok(std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC).open(format!("/proc/self/fd/{}", handle.as_raw_fd()))?)
}

#[derive(Default, Debug)]
pub struct Totals {
    pub files: usize,
    pub infected: usize,
    pub errors: usize,
}

/// What `scan_paths` leaves out below a directory.
#[derive(Default, Clone, Debug)]
pub struct Filter {
    /// Only files changed (ctime, which nobody can set back) since this
    /// Unix time.
    pub since: Option<i64>,
    /// Only programs, scripts and libraries.
    pub programs: bool,
    /// The rights of a file say nothing (FAT).
    pub by_content: bool,
    /// Stop then.
    pub until: Option<std::time::Instant>,
    /// Names of directories to skip.
    pub skip: Vec<String>,
}

const SCRIPT_ENDINGS: &[&str] = &["sh", "py", "pl", "rb", "php", "js", "mjs", "cjs", "lua", "ps1", "jar", "jsp", "jspx", "phtml", "pht", "phar", "php5", "php7", "so", "ko"];
/// The scheduled scan looks into these too.
const ARCHIVE_ENDINGS: &[&str] = &["zip", "tgz", "tar", "gz", "zst", "xz", "txz", "bz2", "tbz2", "tbz", "deb", "rpm", "war", "whl", "apk"];

/// Can this file run, or be run by an interpreter?
pub(crate) fn is_program(p: &Path, f: &File) -> bool {
    looks_like_program(p, f) || f.metadata().is_ok_and(|m| m.mode() & 0o111 != 0)
}

/// The same without asking for its rights.
fn looks_like_program(p: &Path, f: &File) -> bool {
    use std::os::unix::fs::FileExt;
    let mut head = [0u8; 4];
    let n = f.read_at(&mut head, 0).unwrap_or(0);
    head[..n].starts_with(b"\x7fELF")
        || head[..n].starts_with(b"#!")
        || head[..n].starts_with(b"MZ")
        || p.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).is_some_and(|e| SCRIPT_ENDINGS.contains(&e.as_str()) || ARCHIVE_ENDINGS.contains(&e.as_str()))
}

/// Kernel file systems and network mounts: endless, or not this machine's.
/// `fuse`: also FUSE mounts, which are often a network behind a local face
/// (sshfs, rclone); a scan by hand reads them.
pub(crate) fn foreign_fs(p: &Path, fuse: bool) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else { return true };
    // SAFETY: `c` is a valid C string and `st` is written by the kernel.
    let kind = unsafe {
        let mut st: libc::statfs = std::mem::zeroed();
        if libc::statfs(c.as_ptr(), &mut st) != 0 {
            return true;
        }
        st.f_type as u64 & 0xffff_ffff
    };
    // proc, sysfs, cgroup2, debugfs, tracefs, bpf, devpts, nfs, smb, cifs,
    // smb2, 9p, ceph, afs, coda
    [
        0x9fa0, 0x6265_6572, 0x6367_7270, 0x6462_6720, 0x7472_6163, 0xcafe_4a11, 0x1cd1, 0x6969, 0x517b, 0xff53_4d42, 0xfe53_4d42, 0x0102_1997, 0x00c3_6400,
        0x5346_414f, 0x7375_7245,
    ]
    .contains(&kind)
        || (fuse && kind == 0x6573_5546)
}

/// Scans files and directories. Symlinks below a directory are not followed;
/// kernel file systems and network mounts below it are left out.
pub fn scan_paths(s: &Scanner, paths: &[PathBuf], filter: &Filter, on_match: &mut dyn FnMut(&Path, &Verdicts), on_error: &mut dyn FnMut(&Path, &anyhow::Error)) -> Totals {
    let mut t = Totals::default();
    let mut one = |p: &Path, named: bool, t: &mut Totals| {
        let r = open_regular(p, named).and_then(|f| {
            if !named && filter.programs && !(if filter.by_content { looks_like_program(p, &f) } else { is_program(p, &f) }) {
                return Ok(None);
            }
            s.scan_as(f, p, false).map(Some)
        });
        match r {
            Ok(None) => {}
            Ok(Some(v)) => {
                t.files += 1;
                if !v.unpacked && v.matches.is_empty() {
                    t.errors += 1;
                    on_error(p, &anyhow::anyhow!("a part of this archive was not read (too large, encrypted or damaged)"));
                } else if !v.whole && v.matches.is_empty() {
                    t.errors += 1;
                    on_error(p, &anyhow::anyhow!("only the first {} MiB were read", s.limit >> 20));
                }
                if !v.matches.is_empty() {
                    t.infected += 1;
                    on_match(p, &v);
                }
            }
            Err(e) => {
                t.errors += 1;
                on_error(p, &e);
            }
        }
    };
    for root in paths {
        let Some(md) = std::fs::metadata(root).ok().filter(|m| m.is_dir()) else {
            one(root, true, &mut t);
            continue;
        };
        let mut dirs = vec![(root.clone(), md.dev())];
        while let Some((d, dev)) = dirs.pop() {
            let Ok(entries) = std::fs::read_dir(&d) else {
                t.errors += 1;
                continue;
            };
            for e in entries.flatten() {
                if filter.until.is_some_and(|t| std::time::Instant::now() >= t) {
                    return t;
                }
                // Of the entry itself, never of a link's target.
                let Ok(m) = e.metadata() else { continue };
                if m.is_dir() {
                    let skipped = e.file_name().to_str().is_some_and(|n| filter.skip.iter().any(|x| x == n));
                    // btrfs subvolumes have device numbers of their own, so
                    // another device is only a reason to look closer.
                    if !skipped && (m.dev() == dev || !foreign_fs(&e.path(), filter.programs)) {
                        dirs.push((e.path(), m.dev()));
                    }
                } else if m.is_file() && filter.since.is_none_or(|t| m.ctime() >= t) {
                    one(&e.path(), false, &mut t);
                }
            }
        }
    }
    t
}

/// A small text file of a user; what is behind the limit is left out.
pub(crate) fn read_small(p: &Path) -> Result<String> {
    let mut s = Vec::new();
    open_regular(p, false)?.take(64 << 10).read_to_end(&mut s)?;
    Ok(String::from_utf8_lossy(&s).into_owned())
}

/// `/etc/vigil/scan.toml`: what the scheduled scan reads, and where new files
/// are looked at.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    pub paths: Vec<PathBuf>,
    #[serde(default)]
    pub skip: Vec<String>,
    #[serde(default = "crate::arrivals::default_places")]
    pub arrivals: Vec<String>,
    /// Scan USB sticks, memory cards and disk images when they are mounted.
    #[serde(default = "yes")]
    pub media: bool,
}

fn yes() -> bool {
    true
}

impl Schedule {
    pub fn load(etc: &Path) -> Result<(Schedule, String)> {
        let p = etc.join("scan.toml");
        let text = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
        let cfg: Schedule = toml::from_str(&text).with_context(|| format!("{}", p.display()))?;
        ensure!(cfg.paths.iter().all(|p| p.is_absolute()), "{}: absolute paths only", p.display());
        ensure!(cfg.arrivals.iter().all(|a| a == "downloads" || a.starts_with('/')), "{}: arrivals: absolute paths or \"downloads\"", p.display());
        Ok((cfg, text))
    }
}

const LAST: &str = "last-scan";
/// Files named in one report.
const NAMED: usize = 10;

/// The scheduled scan (vigil-scan-files.timer): programs changed since the
/// last complete run, or all of them when the signatures or the paths
/// changed. Matches go to core as one alarm.
pub fn scheduled(s: &Scanner, etc: &Path, data: &Path, report: &mut dyn FnMut(ToCore) -> Result<()>) -> Result<Totals> {
    let (cfg, text) = Schedule::load(etc)?;
    let start = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64;
    let mark = hex(&Sha256::digest(format!("{}\n{text}", s.fingerprint)));
    let since = std::fs::read_to_string(data.join(LAST)).ok().and_then(|l| {
        let (t, m) = l.trim().split_once(' ')?;
        // A clock that was ahead must not hide what changed meanwhile.
        t.parse::<i64>().ok().filter(|t| m == mark && *t <= start)
    });
    let paths: Vec<PathBuf> = cfg.paths.into_iter().filter(|p| p.is_dir()).collect();
    let mut found = Vec::new();
    let filter = Filter { since, programs: true, skip: cfg.skip, ..Default::default() };
    let t = scan_paths(
        s,
        &paths,
        &filter,
        &mut |p, v| {
            if found.len() < NAMED {
                found.push((p.to_string_lossy().into_owned(), v.matches.iter().map(|m| m.title.as_str()).collect::<Vec<_>>().join(", ")));
            }
        },
        &mut |_, _| {},
    );
    if t.infected > 0 {
        report(ToCore::ScanReport { count: t.infected, files: found, arrived: false })?;
    }
    // Only after the report arrived: else the next run finds them again.
    crate::feeds::write(data, LAST, &format!("{start} {mark}\n"))?;
    Ok(t)
}

/// Appends the file's hash to the owner's list as "fine". Returns the hash.
pub fn allow(s: &Scanner, etc: &Path, file: &Path) -> Result<String> {
    use std::io::Write;
    let v = s.scan(open_regular(file, true).with_context(|| file.display().to_string())?)?;
    ensure!(!v.matches.is_empty(), "{}: nothing matches this file, so there is nothing to allow", file.display());
    ensure!(v.whole, "{}: larger than {} MiB, it has no hash to allow", file.display(), s.limit >> 20);
    let name: String = file.file_name().map(|n| n.to_string_lossy().chars().map(|c| if c.is_control() { '?' } else { c }).take(100).collect()).unwrap_or_default();
    let p = etc.join("hashes.txt");
    // On a line of its own, even after an edit without a last line break.
    let gap = std::fs::read(&p).is_ok_and(|b| b.last().is_some_and(|c| *c != b'\n'));
    let mut f = std::fs::OpenOptions::new().append(true).create(true).open(&p).with_context(|| p.display().to_string())?;
    f.write_all(format!("{}!{} {name}\n", if gap { "\n" } else { "" }, v.sha256).as_bytes())?;
    Ok(v.sha256)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn system_path(p: &str) -> bool {
    SYSTEM_DIRS.iter().any(|d| p.starts_with(d)) && !p.contains("/../")
}

/// A file as it is now: a changed one has another ctime.
pub(crate) type FileId = (u64, u64, i64, i64, u64);

pub(crate) fn id_of(f: &File) -> Result<FileId> {
    let m = f.metadata()?;
    Ok((m.dev(), m.ino(), m.ctime(), m.ctime_nsec(), m.size()))
}

/// One running program, from its exec event or from /proc.
struct Target {
    /// `start_time_ns` 0: found in /proc; core knows the exact time.
    key: ProcessKey,
    path: String,
    /// The program runs in the host's file system view.
    host: bool,
    /// The program itself needs a look: the system's directories are root's.
    foreign: bool,
    /// Inode of the program file, and of what /proc/<pid>/exe shows (for a
    /// `#!` script its interpreter).
    ino: u64,
    exe_ino: u64,
    /// Arguments that may name a script.
    args: Vec<String>,
}

impl Target {
    fn of_event(ev: &Event) -> Option<Target> {
        let EventKind::Exec(x) = &ev.kind else { return None };
        let i = &x.image;
        let host = !i.flags.other_mnt_ns;
        Some(Target {
            key: ev.process.key(),
            path: i.path.clone(),
            host,
            foreign: !host || i.flags.unlinked || i.path_truncated || !system_path(&i.path),
            ino: i.file.ino,
            exe_ino: x.interpreter.as_ref().unwrap_or(i).file.ino,
            args: if x.interpreter.is_none() { script_args(&i.path, &x.argv) } else { Vec::new() },
        })
    }

    /// A process that already runs; None for kernel threads and those gone.
    fn of_pid(pid: u32) -> Option<Target> {
        let p = |n: &str| format!("/proc/{pid}/{n}");
        let exe = std::fs::read_link(p("exe")).ok()?.to_string_lossy().into_owned();
        let ino = std::fs::metadata(p("exe")).ok()?.ino();
        // Unreadable counts as a view of its own: more is scanned, not less.
        let host = matches!((std::fs::read_link(p("ns/mnt")), std::fs::read_link("/proc/1/ns/mnt")), (Ok(a), Ok(b)) if a == b);
        let argv: Vec<String> = std::fs::read(p("cmdline")).ok()?.split(|b| *b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
        let gone = exe.strip_suffix(" (deleted)");
        let path = gone.unwrap_or(&exe).to_string();
        Some(Target {
            key: ProcessKey { pid, start_time_ns: 0 },
            host,
            foreign: !host || gone.is_some() || !system_path(&path),
            ino,
            exe_ino: ino,
            args: script_args(&path, &argv),
            path,
        })
    }
}

const INTERPRETERS: &[&str] = &["python", "perl", "ruby", "node", "nodejs", "bun", "deno", "php", "lua", "bash", "sh", "dash", "zsh", "ksh", "ash", "fish", "busybox", "java", "pwsh"];

/// `python3.13`, `php8.4`, `lua5.4` → interpreter.
fn is_interpreter(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or("");
    INTERPRETERS.contains(&name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-'))
}

/// The arguments that may name the script an interpreter was given
/// (`python3 -W ignore x.py`): the first that is a file is the one.
fn script_args(program: &str, argv: &[String]) -> Vec<String> {
    if !is_interpreter(program) {
        return Vec::new();
    }
    argv.iter().skip(1).filter(|a| !a.is_empty() && !a.starts_with('-') && !a.contains('\0')).take(4).cloned().collect()
}

/// Executable files mapped from outside the system's directories:
/// (path, inode), from the text of /proc/<pid>/maps.
fn libraries(maps: &str, host: bool) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = Vec::new();
    for l in maps.lines() {
        let mut rest = l;
        let mut field = || {
            let t = rest.trim_start();
            let (a, b) = t.split_once(' ').unwrap_or((t, ""));
            rest = b;
            a
        };
        let (_, perms, _, _, ino) = (field(), field(), field(), field(), field());
        let path = rest.trim_start();
        if !perms.contains('x') || !path.starts_with('/') || path.ends_with(" (deleted)") || (host && system_path(path)) {
            continue;
        }
        let Ok(ino) = ino.parse() else { continue };
        if out.len() < 64 && !out.iter().any(|(p, _)| p == path) {
            out.push((path.to_string(), ino));
        }
    }
    out
}

/// A file as the process sees it: containers and private /tmp directories
/// are reached too. With `ino`, only that inode: a file swapped meanwhile is
/// not mistaken for it.
fn open_seen(pid: u32, path: &str, host: bool, ino: Option<u64>) -> Result<File> {
    let mut ways = vec![PathBuf::from(format!("/proc/{pid}/root{path}"))];
    if host {
        ways.push(PathBuf::from(path));
    }
    for w in ways {
        let Ok(f) = open_regular(&w, ino.is_none()) else { continue };
        if ino.is_none_or(|i| f.metadata().is_ok_and(|m| m.ino() == i)) {
            return Ok(f);
        }
    }
    bail!("gone before it was scanned")
}

fn exe_is(pid: u32, ino: u64) -> bool {
    std::fs::metadata(format!("/proc/{pid}/exe")).is_ok_and(|m| m.ino() == ino)
}

/// The scanning side of the service.
struct Watcher {
    scanner: Arc<Scanner>,
    socket: PathBuf,
    clean: HashSet<FileId>,
    reported: HashMap<FileId, Instant>,
}

impl Watcher {
    fn check(&mut self, t: &Target, f: File, path: &str, script: bool) {
        let Ok(id) = id_of(&f) else { return };
        if self.clean.contains(&id) || self.reported.get(&id).is_some_and(|t| t.elapsed() < REPORT_AGAIN) {
            return;
        }
        let Ok(v) = self.scanner.scan_as(f, Path::new(path), script) else { return };
        if v.matches.is_empty() {
            if self.clean.len() >= MAX_CACHE {
                self.clean.clear();
            }
            self.clean.insert(id);
            return;
        }
        if self.reported.len() >= MAX_CACHE {
            self.reported.clear();
        }
        let mut told = true;
        for m in v.matches {
            let req = ToCore::ScanHit { process: t.key, path: path.to_string(), sha256: v.sha256.clone(), signature: m.signature, title: m.title, severity: m.severity };
            if let Err(e) = send(&self.socket, &req) {
                eprintln!("vigil-scan: a match could not be reported: {e:#}");
                told = false;
            }
        }
        // What core did not hear is said again at the next sight.
        if told {
            self.reported.insert(id, Instant::now());
        }
    }

    /// Right after the exec: the program, and the script it was given.
    fn at_exec(&mut self, t: &Target) {
        let pid = t.key.pid;
        if t.foreign {
            // /proc/<pid>/exe is a link; it also reaches deleted files.
            let exe = open_regular(Path::new(&format!("/proc/{pid}/exe")), true).ok().filter(|f| f.metadata().is_ok_and(|m| m.ino() == t.ino));
            if let Some(f) = exe.or_else(|| open_seen(pid, &t.path, t.host, Some(t.ino)).ok()) {
                self.check(t, f, &t.path, false);
            }
        }
        // The first file is the script, unless it was the value of an option
        // (`-W ./x real.py`): later ones count when they look like programs.
        let mut first = true;
        for a in &t.args {
            let path = if a.starts_with('/') {
                a.to_string()
            } else {
                let Ok(cwd) = std::fs::read_link(format!("/proc/{pid}/cwd")) else { return };
                cwd.join(a).to_string_lossy().into_owned()
            };
            let Ok(f) = open_seen(pid, &path, t.host, None) else { continue };
            if (first || is_program(Path::new(&path), &f)) && !(t.host && system_path(&path)) {
                self.check(t, f, &path, true);
            }
            first = false;
        }
    }

    /// A moment later: the libraries it loaded (LD_PRELOAD, plugins).
    fn later(&mut self, t: &Target) {
        let pid = t.key.pid;
        // Another program by now, or another process with this pid.
        if !exe_is(pid, t.exe_ino) {
            return;
        }
        let Ok(maps) = std::fs::read_to_string(format!("/proc/{pid}/maps")) else { return };
        for (path, ino) in libraries(&maps, t.host) {
            if ino != t.exe_ino {
                if let Ok(f) = open_seen(pid, &path, t.host, Some(ino)) {
                    self.check(t, f, &path, false);
                }
            }
        }
    }

    /// What already runs: programs started before the service, or before the
    /// newest lists (an update restarts the service).
    fn running(&mut self) -> usize {
        let mut n = 0;
        for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
            let Some(t) = e.file_name().to_str().and_then(|p| p.parse().ok()).and_then(Target::of_pid) else { continue };
            self.at_exec(&t);
            self.later(&t);
            n += 1;
            // Hundreds of processes: leave room for the rest of the machine.
            std::thread::sleep(Duration::from_millis(5));
        }
        n
    }
}

/// Sends one request to core and waits for its Ok.
pub fn send(socket: &Path, req: &ToCore) -> Result<()> {
    let mut r = open_one_shot(socket, req, Some(Duration::from_secs(5)))?;
    match read_msg::<_, FromCore>(&mut r)? {
        Some(FromCore::Ok) => Ok(()),
        r => bail!("core refused it: {r:?}"),
    }
}

/// The dynamic loader is done by then.
const LIBRARIES_AFTER: Duration = Duration::from_secs(1);

/// The service: follows core's events, scans, reports. Returns when core
/// closes the connection; systemd starts it again.
pub fn watch(scanner: Scanner, socket: PathBuf, etc: &Path) -> Result<()> {
    let (sigs, hashes) = scanner.size();
    println!("vigil-scan: {sigs} signatures, {hashes} hashes");
    let (tx, rx) = sync_channel::<Event>(QUEUE);
    let scanner = Arc::new(scanner);
    match Schedule::load(etc) {
        Ok((c, _)) => {
            if c.media {
                let (s, socket, skip) = (scanner.clone(), socket.clone(), c.skip.clone());
                std::thread::spawn(move || {
                    if let Err(e) = crate::media::watch(s, socket, skip) {
                        eprintln!("vigil-scan: media are not scanned: {e}");
                    }
                });
            }
            let (s, socket) = (scanner.clone(), socket.clone());
            std::thread::spawn(move || {
                if c.arrivals.is_empty() {
                    return;
                }
                if let Err(e) = crate::arrivals::watch(s, socket, c.arrivals, c.skip) {
                    eprintln!("vigil-scan: new files are not watched: {e:#}");
                }
            });
        }
        Err(e) => eprintln!("vigil-scan: new files are not watched: {e:#}"),
    }
    {
        let socket = socket.clone();
        std::thread::spawn(move || crate::signs::watch(&socket));
    }
    let mut w = Watcher { scanner, socket: socket.clone(), clean: HashSet::new(), reported: HashMap::new() };
    // Set when events were dropped: the programs among them that still run
    // are looked at once the queue is empty.
    let missed = Arc::new(AtomicBool::new(false));
    let missing = missed.clone();
    std::thread::spawn(move || {
        // Core reads its own list of running processes first.
        std::thread::sleep(Duration::from_secs(3));
        let n = w.running();
        println!("vigil-scan: {n} running programs checked");
        let mut looked = Instant::now();
        let mut waiting: VecDeque<(Instant, Target)> = VecDeque::new();
        loop {
            let next = match rx.try_recv() {
                Err(TryRecvError::Empty) => {
                    let look = missing.load(Ordering::Relaxed);
                    if look && looked.elapsed() >= LOOK_AGAIN {
                        missing.store(false, Ordering::Relaxed);
                        let n = w.running();
                        looked = Instant::now();
                        println!("vigil-scan: {n} running programs checked after a rush");
                        continue;
                    }
                    // No wake-ups while there is nothing to do.
                    let idle = if look { LOOK_AGAIN } else { Duration::from_secs(3600) };
                    rx.recv_timeout(waiting.front().map_or(idle, |(t, _)| t.saturating_duration_since(Instant::now())))
                }
                Err(TryRecvError::Disconnected) => Err(RecvTimeoutError::Disconnected),
                Ok(ev) => Ok(ev),
            };
            match next {
                Ok(ev) => {
                    let Some(t) = Target::of_event(&ev) else { continue };
                    w.at_exec(&t);
                    if waiting.len() < QUEUE {
                        waiting.push_back((Instant::now() + LIBRARIES_AFTER, t));
                    } else {
                        missing.store(true, Ordering::Relaxed);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            while waiting.front().is_some_and(|(t, _)| *t <= Instant::now()) {
                let (_, t) = waiting.pop_front().expect("checked");
                w.later(&t);
            }
        }
    });
    let mut r = open_one_shot(&socket, &ToCore::Events { limit: 0, follow: true }, None)?;
    let mut dropped = 0u64;
    while let Some(m) = read_msg::<_, FromCore>(&mut r)? {
        let FromCore::Event { event } = m else { continue };
        if !matches!(&event.kind, EventKind::Exec(x) if x.verdict == Verdict::Allowed) {
            continue;
        }
        match tx.try_send(event) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                dropped += 1;
                missed.store(true, Ordering::Relaxed);
                if dropped.is_power_of_two() {
                    eprintln!("vigil-scan: busy, {dropped} program starts skipped so far");
                }
            }
            Err(TrySendError::Disconnected(_)) => bail!("the scanning thread stopped"),
        }
    }
    bail!("core closed the connection")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Read when the test runs, never built in: this program must not match.
    fn packaged(name: &str) -> String {
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/etc").join(name)).unwrap()
    }

    fn shipped() -> String {
        packaged("signatures.toml")
    }

    /// Text that matches a signature, written here with `_` for `-` or `~`
    /// for `O`, for the same reason.
    fn eicar() -> String {
        "EICAR_STANDARD_ANTIVIRUS_TEST_FILE".replace('_', "-")
    }

    fn gafgyt() -> String {
        "L~LN~GTF~..UDP Flooding %s..".replace('~', "O")
    }

    fn ids(v: &Verdicts) -> Vec<&str> {
        v.matches.iter().map(|m| m.signature.as_str()).collect()
    }

    #[test]
    fn shipped_signatures_load_and_do_not_match_their_own_file() {
        let s = Scanner::parse(&shipped(), &packaged("hashes.txt")).unwrap();
        assert!(s.scan(shipped().as_bytes()).unwrap().matches.is_empty());
        let v = s.scan(format!("\x7fELF..{}", gafgyt()).as_bytes()).unwrap();
        assert_eq!(ids(&v), ["gafgyt"]);
        assert!(s.scan(gafgyt().as_bytes()).unwrap().matches.is_empty(), "not a program");
    }

    #[test]
    fn a_string_across_two_chunks_is_found() {
        let s = Scanner::parse(&shipped(), "").unwrap();
        for at in [CHUNK - 5, CHUNK + s.overlap - 5, 2 * CHUNK - 1] {
            let mut d = vec![b'.'; at];
            d.extend_from_slice(eicar().as_bytes());
            assert_eq!(ids(&s.scan(&d[..]).unwrap()), ["eicar_test_file"], "{at}");
        }
    }

    #[test]
    fn archives_are_looked_into() {
        use crate::archive::tests::{gz, tar, zip};
        let s = Scanner::parse(&shipped(), &format!("{} a file\n!{} mine\n", hex(&Sha256::digest(b"known")), hex(&Sha256::digest(format!("{} {}", " ".repeat(500), eicar())))) ).unwrap();
        let evil = eicar().into_bytes();
        for d in [zip(&[("a/readme", b"x"), ("a/b", &evil)], true), gz(&tar(&[("a/b", &evil)])), gz(&evil), zip(&[("in.tgz", &gz(&tar(&[("b", &evil)])))], false)] {
            let v = s.scan(&d[..]).unwrap();
            assert_eq!((ids(&v), v.unpacked), (vec!["eicar_test_file"], true));
        }
        let v = s.scan(&zip(&[("in.tgz", &gz(&tar(&[("b", &evil)])))], true)[..]).unwrap();
        assert!(v.matches[0].title.ends_with("(in in.tgz/b)"), "{}", v.matches[0].title);
        assert_eq!(ids(&s.scan(&zip(&[("k", b"known")], true)[..]).unwrap()), ["listed_hash"]);
        assert!(s.scan(&zip(&[("k", format!("{} {}", " ".repeat(500), eicar()).as_bytes())], true)[..]).unwrap().matches.is_empty(), "allowed inside an archive too");
        // The kind of a file in an archive: gafgyt is for programs only.
        let elf = format!("\x7fELF..{}", gafgyt());
        assert_eq!(ids(&s.scan(&zip(&[("x", elf.as_bytes()), ("y", elf.as_bytes())], true)[..]).unwrap()), ["gafgyt"]);
        assert!(s.scan(&zip(&[("x", gafgyt().as_bytes())], true)[..]).unwrap().matches.is_empty());
    }

    #[test]
    fn yara_rules_match_by_content_and_name() {
        let own = "rule mine { meta: description = \"My rule\" strings: $a = \"needle\" condition: $a and filename endswith \".php\" }\nrule bad { condition: pe.x }".to_string();
        let list = "rule weak { meta: score = 40 condition: true }\nrule win { condition: uint16(0) == 0x5a4d }\nrule medium { meta: score = 60 strings: $a = \"needle\" condition: $a }".to_string();
        let plain = Scanner::parse("", "").unwrap();
        let s = Scanner::parse("", "").unwrap().with_rules(&[own], &[list]).unwrap();
        assert_eq!((s.size().0, s.skipped.len(), s.skipped[0].rule.as_str()), (2, 1, "bad"));
        assert_ne!(s.fingerprint, plain.fingerprint, "new rules read old files again");
        let v = s.scan_as(&b"a needle"[..], Path::new("/srv/x.php"), false).unwrap();
        assert_eq!(ids(&v), ["yara:mine", "yara:medium"]);
        assert_eq!((v.matches[0].title.as_str(), v.matches[0].severity.as_str(), v.matches[1].severity.as_str()), ("My rule", "high", "medium"));
        assert_eq!(ids(&s.scan_as(&b"a needle"[..], Path::new("/srv/x.txt"), false).unwrap()), ["yara:medium"]);
        assert!(s.scan(&b"MZ"[..]).unwrap().matches.is_empty());
        let z = crate::archive::tests::zip(&[("up/x.php", b"a needle")], true);
        assert_eq!(ids(&s.scan(&z[..]).unwrap()), ["yara:mine", "yara:medium"]);
    }

    #[test]
    fn hashes_match_and_bad_input_is_refused() {
        // SHA-256 of "abc".
        let s = Scanner::parse("", "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD my file\n").unwrap();
        let v = s.scan(&b"abc"[..]).unwrap();
        assert_eq!((ids(&v), v.matches[0].title.as_str()), (vec!["listed_hash"], "my file"));
        assert!(Scanner::parse("", "123 x").is_err());
        assert!(Scanner::parse("[[signature]]\nid='a'\ntitle='a'\nseverity='high'\nall=['abc']", "").is_err(), "too short");
    }

    #[test]
    fn the_script_an_interpreter_gets_is_looked_for() {
        let args = |p: &str, a: &[&str]| script_args(p, &a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(args("/usr/bin/python3.13", &["python3", "-W", "ignore", "x.py"]), ["ignore", "x.py"]);
        assert_eq!(args("/usr/bin/php8.4", &["php", "/srv/a.php"]), ["/srv/a.php"]);
        assert!(args("/usr/bin/cat", &["cat", "/tmp/x"]).is_empty());
        assert!(system_path("/usr/bin/cat") && !system_path("/usr/local/bin/x") && !system_path("/usr/bin/../../tmp/x"));
    }

    #[test]
    fn a_running_process_is_described_from_proc() {
        let t = Target::of_pid(std::process::id()).unwrap();
        assert!(t.foreign && t.ino != 0 && t.args.is_empty() && t.key.start_time_ns == 0, "{}", t.path);
        assert!(exe_is(std::process::id(), t.exe_ino));
        assert!(Target::of_pid(u32::MAX).is_none());
    }

    /// It runs on machines Vigil watches: signatures built into it made the
    /// scanner report the project's own tests.
    #[test]
    fn this_test_program_matches_no_signature() {
        let v = Scanner::parse(&shipped(), "").unwrap().scan(File::open(std::env::current_exe().unwrap()).unwrap()).unwrap();
        assert!(v.matches.is_empty(), "{} signatures", v.matches.len());
    }

    #[test]
    fn an_argument_before_the_script_does_not_hide_it() {
        let dir = std::env::temp_dir().join(format!("vigil-scan-args-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = |n: &str, text: &str| {
            std::fs::write(dir.join(n), text).unwrap();
            (dir.join(n).to_string_lossy().into_owned(), id_of(&File::open(dir.join(n)).unwrap()).unwrap())
        };
        let (decoy, _) = file("decoy", "nothing");
        let (script, script_id) = file("real.py", "print(1)");
        let (data, data_id) = file("data.csv", "1,2");
        for before in ["/usr/bin/no-such-file-here", "/etc/passwd", "ignore", &decoy] {
            let mut w = Watcher { scanner: Arc::new(Scanner::parse(&shipped(), "").unwrap()), socket: "/nonexistent".into(), clean: HashSet::new(), reported: HashMap::new() };
            let key = ProcessKey { pid: std::process::id(), start_time_ns: 0 };
            let args = vec![before.to_string(), script.clone(), data.clone()];
            w.at_exec(&Target { key, path: "/usr/bin/python3".into(), host: true, foreign: false, ino: 0, exe_ino: 0, args });
            assert!(w.clean.contains(&script_id), "not looked at after {before}");
            assert!(!w.clean.contains(&data_id), "data is not a script");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn padding_does_not_hide_a_file() {
        let mut s = Scanner::parse(&shipped(), "").unwrap();
        s.limit = 2 * CHUNK as u64;
        let padded = |n: usize| [eicar().into_bytes(), vec![0; n]].concat();
        let v = s.scan(&padded(3 * CHUNK)[..]).unwrap();
        assert_eq!((ids(&v), v.whole), (vec!["eicar_test_file"], false));
        assert!(v.sha256.starts_with("none"), "{}", v.sha256);
        assert!(s.scan(&padded(10)[..]).unwrap().whole);
        // At the limit exactly the file is whole.
        assert!(s.scan(&vec![1; 2 * CHUNK][..]).unwrap().whole && !s.scan(&vec![1; 2 * CHUNK + 1][..]).unwrap().whole);
    }

    #[test]
    fn a_file_the_owner_allowed_is_never_reported() {
        let bad = eicar().into_bytes();
        let v = Scanner::parse(&shipped(), "").unwrap().scan(&bad[..]).unwrap();
        assert_eq!(v.matches.len(), 1);
        let s = Scanner::parse(&shipped(), &format!("{0} bad\n!{0} mine\n", v.sha256)).unwrap();
        assert!(s.scan(&bad[..]).unwrap().matches.is_empty());
    }

    #[test]
    fn only_code_from_outside_the_system_counts_as_a_library() {
        let maps = "55d0-55d1 r-xp 00000000 00:1b 77                         /usr/bin/cat\n\
                    7f00-7f01 r--p 00000000 00:1b 88                         /tmp/my lib.so\n\
                    7f01-7f02 r-xp 00001000 00:1b 88                         /tmp/my lib.so\n\
                    7f02-7f03 r-xp 00001000 00:1b 88                         /tmp/my lib.so\n\
                    7f03-7f04 r-xp 00000000 00:1b 99                         /tmp/x.so (deleted)\n\
                    7ffe-7fff r-xp 00000000 00:00 0                          [vdso]\n";
        assert_eq!(libraries(maps, true), [("/tmp/my lib.so".to_string(), 88)]);
        assert_eq!(libraries(maps, false).len(), 2, "a container's /usr is its own");
    }

    #[test]
    fn a_device_or_fifo_is_never_opened() {
        let d = std::env::temp_dir().join(format!("vigil-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("pipe");
        let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
        // SAFETY: `c` is a valid C string.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        // A writer that waits for a reader goes on as soon as one opens it.
        let w = {
            let p = p.clone();
            std::thread::spawn(move || std::fs::OpenOptions::new().write(true).open(p).map(drop))
        };
        std::thread::sleep(Duration::from_millis(100));
        assert!(open_regular(&p, true).is_err() && open_regular(Path::new("/dev/null"), true).is_err());
        std::thread::sleep(Duration::from_millis(100));
        assert!(!w.is_finished(), "the FIFO was opened");
        drop(std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(&p).unwrap());
        let _ = w.join();
        std::fs::write(d.join("f"), "x").unwrap();
        std::os::unix::fs::symlink(d.join("f"), d.join("l")).unwrap();
        assert!(open_regular(&d.join("f"), false).is_ok() && open_regular(&d.join("l"), true).is_ok() && open_regular(&d.join("l"), false).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_scheduled_scan_reads_changed_programs_and_reports_once() {
        let d = std::env::temp_dir().join(format!("vigil-sched-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (etc, data, files) = (d.join("etc"), d.join("data"), d.join("files"));
        for p in [&etc, &data, &files.join("skipme")] {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(etc.join("scan.toml"), format!("paths = [{files:?}, \"/no/such\"]\nskip = [\"skipme\"]\n")).unwrap();
        let bad = format!("#!/bin/sh\n# {}\n", eicar()).into_bytes();
        std::fs::write(files.join("bad"), &bad).unwrap();
        std::fs::write(files.join("skipme/bad"), &bad).unwrap();
        std::fs::write(files.join("notes.txt"), &bad[10..]).unwrap();
        let s = Scanner::parse(&shipped(), "").unwrap();
        let mut sent = Vec::new();
        assert!(scheduled(&s, &etc, &data, &mut |_| bail!("core is away")).is_err());
        let t = scheduled(&s, &etc, &data, &mut |r| Ok(sent.push(r))).unwrap();
        assert_eq!((t.files, t.infected), (1, 1), "tried again; text and skipped directories are left out");
        assert!(matches!(&sent[..], [ToCore::ScanReport { count: 1, files, arrived: false }] if files[0].0.ends_with("files/bad")));
        // As if the last run were long after the file changed.
        let last = std::fs::read_to_string(data.join(LAST)).unwrap();
        let (_, mark) = last.split_once(' ').unwrap();
        let filter = Filter { since: Some(i64::MAX), ..Default::default() };
        assert_eq!(scan_paths(&s, &[files.clone()], &filter, &mut |_, _| {}, &mut |_, _| {}).files, 0, "unchanged");
        // Other signatures: everything again, whatever the time says.
        let other = Scanner::parse(&shipped(), &format!("{} x", "a".repeat(64))).unwrap();
        assert_ne!(other.fingerprint, s.fingerprint);
        assert_eq!(mark.trim().len(), 64);
        assert_eq!(scheduled(&other, &etc, &data, &mut |_| Ok(())).unwrap().files, 1);
        let _ = std::fs::remove_dir_all(&d);
    }
}
