// SPDX-License-Identifier: Apache-2.0
//! Boot-chain integrity (phase 2F): the sensor's manifest of what the next
//! boot runs is compared with the baseline the owner accepted. A change
//! alarms once; `vigil boot accept` makes the current chain the baseline
//! (after a kernel or bootloader update).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use vigil_proto::ipc::{BootFile, BootManifest};

/// Lines of a change set kept for the alarm and `vigil boot`.
const MAX_LINES: usize = 50;

fn write_json(path: &Path, v: &impl Serialize) -> anyhow::Result<()> {
    let tmp = path.with_extension("json.tmp");
    let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(&serde_json::to_vec(v)?)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// The command line without the names of the kernel and initrd images
/// (`BOOT_IMAGE=`, `initrd=`): they change with every kernel update, which
/// the files already show (review M7).
fn cmdline_key(c: &str) -> String {
    c.split_whitespace().filter(|t| !t.starts_with("BOOT_IMAGE=") && !t.starts_with("initrd=")).collect::<Vec<_>>().join(" ")
}

/// What differs from `a` (baseline) to `b` (now): the command line first,
/// then files by path.
pub fn diff(a: &BootManifest, b: &BootManifest) -> Vec<String> {
    let mut out = Vec::new();
    if cmdline_key(&a.cmdline) != cmdline_key(&b.cmdline) {
        out.push(format!("kernel command line: {:?} -> {:?}", a.cmdline, b.cmdline));
    }
    let old: BTreeMap<&str, &str> = a.files.iter().map(|f| (f.path.as_str(), f.digest.as_str())).collect();
    let new: BTreeMap<&str, &str> = b.files.iter().map(|f| (f.path.as_str(), f.digest.as_str())).collect();
    let mut paths: Vec<&str> = old.keys().chain(new.keys()).copied().collect();
    paths.sort_unstable();
    paths.dedup();
    for p in paths {
        match (old.get(p), new.get(p)) {
            (Some(x), Some(y)) if x != y => out.push(format!("changed {p}")),
            (Some(_), None) => out.push(format!("removed {p}")),
            (None, Some(_)) => out.push(format!("added {p}")),
            _ => {}
        }
    }
    out.truncate(MAX_LINES);
    out
}

const UNITS: &str = "/etc/systemd/system/";

/// A unit file of Vigil itself, by its place and name.
fn own_unit(p: &str) -> bool {
    p.strip_prefix(UNITS).is_some_and(|n| !n.contains('/') && (n == "vigil.slice" || n.starts_with("vigil-")))
}

/// `link` is `<something>.wants/<name of unit>` in systemd's directory.
fn starts(link: &str, unit: &str) -> bool {
    let Some((dir, name)) = link.strip_prefix(UNITS).and_then(|l| l.split_once('/')) else { return false };
    dir.ends_with(".wants") && unit.strip_prefix(UNITS) == Some(name)
}

#[derive(Serialize, Deserialize, Default)]
struct Stored {
    baseline: Option<BootManifest>,
    current: Option<BootManifest>,
    pending: Vec<String>,
    /// The manifest the last alarm was about: a new alarm comes for any
    /// other changed state, also one with the same lines (review I4).
    #[serde(default)]
    alarmed: Option<BootManifest>,
}

pub struct BootWatch {
    path: PathBuf,
    s: Stored,
}

impl BootWatch {
    /// A missing or unreadable file starts without a baseline.
    pub fn load(path: &Path) -> BootWatch {
        let s = std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        BootWatch { path: path.to_path_buf(), s }
    }

    fn save(&self) -> anyhow::Result<()> {
        write_json(&self.path, &self.s)
    }

    /// Units install.sh wrote (`list`: `sha256sum` lines, a root-owned file)
    /// go into the baseline when they are exactly what it wrote, and so do
    /// the links that start them. Returns their paths, for the log.
    pub fn installed(&mut self, m: &BootManifest, list: &str) -> Vec<String> {
        let Some(base) = &mut self.s.baseline else { return Vec::new() };
        let own: BTreeMap<&str, &str> = list.lines().filter_map(|l| l.split_once("  ")).filter(|(_, p)| own_unit(p)).map(|(d, p)| (p, d)).collect();
        let now: BTreeMap<&str, &str> = m.files.iter().map(|f| (f.path.as_str(), f.digest.as_str())).collect();
        let as_written = |p: &str| own.get(p).is_some_and(|d| now.get(p) == Some(d));
        let mut out = Vec::new();
        for f in &m.files {
            let link = f.digest.strip_prefix("link:").is_some_and(|t| as_written(t) && starts(&f.path, t));
            if !link && !as_written(&f.path) {
                continue;
            }
            match base.files.iter_mut().find(|b| b.path == f.path) {
                Some(b) if b.digest == f.digest => continue,
                Some(b) => b.digest = f.digest.clone(),
                None => base.files.push(f.clone()),
            }
            out.push(f.path.clone());
        }
        if !out.is_empty() {
            let _ = self.save();
        }
        out
    }

    /// Takes the sensor's manifest; returns the alarm text when the chain
    /// differs from the baseline in a way not alarmed about yet.
    pub fn observe(&mut self, m: &BootManifest) -> Option<String> {
        let Some(base) = &self.s.baseline else {
            self.s.baseline = Some(m.clone());
            self.s.current = Some(m.clone());
            let _ = self.save();
            return None;
        };
        let d = diff(base, m);
        let changed_state = self.s.current.as_ref() != Some(m);
        self.s.current = Some(m.clone());
        if d.is_empty() {
            let had = !self.s.pending.is_empty() || self.s.alarmed.is_some();
            self.s.pending.clear();
            self.s.alarmed = None;
            if had || changed_state {
                let _ = self.save();
            }
            return None;
        }
        self.s.pending = d.clone();
        if self.s.alarmed.as_ref() == Some(m) {
            if changed_state {
                let _ = self.save();
            }
            return None;
        }
        self.s.alarmed = Some(m.clone());
        let _ = self.save();
        Some(d.join("; "))
    }

    /// Differences from the baseline not accepted yet.
    pub fn pending(&self) -> Vec<String> {
        self.s.pending.clone()
    }

    /// The current chain becomes the baseline.
    pub fn accept(&mut self) -> anyhow::Result<()> {
        if let Some(c) = &self.s.current {
            self.s.baseline = Some(c.clone());
        }
        self.s.pending.clear();
        self.s.alarmed = None;
        self.save()
    }
}

/// Paths remembered as changed live (a flood must not grow the file).
const MAX_TOUCHED: usize = 1000;

#[derive(Serialize, Deserialize, Default)]
struct StartStored {
    files: BTreeMap<String, String>,
    /// Changed while Vigil watched, since the list was last sent and in the
    /// round before it (a scan may have run just before the change).
    touched: BTreeSet<String>,
    touched_before: BTreeSet<String>,
}

/// Start and login files across the time Vigil was off (phase 3E). While it
/// runs, the persistence rules judge changes.
pub struct StartWatch {
    path: PathBuf,
    s: StartStored,
    /// The first list after this start has been compared.
    compared: bool,
}

impl StartWatch {
    pub fn load(path: &Path) -> StartWatch {
        let s = std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        StartWatch { path: path.to_path_buf(), s, compared: false }
    }

    /// `path` was changed under Vigil's eyes.
    pub fn touched(&mut self, path: &str) {
        if self.s.touched.len() < MAX_TOUCHED && self.s.touched.insert(path.to_string()) {
            let _ = write_json(&self.path, &self.s);
        }
    }

    /// Takes the sensor's list; the first one after a start gives the alarm
    /// text when files were added or changed while Vigil was off.
    pub fn observe(&mut self, now: &[BootFile]) -> Option<String> {
        if now.is_empty() {
            return None;
        }
        let first = !std::mem::replace(&mut self.compared, true) && !self.s.files.is_empty();
        let mut out = Vec::new();
        for f in now.iter().filter(|f| first && !self.s.touched.contains(&f.path) && !self.s.touched_before.contains(&f.path)) {
            match self.s.files.get(&f.path) {
                Some(d) if *d == f.digest => {}
                Some(_) => out.push(format!("changed {}", f.path)),
                None => out.push(format!("added {}", f.path)),
            }
        }
        let files: BTreeMap<String, String> = now.iter().map(|f| (f.path.clone(), f.digest.clone())).collect();
        if files != self.s.files {
            self.s.files = files;
            self.s.touched_before = std::mem::take(&mut self.s.touched);
            let _ = write_json(&self.path, &self.s);
        }
        out.sort();
        out.truncate(MAX_LINES);
        (!out.is_empty()).then(|| out.join("; "))
    }
}
