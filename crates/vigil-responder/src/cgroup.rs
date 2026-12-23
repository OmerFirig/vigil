// SPDX-License-Identifier: Apache-2.0
//! Quarantine through cgroup v2 (spec §7.5): processes are moved into
//! `<base>/<case>/`, which is frozen (`cgroup.freeze`) and can be killed as a
//! whole (`cgroup.kill`, immune to fork races). `SIGSTOP` is never used.

use crate::pids::{clk_tck, descendants_in_proc, is_same_process, pidfd_alive, pidfd_open, read_start_ticks, read_stat, start_time_matches};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use vigil_proto::ProcessKey;

pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const MAX_ROUNDS: usize = 8;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FrozenState {
    pub case: u64,
    /// Each moved process and the cgroup (relative to the cgroup root) it came from.
    pub moved: Vec<(ProcessKey, String)>,
}

pub struct Quarantine {
    base: PathBuf,
}

/// cgroup path of a process relative to the v2 root (`0::/x/y` → `/x/y`).
pub fn cgroup_of(pid: u32) -> std::io::Result<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
    text.lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(|s| s.to_string())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::Unsupported, "no cgroup v2 entry"))
}

fn write_file(path: &Path, value: &str) -> std::io::Result<()> {
    std::fs::write(path, value)
}

fn events_flag(dir: &Path, key: &str) -> Option<bool> {
    let text = std::fs::read_to_string(dir.join("cgroup.events")).ok()?;
    text.lines().find_map(|l| l.strip_prefix(key).map(|v| v.trim() == "1"))
}

fn wait_flag(dir: &Path, key: &str, want: bool, timeout: Duration) -> bool {
    let start = Instant::now();
    loop {
        if events_flag(dir, key) == Some(want) {
            return true;
        }
        if start.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn procs_in(dir: &Path) -> Vec<u32> {
    std::fs::read_to_string(dir.join("cgroup.procs")).unwrap_or_default().lines().filter_map(|l| l.trim().parse().ok()).collect()
}

/// Moves `pid` into the cgroup at absolute path `dest`, falling back to the
/// nearest existing ancestor when `dest` was removed meanwhile.
fn move_to(pid: u32, root: &Path, rel: &str) {
    let mut dest = root.join(rel.trim_start_matches('/'));
    loop {
        if dest.join("cgroup.procs").exists() && write_file(&dest.join("cgroup.procs"), &pid.to_string()).is_ok() {
            return;
        }
        if dest == root || !dest.pop() {
            let _ = write_file(&root.join("cgroup.procs"), &pid.to_string());
            return;
        }
    }
}

/// The `*.service` cgroup that contains `path` (systemd runs control
/// processes such as ExecStopPost in `<unit>/.control`).
pub fn service_cgroup(path: &str) -> Option<&str> {
    let mut end = path.len();
    loop {
        let head = &path[..end];
        if head.rsplit('/').next().is_some_and(|c| c.ends_with(".service")) {
            return Some(head);
        }
        end = head.rfind('/')?;
        if end == 0 {
            return None;
        }
    }
}

impl Quarantine {
    /// Systemd service with `Delegate=yes`: quarantine below the unit's own
    /// cgroup and move ourselves into `<unit>/responder` (cgroup v2 leaves).
    /// Otherwise `/sys/fs/cgroup/vigil/{responder,quarantine}`.
    pub fn discover() -> Result<Quarantine> {
        let root = Path::new(CGROUP_ROOT);
        if !root.join("cgroup.controllers").exists() {
            bail!("cgroup v2 is required for freeze/kill (not mounted at {CGROUP_ROOT})");
        }
        let own = cgroup_of(std::process::id()).context("reading own cgroup")?;
        let unit = match service_cgroup(&own) {
            Some(svc) if std::env::var_os("INVOCATION_ID").is_some() => root.join(svc.trim_start_matches('/')),
            _ => root.join("vigil"),
        };
        let me = unit.join("responder");
        std::fs::create_dir_all(&me).with_context(|| format!("creating {}", me.display()))?;
        write_file(&me.join("cgroup.procs"), &std::process::id().to_string()).context("moving the responder into its leaf cgroup")?;
        let base = unit.join("quarantine");
        std::fs::create_dir_all(&base)?;
        Ok(Quarantine { base })
    }

    pub fn with_root(base: PathBuf) -> Quarantine {
        Quarantine { base }
    }

    pub fn base(&self) -> &Path {
        &self.base
    }

    fn case_dir(&self, case: u64) -> PathBuf {
        self.base.join(case.to_string())
    }

    fn rel(&self, dir: &Path) -> String {
        format!("/{}", dir.strip_prefix(CGROUP_ROOT).unwrap_or(dir).display())
    }

    /// Moves one process if it still is `key` (and, for a descendant found
    /// in /proc, still a child of a moved process). Returns its original
    /// cgroup. The pidfd is opened first, so the identity checks that
    /// follow are about the process the pidfd pins.
    fn move_one(&self, dir: &Path, key: ProcessKey, tck: u64, parents: Option<&[u32]>) -> Option<String> {
        let fd = pidfd_open(key.pid).ok()?;
        let st = read_stat(key.pid).ok()?;
        if !start_time_matches(st.start_ticks, key.start_time_ns, tck) {
            return None;
        }
        if parents.is_some_and(|ps| !ps.contains(&st.ppid)) {
            return None;
        }
        let orig = cgroup_of(key.pid).ok()?;
        if orig == self.rel(dir) {
            return None;
        }
        write_file(&dir.join("cgroup.procs"), &key.pid.to_string()).ok()?;
        if !pidfd_alive(&fd) && !is_same_process(key.pid, key.start_time_ns) {
            // Our process died between the check and the write; the PID may
            // now belong to someone else, who must not stay quarantined.
            if read_start_ticks(key.pid).is_ok() {
                move_to(key.pid, Path::new(CGROUP_ROOT), &orig);
            }
            return None;
        }
        Some(orig)
    }

    /// Freezes the targets and every descendant (also ones forked during the
    /// move). Of `scripts`, the shells themselves and the children they
    /// started since the first target began: a script goes on the moment its
    /// `cat` ends, but what it started long before is not part of this.
    pub fn freeze(&self, case: u64, targets: &[ProcessKey], scripts: &[ProcessKey]) -> Result<FrozenState> {
        let dir = self.case_dir(case);
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        write_file(&dir.join("cgroup.freeze"), "1").context("cgroup.freeze")?;
        let tck = clk_tck();
        let tick_ns = 1_000_000_000 / tck;
        let mut state = FrozenState { case, moved: Vec::new() };
        // The scripts first: they are the ones that go on.
        let mut pending: Vec<ProcessKey> = scripts.iter().chain(targets.iter().filter(|t| !scripts.contains(t))).copied().collect();
        let since = targets.first().map_or(u64::MAX, |t| t.start_time_ns / tick_ns);
        let shells: Vec<u32> = scripts.iter().map(|k| k.pid).collect();
        let mut first = true;
        for _ in 0..MAX_ROUNDS {
            let mut moved_now = 0;
            let roots_before: Vec<u32> = state.moved.iter().map(|(k, _)| k.pid).collect();
            for key in pending.drain(..) {
                if state.moved.iter().any(|(k, _)| k.pid == key.pid) {
                    continue;
                }
                let parents = if first { None } else { Some(roots_before.as_slice()) };
                if let Some(orig) = self.move_one(&dir, key, tck, parents) {
                    state.moved.push((key, orig));
                    moved_now += 1;
                }
            }
            first = false;
            let (above, roots): (Vec<u32>, Vec<u32>) = state.moved.iter().map(|(k, _)| k.pid).partition(|p| shells.contains(p));
            let inside = procs_in(&dir);
            let later = descendants_in_proc(&above).into_iter().filter(|p| read_stat(*p).is_ok_and(|s| above.contains(&s.ppid) && s.start_ticks >= since));
            for pid in descendants_in_proc(&roots).into_iter().chain(later) {
                if inside.contains(&pid) || state.moved.iter().any(|(k, _)| k.pid == pid) {
                    continue;
                }
                if let Ok(t) = read_start_ticks(pid) {
                    pending.push(ProcessKey { pid, start_time_ns: t * tick_ns });
                }
            }
            if pending.is_empty() && moved_now == 0 {
                break;
            }
        }
        if !state.moved.is_empty() && !wait_flag(&dir, "frozen ", true, Duration::from_secs(1)) {
            // Not frozen (e.g. a task stuck in uninterruptible sleep): roll
            // back instead of leaving a half-frozen tree without a record.
            let _ = self.thaw(&state);
            bail!("case {case}: cgroup did not report frozen within 1 s; rolled back");
        }
        Ok(state)
    }

    /// Moves every frozen process back to where it came from and removes the cgroup.
    pub fn thaw(&self, st: &FrozenState) -> Result<()> {
        let dir = self.case_dir(st.case);
        let root = Path::new(CGROUP_ROOT);
        let fallback = st.moved.first().map(|(_, o)| o.clone()).unwrap_or_else(|| "/".into());
        for (key, orig) in &st.moved {
            if is_same_process(key.pid, key.start_time_ns) {
                move_to(key.pid, root, orig);
            }
        }
        for pid in procs_in(&dir) {
            move_to(pid, root, &fallback);
        }
        let _ = write_file(&dir.join("cgroup.freeze"), "0");
        remove_dir_retry(&dir)
    }

    /// Kills everything in the case's cgroup (it must be frozen first).
    pub fn kill(&self, case: u64) -> Result<()> {
        let dir = self.case_dir(case);
        if !dir.exists() {
            bail!("case {case} is not quarantined");
        }
        write_file(&dir.join("cgroup.kill"), "1").context("cgroup.kill (kernel >= 5.14)")?;
        if !wait_flag(&dir, "populated ", false, Duration::from_secs(2)) {
            bail!("case {case}: processes still present 2 s after cgroup.kill");
        }
        remove_dir_retry(&dir)
    }

    /// Thaws every case not in `keep`: known states go back to their
    /// original cgroups, unknown leftovers to the cgroup root. Returns the
    /// cases thawed.
    pub fn thaw_all(&self, keep: &[u64], known: &[FrozenState]) -> Result<Vec<u64>> {
        let mut thawed = Vec::new();
        let Ok(rd) = std::fs::read_dir(&self.base) else { return Ok(thawed) };
        for e in rd.flatten() {
            let Some(case) = e.file_name().to_str().and_then(|s| s.parse::<u64>().ok()) else { continue };
            if keep.contains(&case) {
                continue;
            }
            let st = known.iter().find(|s| s.case == case).cloned().unwrap_or(FrozenState { case, moved: Vec::new() });
            if st.moved.is_empty() {
                for pid in procs_in(&e.path()) {
                    move_to(pid, Path::new(CGROUP_ROOT), "/");
                }
            }
            // Keep going: one stuck case must not leave the others frozen.
            match self.thaw(&st) {
                Ok(()) => thawed.push(case),
                Err(err) => eprintln!("vigil-responder: thawing case {case} failed: {err:#}"),
            }
        }
        thawed.sort();
        Ok(thawed)
    }
}

fn remove_dir_retry(dir: &Path) -> Result<()> {
    let start = Instant::now();
    loop {
        match std::fs::remove_dir(dir) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) if start.elapsed() < Duration::from_secs(2) => {
                let _ = e;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(e).with_context(|| format!("removing {}", dir.display())),
        }
    }
}
