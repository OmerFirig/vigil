// SPDX-License-Identifier: Apache-2.0
//! What each system service usually does: the programs that run in it and
//! the kinds of places it connects to. A service that did nothing new for a
//! week is settled; the first new thing after that is told, once, and becomes
//! part of what is known. A service that always does new things (a build
//! runner, cron with changing jobs) never settles and is never told about.
//! Notify only: this knows that something is new, not that it is bad.

use crate::cgroups::CgroupNames;
use crate::module::{Ctx, Finding, Manifest, Severity};
use crate::tree::ProcessTree;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use vigil_arbiter::{ActionKind, Level, Proposal, Target};
use vigil_proto::ipc::HabitEntry;
use vigil_proto::{Event, EventKind, Image, NetEvent, Proto, Verdict};

pub const MODULE: &str = "habits";
pub const PROGRAM: &str = "service_new_program";
pub const CONNECTION: &str = "service_new_connection";
pub const TITLES: [(&str, &str, &str); 2] = [
    (PROGRAM, "A service ran a program it never ran before", "Bir servis daha önce hiç çalıştırmadığı bir programı çalıştırdı"),
    (CONNECTION, "A service connected to a kind of place it never did before", "Bir servis daha önce hiç bağlanmadığı türden bir yere bağlandı"),
];
const PROPOSES: &[ActionKind] = &[ActionKind::Notify];

/// Days on which the service ran and did nothing new.
const QUIET_DAYS: u32 = 7;
/// After something new was told, the rest of it (the next few steps of an
/// intruder, or the other helpers of a new version) belongs to it.
const TOGETHER_NS: u64 = 3600 * 1_000_000_000;
const TOLD_TOGETHER: u32 = 5;
const MAX_KNOWN: usize = 200;
const MAX_SERVICES: usize = 500;
/// How long a file counts as just installed.
const FRESH_SECS: i64 = 3 * 86_400;
const SAVE_EVERY: std::time::Duration = std::time::Duration::from_secs(300);
/// Where programs for everybody are; those of one package are elsewhere.
const SHARED: &[&str] = &["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/lib/busybox"];

/// One kind of thing a service does.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
struct Known {
    /// Without version numbers → as first seen.
    seen: BTreeMap<String, String>,
    quiet: u32,
    /// Too many different things: this service has no habit here.
    #[serde(default)]
    restless: bool,
    #[serde(skip)]
    told: Option<(u64, u32)>,
}

enum Verdict3 {
    Known,
    Learned,
    New,
}

impl Known {
    fn settled(&self) -> bool {
        !self.restless && self.quiet >= QUIET_DAYS
    }

    fn see(&mut self, key: String, raw: &str, quietly: bool, now_ns: u64) -> Verdict3 {
        if self.restless || self.seen.contains_key(&key) {
            return Verdict3::Known;
        }
        if self.seen.len() >= MAX_KNOWN {
            self.restless = true;
            self.seen.clear();
            return Verdict3::Learned;
        }
        self.seen.insert(key, raw.chars().take(300).collect());
        if quietly {
            return Verdict3::Learned;
        }
        let together = self.told.filter(|(t, n)| now_ns.saturating_sub(*t) < TOGETHER_NS && *n < TOLD_TOGETHER);
        let tell = self.settled() || together.is_some();
        self.quiet = 0;
        if !tell {
            return Verdict3::Learned;
        }
        self.told = Some(together.map_or((now_ns, 1), |(t, n)| (t, n + 1)));
        Verdict3::New
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
struct Service {
    programs: Known,
    connections: Known,
    /// The last day it was seen on.
    day: u64,
}

pub struct Habits {
    manifest: Manifest,
    path: PathBuf,
    services: BTreeMap<String, Service>,
    on: bool,
    /// Seconds in a day: shorter in tests.
    day_secs: u64,
    looked: u64,
    dirty: bool,
    saved: std::time::Instant,
}

/// Digit runs are versions or numbers of an instance.
fn without_numbers(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '0'..='9' if out.ends_with('#') => {}
            '0'..='9' => out.push('#'),
            c => out.push(c),
        }
    }
    out
}

/// `/system.slice/system-getty.slice/getty@tty1.service` → `getty@.service`.
/// None for sessions, containers and units somebody made for one command.
pub fn service_of(cgroup: &str) -> Option<String> {
    let name = cgroup.strip_prefix("/system.slice/")?.split('/').find(|c| c.ends_with(".service"))?;
    if name.starts_with("run-") {
        return None;
    }
    Some(match name.split_once('@') {
        Some((n, _)) => format!("{n}@.service"),
        None => name.to_string(),
    })
}

fn program(i: &Image) -> (String, String) {
    if i.flags.memfd {
        return ("(memory)".into(), "(from memory)".into());
    }
    let temp = ["/tmp/", "/var/tmp/", "/dev/shm/"].iter().any(|d| i.path.starts_with(d));
    let key = if temp { i.path.clone() } else { without_numbers(&i.path) };
    // The name of a file in another file system proves nothing.
    if i.flags.other_mnt_ns { (format!("{key} (elsewhere)"), format!("{} (in its own file system)", i.path)) } else { (key, i.path.clone()) }
}

fn place(n: &NetEvent) -> Option<String> {
    let a = n.addr.to_canonical();
    if a.is_loopback() || a.is_unspecified() || a.is_multicast() || n.other_net_ns {
        return None;
    }
    let proto = if n.proto == Proto::Tcp { "tcp" } else { "udp" };
    let port = if n.port >= 32_768 { "high port".into() } else { n.port.to_string() };
    Some(format!("{} {proto} {port}", if crate::rules::net::is_public(a) { "internet" } else { "local network" }))
}

/// A helper in its package's own directory, installed in the last days: it
/// came with a new version. Tools an intruder would use are in /usr/bin.
fn came_with_an_upgrade(i: &Image, wall: u64) -> bool {
    let dir = i.path.rsplit_once('/').map_or("", |(d, _)| d);
    !i.flags.other_mnt_ns && !i.flags.memfd && crate::rules::dsl::module::system_file(&i.path) && !SHARED.contains(&dir) && (wall as i64).saturating_sub(i.file.ctime_sec) < FRESH_SECS
}

impl Habits {
    pub fn load(path: PathBuf, on: bool) -> Habits {
        let services = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let day_secs = std::env::var("VIGIL_HABITS_DAY_SECONDS").ok().and_then(|v| v.parse().ok()).filter(|n| *n > 0).unwrap_or(86_400);
        let manifest = Manifest { name: MODULE, version: env!("CARGO_PKG_VERSION"), proposes: PROPOSES, max_level: Level::Notify };
        Habits { manifest, path, services, on, day_secs, looked: 0, dirty: false, saved: std::time::Instant::now() }
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub fn set_on(&mut self, on: bool) {
        self.on = on;
    }

    /// `managers`: package managers, whose scripts run anything.
    pub fn on_event(&mut self, ev: &Event, ctx: &mut Ctx, managers: &[String], wall: u64) -> Vec<Finding> {
        let (image, script, parent) = match &ev.kind {
            EventKind::Exec(e) if e.verdict == Verdict::Allowed => (Some(&e.image), e.interpreter.as_ref(), Some(e.parent)),
            EventKind::Snapshot(s) => (Some(&s.image), None, Some(s.parent)),
            EventKind::Connect(n) if n.verdict == Verdict::Allowed => {
                if place(n).is_none() {
                    return Vec::new();
                }
                (None, None, None)
            }
            _ => return Vec::new(),
        };
        let Some(name) = ctx.cgroups.resolve(ev.process.cgroup_id).and_then(|c| service_of(&c)) else { return Vec::new() };
        if !self.services.contains_key(&name) && self.services.len() >= MAX_SERVICES {
            return Vec::new();
        }
        let key = ev.process.key();
        let managed = ctx.tree.get(key).into_iter().chain(parent.and_then(|p| ctx.tree.get(p))).chain(ctx.tree.ancestors(parent.unwrap_or(key), 16)).any(|p| {
            p.image.as_ref().is_some_and(|i| !i.flags.other_mnt_ns && crate::rules::config::any_match(managers, &i.path))
        });
        if managed {
            return Vec::new();
        }
        let day = wall / self.day_secs;
        let s = self.services.entry(name.clone()).or_insert_with(|| Service { day, ..Default::default() });
        // A service that runs for a second a day is seen here.
        Habits::one_more_day(s, day, &mut self.dirty);
        let mut new: Vec<(&'static str, String)> = Vec::new();
        for i in image.into_iter().chain(script) {
            let (k, raw) = program(i);
            match s.programs.see(k, &raw, came_with_an_upgrade(i, wall), ctx.now_ns) {
                Verdict3::Known => {}
                Verdict3::Learned => self.dirty = true,
                Verdict3::New => new.push((PROGRAM, raw)),
            }
        }
        if let EventKind::Connect(n) = &ev.kind {
            if let Some(p) = place(n) {
                match s.connections.see(p.clone(), &p, false, ctx.now_ns) {
                    Verdict3::Known => {}
                    Verdict3::Learned => self.dirty = true,
                    Verdict3::New => new.push((CONNECTION, format!("{p} ({})", n.addr))),
                }
            }
        }
        self.dirty |= !new.is_empty();
        if !self.on {
            return Vec::new();
        }
        let running = ctx.tree.get(key).and_then(|p| p.image.as_ref()).or(image).map(|i| i.path.clone()).unwrap_or_default();
        let image = image.map_or(running, |i| i.path.clone());
        new.into_iter()
            .map(|(rule_id, what)| Finding {
                rule_id,
                severity: Severity::Medium,
                subject: key,
                files: Vec::new(),
                ports: Vec::new(),
                proposals: vec![Proposal { module: MODULE.into(), action: ActionKind::Notify, target: Target::None, rule_ceiling: Level::Notify }],
                evidence: vec![("service".into(), name.clone()), ("new".into(), what), ("image".into(), image.clone())],
                second_signal: false, scripts: Vec::new(),
            })
            .collect()
    }

    /// Services that run without a word: one more day for each.
    pub fn count_days(&mut self, tree: &ProcessTree, cgroups: &mut CgroupNames, wall: u64) {
        let day = wall / self.day_secs;
        // Four looks a day: the tree is walked rarely.
        let look = wall / (self.day_secs / 4).max(1);
        if look == self.looked {
            return;
        }
        self.looked = look;
        let ids: HashSet<u64> = tree.live().map(|p| p.cgroup_id).collect();
        for id in ids {
            let Some(s) = cgroups.resolve(id).and_then(|c| service_of(&c)).and_then(|n| self.services.get_mut(&n)) else { continue };
            Habits::one_more_day(s, day, &mut self.dirty);
        }
    }

    fn one_more_day(s: &mut Service, day: u64, dirty: &mut bool) {
        if day > s.day {
            s.day = day;
            s.programs.quiet = s.programs.quiet.saturating_add(1);
            s.connections.quiet = s.connections.quiet.saturating_add(1);
            *dirty = true;
        }
    }

    pub fn list(&self) -> Vec<HabitEntry> {
        let left = |k: &Known| (!k.restless).then(|| QUIET_DAYS.saturating_sub(k.quiet));
        self.services
            .iter()
            .map(|(n, s)| HabitEntry {
                service: n.clone(),
                programs: s.programs.seen.values().cloned().collect(),
                connections: s.connections.seen.values().cloned().collect(),
                programs_days_left: left(&s.programs),
                connections_days_left: left(&s.connections),
            })
            .collect()
    }

    /// Learns a service again; false when it is not known.
    pub fn forget(&mut self, service: &str) -> bool {
        let gone = self.services.remove(service).or_else(|| self.services.remove(&format!("{service}.service"))).is_some();
        self.dirty |= gone;
        gone
    }

    pub fn maybe_flush(&mut self) {
        if self.dirty && self.saved.elapsed() >= SAVE_EVERY {
            self.flush();
        }
    }

    pub fn flush(&mut self) {
        if !self.dirty {
            return;
        }
        self.saved = std::time::Instant::now();
        match save(&self.path, &self.services) {
            Ok(()) => self.dirty = false,
            Err(e) => eprintln!("vigil-core: {}: {e}", self.path.display()),
        }
    }
}

fn save(path: &Path, v: &BTreeMap<String, Service>) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("json.tmp");
    let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(&serde_json::to_vec(v)?)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}
