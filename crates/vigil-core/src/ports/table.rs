// SPDX-License-Identifier: Apache-2.0
//! The live port table (DESIGN §8.1–8.2).

use crate::rules::config::path_matches;
use super::config::PortsConfig;
use crate::tree::ProcessTree;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use vigil_proto::{Event, EventKind, Family, NetEvent, ProcessKey, Proto};

/// A listener that disappears and comes back within this time is not new.
pub const RENEW_AFTER_NS: u64 = 600 * 1_000_000_000;

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
    LocalOnly,
    Expected,
    Unexpected,
    Forbidden,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ListenerKey {
    pub proto: Proto,
    pub family: Family,
    pub addr: IpAddr,
    pub port: u16,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Listener {
    pub key: ListenerKey,
    pub owners: BTreeSet<ProcessKey>,
    pub exe: Option<String>,
    /// `exe` when it came from PID 1's mount namespace (allowances match only this).
    #[serde(skip)]
    pub trusted_exe: Option<String>,
    pub uid: u32,
    pub cgroup_id: u64,
    pub first_seen_ns: u64,
    pub last_confirmed_ns: u64,
    pub class: Class,
}

fn proto_name(p: Proto) -> String {
    match p {
        Proto::Tcp => "tcp".into(),
        Proto::Udp => "udp".into(),
        Proto::Other(n) => format!("proto{n}"),
    }
}

fn is_loopback(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v) => v.is_loopback(),
        IpAddr::V6(v) => v.is_loopback() || v.to_ipv4_mapped().is_some_and(|m| m.is_loopback()),
    }
}

/// Listeners that existed when Vigil first ran ("self", DESIGN §5.3).
pub struct Baseline {
    path: PathBuf,
    entries: BTreeSet<String>,
    /// Listeners already reported once (`proto/port:exe`): never again.
    reported: BTreeSet<String>,
    /// Ports the owner accepted by undoing a block (`proto/port`).
    accepted: BTreeSet<String>,
    learning: bool,
    dirty: bool,
    saved: std::time::Instant,
}

/// Reported listeners are written this often, and this many are remembered:
/// everybody may open ports.
const SAVE_EVERY: std::time::Duration = std::time::Duration::from_secs(10);
const MAX_REPORTED: usize = 10_000;

impl Baseline {
    /// A missing or unreadable file means: learn from the next snapshot.
    pub fn load(path: &Path) -> Baseline {
        let v: Option<serde_json::Value> = std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok());
        let set = |key: &str| -> Option<BTreeSet<String>> { v.as_ref().and_then(|v| serde_json::from_value(v[key].clone()).ok()) };
        let entries = set("entries");
        if entries.is_none() && path.exists() {
            eprintln!("vigil-core: port baseline {} unreadable; learning it again", path.display());
        }
        Baseline {
            path: path.to_path_buf(),
            learning: entries.is_none(),
            dirty: false,
            saved: std::time::Instant::now(),
            entries: entries.unwrap_or_default(),
            reported: set("reported").unwrap_or_default(),
            accepted: set("accepted").unwrap_or_default(),
        }
    }

    fn ephemeral_entry(proto: Proto, exe: Option<&str>) -> String {
        format!("{}/eph:{}", proto_name(proto), exe.unwrap_or(""))
    }

    fn accepted_entry(proto: Proto, port: u16) -> String {
        format!("{}/{port}", proto_name(proto))
    }

    pub fn learning(&self) -> bool {
        self.learning
    }

    fn entry(proto: Proto, port: u16, exe: Option<&str>) -> String {
        format!("{}/{port}:{}", proto_name(proto), exe.unwrap_or(""))
    }

    /// The exact listener, or a port the owner accepted.
    pub fn contains(&self, proto: Proto, port: u16, exe: Option<&str>) -> bool {
        self.entries.contains(&Self::entry(proto, port, exe)) || self.accepted.contains(&Self::accepted_entry(proto, port))
    }

    fn save(&self) -> std::io::Result<()> {
        let tmp = self.path.with_extension("json.tmp");
        let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "entries": self.entries,
            "reported": self.reported,
            "accepted": self.accepted,
        }))?)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &self.path)
    }
}

pub struct PortTable {
    cfg: PortsConfig,
    baseline: Baseline,
    entries: BTreeMap<ListenerKey, Listener>,
    removed: HashMap<ListenerKey, u64>,
}

impl PortTable {
    pub fn new(cfg: PortsConfig, baseline: Baseline) -> PortTable {
        PortTable { cfg, baseline, entries: BTreeMap::new(), removed: HashMap::new() }
    }

    pub fn config(&self) -> &PortsConfig {
        &self.cfg
    }

    pub fn baseline(&self) -> &Baseline {
        &self.baseline
    }

    pub fn entries(&self) -> Vec<&Listener> {
        self.entries.values().collect()
    }

    pub fn get(&self, key: &ListenerKey) -> Option<&Listener> {
        self.entries.get(key)
    }

    pub fn is_ephemeral(&self, port: u16) -> bool {
        (self.cfg.ephemeral.0..=self.cfg.ephemeral.1).contains(&port)
    }

    fn in_baseline(&self, key: &ListenerKey, exe: Option<&str>) -> bool {
        self.baseline.contains(key.proto, key.port, exe)
            || (self.is_ephemeral(key.port) && self.baseline.entries.contains(&Baseline::ephemeral_entry(key.proto, exe)))
    }

    /// The baseline wins over the database rule: a database that was public
    /// before Vigil came is the host's own (blocking it later is an outage).
    fn classify(&self, key: &ListenerKey, exe: Option<&str>) -> Class {
        if is_loopback(key.addr) {
            Class::LocalOnly
        } else if self.cfg.allow.iter().any(|a| a.matches(key.proto, key.port, exe))
            || self.in_baseline(key, exe)
            || (key.proto == Proto::Udp && self.is_ephemeral(key.port) && exe.is_some_and(|e| self.cfg.udp_clients.iter().any(|p| path_matches(p, e))))
        {
            Class::Expected
        } else if self.cfg.database_ports.contains(&key.port) {
            Class::Forbidden
        } else {
            Class::Unexpected
        }
    }

    fn report_entry(&self, key: &ListenerKey) -> String {
        Baseline::entry(key.proto, key.port, self.entries.get(key).and_then(|l| l.exe.as_deref()))
    }

    pub fn was_reported(&self, key: &ListenerKey) -> bool {
        self.baseline.reported.contains(&self.report_entry(key))
    }

    pub fn mark_reported(&mut self, key: &ListenerKey) {
        let e = self.report_entry(key);
        if self.baseline.reported.len() < MAX_REPORTED && self.baseline.reported.insert(e) {
            self.baseline.dirty = true;
        }
    }

    /// Writes reported listeners that are not on the disk yet; `now`: also
    /// when the last time was a moment ago.
    pub fn flush(&mut self, now: bool) {
        if self.baseline.dirty && (now || self.baseline.saved.elapsed() >= SAVE_EVERY) {
            self.save_baseline();
        }
    }

    /// The owner undid a block of this port: it stays open from now on.
    pub fn accept(&mut self, proto: Proto, port: u16) {
        self.baseline.accepted.insert(Baseline::accepted_entry(proto, port));
        self.save_baseline();
        self.reclassify();
    }

    fn save_baseline(&mut self) {
        self.baseline.dirty = false;
        self.baseline.saved = std::time::Instant::now();
        if let Err(e) = self.baseline.save() {
            eprintln!("vigil-core: saving the port baseline failed: {e}");
        }
    }

    fn reclassify(&mut self) {
        let keys: Vec<ListenerKey> = self.entries.keys().copied().collect();
        for k in keys {
            let exe = self.entries[&k].trusted_exe.clone();
            let class = self.classify(&k, exe.as_deref());
            self.entries.get_mut(&k).expect("present").class = class;
        }
    }

    fn add(&mut self, ev: &Event, n: &NetEvent, tree: &ProcessTree) -> Option<ListenerKey> {
        // Containers and `unshare -n`: not a host port.
        if n.other_net_ns || n.port == 0 {
            return None;
        }
        let key = ListenerKey { proto: n.proto, family: n.family, addr: n.addr, port: n.port };
        let owner = ev.process.key();
        let now = ev.boot_ns;
        if let Some(l) = self.entries.get_mut(&key) {
            l.owners.insert(owner);
            l.last_confirmed_ns = l.last_confirmed_ns.max(now);
            return None;
        }
        let image = tree.get(owner).and_then(|p| p.image.as_ref());
        let exe = image.map(|i| i.path.clone());
        // A path from a private mount namespace earns no allowance (review I1).
        let trusted = image.filter(|i| !i.flags.other_mnt_ns).map(|i| i.path.as_str());
        let class = self.classify(&key, trusted);
        self.entries.insert(
            key,
            Listener {
                key,
                owners: BTreeSet::from([owner]),
                exe,
                trusted_exe: trusted.map(String::from),
                uid: ev.process.uid,
                cgroup_id: ev.process.cgroup_id,
                first_seen_ns: now,
                last_confirmed_ns: now,
                class,
            },
        );
        let recently = self.removed.remove(&key).is_some_and(|t| now.saturating_sub(t) < RENEW_AFTER_NS);
        (!recently).then_some(key)
    }

    fn remove(&mut self, key: ListenerKey, now: u64) {
        self.entries.remove(&key);
        self.removed.insert(key, now);
    }

    /// Applies an event; returns the key of a listener that is new.
    pub fn apply(&mut self, ev: &Event, tree: &ProcessTree) -> Option<ListenerKey> {
        match &ev.kind {
            EventKind::Listen(n) | EventKind::Listener(n) => self.add(ev, n, tree),
            EventKind::Exit(_) => {
                let who = ev.process.key();
                let mut gone = Vec::new();
                for l in self.entries.values_mut() {
                    if l.owners.remove(&who) && l.owners.is_empty() {
                        gone.push(l.key);
                    }
                }
                for k in gone {
                    self.remove(k, ev.boot_ns);
                }
                None
            }
            _ => None,
        }
    }

    /// Ends a listener snapshot that started at `started_ns`: entries not
    /// confirmed since then are gone; on the first snapshot of a host the
    /// baseline is learned from what is listening.
    pub fn finish_resync(&mut self, started_ns: u64) {
        let stale: Vec<ListenerKey> = self.entries.values().filter(|l| l.last_confirmed_ns < started_ns).map(|l| l.key).collect();
        for k in stale {
            self.remove(k, started_ns);
        }
        if self.baseline.learning {
            let learned: Vec<String> = self
                .entries
                .values()
                .filter(|l| !is_loopback(l.key.addr))
                .map(|l| {
                    if self.is_ephemeral(l.key.port) {
                        Baseline::ephemeral_entry(l.key.proto, l.exe.as_deref())
                    } else {
                        Baseline::entry(l.key.proto, l.key.port, l.exe.as_deref())
                    }
                })
                .collect();
            self.baseline.entries.extend(learned);
            self.baseline.learning = false;
            self.save_baseline();
        }
        self.reclassify();
        self.removed.retain(|_, t| started_ns.saturating_sub(*t) < RENEW_AFTER_NS);
    }
}
