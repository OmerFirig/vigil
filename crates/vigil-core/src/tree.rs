// SPDX-License-Identifier: Apache-2.0
//! Process tree keyed by [`ProcessKey`] (pid + start time), built from
//! snapshot, fork, exec and exit events. Exited processes stay for a grace
//! period so rules and cases can still refer to them.

use std::collections::{BTreeMap, HashMap, HashSet};
use vigil_proto::{Event, EventKind, Image, ProcessKey, Verdict};

/// Longest chain of processes sharing memory that is followed.
const MAX_JOINED: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Process {
    pub key: ProcessKey,
    pub parent: Option<ProcessKey>,
    pub image: Option<Image>,
    /// Interpreter of a `#!` script, when the image is a script.
    pub interpreter: Option<Image>,
    /// The script this program interprets, when env(1) started it for a
    /// `#!/usr/bin/env` line. The kernel's guard says the same (`guard_who`).
    pub script: Option<Image>,
    pub argv: Vec<String>,
    /// The sensor cut the command line at its size cap.
    pub argv_truncated: bool,
    /// Standard input and output when it was started ([`vigil_proto::Stdio`]).
    pub stdio: (vigil_proto::Stdio, vigil_proto::Stdio),
    pub uid: u32,
    pub cgroup_id: u64,
    pub exited_at_ns: Option<u64>,
    /// Runs a script straight from the network, or was started by one
    /// (`crate::fetched`).
    pub fetched: bool,
    /// The interpreter of that script itself.
    pub fetched_root: bool,
    /// Has run an exec of its own; before that a child looks like its parent.
    pub execed: bool,
    /// Uses its parent's memory or descriptor table (until either execs).
    pub shares: bool,
}

/// `p`, before the exec `x`: was it env(1), started for a script, and is `x`
/// the interpreter it looked for? Only one from env's own directory counts,
/// because PATH is the user's.
fn script_of_env(p: &Process, x: &vigil_proto::ExecEvent) -> Option<Image> {
    let env = p.interpreter.as_ref().filter(|_| p.execed && matches!(p.argv.first().map(String::as_str), Some("/usr/bin/env" | "/bin/env")))?;
    let dir = |i: &Image| i.path.rsplit_once('/').map(|(d, _)| d.to_string());
    let real = |i: &Image| !i.flags.other_mnt_ns && !i.path_truncated;
    (x.interpreter.is_none() && real(env) && real(&x.image) && dir(env) == dir(&x.image)).then(|| p.image.clone())?
}

pub struct ProcessTree {
    procs: HashMap<ProcessKey, Process>,
    children: HashMap<ProcessKey, HashSet<ProcessKey>>,
    by_pid: HashMap<u32, ProcessKey>,
    /// (exit time, key) of exited processes, oldest first.
    exits: BTreeMap<(u64, ProcessKey), ()>,
    grace_ns: u64,
    exited_cap: usize,
}

impl ProcessTree {
    pub fn new(grace_ns: u64, exited_cap: usize) -> Self {
        Self { procs: HashMap::new(), children: HashMap::new(), by_pid: HashMap::new(), exits: BTreeMap::new(), grace_ns, exited_cap }
    }

    pub fn len(&self) -> usize {
        self.procs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.procs.is_empty()
    }

    /// Trusts the paths of a process found in a systemd service sandbox
    /// (clears `other_mnt_ns` where the kernel also set `sandbox`).
    pub fn trust_sandbox(&mut self, key: ProcessKey) {
        if let Some(p) = self.procs.get_mut(&key) {
            for i in p.image.iter_mut().chain(p.interpreter.iter_mut()) {
                if i.flags.sandbox {
                    i.flags.other_mnt_ns = false;
                }
            }
        }
    }

    pub fn get(&self, k: ProcessKey) -> Option<&Process> {
        self.procs.get(&k)
    }

    pub(crate) fn get_mut(&mut self, k: ProcessKey) -> Option<&mut Process> {
        self.procs.get_mut(&k)
    }

    pub(crate) fn children_of(&self, k: ProcessKey) -> impl Iterator<Item = ProcessKey> + '_ {
        self.children.get(&k).into_iter().flatten().copied()
    }

    /// Every process that has not exited.
    pub fn live(&self) -> impl Iterator<Item = &Process> {
        self.procs.values().filter(|p| p.exited_at_ns.is_none())
    }

    /// The newest live process with this pid.
    pub fn live_by_pid(&self, pid: u32) -> Option<&Process> {
        self.by_pid.get(&pid).and_then(|k| self.procs.get(k)).filter(|p| p.exited_at_ns.is_none())
    }

    fn entry(&mut self, ev: &Event) -> &mut Process {
        let key = ev.process.key();
        if !self.procs.contains_key(&key) {
            self.procs.insert(
                key,
                Process { key, parent: None, image: None, interpreter: None, script: None, argv: Vec::new(), argv_truncated: false, stdio: Default::default(), uid: ev.process.uid, cgroup_id: ev.process.cgroup_id, exited_at_ns: None, fetched: false, fetched_root: false, execed: false, shares: false },
            );
            self.index_pid(key);
        }
        self.procs.get_mut(&key).expect("just inserted")
    }

    fn index_pid(&mut self, key: ProcessKey) {
        match self.by_pid.get(&key.pid) {
            Some(old) if old.start_time_ns > key.start_time_ns => {}
            _ => {
                self.by_pid.insert(key.pid, key);
            }
        }
    }

    fn set_parent(&mut self, key: ProcessKey, parent: ProcessKey) {
        if key == parent {
            return;
        }
        let old = self.procs.get_mut(&key).and_then(|p| p.parent.replace(parent));
        if let Some(old) = old {
            if let Some(set) = self.children.get_mut(&old) {
                set.remove(&key);
            }
        }
        self.children.entry(parent).or_default().insert(key);
    }

    pub fn apply(&mut self, ev: &Event) {
        match &ev.kind {
            EventKind::Snapshot(s) => {
                let key = ev.process.key();
                let p = self.entry(ev);
                p.image = Some(s.image.clone());
                p.argv = s.argv.clone();
                p.argv_truncated = s.argv_truncated;
                p.uid = ev.process.uid;
                p.cgroup_id = ev.process.cgroup_id;
                self.set_parent(key, s.parent);
            }
            EventKind::Fork(f) => {
                let parent = ev.process.key();
                let (image, interpreter, script, argv, argv_truncated, fetched, stdio) = match self.procs.get(&parent) {
                    Some(p) => (p.image.clone(), p.interpreter.clone(), p.script.clone(), p.argv.clone(), p.argv_truncated, p.fetched, p.stdio),
                    None => (None, None, None, Vec::new(), false, false, Default::default()),
                };
                if !self.procs.contains_key(&f.child) {
                    self.procs.insert(
                        f.child,
                        Process { key: f.child, parent: None, image, interpreter, script, argv, argv_truncated, stdio, uid: ev.process.uid, cgroup_id: ev.process.cgroup_id, exited_at_ns: None, fetched, fetched_root: false, execed: false, shares: f.shares },
                    );
                    self.index_pid(f.child);
                }
                self.set_parent(f.child, parent);
            }
            EventKind::Exec(x) if x.verdict == Verdict::Allowed => {
                let key = ev.process.key();
                let p = self.entry(ev);
                p.script = script_of_env(p, x);
                p.image = Some(x.image.clone());
                p.interpreter = x.interpreter.clone();
                p.execed = true;
                p.shares = false;
                p.argv = x.argv.clone();
                p.argv_truncated = x.argv_truncated;
                p.stdio = (x.stdin, x.stdout);
                p.uid = ev.process.uid;
                p.cgroup_id = ev.process.cgroup_id;
                let has_parent = p.parent.is_some();
                if !has_parent {
                    self.set_parent(key, x.parent);
                }
                for c in self.children.get(&key).into_iter().flatten() {
                    if let Some(c) = self.procs.get_mut(c) {
                        c.shares = false;
                    }
                }
                self.note_fetched(key);
            }
            EventKind::Exit(_) => {
                let key = ev.process.key();
                if let Some(p) = self.procs.get_mut(&key) {
                    if p.exited_at_ns.is_none() {
                        p.exited_at_ns = Some(ev.boot_ns);
                        self.exits.insert((ev.boot_ns, key), ());
                        self.enforce_cap();
                    }
                }
            }
            _ => {}
        }
    }

    fn remove(&mut self, key: ProcessKey) {
        if let Some(p) = self.procs.remove(&key) {
            if let Some(parent) = p.parent {
                if let Some(set) = self.children.get_mut(&parent) {
                    set.remove(&key);
                    if set.is_empty() {
                        self.children.remove(&parent);
                    }
                }
            }
            if self.by_pid.get(&key.pid) == Some(&key) {
                self.by_pid.remove(&key.pid);
            }
        }
    }

    fn enforce_cap(&mut self) {
        while self.exits.len() > self.exited_cap {
            let (&(t, key), _) = self.exits.iter().next().expect("non-empty");
            self.exits.remove(&(t, key));
            self.remove(key);
        }
    }

    /// Drops exited processes older than the grace period.
    pub fn expire(&mut self, now_ns: u64) {
        while let Some((&(t, key), _)) = self.exits.iter().next() {
            if t.saturating_add(self.grace_ns) >= now_ns {
                break;
            }
            self.exits.remove(&(t, key));
            self.remove(key);
        }
    }

    /// Known ancestors, nearest first, at most `max`; stops at the first unknown one.
    pub fn ancestors(&self, k: ProcessKey, max: usize) -> Vec<&Process> {
        let mut out: Vec<&Process> = Vec::new();
        let mut cur = self.procs.get(&k).and_then(|p| p.parent);
        while let Some(pk) = cur {
            if out.len() >= max || pk == k || out.iter().any(|p| p.key == pk) {
                break;
            }
            let Some(p) = self.procs.get(&pk) else { break };
            out.push(p);
            cur = p.parent;
        }
        out
    }

    /// The first of the processes that share memory or descriptors with `k`:
    /// up through the parents while each shares with the next.
    pub fn joined_root(&self, k: ProcessKey) -> ProcessKey {
        let mut at = k;
        for _ in 0..MAX_JOINED {
            match self.procs.get(&at) {
                Some(Process { shares: true, parent: Some(p), .. }) if self.procs.contains_key(p) => at = *p,
                _ => break,
            }
        }
        at
    }

    /// Live descendants (traversing through exited intermediates).
    pub fn descendants(&self, k: ProcessKey) -> Vec<ProcessKey> {
        let mut out = Vec::new();
        let mut seen = HashSet::from([k]);
        let mut stack = vec![k];
        while let Some(cur) = stack.pop() {
            for &c in self.children.get(&cur).into_iter().flatten() {
                if seen.insert(c) {
                    if self.procs.get(&c).is_some_and(|p| p.exited_at_ns.is_none()) {
                        out.push(c);
                    }
                    stack.push(c);
                }
            }
        }
        out
    }
}
