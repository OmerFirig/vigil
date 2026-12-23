// SPDX-License-Identifier: Apache-2.0
//! Cases: findings about the same process tree within a time window.

use crate::module::{Finding, Severity};
use crate::tree::ProcessTree;
use std::collections::BTreeMap;
use vigil_arbiter::{CaseEntities, Target};
use vigil_proto::ProcessKey;

/// Depth searched when relating a finding to a case's processes.
const RELATE_DEPTH: usize = 64;

#[derive(Clone, Debug)]
pub struct Case {
    pub id: u64,
    pub opened_ns: u64,
    pub updated_ns: u64,
    pub findings: Vec<Finding>,
    /// Findings past MAX_FINDINGS: counted, not kept.
    pub more_findings: u64,
    pub entities: CaseEntities,
    pub severity: Severity,
}

/// Findings one case keeps (audit M-1: a flood grew a case without bound
/// and made each decision slower). Entities and severity still follow
/// every finding, so actions keep their targets.
pub const MAX_FINDINGS: usize = 256;

impl Case {
    fn add(&mut self, f: Finding, now_ns: u64) {
        self.updated_ns = now_ns;
        self.entities.processes.insert(f.subject);
        for p in &f.proposals {
            match &p.target {
                Target::Processes(v) => self.entities.processes.extend(v.iter().copied()),
                Target::File(k) => {
                    self.entities.files.insert(k.clone());
                }
                Target::Port(proto, port) => {
                    self.entities.ports.insert((*proto, *port));
                }
                Target::Addr(a) => {
                    self.entities.addrs.insert(*a);
                }
                Target::None => {}
            }
        }
        self.entities.files.extend(f.files.iter().cloned());
        self.entities.ports.extend(f.ports.iter().copied());
        self.severity = self.severity.max(f.severity);
        // A rule new to the case is always kept (a few dozen rules exist):
        // a flood of one rule must not hide a second signal.
        if self.findings.len() >= MAX_FINDINGS && self.findings.iter().any(|x| x.rule_id == f.rule_id) {
            self.more_findings += 1;
            return;
        }
        self.findings.push(f);
        // A second signal raises the case only together with a finding of
        // another rule: the same weak rule repeating (an admin's `pkill`
        // hitting three daemons) is not a second signal (review M6).
        let escalates = self
            .findings
            .iter()
            .filter(|x| x.second_signal)
            .any(|w| self.findings.iter().any(|o| o.rule_id != w.rule_id));
        if escalates {
            self.severity = Severity::Critical;
        }
    }
}

pub struct Cases {
    window_ns: u64,
    next_id: u64,
    cases: BTreeMap<u64, Case>,
}

fn related(tree: &ProcessTree, subject: ProcessKey, case: &Case) -> bool {
    if case.entities.processes.contains(&subject) {
        return true;
    }
    if tree.ancestors(subject, RELATE_DEPTH).iter().any(|a| case.entities.processes.contains(&a.key)) {
        return true;
    }
    case.entities.processes.iter().any(|&p| tree.ancestors(p, RELATE_DEPTH).iter().any(|a| a.key == subject))
}

impl Cases {
    pub fn new(window_ns: u64, first_id: u64) -> Self {
        Self { window_ns, next_id: first_id, cases: BTreeMap::new() }
    }

    fn is_open(&self, c: &Case, now_ns: u64) -> bool {
        c.updated_ns.saturating_add(self.window_ns) >= now_ns
    }

    /// Adds a finding to a related open case or opens a new one; returns the case id.
    pub fn ingest(&mut self, f: Finding, tree: &ProcessTree, now_ns: u64) -> u64 {
        let existing = self.cases.values().rev().find(|c| self.is_open(c, now_ns) && related(tree, f.subject, c)).map(|c| c.id);
        let id = existing.unwrap_or_else(|| {
            let id = self.next_id;
            self.next_id += 1;
            self.cases.insert(
                id,
                Case { id, opened_ns: now_ns, updated_ns: now_ns, findings: Vec::new(), more_findings: 0, entities: CaseEntities::default(), severity: f.severity },
            );
            id
        });
        self.cases.get_mut(&id).expect("case exists").add(f, now_ns);
        id
    }

    pub fn get(&self, id: u64) -> Option<&Case> {
        self.cases.get(&id)
    }

    pub fn all(&self) -> impl Iterator<Item = &Case> {
        self.cases.values()
    }

    pub fn len(&self) -> usize {
        self.cases.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cases.is_empty()
    }

    pub fn open(&self, now_ns: u64) -> Vec<&Case> {
        self.cases.values().filter(|c| self.is_open(c, now_ns)).collect()
    }

    pub fn active_ids(&self, now_ns: u64) -> Vec<u64> {
        self.open(now_ns).iter().map(|c| c.id).collect()
    }

    /// Keeps at most `max` cases: closed cases go first (oldest id first);
    /// open cases only when nothing else is left. Returns the removed ids.
    pub fn prune(&mut self, max: usize, now_ns: u64) -> Vec<u64> {
        let mut removed = Vec::new();
        while self.cases.len() > max {
            let victim = self
                .cases
                .values()
                .find(|c| !self.is_open(c, now_ns))
                .or_else(|| self.cases.values().next())
                .map(|c| c.id)
                .expect("non-empty");
            self.cases.remove(&victim);
            removed.push(victim);
        }
        removed
    }
}
