// SPDX-License-Identifier: Apache-2.0
//! The arbiter (DESIGN §5.5, §12.4): every proposed action passes these
//! checks, in this order, before anything can act. Deterministic: no I/O
//! and no clock reads; the caller passes `now_ns` (CLOCK_BOOTTIME).

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use vigil_proto::ipc::Mode;
use vigil_proto::{FileKey, ProcessKey, Proto};

/// Authority levels, weakest first (DESIGN §12.3).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Observe,
    Notify,
    Contain,
    Remediate,
    Full,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    Notify,
    FreezeProcess,
    KillProcessTree,
    DenyExec,
    DenyBind,
    /// Drop new inbound connections to a port (nftables, IPv4 and IPv6).
    BlockPort,
    /// Drop connections this host opens to a remote address (IPv6: its /64).
    BlockAddr,
    /// Drop connections a remote address opens to this host.
    BlockSource,
    /// Take a file out of its place into the responder's store.
    QuarantineFile,
}

impl ActionKind {
    pub fn required_level(self) -> Level {
        match self {
            ActionKind::Notify => Level::Notify,
            ActionKind::FreezeProcess | ActionKind::DenyExec | ActionKind::DenyBind | ActionKind::BlockPort | ActionKind::BlockAddr | ActionKind::BlockSource => Level::Contain,
            ActionKind::KillProcessTree | ActionKind::QuarantineFile => Level::Remediate,
        }
    }

    fn target_fits(self, t: &Target) -> bool {
        matches!(
            (self, t),
            (ActionKind::Notify, Target::None)
                | (ActionKind::FreezeProcess | ActionKind::KillProcessTree, Target::Processes(_))
                | (ActionKind::DenyExec | ActionKind::QuarantineFile, Target::File(_))
                | (ActionKind::DenyBind | ActionKind::BlockPort, Target::Port(..))
                | (ActionKind::BlockAddr | ActionKind::BlockSource, Target::Addr(_))
        )
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Processes(Vec<ProcessKey>),
    File(FileKey),
    Port(Proto, u16),
    Addr(std::net::IpAddr),
    None,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub module: String,
    pub action: ActionKind,
    pub target: Target,
    pub rule_ceiling: Level,
}

/// Where a case comes from, for the rate limits: the origin (a system unit,
/// a user's session, a process tree) and the rule that fired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub origin: String,
    pub rule: String,
}

impl Source {
    pub fn new(origin: impl Into<String>, rule: impl Into<String>) -> Source {
        Source { origin: origin.into(), rule: rule.into() }
    }
}

/// Entities that really appear in the case; proposals may only point at these.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaseEntities {
    pub processes: HashSet<ProcessKey>,
    pub files: HashSet<FileKey>,
    pub ports: HashSet<(Proto, u16)>,
    /// Remote addresses the case's processes talked to.
    pub addrs: HashSet<std::net::IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleGrant {
    pub proposes: Vec<ActionKind>,
    pub max_level: Level,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Protected {
    pub processes: HashSet<ProcessKey>,
    /// Of `processes`, those protected for what they are supposed to be (a
    /// path), not for what they are to the system. One that behaves like an
    /// attack is no longer "never": the owner decides (DESIGN §12.4).
    pub conditional: HashSet<ProcessKey>,
    /// Executables of protected processes: never denied.
    pub files: HashSet<FileKey>,
    /// Ports never denied or blocked (the management port, ports held by
    /// protected processes).
    pub ports: HashSet<(Proto, u16)>,
    /// Address ranges never blocked (the owner's list).
    pub addrs: Vec<(std::net::IpAddr, u8)>,
}

/// The check that rejected a proposal (named as in the decision log).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    Catalogue,
    EntityExists,
    NotProtected,
    ProfileCeiling,
    RateLimit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub mode: Mode,
    pub ceiling: Level,
    /// Distinct sources a minute per action type (stops Vigil acting on
    /// many unrelated programs).
    pub per_type_per_min: u32,
    /// Actions a minute per action type from one source (one bad rule on
    /// a desktop user or a cron service; review I3).
    pub per_source_per_min: u32,
    pub per_case: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    /// In shadow mode: what would run.
    pub approved: Vec<Proposal>,
    pub rejected: Vec<(Proposal, Check)>,
    /// Over a rate limit, or against a conditionally protected process:
    /// logged, not executed until the owner approves.
    pub approval_required: Vec<Proposal>,
    pub shadow: bool,
}

const MINUTE_NS: u64 = 60_000_000_000;

pub struct Arbiter {
    policy: Policy,
    /// (time, action, source) of approved actions in the last minute.
    recent: VecDeque<(u64, ActionKind, Option<Source>)>,
    per_case: HashMap<u64, u32>,
}

impl Arbiter {
    pub fn new(policy: Policy) -> Self {
        Self { policy, recent: VecDeque::new(), per_case: HashMap::new() }
    }

    pub fn policy(&self) -> Policy {
        self.policy
    }

    pub fn set_mode(&mut self, m: Mode) {
        self.policy.mode = m;
    }

    pub fn set_ceiling(&mut self, l: Level) {
        self.policy.ceiling = l;
    }

    fn check(&self, p: &Proposal, entities: &CaseEntities, grants: &HashMap<String, ModuleGrant>, protected: &Protected) -> Result<(), Check> {
        let grant = grants.get(&p.module).ok_or(Check::Catalogue)?;
        if !grant.proposes.contains(&p.action) {
            return Err(Check::Catalogue);
        }
        if !p.action.target_fits(&p.target) {
            return Err(Check::EntityExists);
        }
        let exists = match &p.target {
            Target::Processes(v) => !v.is_empty() && v.iter().all(|k| entities.processes.contains(k)),
            Target::File(f) => entities.files.contains(f),
            Target::Port(proto, port) => entities.ports.contains(&(*proto, *port)),
            Target::Addr(a) => entities.addrs.contains(a),
            Target::None => true,
        };
        if !exists {
            return Err(Check::EntityExists);
        }
        let hits_protected = match &p.target {
            Target::Processes(v) => v.iter().any(|k| protected.processes.contains(k)),
            Target::File(f) => protected.files.contains(f),
            Target::Port(proto, port) => protected.ports.contains(&(*proto, *port)),
            Target::Addr(a) => vigil_proto::net::blocks_protected(*a, &protected.addrs),
            Target::None => false,
        };
        if hits_protected {
            return Err(Check::NotProtected);
        }
        let effective = self.policy.ceiling.min(p.rule_ceiling).min(grant.max_level);
        if p.action.required_level() > effective {
            return Err(Check::ProfileCeiling);
        }
        Ok(())
    }

    /// Whether a proposal may run once the owner approved it: every check
    /// but what the approval stands in for, the rate limits and conditional
    /// protection.
    pub fn recheck(&self, p: &Proposal, entities: &CaseEntities, grants: &HashMap<String, ModuleGrant>, protected: &Protected) -> Result<(), Check> {
        let hard = Protected { processes: protected.processes.difference(&protected.conditional).copied().collect(), ..protected.clone() };
        self.check(p, entities, grants, &hard)
    }

    /// [`Arbiter::decide_from`] without a known source: every decision
    /// counts as a source of its own.
    pub fn decide(
        &mut self,
        now_ns: u64,
        case: u64,
        entities: &CaseEntities,
        grants: &HashMap<String, ModuleGrant>,
        protected: &Protected,
        proposals: &[Proposal],
    ) -> Decision {
        self.decide_from(now_ns, case, None, entities, grants, protected, proposals)
    }

    /// Decides on `proposals` of `case`. `source` is where the case comes
    /// from. The per-type limit counts distinct origins a minute: it stops
    /// Vigil from acting on many unrelated programs, but one attacker
    /// repeating techniques cannot use it up to hide a payload. The ceiling
    /// per origin counts one rule: a rule gone wrong stops at it, and decoys
    /// of one rule never hold a payload caught by another (audit I-1).
    #[allow(clippy::too_many_arguments)]
    pub fn decide_from(
        &mut self,
        now_ns: u64,
        case: u64,
        source: Option<Source>,
        entities: &CaseEntities,
        grants: &HashMap<String, ModuleGrant>,
        protected: &Protected,
        proposals: &[Proposal],
    ) -> Decision {
        while self.recent.front().is_some_and(|&(t, _, _)| t.saturating_add(MINUTE_NS) <= now_ns) {
            self.recent.pop_front();
        }
        let mut d = Decision { approved: Vec::new(), rejected: Vec::new(), approval_required: Vec::new(), shadow: self.policy.mode == Mode::Shadow };
        for p in proposals {
            if let Err(c) = self.check(p, entities, grants, protected) {
                if c == Check::NotProtected && self.recheck(p, entities, grants, protected).is_ok() {
                    d.approval_required.push(p.clone());
                } else {
                    d.rejected.push((p.clone(), c));
                }
                continue;
            }
            if p.action == ActionKind::Notify {
                d.approved.push(p.clone());
                continue;
            }
            let same = |s: &Option<Source>, rule: bool| match (s, &source) {
                (Some(a), Some(b)) => a.origin == b.origin && (!rule || a.rule == b.rule),
                _ => false,
            };
            let from_rule = self.recent.iter().filter(|(_, a, s)| *a == p.action && same(s, true)).count() as u32;
            let new_source = !self.recent.iter().any(|(_, a, s)| *a == p.action && same(s, false));
            let mut origins: Vec<&str> = Vec::new();
            let mut anonymous = 0u32;
            for (_, _, s) in self.recent.iter().filter(|(_, a, _)| *a == p.action) {
                match s {
                    None => anonymous += 1,
                    Some(x) if !origins.contains(&x.origin.as_str()) => origins.push(&x.origin),
                    Some(_) => {}
                }
            }
            let distinct = origins.len() as u32 + anonymous;
            let from_source = from_rule;
            let in_case = self.per_case.get(&case).copied().unwrap_or(0);
            if (new_source && distinct >= self.policy.per_type_per_min) || from_source >= self.policy.per_source_per_min || in_case >= self.policy.per_case {
                d.approval_required.push(p.clone());
                continue;
            }
            self.recent.push_back((now_ns, p.action, source.clone()));
            *self.per_case.entry(case).or_insert(0) += 1;
            d.approved.push(p.clone());
        }
        d
    }

    /// Forgets per-case counters of cases that are closed.
    pub fn forget_case(&mut self, case: u64) {
        self.per_case.remove(&case);
    }
}
