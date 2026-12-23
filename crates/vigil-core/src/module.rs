// SPDX-License-Identifier: Apache-2.0
//! The module interface (DESIGN §14.2). Internal modules implement it from
//! phase 1A; packaged modules use the same trait from phase 6. Modules only
//! report findings with proposals; they never act.

use crate::cgroups::CgroupNames;
use crate::tree::ProcessTree;
use serde::{Deserialize, Serialize};
use vigil_arbiter::{ActionKind, Level, Proposal};
use vigil_proto::{Event, FileKey, ProcessKey, Proto};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    Desktop,
    Server,
}

pub struct Manifest {
    pub name: &'static str,
    pub version: &'static str,
    pub proposes: &'static [ActionKind],
    pub max_level: Level,
}

/// What a module may look at. `tree` is the state *before* the current
/// event is applied, so an exec still shows the process's previous image.
pub struct Ctx<'a> {
    pub tree: &'a ProcessTree,
    pub cgroups: &'a mut CgroupNames,
    pub profile: Profile,
    pub now_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub subject: ProcessKey,
    pub files: Vec<FileKey>,
    pub ports: Vec<(Proto, u16)>,
    pub proposals: Vec<Proposal>,
    /// Human-readable facts for the decision log (untrusted strings inside).
    pub evidence: Vec<(String, String)>,
    /// Weak on its own; raises a case to critical together with another finding.
    pub second_signal: bool,
    /// Shells above the subject to freeze with it, without what else runs
    /// below them (`Action::FreezeProcess::scripts`).
    pub scripts: Vec<ProcessKey>,
}

pub trait Module: Send {
    fn manifest(&self) -> &Manifest;
    fn on_event(&mut self, ev: &Event, ctx: &mut Ctx) -> Vec<Finding>;
    /// Judges a process that was already running when Vigil started (from
    /// the snapshot). Findings only notify.
    fn judge_running(&mut self, _key: ProcessKey, _ctx: &mut Ctx) -> Vec<Finding> {
        Vec::new()
    }
}
