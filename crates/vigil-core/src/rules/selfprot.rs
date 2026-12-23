// SPDX-License-Identifier: Apache-2.0
//! Self-protection findings (spec 2C): the kernel refused a signal or a
//! ptrace attach aimed at a Vigil daemon. Notify only: an administrator
//! typing `kill` is the common case, and the refusal already protected
//! Vigil. With any other finding the case turns critical (second signal).

use crate::module::{Ctx, Finding, Manifest, Module, Severity};
use vigil_arbiter::{ActionKind, Level, Proposal, Target};
use vigil_proto::{Event, EventKind, TamperOp};

pub const MODULE: &str = "self_protection";
pub const RULE: &str = "vigil_tamper";
pub const TITLE_EN: &str = "A process tried to stop or inject into Vigil (refused)";
pub const TITLE_TR: &str = "Bir süreç Vigil'i durdurmaya ya da içine kod enjekte etmeye çalıştı (engellendi)";
const PROPOSES: &[ActionKind] = &[ActionKind::Notify];

pub struct SelfProtectModule {
    manifest: Manifest,
}

impl Default for SelfProtectModule {
    fn default() -> Self {
        SelfProtectModule { manifest: Manifest { name: MODULE, version: env!("CARGO_PKG_VERSION"), proposes: PROPOSES, max_level: Level::Notify } }
    }
}

impl Module for SelfProtectModule {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn on_event(&mut self, ev: &Event, ctx: &mut Ctx) -> Vec<Finding> {
        let EventKind::Tamper(t) = &ev.kind else { return Vec::new() };
        let subject = ev.process.key();
        let image = ctx.tree.get(subject).and_then(|p| p.image.as_ref()).map(|i| i.path.clone()).unwrap_or_default();
        let what = match t.op {
            TamperOp::Signal => format!("signal {} to pid {}", t.detail, t.target_pid),
            TamperOp::Ptrace => format!("ptrace (mode {:#x}) of pid {}", t.detail, t.target_pid),
            TamperOp::Bpf => format!("opening Vigil BPF object {}", t.detail),
            TamperOp::Cgroup if t.detail == 0 => "writing to a control file of Vigil's cgroup".into(),
            TamperOp::Cgroup => format!("moving pid {} out of Vigil's cgroup", t.target_pid),
            TamperOp::Limit => format!("changing the limits or priority of pid {}", t.target_pid),
        };
        let key = if matches!(t.op, TamperOp::Cgroup) && t.detail != 0 { "not refused" } else { "refused" };
        vec![Finding {
            rule_id: RULE,
            severity: Severity::High,
            subject,
            files: Vec::new(),
            ports: Vec::new(),
            proposals: vec![Proposal { module: MODULE.into(), action: ActionKind::Notify, target: Target::None, rule_ceiling: Level::Notify }],
            evidence: vec![(key.into(), what), ("image".into(), image), ("comm".into(), ev.process.comm.clone())],
            second_signal: true, scripts: Vec::new(),
        }]
    }
}
