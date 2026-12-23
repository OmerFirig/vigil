// SPDX-License-Identifier: Apache-2.0
#![allow(dead_code)]
use std::collections::{HashMap, HashSet};
use vigil_arbiter::*;
use vigil_proto::ipc::Mode;
use vigil_proto::*;

pub const SEC: u64 = 1_000_000_000;

pub fn pk(pid: u32) -> ProcessKey {
    ProcessKey { pid, start_time_ns: u64::from(pid) * 10 }
}

pub fn fk(ino: u64) -> FileKey {
    FileKey { dev: 1, ino, generation: 0, ctime_sec: 0, ctime_nsec: 0, subvol: 0 }
}

pub fn policy(mode: Mode, ceiling: Level) -> Policy {
    Policy { mode, ceiling, per_type_per_min: 10, per_source_per_min: 100, per_case: 5 }
}

pub fn grants() -> HashMap<String, ModuleGrant> {
    HashMap::from([(
        "behaviour".to_string(),
        ModuleGrant {
            proposes: vec![ActionKind::Notify, ActionKind::FreezeProcess, ActionKind::KillProcessTree, ActionKind::DenyExec, ActionKind::DenyBind],
            max_level: Level::Full,
        },
    )])
}

pub fn entities(pids: &[u32], files: &[u64], ports: &[u16]) -> CaseEntities {
    CaseEntities {
        processes: pids.iter().map(|&p| pk(p)).collect(),
        files: files.iter().map(|&i| fk(i)).collect(),
        ports: ports.iter().map(|&p| (Proto::Tcp, p)).collect(),
        addrs: Default::default(),
    }
}

pub fn proposal(action: ActionKind, target: Target) -> Proposal {
    Proposal { module: "behaviour".into(), action, target, rule_ceiling: Level::Full }
}

pub fn none_protected() -> Protected {
    Protected { processes: HashSet::new(), conditional: HashSet::new(), files: HashSet::new(), ports: HashSet::new(), addrs: Vec::new() }
}
