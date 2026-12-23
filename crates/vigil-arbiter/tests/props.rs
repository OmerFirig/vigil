// SPDX-License-Identifier: Apache-2.0
mod common;
use common::*;
use proptest::prelude::*;
use std::collections::HashSet;
use vigil_arbiter::*;
use vigil_proto::ipc::Mode;
use vigil_proto::*;

fn level() -> impl Strategy<Value = Level> {
    prop_oneof![Just(Level::Observe), Just(Level::Notify), Just(Level::Contain), Just(Level::Remediate), Just(Level::Full)]
}

fn action() -> impl Strategy<Value = ActionKind> {
    prop_oneof![
        Just(ActionKind::Notify),
        Just(ActionKind::FreezeProcess),
        Just(ActionKind::KillProcessTree),
        Just(ActionKind::DenyExec),
        Just(ActionKind::DenyBind)
    ]
}

fn target() -> impl Strategy<Value = Target> {
    prop_oneof![
        prop::collection::vec(0u32..8, 0..4).prop_map(|v| Target::Processes(v.into_iter().map(pk).collect())),
        (0u64..8).prop_map(|i| Target::File(fk(i))),
        (0u16..8).prop_map(|p| Target::Port(Proto::Tcp, p)),
        Just(Target::None),
    ]
}

fn prop_proposal() -> impl Strategy<Value = Proposal> {
    (action(), target(), level(), prop_oneof![Just("behaviour"), Just("other")]).prop_map(|(action, target, rule_ceiling, m)| Proposal {
        module: m.into(),
        action,
        target,
        rule_ceiling,
    })
}

fn scenario() -> impl Strategy<Value = (Level, CaseEntities, HashSet<u32>, Vec<Proposal>, bool)> {
    (
        level(),
        prop::collection::hash_set(0u32..8, 0..8),
        prop::collection::hash_set(0u64..8, 0..8),
        prop::collection::hash_set(0u16..8, 0..8),
        prop::collection::hash_set(0u32..8, 0..4),
        prop::collection::vec(prop_proposal(), 0..12),
        any::<bool>(),
    )
        .prop_map(|(ceiling, pids, files, ports, protected, proposals, shadow)| {
            let ents = CaseEntities {
                processes: pids.iter().map(|&p| pk(p)).collect(),
                files: files.iter().map(|&i| fk(i)).collect(),
                ports: ports.iter().map(|&p| (Proto::Tcp, p)).collect(),
                addrs: Default::default(),
            };
            (ceiling, ents, protected, proposals, shadow)
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn invariants_hold((ceiling, ents, protected, proposals, shadow) in scenario()) {
        let mode = if shadow { Mode::Shadow } else { Mode::Enforce };
        let mut a = Arbiter::new(Policy { mode, ceiling, per_type_per_min: 3, per_source_per_min: 100, per_case: 4 });
        let prot = Protected { processes: protected.iter().map(|&p| pk(p)).collect(), files: HashSet::new(), ports: HashSet::new(), ..Protected::default() };
        let d = a.decide(SEC, 1, &ents, &grants(), &prot, &proposals);

        // approved + rejected + approval_required == input
        prop_assert_eq!(d.approved.len() + d.rejected.len() + d.approval_required.len(), proposals.len());
        prop_assert_eq!(d.shadow, shadow);
        for p in d.approved.iter().chain(d.approval_required.iter()) {
            // never_exceeds_ceiling
            prop_assert!(p.action.required_level() <= ceiling.min(p.rule_ceiling));
            // never_approves_unknown_entity / never_approves_protected
            match &p.target {
                Target::Processes(v) => {
                    prop_assert!(!v.is_empty());
                    for k in v {
                        prop_assert!(ents.processes.contains(k));
                        prop_assert!(!prot.processes.contains(k));
                    }
                }
                Target::File(f) => prop_assert!(ents.files.contains(f)),
                Target::Port(pr, port) => prop_assert!(ents.ports.contains(&(*pr, *port))),
                Target::Addr(a) => prop_assert!(ents.addrs.contains(a)),
                Target::None => prop_assert_eq!(p.action, ActionKind::Notify),
            }
            prop_assert_eq!(p.module.as_str(), "behaviour");
        }
    }
}
