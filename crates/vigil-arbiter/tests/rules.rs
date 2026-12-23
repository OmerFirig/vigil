// SPDX-License-Identifier: Apache-2.0
mod common;
use common::*;
use std::collections::HashSet;
use vigil_arbiter::*;
use vigil_proto::ipc::Mode;
use vigil_proto::*;

fn decide_one(a: &mut Arbiter, ents: &CaseEntities, prot: &Protected, p: Proposal) -> Decision {
    a.decide(SEC, 1, ents, &grants(), prot, &[p])
}

#[test]
fn approves_valid_freeze() {
    let mut a = Arbiter::new(policy(Mode::Enforce, Level::Remediate));
    let d = decide_one(&mut a, &entities(&[5], &[], &[]), &none_protected(), proposal(ActionKind::FreezeProcess, Target::Processes(vec![pk(5)])));
    assert_eq!(d.approved.len(), 1);
    assert!(d.rejected.is_empty() && d.approval_required.is_empty() && !d.shadow);
}

#[test]
fn rejects_undeclared_action() {
    let mut a = Arbiter::new(policy(Mode::Enforce, Level::Full));
    let mut p = proposal(ActionKind::FreezeProcess, Target::Processes(vec![pk(5)]));
    p.module = "stranger".into();
    let d = decide_one(&mut a, &entities(&[5], &[], &[]), &none_protected(), p);
    assert_eq!(d.rejected[0].1, Check::Catalogue);
    let mut g = grants();
    g.get_mut("behaviour").unwrap().proposes = vec![ActionKind::Notify];
    let d = a.decide(SEC, 1, &entities(&[5], &[], &[]), &g, &none_protected(), &[proposal(ActionKind::FreezeProcess, Target::Processes(vec![pk(5)]))]);
    assert_eq!(d.rejected[0].1, Check::Catalogue);
}

#[test]
fn rejects_invented_target() {
    let mut a = Arbiter::new(policy(Mode::Enforce, Level::Full));
    let ents = entities(&[5], &[7], &[80]);
    for t in [
        Target::Processes(vec![pk(5), pk(6)]),
        Target::Processes(vec![]),
        Target::File(fk(8)),
        Target::Port(Proto::Tcp, 81),
        Target::Port(Proto::Udp, 80),
    ] {
        let action = match &t {
            Target::File(_) => ActionKind::DenyExec,
            Target::Port(..) => ActionKind::DenyBind,
            _ => ActionKind::FreezeProcess,
        };
        let d = decide_one(&mut a, &ents, &none_protected(), proposal(action, t.clone()));
        assert_eq!(d.rejected.first().map(|r| r.1), Some(Check::EntityExists), "{t:?}");
    }
    let d = decide_one(&mut a, &ents, &none_protected(), proposal(ActionKind::FreezeProcess, Target::File(fk(7))));
    assert_eq!(d.rejected[0].1, Check::EntityExists, "target kind must fit the action");
}

#[test]
fn rejects_protected_target_anywhere_in_list() {
    let mut a = Arbiter::new(policy(Mode::Enforce, Level::Full));
    let prot = Protected { processes: HashSet::from([pk(7)]), files: HashSet::new(), ports: HashSet::new(), ..Protected::default() };
    let d = decide_one(&mut a, &entities(&[5, 6, 7], &[], &[]), &prot, proposal(ActionKind::KillProcessTree, Target::Processes(vec![pk(5), pk(6), pk(7)])));
    assert_eq!(d.rejected[0].1, Check::NotProtected);
}

#[test]
fn ceiling_is_min_of_policy_rule_module() {
    let ents = entities(&[5], &[], &[]);
    let freeze = || proposal(ActionKind::FreezeProcess, Target::Processes(vec![pk(5)]));
    let mut a = Arbiter::new(policy(Mode::Enforce, Level::Notify));
    assert_eq!(decide_one(&mut a, &ents, &none_protected(), freeze()).rejected[0].1, Check::ProfileCeiling);
    let mut a = Arbiter::new(policy(Mode::Enforce, Level::Full));
    let mut p = freeze();
    p.rule_ceiling = Level::Notify;
    assert_eq!(decide_one(&mut a, &ents, &none_protected(), p).rejected[0].1, Check::ProfileCeiling);
    let mut g = grants();
    g.get_mut("behaviour").unwrap().max_level = Level::Observe;
    let d = a.decide(SEC, 1, &ents, &g, &none_protected(), &[freeze()]);
    assert_eq!(d.rejected[0].1, Check::ProfileCeiling);
}

#[test]
fn kill_needs_remediate() {
    let ents = entities(&[5], &[], &[]);
    let kill = || proposal(ActionKind::KillProcessTree, Target::Processes(vec![pk(5)]));
    let mut a = Arbiter::new(policy(Mode::Enforce, Level::Contain));
    assert_eq!(decide_one(&mut a, &ents, &none_protected(), kill()).rejected[0].1, Check::ProfileCeiling);
    let mut a = Arbiter::new(policy(Mode::Enforce, Level::Remediate));
    assert_eq!(decide_one(&mut a, &ents, &none_protected(), kill()).approved.len(), 1);
    assert_eq!(ActionKind::DenyExec.required_level(), Level::Contain);
    assert_eq!(ActionKind::Notify.required_level(), Level::Notify);
}

#[test]
fn rate_limit_per_type_moves_to_approval_required() {
    let mut a = Arbiter::new(Policy { mode: Mode::Enforce, ceiling: Level::Full, per_type_per_min: 2, per_source_per_min: 100, per_case: 100 });
    let ents = entities(&[5], &[], &[]);
    let freeze = || proposal(ActionKind::FreezeProcess, Target::Processes(vec![pk(5)]));
    for case in 1..=2 {
        assert_eq!(a.decide(SEC, case, &ents, &grants(), &none_protected(), &[freeze()]).approved.len(), 1);
    }
    let d = a.decide(2 * SEC, 3, &ents, &grants(), &none_protected(), &[freeze()]);
    assert_eq!(d.approval_required.len(), 1);
    assert!(d.approved.is_empty());
    let d = a.decide(62 * SEC, 4, &ents, &grants(), &none_protected(), &[freeze()]);
    assert_eq!(d.approved.len(), 1, "window slides after 60 s");
}

#[test]
fn rate_limit_per_case() {
    let mut a = Arbiter::new(Policy { mode: Mode::Enforce, ceiling: Level::Full, per_type_per_min: 100, per_source_per_min: 100, per_case: 2 });
    let ents = entities(&[5], &[7], &[]);
    let ps = [
        proposal(ActionKind::FreezeProcess, Target::Processes(vec![pk(5)])),
        proposal(ActionKind::DenyExec, Target::File(fk(7))),
        proposal(ActionKind::KillProcessTree, Target::Processes(vec![pk(5)])),
    ];
    let d = a.decide(SEC, 9, &ents, &grants(), &none_protected(), &ps);
    assert_eq!(d.approved.len(), 2);
    assert_eq!(d.approval_required.len(), 1);
    assert_eq!(d.approval_required[0].action, ActionKind::KillProcessTree);
}

#[test]
fn notify_is_not_rate_limited_and_needs_no_target() {
    let mut a = Arbiter::new(Policy { mode: Mode::Enforce, ceiling: Level::Full, per_type_per_min: 0, per_source_per_min: 100, per_case: 0 });
    let d = decide_one(&mut a, &entities(&[], &[], &[]), &none_protected(), proposal(ActionKind::Notify, Target::None));
    assert_eq!(d.approved.len(), 1);
}

#[test]
fn shadow_marks_decision() {
    let mut a = Arbiter::new(policy(Mode::Shadow, Level::Full));
    let d = decide_one(&mut a, &entities(&[5], &[], &[]), &none_protected(), proposal(ActionKind::FreezeProcess, Target::Processes(vec![pk(5)])));
    assert!(d.shadow);
    assert_eq!(d.approved.len(), 1, "approved lists what would run");
    a.set_mode(Mode::Enforce);
    let d = decide_one(&mut a, &entities(&[5], &[], &[]), &none_protected(), proposal(ActionKind::FreezeProcess, Target::Processes(vec![pk(5)])));
    assert!(!d.shadow);
}

#[test]
fn levels_are_ordered() {
    assert!(Level::Observe < Level::Notify && Level::Notify < Level::Contain && Level::Contain < Level::Remediate && Level::Remediate < Level::Full);
}

#[test]
fn rejects_protected_file() {
    let mut a = Arbiter::new(policy(Mode::Enforce, Level::Full));
    let prot = Protected { processes: HashSet::new(), files: HashSet::from([fk(7)]), ports: HashSet::new(), ..Protected::default() };
    let d = decide_one(&mut a, &entities(&[], &[7], &[]), &prot, proposal(ActionKind::DenyExec, Target::File(fk(7))));
    assert_eq!(d.rejected[0].1, Check::NotProtected);
}

#[test]
fn rejects_protected_port_and_block_port_needs_contain() {
    let mut a = Arbiter::new(policy(Mode::Enforce, Level::Full));
    let prot = Protected { ports: HashSet::from([(Proto::Tcp, 22)]), ..Protected::default() };
    let mut g = grants();
    g.get_mut("behaviour").unwrap().proposes.push(ActionKind::BlockPort);
    let d = a.decide(SEC, 1, &entities(&[], &[], &[22]), &g, &prot, &[proposal(ActionKind::BlockPort, Target::Port(Proto::Tcp, 22))]);
    assert_eq!(d.rejected[0].1, Check::NotProtected);
    assert_eq!(ActionKind::BlockPort.required_level(), Level::Contain);
}

#[test]
fn owner_protected_addresses_are_never_blocked() {
    let mut a = Arbiter::new(policy(Mode::Enforce, Level::Full));
    let prot = Protected { addrs: vec![("203.0.113.0".parse().unwrap(), 24), ("2001:db8:0:1::10".parse().unwrap(), 128)], ..Protected::default() };
    let mut g = grants();
    g.get_mut("behaviour").unwrap().proposes.push(ActionKind::BlockAddr);
    let try_block = |a: &mut Arbiter, s: &str| {
        let addr: std::net::IpAddr = s.parse().unwrap();
        let mut ents = entities(&[], &[], &[]);
        ents.addrs.insert(addr);
        a.decide(SEC, 1, &ents, &g, &prot, &[proposal(ActionKind::BlockAddr, Target::Addr(addr))])
    };
    assert_eq!(try_block(&mut a, "203.0.113.9").rejected[0].1, Check::NotProtected);
    // The /64 of this address covers a protected host.
    assert_eq!(try_block(&mut a, "2001:db8:0:1::99").rejected[0].1, Check::NotProtected);
    assert_eq!(try_block(&mut a, "198.51.100.7").approved.len(), 1);
}

#[test]
fn repeated_containment_of_one_attack_source_is_not_rate_limited() {
    // VM test 87: a compromised server ran a dozen techniques; after ten
    // freezes the rest went to approval_required and ran free. The limit
    // guards against Vigil acting on many unrelated programs; it counts
    // distinct sources, so one attacker cannot exhaust it to hide a payload.
    let mut a = Arbiter::new(Policy { mode: Mode::Enforce, ceiling: Level::Full, per_type_per_min: 2, per_source_per_min: 100, per_case: 100 });
    let ents = entities(&[5], &[], &[]);
    let freeze = || proposal(ActionKind::FreezeProcess, Target::Processes(vec![pk(5)]));
    for case in 1..=6 {
        let d = a.decide_from(SEC, case, Some(Source::new("unit:a", "r")), &ents, &grants(), &none_protected(), &[freeze()]);
        assert_eq!(d.approved.len(), 1, "case {case} from the same source");
    }
    assert_eq!(a.decide_from(SEC, 7, Some(Source::new("unit:b", "r")), &ents, &grants(), &none_protected(), &[freeze()]).approved.len(), 1, "second source");
    let d = a.decide_from(SEC, 8, Some(Source::new("unit:c", "r")), &ents, &grants(), &none_protected(), &[freeze()]);
    assert_eq!(d.approval_required.len(), 1, "a third distinct source in a minute is over the limit");
    assert_eq!(a.decide_from(SEC, 9, Some(Source::new("unit:a", "r")), &ents, &grants(), &none_protected(), &[freeze()]).approved.len(), 1, "a known source still is contained");
}

#[test]
fn one_source_has_a_ceiling_too() {
    // Review I3: without it one bad rule could act without limit on a
    // desktop (one source: the user) or a server (one source: cron).
    let mut a = Arbiter::new(Policy { mode: Mode::Enforce, ceiling: Level::Full, per_type_per_min: 10, per_source_per_min: 3, per_case: 100 });
    let ents = entities(&[5], &[], &[]);
    let freeze = || proposal(ActionKind::FreezeProcess, Target::Processes(vec![pk(5)]));
    for case in 1..=3 {
        assert_eq!(a.decide_from(SEC, case, Some(Source::new("user:1000", "decoy")), &ents, &grants(), &none_protected(), &[freeze()]).approved.len(), 1);
    }
    let d = a.decide_from(SEC, 4, Some(Source::new("user:1000", "decoy")), &ents, &grants(), &none_protected(), &[freeze()]);
    assert_eq!(d.approval_required.len(), 1, "the fourth from one source in a minute");
}

#[test]
fn the_ceiling_of_one_rule_never_holds_another_rule() {
    // Audit 2026-12-11 I-1: decoys of one rule from a user's session used
    // up the ceiling and the payload (another rule) ran uncontained.
    let mut a = Arbiter::new(Policy { mode: Mode::Enforce, ceiling: Level::Full, per_type_per_min: 10, per_source_per_min: 3, per_case: 100 });
    let ents = entities(&[5], &[], &[]);
    let freeze = || proposal(ActionKind::FreezeProcess, Target::Processes(vec![pk(5)]));
    for case in 1..=4 {
        a.decide_from(SEC, case, Some(Source::new("user:1000", "decoy")), &ents, &grants(), &none_protected(), &[freeze()]);
    }
    let d = a.decide_from(SEC, 5, Some(Source::new("user:1000", "payload")), &ents, &grants(), &none_protected(), &[freeze()]);
    assert_eq!(d.approved.len(), 1, "another rule of the same source is contained");
    let d = a.decide_from(SEC, 6, Some(Source::new("unit:x", "y")), &ents, &grants(), &none_protected(), &[freeze()]);
    assert_eq!(d.approved.len(), 1, "one origin with two rules counts once among distinct sources");
}

#[test]
fn conditional_protection_holds_instead_of_refusing() {
    let mut a = Arbiter::new(policy(Mode::Enforce, Level::Full));
    let mut prot = none_protected();
    prot.processes.insert(pk(10));
    let p = proposal(ActionKind::FreezeProcess, Target::Processes(vec![pk(10)]));
    let d = a.decide(1, 1, &entities(&[10], &[], &[]), &grants(), &prot, std::slice::from_ref(&p));
    assert_eq!((d.rejected.len(), d.approval_required.len()), (1, 0));
    assert!(a.recheck(&p, &entities(&[10], &[], &[]), &grants(), &prot).is_err());
    prot.conditional.insert(pk(10));
    let d = a.decide(2, 1, &entities(&[10], &[], &[]), &grants(), &prot, std::slice::from_ref(&p));
    assert_eq!((d.approved.len(), d.rejected.len(), d.approval_required.len()), (0, 0, 1));
    assert!(a.recheck(&p, &entities(&[10], &[], &[]), &grants(), &prot).is_ok());
}
