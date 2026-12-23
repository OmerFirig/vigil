// SPDX-License-Identifier: Apache-2.0
use vigil_arbiter::{ActionKind, Level, Proposal, Target};
use vigil_core::case::Cases;
use vigil_core::module::{Finding, Severity};
use vigil_core::protect::protected;
use vigil_core::tree::ProcessTree;
use vigil_proto::*;

const SEC: u64 = 1_000_000_000;

fn k(pid: u32) -> ProcessKey {
    ProcessKey { pid, start_time_ns: u64::from(pid) * 100 }
}

fn snap(t: &mut ProcessTree, pid: u32, parent: u32, path: &str) {
    snap_uid(t, pid, parent, path, 0, false);
}

fn snap_uid(t: &mut ProcessTree, pid: u32, parent: u32, path: &str, uid: u32, foreign: bool) {
    t.apply(&Event {
        schema: SCHEMA_VERSION.into(),
        seq: 0,
        boot_ns: 1,
        process: ProcessRef { pid, tid: pid, start_time_ns: u64::from(pid) * 100, uid, gid: 0, cgroup_id: 1, comm: "x".into() },
        kind: EventKind::Snapshot(SnapshotEvent {
            parent: k(parent),
            image: Image { path: path.into(), path_truncated: false, file: fk(u64::from(pid)), flags: FileFlags { other_mnt_ns: foreign, ..FileFlags::default() } },
            argv: vec![],
            argv_truncated: false,
        }),
    });
}

fn fk(ino: u64) -> FileKey {
    FileKey { dev: 1, ino, generation: 0, ctime_sec: 0, ctime_nsec: 0, subvol: 0 }
}

fn finding(rule_id: &'static str, sev: Severity, subject: u32) -> Finding {
    Finding {
        rule_id,
        severity: sev,
        subject: k(subject),
        files: vec![],
        ports: vec![],
        proposals: vec![Proposal { module: "behaviour".into(), action: ActionKind::FreezeProcess, target: Target::Processes(vec![k(subject)]), rule_ceiling: Level::Full }],
        evidence: vec![],
        second_signal: false, scripts: Vec::new(),
    }
}

fn tree() -> ProcessTree {
    let mut t = ProcessTree::new(60 * SEC, 1000);
    snap(&mut t, 1, 0, "/usr/lib/systemd/systemd");
    snap(&mut t, 10, 1, "/usr/sbin/nginx");
    snap(&mut t, 11, 10, "/bin/sh");
    snap(&mut t, 12, 11, "/usr/bin/curl");
    snap(&mut t, 20, 1, "/usr/bin/other");
    t
}

#[test]
fn findings_in_same_tree_join() {
    let t = tree();
    let mut c = Cases::new(60 * SEC, 1);
    let a = c.ingest(finding("server_spawns_shell", Severity::Critical, 11), &t, SEC);
    let b = c.ingest(finding("shell_connects_out", Severity::High, 12), &t, 2 * SEC);
    let d = c.ingest(finding("x", Severity::High, 10), &t, 3 * SEC);
    assert_eq!(a, 1);
    assert_eq!(a, b, "descendant joins");
    assert_eq!(a, d, "ancestor joins");
    assert_eq!(c.get(a).unwrap().findings.len(), 3);
}

#[test]
fn unrelated_findings_split() {
    let t = tree();
    let mut c = Cases::new(60 * SEC, 1);
    let a = c.ingest(finding("a", Severity::High, 11), &t, SEC);
    let b = c.ingest(finding("b", Severity::High, 20), &t, SEC);
    assert_ne!(a, b);
    assert_eq!(c.open(SEC).len(), 2);
}

#[test]
fn window_expiry_opens_new_case() {
    let t = tree();
    let mut c = Cases::new(60 * SEC, 5);
    let a = c.ingest(finding("a", Severity::High, 11), &t, SEC);
    let b = c.ingest(finding("a", Severity::High, 11), &t, 62 * SEC);
    assert_eq!(a, 5);
    assert_eq!(b, 6);
    assert_eq!(c.active_ids(62 * SEC), vec![6]);
}

#[test]
fn second_signal_raises_to_critical() {
    let t = tree();
    let mut c = Cases::new(60 * SEC, 1);
    let mut weak = finding("server_spawns_shell", Severity::Medium, 11);
    weak.second_signal = true;
    let id = c.ingest(weak, &t, SEC);
    assert_eq!(c.get(id).unwrap().severity, Severity::Medium);
    c.ingest(finding("shell_connects_out", Severity::High, 11), &t, 2 * SEC);
    assert_eq!(c.get(id).unwrap().severity, Severity::Critical);
}

#[test]
fn entities_collect_processes_files_ports() {
    let t = tree();
    let mut c = Cases::new(60 * SEC, 1);
    let mut f = finding("a", Severity::High, 11);
    f.files.push(fk(99));
    f.ports.push((Proto::Tcp, 4444));
    f.proposals.push(Proposal { module: "behaviour".into(), action: ActionKind::KillProcessTree, target: Target::Processes(vec![k(11), k(12)]), rule_ceiling: Level::Full });
    let id = c.ingest(f, &t, SEC);
    let e = &c.get(id).unwrap().entities;
    assert!(e.processes.contains(&k(11)) && e.processes.contains(&k(12)));
    assert!(e.files.contains(&fk(99)));
    assert!(e.ports.contains(&(Proto::Tcp, 4444)));
}

#[test]
fn old_cases_are_pruned_to_cap() {
    let t = tree();
    let mut c = Cases::new(SEC, 1);
    for i in 0..10u64 {
        c.ingest(finding("a", Severity::High, 20), &t, i * 10 * SEC);
    }
    assert_eq!(c.prune(3, 95 * SEC), (1..=7).collect::<Vec<u64>>(), "returns the removed ids");
    assert_eq!(c.len(), 3);
    assert!(c.get(10).is_some() && c.get(1).is_none());
}

#[test]
fn prune_never_evicts_an_open_case_while_closed_ones_remain() {
    let t = tree();
    let mut c = Cases::new(60 * SEC, 1);
    let open = c.ingest(finding("a", Severity::High, 11), &t, 0); // id 1, the oldest id
    let mut n = 0;
    for i in 1..=5u64 {
        // ids 2..6: unrelated processes, each in its own case
        let mut f = finding("b", Severity::High, 20);
        f.subject = ProcessKey { pid: 1000 + i as u32, start_time_ns: i };
        n += 1;
        c.ingest(f, &t, i * SEC);
    }
    assert_eq!(n, 5);
    c.ingest(finding("a", Severity::High, 11), &t, 50 * SEC);
    c.ingest(finding("a", Severity::High, 11), &t, 100 * SEC); // case 1 stays active
    let removed = c.prune(3, 101 * SEC);
    assert!(c.get(open).is_some(), "an attacker flooding findings must not evict the open case");
    assert_eq!(removed, vec![2, 3, 4]);
}

#[test]
fn protected_includes_pid1_own_and_sessions() {
    let mut t = tree();
    snap(&mut t, 30, 1, "/usr/bin/vigil-core");
    snap(&mut t, 40, 1, "/usr/lib/systemd/systemd-logind");
    snap(&mut t, 41, 1, "/usr/bin/sway");
    snap(&mut t, 42, 1, "/usr/bin/whatever");
    let p = protected(&t, &[30], &[41], &["/usr/bin/what*".into()]);
    for pid in [1, 30, 40, 41, 42] {
        assert!(p.processes.contains(&k(pid)), "pid {pid}");
    }
    assert!(!p.processes.contains(&k(10)));
    assert!(!p.processes.contains(&k(11)));
}

#[test]
fn sshd_session_child_not_protected() {
    let mut t = tree();
    snap(&mut t, 50, 1, "/usr/sbin/sshd");
    snap(&mut t, 51, 50, "/usr/sbin/sshd");
    snap(&mut t, 52, 51, "/bin/bash");
    let p = protected(&t, &[], &[], &[]);
    assert!(p.processes.contains(&k(50)), "the listener");
    assert!(!p.processes.contains(&k(51)), "a session process");
    assert!(!p.processes.contains(&k(52)));
}

#[test]
fn protected_by_path_also_protects_the_executable_file() {
    let mut t = tree();
    snap(&mut t, 60, 1, "/opt/app/bin/app");
    let p = protected(&t, &[], &[], &["/opt/app/bin/app".into()]);
    assert!(p.files.contains(&fk(60)));
    assert!(!p.files.contains(&fk(10)), "nginx's binary is not protected");
}

#[test]
fn path_protection_cannot_be_borrowed_by_users() {
    let mut t = tree();
    snap_uid(&mut t, 90, 1, "/usr/bin/Xwayland", 1000, false); // a user's own Xwayland :9
    snap_uid(&mut t, 91, 1, "/usr/lib/systemd/systemd-journald", 0, false);
    snap_uid(&mut t, 92, 1, "/opt/app/bin/app", 1000, true); // configured path, but from a private mount namespace
    snap_uid(&mut t, 93, 1, "/opt/app/bin/app", 1000, false); // configured path, real
    let p = protected(&t, &[], &[], &["/opt/app/bin/app".into()]);
    assert!(!p.processes.contains(&k(90)), "built-in paths protect only root processes");
    assert!(p.processes.contains(&k(91)));
    assert!(!p.processes.contains(&k(92)), "a disguised path is not protected");
    assert!(p.processes.contains(&k(93)), "admin-configured paths protect any uid");
}

#[test]
fn a_case_keeps_a_bounded_number_of_findings() {
    // Audit 2026-12-11 M-1: a flood of findings grew one case without
    // bound and made every decision slower.
    let mut t = ProcessTree::new(60 * SEC, 1000);
    snap(&mut t, 10, 1, "/tmp/x");
    let mut c = Cases::new(60 * SEC, 1);
    let mut id = 0;
    for i in 0..1000u64 {
        id = c.ingest(finding("file_access", Severity::Medium, 10), &t, SEC + i);
    }
    let case = c.get(id).unwrap();
    assert_eq!(case.findings.len(), vigil_core::case::MAX_FINDINGS);
    assert_eq!(case.more_findings, 1000 - vigil_core::case::MAX_FINDINGS as u64);
    let id = c.ingest(finding("reverse_shell", Severity::High, 10), &t, 2 * SEC);
    assert!(c.get(id).unwrap().findings.iter().any(|f| f.rule_id == "reverse_shell"), "a new rule is kept past the cap");
}
