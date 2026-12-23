// SPDX-License-Identifier: Apache-2.0
use vigil_core::cgroups::CgroupNames;
use vigil_core::recent::RecentEvents;
use vigil_core::tree::ProcessTree;
use vigil_proto::*;

const SEC: u64 = 1_000_000_000;

fn k(pid: u32, start: u64) -> ProcessKey {
    ProcessKey { pid, start_time_ns: start }
}

fn ev(p: ProcessKey, boot_ns: u64, kind: EventKind) -> Event {
    Event {
        schema: SCHEMA_VERSION.into(),
        seq: 0,
        boot_ns,
        process: ProcessRef { pid: p.pid, tid: p.pid, start_time_ns: p.start_time_ns, uid: 1000, gid: 1000, cgroup_id: 9, comm: "x".into() },
        kind,
    }
}

fn image(path: &str) -> Image {
    Image { path: path.into(), path_truncated: false, file: FileKey { dev: 1, ino: 2, generation: 0, ctime_sec: 0, ctime_nsec: 0, subvol: 0 }, flags: FileFlags::default() }
}

fn fork(parent: ProcessKey, child: ProcessKey, t: u64) -> Event {
    ev(parent, t, EventKind::Fork(ForkEvent { child, shares: false }))
}

fn exec(p: ProcessKey, parent: ProcessKey, path: &str, t: u64) -> Event {
    ev(p, t, EventKind::Exec(ExecEvent {
        filename: path.into(),
        image: image(path),
        interpreter: None,
        argv: vec![path.into(), "-x".into()],
        argv_truncated: false,
        parent,
        verdict: Verdict::Allowed,
            stdin: Default::default(), stdout: Default::default(),
        }))
}

fn exit(p: ProcessKey, t: u64) -> Event {
    ev(p, t, EventKind::Exit(ExitEvent { exit_code: 0 }))
}

fn snapshot(p: ProcessKey, parent: ProcessKey, path: &str) -> Event {
    ev(p, 1, EventKind::Snapshot(SnapshotEvent { parent, image: image(path), argv: vec![path.into()], argv_truncated: false }))
}

fn tree() -> ProcessTree {
    ProcessTree::new(60 * SEC, 10_000)
}

#[test]
fn fork_exec_exit_builds_entry() {
    let mut t = tree();
    let (p, c) = (k(10, 1), k(11, 2));
    t.apply(&snapshot(p, k(1, 0), "/usr/bin/bash"));
    t.apply(&fork(p, c, 5));
    assert_eq!(t.get(c).unwrap().parent, Some(p));
    assert_eq!(t.get(c).unwrap().image.as_ref().unwrap().path, "/usr/bin/bash", "a fork runs the parent's image until exec");
    t.apply(&exec(c, p, "/usr/bin/curl", 6));
    let e = t.get(c).unwrap();
    assert_eq!(e.image.as_ref().unwrap().path, "/usr/bin/curl");
    assert_eq!(e.argv, vec!["/usr/bin/curl".to_string(), "-x".into()]);
    assert_eq!(e.exited_at_ns, None);
    t.apply(&exit(c, 7));
    assert_eq!(t.get(c).unwrap().exited_at_ns, Some(7));
}

#[test]
fn denied_exec_does_not_change_image() {
    let mut t = tree();
    let p = k(10, 1);
    t.apply(&snapshot(p, k(1, 0), "/usr/bin/bash"));
    let mut e = exec(p, k(1, 0), "/tmp/evil", 2);
    if let EventKind::Exec(x) = &mut e.kind {
        x.verdict = Verdict::Denied;
    }
    t.apply(&e);
    assert_eq!(t.get(p).unwrap().image.as_ref().unwrap().path, "/usr/bin/bash");
}

#[test]
fn pid_reuse_gives_distinct_entries() {
    let mut t = tree();
    t.apply(&snapshot(k(10, 1), k(1, 0), "/a"));
    t.apply(&exit(k(10, 1), 2));
    t.apply(&snapshot(k(10, 5), k(1, 0), "/b"));
    assert!(t.get(k(10, 1)).is_some());
    assert_eq!(t.live_by_pid(10).unwrap().key, k(10, 5));
    assert_eq!(t.len(), 2);
}

#[test]
fn snapshot_populates_tree() {
    let mut t = tree();
    t.apply(&snapshot(k(1, 0), k(0, 0), "/sbin/init"));
    t.apply(&snapshot(k(10, 1), k(1, 0), "/usr/sbin/nginx"));
    let e = t.get(k(10, 1)).unwrap();
    assert_eq!(e.parent, Some(k(1, 0)));
    assert_eq!(e.uid, 1000);
    assert_eq!(e.cgroup_id, 9);
}

#[test]
fn exited_kept_for_grace_then_expired() {
    let mut t = tree();
    t.apply(&snapshot(k(10, 1), k(1, 0), "/a"));
    t.apply(&exit(k(10, 1), 100 * SEC));
    t.expire(159 * SEC);
    assert!(t.get(k(10, 1)).is_some());
    t.expire(161 * SEC);
    assert!(t.get(k(10, 1)).is_none());
    assert!(t.live_by_pid(10).is_none());
}

#[test]
fn exited_cap_evicts_oldest() {
    let mut t = ProcessTree::new(60 * SEC, 3);
    for i in 0..4u32 {
        t.apply(&snapshot(k(100 + i, 1), k(1, 0), "/a"));
        t.apply(&exit(k(100 + i, 1), u64::from(i) + 10));
    }
    assert!(t.get(k(100, 1)).is_none(), "oldest exited entry evicted");
    for i in 1..4 {
        assert!(t.get(k(100 + i, 1)).is_some());
    }
}

#[test]
fn ancestors_stop_at_unknown_and_max() {
    let mut t = tree();
    t.apply(&snapshot(k(2, 1), k(1, 0), "/a"));
    t.apply(&snapshot(k(3, 1), k(2, 1), "/b"));
    t.apply(&snapshot(k(4, 1), k(3, 1), "/c"));
    t.apply(&snapshot(k(5, 1), k(4, 1), "/d"));
    let paths: Vec<_> = t.ancestors(k(5, 1), 10).iter().map(|p| p.image.as_ref().unwrap().path.clone()).collect();
    assert_eq!(paths, vec!["/c", "/b", "/a"], "nearest first, stops at unknown pid 1");
    assert_eq!(t.ancestors(k(5, 1), 2).len(), 2);
}

#[test]
fn descendants_excludes_exited() {
    let mut t = tree();
    let (a, b, c, d) = (k(2, 1), k(3, 2), k(4, 3), k(5, 4));
    t.apply(&snapshot(a, k(1, 0), "/a"));
    t.apply(&fork(a, b, 2));
    t.apply(&fork(b, c, 3));
    t.apply(&fork(a, d, 4));
    t.apply(&exit(b, 5));
    let mut got = t.descendants(a);
    got.sort();
    assert_eq!(got, vec![c, d], "exited b is skipped, its live child c is kept");
}

#[test]
fn unknown_parent_is_tolerated() {
    let mut t = tree();
    let p = k(50, 7);
    t.apply(&exec(p, k(49, 1), "/usr/bin/x", 1));
    assert_eq!(t.get(p).unwrap().parent, Some(k(49, 1)));
    assert!(t.ancestors(p, 3).is_empty());
    t.apply(&exit(k(77, 1), 2)); // never seen
    t.apply(&fork(k(78, 1), k(79, 1), 3)); // unknown parent
    assert!(t.get(k(79, 1)).is_some());
}

#[test]
fn cycles_do_not_hang() {
    let mut t = tree();
    t.apply(&snapshot(k(2, 1), k(3, 1), "/a"));
    t.apply(&snapshot(k(3, 1), k(2, 1), "/b"));
    assert!(t.ancestors(k(2, 1), 100).len() <= 2);
    let _ = t.descendants(k(2, 1));
}

#[test]
fn cgroup_resolve_finds_dir_by_inode() {
    use std::os::unix::fs::MetadataExt;
    let root = std::env::temp_dir().join(format!("vigil-cg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("system.slice/nginx.service")).unwrap();
    let id = std::fs::metadata(root.join("system.slice/nginx.service")).unwrap().ino();
    let mut cg = CgroupNames::new(root.clone());
    assert_eq!(cg.resolve(id).as_deref(), Some("/system.slice/nginx.service"));
    assert_eq!(cg.resolve(u64::MAX), None);
    assert!(CgroupNames::is_system_service("/system.slice/nginx.service"));
    assert!(!CgroupNames::is_system_service("/user.slice/user-1000.slice/session-2.scope"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn recent_events_bounded() {
    let mut r = RecentEvents::new(3);
    for i in 0..5 {
        r.push(exit(k(i, 1), u64::from(i)));
    }
    let last: Vec<u64> = r.last(10).iter().map(|e| e.boot_ns).collect();
    assert_eq!(last, vec![2, 3, 4]);
    assert_eq!(r.last(1)[0].boot_ns, 4);
}

fn shared(parent: ProcessKey, child: ProcessKey, t: u64) -> Event {
    ev(parent, t, EventKind::Fork(ForkEvent { child, shares: true }))
}

#[test]
fn processes_with_one_memory_or_descriptor_table_belong_together() {
    let mut t = tree();
    let (sh, p, c, g) = (k(9, 1), k(10, 2), k(11, 3), k(12, 4));
    t.apply(&snapshot(sh, k(1, 0), "/usr/bin/bash"));
    t.apply(&fork(sh, p, 5));
    t.apply(&exec(p, sh, "/tmp/x", 6));
    t.apply(&shared(p, c, 7));
    t.apply(&shared(c, g, 8));
    assert_eq!(t.joined_root(g), p, "up to the first that shares nothing with its parent");
    assert_eq!(t.joined_root(p), p);
    // An exec gives a process its own memory and table.
    t.apply(&exec(c, p, "/usr/bin/curl", 9));
    assert_eq!(t.joined_root(c), c);
    assert_eq!(t.joined_root(g), g, "what it shared with, it left behind");
}

#[test]
fn an_exec_of_the_parent_ends_the_sharing_too() {
    let mut t = tree();
    let (p, c) = (k(10, 2), k(11, 3));
    t.apply(&snapshot(p, k(1, 0), "/tmp/x"));
    t.apply(&shared(p, c, 7));
    t.apply(&exec(p, k(1, 0), "/usr/bin/bash", 8));
    assert_eq!(t.joined_root(c), c);
}

#[test]
fn processes_stay_joined_after_the_first_one_ended() {
    let mut t = tree();
    let (p, a, b) = (k(10, 2), k(11, 3), k(12, 4));
    t.apply(&snapshot(p, k(1, 0), "/tmp/x"));
    t.apply(&shared(p, a, 7));
    t.apply(&shared(p, b, 8));
    t.apply(&exit(p, 9));
    assert_eq!((t.joined_root(a), t.joined_root(b)), (p, p));
}
