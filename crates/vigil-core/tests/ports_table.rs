// SPDX-License-Identifier: Apache-2.0
use std::net::IpAddr;
use std::path::PathBuf;
use vigil_core::ports::config::PortsConfig;
use vigil_core::ports::table::{Baseline, Class, PortTable};
use vigil_core::tree::ProcessTree;
use vigil_proto::*;

const SEC: u64 = 1_000_000_000;

fn k(pid: u32) -> ProcessKey {
    ProcessKey { pid, start_time_ns: u64::from(pid) * 100 }
}

fn ev(pid: u32, t: u64, kind: EventKind) -> Event {
    Event {
        schema: SCHEMA_VERSION.into(),
        seq: 0,
        boot_ns: t,
        process: ProcessRef { pid, tid: pid, start_time_ns: u64::from(pid) * 100, uid: 0, gid: 0, cgroup_id: 1, comm: "x".into() },
        kind,
    }
}

fn snap(tree: &mut ProcessTree, pid: u32, path: &str) {
    tree.apply(&ev(pid, 1, EventKind::Snapshot(SnapshotEvent {
        parent: k(1),
        image: Image { path: path.into(), path_truncated: false, file: FileKey { dev: 1, ino: u64::from(pid), generation: 0, ctime_sec: 0, ctime_nsec: 0, subvol: 0 }, flags: FileFlags::default() },
        argv: vec![path.into()],
        argv_truncated: false,
    })));
}

fn net(addr: &str, port: u16, proto: Proto) -> NetEvent {
    let addr: IpAddr = addr.parse().unwrap();
    NetEvent { family: if addr.is_ipv4() { Family::Inet } else { Family::Inet6 }, addr, port, proto, verdict: Verdict::Allowed, other_net_ns: false, suppressed: 0, rate_limited: false }
}

fn listen(pid: u32, t: u64, addr: &str, port: u16) -> Event {
    ev(pid, t, EventKind::Listen(net(addr, port, Proto::Tcp)))
}

fn listener(pid: u32, t: u64, addr: &str, port: u16, proto: Proto) -> Event {
    ev(pid, t, EventKind::Listener(net(addr, port, proto)))
}

fn baseline_path(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vigil-ports-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("ports-baseline.json")
}

fn table(name: &str, cfg: &str) -> (PortTable, ProcessTree) {
    let mut tree = ProcessTree::new(60 * SEC, 1000);
    snap(&mut tree, 10, "/usr/sbin/sshd");
    snap(&mut tree, 11, "/usr/bin/redis-server");
    snap(&mut tree, 12, "/usr/bin/python3.12");
    let mut t = PortTable::new(PortsConfig::from_toml(cfg).unwrap(), Baseline::load(&baseline_path(name)));
    t.finish_resync(0); // first (empty) snapshot: nothing to learn
    (t, tree)
}

fn class_of(t: &PortTable, port: u16) -> Class {
    t.entries().into_iter().find(|l| l.key.port == port).unwrap_or_else(|| panic!("no entry for {port}")).class
}

#[test]
fn loopback_is_local_only_even_for_databases() {
    let (mut t, tree) = table("lo", "");
    t.apply(&listen(11, 1, "127.0.0.1", 6379), &tree);
    t.apply(&listen(12, 1, "::1", 8000), &tree);
    assert_eq!(class_of(&t, 6379), Class::LocalOnly);
    assert_eq!(class_of(&t, 8000), Class::LocalOnly);
}

#[test]
fn database_port_on_public_addr_is_forbidden_unless_allowed() {
    let (mut t, tree) = table("db", "");
    t.apply(&listen(11, 1, "0.0.0.0", 6379), &tree);
    assert_eq!(class_of(&t, 6379), Class::Forbidden);
    let (mut t, tree) = table("dballow", "allow = [\"tcp/6379:/usr/bin/redis-*\"]");
    t.apply(&listen(11, 1, "0.0.0.0", 6379), &tree);
    assert_eq!(class_of(&t, 6379), Class::Expected);
}

#[test]
fn allow_entries_match_port_and_optional_executable() {
    let (mut t, tree) = table("allow", "allow = [\"tcp/8000:/usr/bin/python3*\", \"tcp/9000\"]");
    t.apply(&listen(12, 1, "0.0.0.0", 8000), &tree);
    t.apply(&listen(11, 1, "0.0.0.0", 9000), &tree);
    t.apply(&listen(11, 1, "0.0.0.0", 8001), &tree);
    assert_eq!(class_of(&t, 8000), Class::Expected);
    assert_eq!(class_of(&t, 9000), Class::Expected);
    assert_eq!(class_of(&t, 8001), Class::Unexpected);
    assert!(PortsConfig::from_toml("allow = [\"tcp/notaport\"]").is_err());
}

#[test]
fn baseline_learned_from_the_first_snapshot_only() {
    let p = baseline_path("learn");
    let mut tree = ProcessTree::new(60 * SEC, 1000);
    snap(&mut tree, 10, "/usr/sbin/sshd");
    snap(&mut tree, 12, "/usr/bin/python3.12");
    let mut t = PortTable::new(PortsConfig::default(), Baseline::load(&p));
    t.apply(&listener(10, 1, "0.0.0.0", 22, Proto::Tcp), &tree);
    t.finish_resync(0);
    assert_eq!(class_of(&t, 22), Class::Expected, "present at first start: baseline");
    assert!(p.exists(), "baseline saved");
    t.apply(&listen(12, 2 * SEC, "0.0.0.0", 8080), &tree);
    assert_eq!(class_of(&t, 8080), Class::Unexpected, "appeared later");
    let t2 = PortTable::new(PortsConfig::default(), Baseline::load(&p));
    assert!(t2.baseline().contains(Proto::Tcp, 22, Some("/usr/sbin/sshd")), "baseline survives a restart");
}

#[test]
fn corrupt_baseline_is_rebuilt() {
    let p = baseline_path("corrupt");
    std::fs::write(&p, b"{not json").unwrap();
    let b = Baseline::load(&p);
    assert!(b.learning(), "a corrupt baseline is relearned, not treated as 'expect nothing'");
}

#[test]
fn owner_exit_keeps_entries_other_owners_hold() {
    let (mut t, tree) = table("owners", "");
    t.apply(&listener(10, 1, "0.0.0.0", 22, Proto::Tcp), &tree);
    t.apply(&listener(12, 1, "0.0.0.0", 22, Proto::Tcp), &tree);
    t.apply(&ev(10, 2, EventKind::Exit(ExitEvent { exit_code: 0 })), &tree);
    assert_eq!(t.entries().len(), 1);
    t.apply(&ev(12, 3, EventKind::Exit(ExitEvent { exit_code: 0 })), &tree);
    assert!(t.entries().is_empty());
}

#[test]
fn dual_stack_and_udp_are_separate_entries() {
    let (mut t, tree) = table("dual", "");
    t.apply(&listen(12, 1, "0.0.0.0", 8080), &tree);
    t.apply(&listen(12, 1, "::", 8080), &tree);
    t.apply(&listener(12, 1, "0.0.0.0", 8080, Proto::Udp), &tree);
    assert_eq!(t.entries().len(), 3);
}

#[test]
fn a_listener_is_new_once() {
    let (mut t, tree) = table("once", "");
    assert!(t.apply(&listen(12, SEC, "0.0.0.0", 8080), &tree).is_some());
    assert!(t.apply(&listener(12, 2 * SEC, "0.0.0.0", 8080, Proto::Tcp), &tree).is_none(), "seen again");
    t.apply(&ev(12, 3 * SEC, EventKind::Exit(ExitEvent { exit_code: 0 })), &tree);
    assert!(t.apply(&listen(12, 4 * SEC, "0.0.0.0", 8080), &tree).is_none(), "back within 10 minutes: not new");
    t.apply(&ev(12, 5 * SEC, EventKind::Exit(ExitEvent { exit_code: 0 })), &tree);
    assert!(t.apply(&listen(12, 700 * SEC, "0.0.0.0", 8080), &tree).is_some(), "gone for more than 10 minutes: new again");
}

#[test]
fn resync_drops_unconfirmed_entries() {
    let (mut t, tree) = table("resync", "");
    t.apply(&listen(12, SEC, "0.0.0.0", 8080), &tree);
    t.apply(&listener(10, 5 * SEC, "0.0.0.0", 22, Proto::Tcp), &tree);
    t.finish_resync(4 * SEC);
    let ports: Vec<u16> = t.entries().iter().map(|l| l.key.port).collect();
    assert_eq!(ports, vec![22], "8080 was not in the snapshot that started at 4 s");
}

#[test]
fn management_and_raw_allow_defaults() {
    let c = PortsConfig::default();
    assert_eq!(c.management_port, 22);
    assert!(c.database_ports.contains(&6379));
    assert!(c.raw_allow.iter().any(|p| p.ends_with("/dhclient")));
}

fn foreign(mut e: Event) -> Event {
    if let EventKind::Listen(n) | EventKind::Listener(n) = &mut e.kind {
        n.other_net_ns = true;
    }
    e
}

#[test]
fn listeners_in_other_network_namespaces_are_not_host_ports() {
    let (mut t, tree) = table("netns", "");
    assert!(t.apply(&foreign(listen(12, 1, "0.0.0.0", 5432)), &tree).is_none());
    assert!(t.entries().is_empty(), "a container's or unshare -n listener is not in the host table");
}

#[test]
fn the_baseline_wins_over_the_database_rule() {
    let p = baseline_path("dbbase");
    let mut tree = ProcessTree::new(60 * SEC, 1000);
    snap(&mut tree, 11, "/usr/bin/redis-server");
    let mut t = PortTable::new(PortsConfig::default(), Baseline::load(&p));
    t.apply(&listener(11, 1, "0.0.0.0", 6379, Proto::Tcp), &tree);
    t.finish_resync(0);
    assert_eq!(class_of(&t, 6379), Class::Expected, "a database that was public before Vigil came is the host's own; blocking it after a restart would be an outage");
}

#[test]
fn ephemeral_ports_are_learned_by_executable() {
    let p = baseline_path("eph");
    let mut tree = ProcessTree::new(60 * SEC, 1000);
    snap(&mut tree, 10, "/usr/sbin/rpc.statd");
    snap(&mut tree, 12, "/usr/bin/python3.12");
    let mut cfg = PortsConfig::default();
    cfg.ephemeral = (32768, 60999);
    let mut t = PortTable::new(cfg.clone(), Baseline::load(&p));
    t.apply(&listener(10, 1, "0.0.0.0", 40001, Proto::Udp), &tree);
    t.finish_resync(0);
    let mut t = PortTable::new(cfg, Baseline::load(&p));
    t.finish_resync(0);
    t.apply(&ev(10, 2, EventKind::Listener(net("0.0.0.0", 51234, Proto::Udp))), &tree);
    t.apply(&listener(12, 2, "0.0.0.0", 51235, Proto::Udp), &tree);
    assert_eq!(class_of(&t, 51234), Class::Expected, "rpc.statd picks a new random port each boot");
    assert_eq!(class_of(&t, 51235), Class::Unexpected);
    assert!(t.is_ephemeral(51235));
}

#[test]
fn accepted_ports_stay_expected_and_reports_are_remembered() {
    let p = baseline_path("accept");
    let (mut t, tree) = {
        let mut tree = ProcessTree::new(60 * SEC, 1000);
        snap(&mut tree, 12, "/usr/bin/python3.12");
        let mut t = PortTable::new(PortsConfig::default(), Baseline::load(&p));
        t.finish_resync(0);
        (t, tree)
    };
    let key = t.apply(&listen(12, 1, "0.0.0.0", 8080), &tree).unwrap();
    assert!(!t.was_reported(&key));
    t.mark_reported(&key);
    t.flush(false);
    assert!(!std::fs::read_to_string(&p).unwrap().contains("8080"), "everybody may open ports: a report alone does not write");
    t.flush(true);
    assert!(std::fs::read_to_string(&p).unwrap().contains("8080"));
    t.accept(Proto::Tcp, 8080);
    assert_eq!(class_of(&t, 8080), Class::Expected, "the owner undid the block: keep it open");
    let mut t2 = PortTable::new(PortsConfig::default(), Baseline::load(&p));
    t2.apply(&listen(12, 1, "0.0.0.0", 8080), &tree);
    assert!(t2.was_reported(&key), "reports survive a restart");
    assert!(t2.baseline().contains(Proto::Tcp, 8080, Some("/anything")), "acceptance survives a restart");
}

#[test]
fn confirmation_time_never_moves_backwards() {
    let (mut t, tree) = table("mono", "");
    t.apply(&listen(12, 10 * SEC, "0.0.0.0", 8080), &tree);
    t.apply(&listener(12, 5 * SEC, "0.0.0.0", 8080, Proto::Tcp), &tree); // an older snapshot record
    t.finish_resync(8 * SEC);
    assert_eq!(t.entries().len(), 1, "confirmed at 10 s, so a resync that started at 8 s keeps it");
}

#[test]
fn browsers_udp_on_ephemeral_ports_is_expected() {
    // WebRTC and HTTP/3 bind UDP sockets on random ports (test host,
    // 2026-12-09: Zen reported on every call). TCP and fixed ports still count.
    let (mut t, mut tree) = table("udpclients", "");
    snap(&mut tree, 20, "/opt/zen-browser-bin/zen-bin");
    // Without an answer (NTP blocked) every retry came from a new port.
    snap(&mut tree, 21, "/usr/lib/systemd/systemd-timesyncd");
    let udp = |pid, port, addr: &str| ev(pid, 1, EventKind::Listen(net(addr, port, Proto::Udp)));
    t.apply(&udp(21, 45563, "0.0.0.0"), &tree);
    assert_eq!(class_of(&t, 45563), Class::Expected);
    t.apply(&udp(20, 45562, "0.0.0.0"), &tree);
    t.apply(&udp(20, 57097, "192.168.77.20"), &tree);
    t.apply(&udp(20, 5353, "0.0.0.0"), &tree);
    t.apply(&udp(12, 45000, "0.0.0.0"), &tree);
    assert_eq!(class_of(&t, 45562), Class::Expected);
    assert_eq!(class_of(&t, 57097), Class::Expected);
    assert_eq!(class_of(&t, 5353), Class::Unexpected, "a fixed port is not a client socket");
    assert_eq!(class_of(&t, 45000), Class::Unexpected, "python is not a listed UDP client");
}

#[test]
fn foreign_images_earn_no_port_exemption() {
    // Review I1: a binary bind-mounted over a browser's path in a private
    // mount namespace must not get the browser's UDP-client allowance.
    let (mut t, mut tree) = table("udpforeign", "allow = [\"tcp/8443:/opt/zen-browser-bin/zen-bin\"]");
    tree.apply(&ev(21, 1, EventKind::Snapshot(SnapshotEvent {
        parent: k(1),
        image: Image { path: "/opt/zen-browser-bin/zen-bin".into(), path_truncated: false, file: FileKey { dev: 1, ino: 21, generation: 0, ctime_sec: 0, ctime_nsec: 0, subvol: 0 }, flags: FileFlags { other_mnt_ns: true, ..FileFlags::default() } },
        argv: vec!["zen".into()],
        argv_truncated: false,
    })));
    t.apply(&ev(21, 1, EventKind::Listen(net("0.0.0.0", 45001, Proto::Udp))), &tree);
    t.apply(&ev(21, 1, EventKind::Listen(net("0.0.0.0", 8443, Proto::Tcp))), &tree);
    assert_eq!(class_of(&t, 45001), Class::Unexpected);
    assert_eq!(class_of(&t, 8443), Class::Unexpected);
}

#[test]
fn qemu_user_networking_sockets_are_clients() {
    // QEMU's user-mode network opens host UDP sockets for the guest's DNS
    // and NTP (test host: every VM boot was an "unexpected listener").
    let (mut t, mut tree) = table("qemu", "");
    snap(&mut tree, 30, "/usr/bin/qemu-system-x86_64");
    t.apply(&ev(30, 1, EventKind::Listen(net("::", 54296, Proto::Udp))), &tree);
    assert_eq!(class_of(&t, 54296), Class::Expected);
}
