// SPDX-License-Identifier: Apache-2.0
use std::net::IpAddr;
use std::path::PathBuf;
use vigil_arbiter::{ActionKind, Target};
use vigil_core::cgroups::CgroupNames;
use vigil_core::module::{Ctx, Finding, Module, Profile, Severity};
use vigil_core::ports::config::PortsConfig;
use vigil_core::ports::table::Baseline;
use vigil_core::rules::ports::PortsModule;
use vigil_core::tree::ProcessTree;
use vigil_proto::*;

const SEC: u64 = 1_000_000_000;

struct W {
    tree: ProcessTree,
    cg: CgroupNames,
    m: PortsModule,
    profile: Profile,
    dir: PathBuf,
}

impl Drop for W {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn k(pid: u32) -> ProcessKey {
    ProcessKey { pid, start_time_ns: u64::from(pid) * 100 }
}

fn ev(pid: u32, uid: u32, kind: EventKind) -> Event {
    Event {
        schema: SCHEMA_VERSION.into(),
        seq: 0,
        boot_ns: 10 * SEC,
        process: ProcessRef { pid, tid: pid, start_time_ns: u64::from(pid) * 100, uid, gid: uid, cgroup_id: 1, comm: "x".into() },
        kind,
    }
}

impl W {
    /// `learned`: the first listener snapshot has been taken already.
    fn new(name: &str, profile: Profile, learned: bool) -> W {
        let dir = std::env::temp_dir().join(format!("vigil-prules-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut m = PortsModule::new(PortsConfig::default(), Baseline::load(&dir.join("b.json")));
        if learned {
            m.finish_resync(0);
        }
        W { tree: ProcessTree::new(60 * SEC, 100), cg: CgroupNames::new(dir.clone()), m, profile, dir }
    }

    fn proc(&mut self, pid: u32, uid: u32, path: &str, foreign: bool) {
        self.tree.apply(&ev(pid, uid, EventKind::Snapshot(SnapshotEvent {
            parent: k(1),
            image: Image { path: path.into(), path_truncated: false, file: FileKey { dev: 1, ino: u64::from(pid), generation: 0, ctime_sec: 0, ctime_nsec: 0, subvol: 0 }, flags: FileFlags { other_mnt_ns: foreign, ..FileFlags::default() } },
            argv: vec![],
            argv_truncated: false,
        })));
    }

    fn run(&mut self, e: Event) -> Vec<Finding> {
        let mut ctx = Ctx { tree: &self.tree, cgroups: &mut self.cg, profile: self.profile, now_ns: e.boot_ns };
        let f = self.m.on_event(&e, &mut ctx);
        self.tree.apply(&e);
        f
    }

    fn listen(&mut self, pid: u32, addr: &str, port: u16) -> Vec<Finding> {
        let addr: IpAddr = addr.parse().unwrap();
        let n = NetEvent { family: if addr.is_ipv4() { Family::Inet } else { Family::Inet6 }, addr, port, proto: Proto::Tcp, verdict: Verdict::Allowed, other_net_ns: false, suppressed: 0, rate_limited: false };
        self.run(ev(pid, 0, EventKind::Listen(n)))
    }
}

fn actions(f: &Finding) -> Vec<ActionKind> {
    f.proposals.iter().map(|p| p.action).collect()
}

#[test]
fn unexpected_listener_notifies_on_desktop_and_blocks_on_server() {
    let mut w = W::new("desk", Profile::Desktop, true);
    w.proc(20, 1000, "/usr/bin/python3.12", false);
    let f = w.listen(20, "0.0.0.0", 8080);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "unexpected_listener");
    assert_eq!(f[0].severity, Severity::Medium);
    assert_eq!(actions(&f[0]), vec![ActionKind::Notify]);

    let mut w = W::new("srv", Profile::Server, true);
    w.proc(20, 1000, "/usr/bin/python3.12", false);
    let f = w.listen(20, "0.0.0.0", 8080);
    assert_eq!(actions(&f[0]), vec![ActionKind::BlockPort]);
    assert_eq!(f[0].proposals[0].target, Target::Port(Proto::Tcp, 8080));
    assert!(f[0].ports.contains(&(Proto::Tcp, 8080)));
}

#[test]
fn local_and_learned_listeners_are_quiet() {
    let mut w = W::new("quiet", Profile::Server, false);
    w.proc(20, 0, "/usr/sbin/sshd", false);
    assert!(w.listen(20, "0.0.0.0", 2222).is_empty(), "first snapshot: learning, no findings");
    w.m.finish_resync(0);
    assert!(w.listen(20, "127.0.0.1", 9999).is_empty(), "loopback");
}

#[test]
fn public_database_port_is_blocked_on_any_profile() {
    let mut w = W::new("db", Profile::Desktop, true);
    w.proc(21, 999, "/usr/bin/redis-server", false);
    let f = w.listen(21, "0.0.0.0", 6379);
    assert_eq!(f[0].rule_id, "public_database_port");
    assert_eq!(f[0].severity, Severity::High);
    assert_eq!(actions(&f[0]), vec![ActionKind::BlockPort]);
}

#[test]
fn management_port_is_never_blocked() {
    let mut w = W::new("mgmt", Profile::Server, true);
    w.proc(22, 0, "/usr/local/bin/other-sshd", false);
    let f = w.listen(22, "0.0.0.0", 22);
    assert_eq!(actions(&f[0]), vec![ActionKind::Notify]);
}

#[test]
fn portless_listeners() {
    let mut w = W::new("raw", Profile::Desktop, true);
    w.proc(30, 0, "/usr/sbin/dhclient", false);
    w.proc(31, 1000, "/usr/bin/dumpcap", false); // capabilities, not root
    w.proc(32, 0, "/tmp/.x/backdoor", false);
    w.proc(33, 1000, "/usr/bin/dumpcap", true); // disguised path
    let raw = |pid| ev(pid, 0, EventKind::RawSocket(RawSocketEvent { socket_family: 17, sock_type: 3, protocol: 768 }));
    let filt = |pid| ev(pid, 0, EventKind::SocketFilter(SocketFilterEvent { socket_family: 17, optname: 26 }));
    assert!(w.run(raw(30)).is_empty() && w.run(filt(30)).is_empty(), "DHCP client");
    assert!(w.run(raw(31)).is_empty() && w.run(filt(31)).is_empty(), "capture tool");
    let f = w.run(raw(32));
    assert_eq!((f[0].rule_id, f[0].severity, actions(&f[0])), ("portless_listener", Severity::Medium, vec![ActionKind::Notify]));
    let f = w.run(filt(32));
    assert_eq!((f[0].rule_id, f[0].severity), ("portless_listener", Severity::High));
    assert_eq!(actions(&f[0]), vec![ActionKind::Notify], "DHCP servers, IDSs and VPNs attach packet filters too: report, never freeze");
    assert!(!w.run(filt(33)).is_empty(), "a path from a private mount namespace earns no trust");
    let netlink = ev(32, 0, EventKind::RawSocket(RawSocketEvent { socket_family: 16, sock_type: 3, protocol: 0 }));
    assert!(w.run(netlink).is_empty(), "netlink sockets are SOCK_RAW too, and harmless");
    let inet_filter = ev(32, 0, EventKind::SocketFilter(SocketFilterEvent { socket_family: 2, optname: 50 }));
    assert!(w.run(inet_filter).is_empty(), "filters on ordinary sockets (reuseport balancing) are normal");
}

#[test]
fn ephemeral_range_listeners_only_notify_on_servers() {
    let mut w = W::new("eph", Profile::Server, true);
    w.proc(20, 1000, "/usr/bin/coturn", false);
    let f = w.listen(20, "0.0.0.0", 49200);
    assert_eq!(actions(&f[0]), vec![ActionKind::Notify], "dynamic ports (FTP passive, TURN relays) are not blocked");
}

#[test]
fn a_reported_listener_is_not_reported_again_after_a_restart() {
    let dir = std::env::temp_dir().join(format!("vigil-prules-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |m: &mut PortsModule, tree: &ProcessTree| {
        let mut cg = CgroupNames::new(dir.clone());
        let mut ctx = Ctx { tree, cgroups: &mut cg, profile: Profile::Desktop, now_ns: 10 * SEC };
        let n = NetEvent { family: Family::Inet, addr: "0.0.0.0".parse().unwrap(), port: 8080, proto: Proto::Tcp, verdict: Verdict::Allowed, other_net_ns: false , suppressed: 0, rate_limited: false };
        m.on_event(&ev(20, 1000, EventKind::Listener(n)), &mut ctx)
    };
    let tree = ProcessTree::new(60 * SEC, 100);
    let mut m = PortsModule::new(PortsConfig::default(), Baseline::load(&dir.join("b.json")));
    m.finish_resync(0);
    assert_eq!(run(&mut m, &tree).len(), 1);
    m.flush(true);
    let mut m = PortsModule::new(PortsConfig::default(), Baseline::load(&dir.join("b.json")));
    m.finish_resync(0);
    assert!(run(&mut m, &tree).is_empty(), "vigil-core restarted; the same listener was already reported");
    let _ = std::fs::remove_dir_all(&dir);
}
