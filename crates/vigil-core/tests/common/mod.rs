// SPDX-License-Identifier: Apache-2.0
//! Test world shared by the rule tests: a process tree, cgroups and the
//! rule-language module.
#![allow(dead_code)]
pub use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
pub use vigil_arbiter::{ActionKind, Target};
use vigil_core::cgroups::CgroupNames;
pub use vigil_core::module::{Ctx, Finding, Module, Profile, Severity};
pub use vigil_core::rules::dsl::check::RuleSet;
use vigil_core::rules::dsl::module::DslModule;
use vigil_core::tree::ProcessTree;
pub use vigil_proto::*;

pub const USER_CG: u64 = 1;

pub struct World {
    pub tree: ProcessTree,
    pub cgroups: CgroupNames,
    pub root: PathBuf,
    pub service_cg: u64,
    pub rules: DslModule,
    pub profile: Profile,
}

impl World {
    pub fn new(profile: Profile) -> World {
        Self::with_rules(profile, RuleSet::default())
    }

    pub fn with_rules(profile: Profile, set: RuleSet) -> World {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("vigil-rules-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("system.slice/web.service")).unwrap();
        std::fs::create_dir_all(root.join("user.slice/user-1000.slice/session-1.scope")).unwrap();
        let service_cg = std::fs::metadata(root.join("system.slice/web.service")).unwrap().ino();
        World {
            tree: ProcessTree::new(60_000_000_000, 10_000),
            cgroups: CgroupNames::new(root.clone()),
            root,
            service_cg,
            rules: DslModule::new(set),
            profile,
        }
    }

    /// Rules see the tree as it was before the event; then the event is applied.
    pub fn run(&mut self, ev: Event) -> Vec<Finding> {
        let mut ctx = Ctx { tree: &self.tree, cgroups: &mut self.cgroups, profile: self.profile, now_ns: ev.boot_ns };
        let f = self.rules.on_event(&ev, &mut ctx);
        self.tree.apply(&ev);
        f
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub fn k(pid: u32) -> ProcessKey {
    ProcessKey { pid, start_time_ns: u64::from(pid) * 100 }
}

pub fn ev(p: ProcessKey, cg: u64, kind: EventKind) -> Event {
    Event {
        schema: SCHEMA_VERSION.into(),
        seq: 0,
        boot_ns: 1_000,
        process: ProcessRef { pid: p.pid, tid: p.pid, start_time_ns: p.start_time_ns, uid: 33, gid: 33, cgroup_id: cg, comm: "nginx".into() },
        kind,
    }
}

pub fn image(path: &str, ino: u64) -> Image {
    Image { path: path.into(), path_truncated: false, file: FileKey { dev: 1, ino, generation: 0, ctime_sec: 0, ctime_nsec: 0, subvol: 0 }, flags: FileFlags::default() }
}

pub fn snap(w: &mut World, pid: u32, parent: u32, path: &str, argv: &[&str], cg: u64) {
    snap_as(w, pid, parent, image(path, u64::from(pid)), argv, cg, 33);
}

pub fn snap_as(w: &mut World, pid: u32, parent: u32, img: Image, argv: &[&str], cg: u64, uid: u32) {
    let mut e = ev(k(pid), cg, EventKind::Snapshot(SnapshotEvent { parent: k(parent), image: img, argv: argv.iter().map(|s| s.to_string()).collect(), argv_truncated: false }));
    e.process.uid = uid;
    w.run(e);
}

pub fn foreign(mut img: Image) -> Image {
    img.flags.other_mnt_ns = true;
    img
}

pub fn exec_img(w: &mut World, pid: u32, parent: u32, img: Image, argv: &[&str], cg: u64) -> Vec<Finding> {
    if w.tree.get(k(pid)).is_none() {
        w.run(ev(k(parent), cg, EventKind::Fork(ForkEvent { child: k(pid), shares: false })));
    }
    w.run(ev(k(pid), cg, EventKind::Exec(ExecEvent {
        filename: img.path.clone(),
        image: img,
        interpreter: None,
        argv: argv.iter().map(|s| s.to_string()).collect(),
        argv_truncated: false,
        parent: k(parent),
        verdict: Verdict::Allowed,
            stdin: Default::default(), stdout: Default::default(),
        })))
}

pub fn exec(w: &mut World, pid: u32, parent: u32, path: &str, argv: &[&str], cg: u64) -> Vec<Finding> {
    exec_img(w, pid, parent, image(path, 1000 + u64::from(pid)), argv, cg)
}

pub fn net(w: &mut World, pid: u32, bind: bool, addr: &str, port: u16) -> Vec<Finding> {
    let addr: IpAddr = addr.parse().unwrap();
    let n = NetEvent { family: if addr.is_ipv4() { Family::Inet } else { Family::Inet6 }, addr, port, proto: Proto::Tcp, verdict: Verdict::Allowed, other_net_ns: false, suppressed: 0, rate_limited: false };
    w.run(ev(k(pid), USER_CG, if bind { EventKind::Bind(n) } else { EventKind::Connect(n) }))
}

pub fn rule<'a>(f: &'a [Finding], id: &str) -> Option<&'a Finding> {
    f.iter().find(|x| x.rule_id == id)
}

pub fn actions(f: &Finding) -> Vec<ActionKind> {
    f.proposals.iter().map(|p| p.action).collect()
}

pub fn nginx(w: &mut World) {
    snap(w, 1, 0, "/usr/lib/systemd/systemd", &["/sbin/init"], USER_CG);
    let cg = w.service_cg;
    snap(w, 10, 1, "/usr/sbin/nginx", &["nginx: master process"], cg);
}

pub fn terminal(w: &mut World) {
    snap(w, 1, 0, "/usr/lib/systemd/systemd", &["/sbin/init"], USER_CG);
    snap(w, 20, 1, "/usr/bin/kitty", &["kitty"], USER_CG);
    snap(w, 21, 20, "/usr/bin/bash", &["bash"], USER_CG);
}


pub fn listen(w: &mut World, pid: u32, addr: &str, port: u16) -> Vec<Finding> {
    let addr: IpAddr = addr.parse().unwrap();
    let n = NetEvent { family: if addr.is_ipv4() { Family::Inet } else { Family::Inet6 }, addr, port, proto: Proto::Tcp, verdict: Verdict::Allowed, other_net_ns: false, suppressed: 0, rate_limited: false };
    w.run(ev(k(pid), USER_CG, EventKind::Listen(n)))
}

/// The shipped lists and macros with only `rules` (TOML) active: every
/// shipped rule is disabled.
pub fn rules_with(rules: &str) -> RuleSet {
    let shipped = vigil_core::rules::dsl::check::DEFAULT_RULES_TOML;
    let ids: Vec<String> = RuleSet::default().rules().iter().map(|r| format!("{:?}", r.id)).collect();
    let local = format!("disable = [{}]\n{rules}", ids.join(", "));
    RuleSet::compile(&[("rules.toml".into(), shipped.into()), ("test.toml".into(), local)]).unwrap()
}

/// One rule `t` with condition `when` on `on`, responding `respond`.
pub fn one_rule(on: &str, when: &str, respond: &str) -> RuleSet {
    rules_with(&format!("[[rule]]\nid = \"t\"\ntitle = \"T\"\ntitle_tr = \"T\"\non = \"{on}\"\nseverity = \"high\"\nwhen = '{when}'\nrespond = [{respond}]\n"))
}

impl World {
    /// A system service cgroup `/system.slice/<unit>`; returns its id.
    pub fn service(&mut self, unit: &str) -> u64 {
        let d = self.root.join("system.slice").join(unit);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::metadata(d).unwrap().ino()
    }
}

/// An exec whose argv was cut by the sensor's size cap.
pub fn exec_truncated(w: &mut World, pid: u32, parent: u32, path: &str, argv: &[&str], cg: u64) -> Vec<Finding> {
    if w.tree.get(k(pid)).is_none() {
        w.run(ev(k(parent), cg, EventKind::Fork(ForkEvent { child: k(pid), shares: false })));
    }
    w.run(ev(k(pid), cg, EventKind::Exec(ExecEvent {
        filename: path.into(),
        image: image(path, 7000 + u64::from(pid)),
        interpreter: None,
        argv: argv.iter().map(|s| s.to_string()).collect(),
        argv_truncated: true,
        parent: k(parent),
        verdict: Verdict::Allowed,
            stdin: Default::default(), stdout: Default::default(),
        })))
}

/// A watched sensitive file opened by `pid`.
pub fn open_file(w: &mut World, pid: u32, path: &str, class: &str, write: bool) -> Vec<Finding> {
    let cg = w.tree.get(k(pid)).map_or(USER_CG, |p| p.cgroup_id);
    w.run(ev(k(pid), cg, EventKind::FileAccess(FileAccessEvent { file: FileKey { dev: 1, ino: 5555, generation: 0, ctime_sec: 0, ctime_nsec: 0, subvol: 0 }, path: path.into(), class: class.into(), write, op: Default::default(), denied: false })))
}
