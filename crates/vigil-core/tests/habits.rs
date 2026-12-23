// SPDX-License-Identifier: Apache-2.0
mod common;
use common::*;
use vigil_core::rules::habits::{service_of, Habits, CONNECTION, PROGRAM};

const DAY: u64 = 86_400;
const START: u64 = 20_000 * DAY;

struct H {
    w: World,
    h: Habits,
    wall: u64,
}

impl H {
    fn new() -> H {
        let mut w = World::new(Profile::Server);
        nginx(&mut w);
        let h = Habits::load(w.root.join("habits.json"), true);
        H { w, h, wall: START }
    }

    fn see(&mut self, mut e: Event) -> Vec<Finding> {
        e.boot_ns = (self.wall - START) * 1_000_000_000 + 1;
        let mut ctx = Ctx { tree: &self.w.tree, cgroups: &mut self.w.cgroups, profile: Profile::Server, now_ns: e.boot_ns };
        let f = self.h.on_event(&e, &mut ctx, &["/usr/bin/apt*".into()], self.wall);
        self.w.tree.apply(&e);
        f
    }

    fn exec(&mut self, pid: u32, parent: u32, img: Image) -> Vec<Finding> {
        let cg = self.w.service_cg;
        self.see(ev(k(parent), cg, EventKind::Fork(ForkEvent { child: k(pid), shares: false })));
        self.see(ev(k(pid), cg, EventKind::Exec(ExecEvent { filename: img.path.clone(), image: img, interpreter: None, argv: vec![], argv_truncated: false, parent: k(parent), verdict: Verdict::Allowed, stdin: Default::default(), stdout: Default::default() })))
    }

    fn connect(&mut self, addr: &str, port: u16) -> Vec<Finding> {
        let addr: IpAddr = addr.parse().unwrap();
        let n = NetEvent { family: if addr.is_ipv4() { Family::Inet } else { Family::Inet6 }, addr, port, proto: Proto::Tcp, verdict: Verdict::Allowed, other_net_ns: false, suppressed: 0, rate_limited: false };
        let cg = self.w.service_cg;
        self.see(ev(k(10), cg, EventKind::Connect(n)))
    }

    fn days(&mut self, n: u64) {
        for _ in 0..n {
            self.wall += DAY;
            self.h.count_days(&self.w.tree, &mut self.w.cgroups, self.wall);
        }
    }
}

fn old(path: &str) -> Image {
    image(path, 77)
}

#[test]
fn a_quiet_service_is_told_about_once_when_it_does_something_new() {
    let mut h = H::new();
    assert!(h.exec(11, 10, old("/usr/sbin/nginx")).is_empty());
    h.days(6);
    assert!(h.exec(12, 10, old("/usr/bin/logger")).is_empty(), "still learning");
    h.days(7);
    assert!(h.exec(13, 10, old("/usr/bin/logger")).is_empty(), "known");
    let f = h.exec(14, 10, old("/usr/bin/id"));
    assert_eq!(f.iter().map(|f| f.rule_id).collect::<Vec<_>>(), [PROGRAM]);
    assert_eq!(actions(&f[0]), [ActionKind::Notify]);
    assert!(f[0].evidence.contains(&("service".into(), "web.service".into())));
    // The next steps belong to it; the same thing is not told twice.
    assert!(h.exec(15, 10, old("/usr/bin/id")).is_empty());
    assert_eq!(h.exec(16, 15, old("/usr/bin/curl")).len(), 1);
    h.wall += 2 * 3600;
    assert!(h.exec(17, 10, old("/usr/bin/other")).is_empty(), "learning again");
}

#[test]
fn a_new_kind_of_place_is_told_and_a_new_address_is_not() {
    let mut h = H::new();
    h.exec(11, 10, old("/usr/sbin/nginx"));
    h.connect("93.184.216.34", 443);
    h.connect("127.0.0.1", 9999);
    h.days(8);
    assert!(h.connect("1.1.1.1", 443).is_empty());
    assert!(h.connect("127.0.0.1", 6379).is_empty());
    let f = h.connect("192.168.1.9", 22);
    assert_eq!(f[0].rule_id, CONNECTION);
    assert!(f[0].evidence.iter().any(|(_, v)| v == "local network tcp 22 (192.168.1.9)"), "{:?}", f[0].evidence);
}

#[test]
fn a_service_that_always_changes_is_never_told_about() {
    let mut h = H::new();
    for d in 0..60 {
        assert!(h.exec(100 + d, 10, old(&format!("/srv/job-{}/run", (b'a' + (d % 26) as u8) as char).replace("run", if d < 26 { "x" } else { "y" }))).is_empty());
        h.days(3);
    }
}

#[test]
fn versions_upgrades_and_package_managers_are_not_new() {
    let mut h = H::new();
    h.exec(11, 10, old("/opt/app-1.2.3/bin/worker"));
    h.days(8);
    assert!(h.exec(12, 10, old("/opt/app-1.2.10/bin/worker")).is_empty());
    let mut helper = old("/usr/lib/app/new-helper");
    helper.file.ctime_sec = h.wall as i64 - 3600;
    assert!(h.exec(13, 10, helper).is_empty(), "its package brought it");
    let mut tool = old("/usr/bin/nc");
    tool.file.ctime_sec = h.wall as i64 - 3600;
    assert_eq!(h.exec(14, 10, tool).len(), 1, "a tool for everybody");

    let mut h = H::new();
    h.exec(11, 10, old("/usr/bin/apt-get"));
    h.exec(12, 10, old("/usr/sbin/nginx"));
    h.days(8);
    h.exec(20, 10, old("/usr/bin/apt-get"));
    h.exec(21, 20, old("/bin/sh"));
    assert!(h.exec(22, 21, old("/usr/sbin/update-initramfs")).is_empty());
}

#[test]
fn what_was_learned_survives_a_restart_and_can_be_forgotten() {
    let mut h = H::new();
    h.exec(11, 10, old("/usr/sbin/nginx"));
    h.days(8);
    h.h.flush();
    h.h = Habits::load(h.w.root.join("habits.json"), true);
    let l = h.h.list();
    assert_eq!((l[0].service.as_str(), l[0].programs_days_left), ("web.service", Some(0)));
    h.h.set_on(false);
    assert!(h.exec(12, 10, old("/usr/bin/id")).is_empty());
    assert!(h.h.forget("web") && !h.h.forget("web") && h.h.list().is_empty());
}

#[test]
fn only_services_of_the_system_count() {
    assert_eq!(service_of("/system.slice/nginx.service").as_deref(), Some("nginx.service"));
    assert_eq!(service_of("/system.slice/system-getty.slice/getty@tty1.service").as_deref(), Some("getty@.service"));
    assert_eq!(service_of("/system.slice/php.service/worker").as_deref(), Some("php.service"));
    for other in ["/system.slice/run-u12.service", "/system.slice/docker-ab.scope", "/user.slice/user-1000.slice/user@1000.service", "/vigil.slice/vigil-core.service"] {
        assert_eq!(service_of(other), None, "{other}");
    }
}
