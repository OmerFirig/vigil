// SPDX-License-Identifier: Apache-2.0
//! Findings of the phase 1C final review, one test each.
mod common;
use common::*;
use ActionKind::{FreezeProcess as F, Notify as N};

#[track_caller]
fn has(f: &[Finding], id: &str) -> Vec<ActionKind> {
    actions(rule(f, id).unwrap_or_else(|| panic!("{id} did not fire; got {:?}", f.iter().map(|x| x.rule_id).collect::<Vec<_>>())))
}

#[track_caller]
fn quiet(f: &[Finding], id: &str) {
    assert!(rule(f, id).is_none(), "{id} fired: {:?}", rule(f, id).map(|r| &r.evidence));
}

/// I1: nesting shells must not hide a webshell from the server rules.
#[test]
fn nested_shells_below_a_server_unit_are_still_below_the_server() {
    let mut w = World::new(Profile::Server);
    let php = w.service("php8.2-fpm.service");
    snap(&mut w, 1, 0, "/usr/lib/systemd/systemd", &["/sbin/init"], USER_CG);
    snap(&mut w, 10, 1, "/usr/sbin/php-fpm8.2", &["php-fpm: pool www"], php);
    snap(&mut w, 11, 10, "/bin/sh", &["sh", "-c", "x"], php);
    snap(&mut w, 12, 11, "/bin/sh", &["sh", "-c", "x"], php);
    snap(&mut w, 13, 12, "/bin/sh", &["sh", "-c", "x"], php);
    assert_eq!(has(&exec(&mut w, 14, 13, "/usr/sbin/useradd", &["useradd", "-o", "-u", "0", "x"], php), "account_change_by_server"), [F]);
    assert_eq!(has(&exec(&mut w, 15, 13, "/usr/bin/sudo", &["sudo", "-n", "id"], php), "privilege_escalation_from_server"), [F]);
    // A tier 1 server deep in the tree (no server unit): ancestry is enough.
    let mut w = World::new(Profile::Server);
    nginx(&mut w);
    let cg = w.service_cg;
    for (pid, parent) in [(11, 10), (12, 11), (13, 12), (14, 13)] {
        snap(&mut w, pid, parent, "/bin/sh", &["sh", "-c", "x"], cg);
    }
    assert_eq!(has(&exec(&mut w, 15, 14, "/usr/bin/sudo", &["sudo", "-n", "id"], cg), "privilege_escalation_from_server"), [F]);
}

/// I1: a user cannot borrow a server unit name (only system units count).
#[test]
fn a_user_unit_named_like_a_server_is_not_a_server() {
    let mut w = World::new(Profile::Server);
    let d = w.root.join("user.slice/user-1000.slice/user@1000.service/app.slice/nginx.service");
    std::fs::create_dir_all(&d).unwrap();
    let cg = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(d).unwrap());
    snap(&mut w, 30, 1, "/usr/bin/bash", &["bash"], cg);
    quiet(&exec(&mut w, 31, 30, "/usr/bin/sudo", &["sudo", "-i"], cg), "privilege_escalation_from_server");
}

/// I2: lighttpd's FastCGI and CGI children are its normal work.
#[test]
fn lighttpd_php_cgi_is_not_a_server_running_a_tool() {
    let mut w = World::new(Profile::Server);
    let cg = w.service("lighttpd.service");
    snap(&mut w, 10, 1, "/usr/sbin/lighttpd", &["lighttpd", "-D"], cg);
    let f = exec(&mut w, 11, 10, "/usr/bin/php-cgi", &["/usr/bin/php-cgi"], cg);
    quiet(&f, "server_runs_tool");
    let f = exec(&mut w, 12, 10, "/bin/sh", &["sh", "-c", "convert a b"], cg);
    quiet(&f, "server_spawns_shell");
    assert_eq!(has(&f, "app_server_spawns_shell"), [N]);
}

/// I3: a service can start tmux or its own sshd; that is not a session.
#[test]
fn programs_a_service_starts_are_not_sessions() {
    let mut w = World::new(Profile::Server);
    let php = w.service("php8.2-fpm.service");
    snap(&mut w, 10, 1, "/usr/sbin/php-fpm8.2", &["php-fpm: pool www"], php);
    snap(&mut w, 11, 10, "/usr/bin/tmux", &["tmux", "new", "-d"], php);
    snap(&mut w, 12, 11, "/usr/bin/ncat", &["ncat", "-lk", "4444"], php);
    let f = listen(&mut w, 12, "0.0.0.0", 4444);
    // listen() reports USER_CG; the tree keeps the service cgroup from the snapshot.
    let _ = f;
    let e = ev(k(12), php, EventKind::Listen(NetEvent { family: Family::Inet, addr: "0.0.0.0".parse().unwrap(), port: 4445, proto: Proto::Tcp, verdict: Verdict::Allowed, other_net_ns: false , suppressed: 0, rate_limited: false }));
    assert_eq!(has(&w.run(e), "netcat_listener"), [F]);
    snap(&mut w, 13, 11, "/tmp/x", &["x"], php);
    let e = ev(k(13), php, EventKind::Connect(NetEvent { family: Family::Inet, addr: "203.0.113.5".parse().unwrap(), port: 443, proto: Proto::Tcp, verdict: Verdict::Allowed, other_net_ns: false , suppressed: 0, rate_limited: false }));
    assert_eq!(has(&w.run(e), "temp_binary_connects_out"), [F, ActionKind::BlockAddr]);
}

/// I4: exemption prefixes are names anyone can create in /tmp.
#[test]
fn temp_exemptions_need_their_launcher_or_a_desktop_user() {
    let mut w = World::new(Profile::Server);
    nginx(&mut w);
    let cg = w.service_cg;
    for p in ["/tmp/go-buildpwn/x", "/tmp/.mount_x/x", "/tmp/.org.chromium.x/x"] {
        assert!(rule(&exec(&mut w, 11, 10, p, &["x"], cg), "exec_from_tmp_by_service").is_some(), "{p}");
    }
    // `go test` below a service (CI runner) runs its test binary from /tmp/go-build*.
    let mut w = World::new(Profile::Server);
    let ci = w.service("gitlab-runner.service");
    snap(&mut w, 10, 1, "/usr/local/go/bin/go", &["go", "test", "./..."], ci);
    quiet(&exec(&mut w, 11, 10, "/tmp/go-build123/b001/pkg.test", &["pkg.test"], ci), "exec_from_tmp_by_service");
    snap(&mut w, 20, 1, "/home/ci/.cargo/bin/rustup", &["cargo", "test"], ci);
    quiet(&exec(&mut w, 21, 20, "/tmp/rustdoctestAb1/rust_out", &["rust_out"], ci), "exec_from_tmp_by_service");
    // yarn and pip (soak 2026-12-23): told, not stopped. Not below a server.
    snap(&mut w, 30, 1, "/opt/hostedtoolcache/node/22.1.0/x64/bin/node", &["node", "/usr/bin/yarn"], ci);
    snap(&mut w, 40, 1, "/usr/bin/python3.13", &["python3", "-m", "pip", "install", "x"], ci);
    for (parent, p) in [(30, "/tmp/yarn--17979-0.58/node"), (40, "/tmp/pip-build-env-x1/overlay/bin/ninja")] {
        let f = exec(&mut w, parent + 1, parent, p, &["x"], ci);
        quiet(&f, "exec_from_tmp_by_service");
        assert_eq!(actions(rule(&f, "build_in_temp_by_service").unwrap()), [ActionKind::Notify]);
        assert!(rule(&exec(&mut w, parent + 2, parent, "/tmp/other/x", &["x"], ci), "exec_from_tmp_by_service").is_some());
    }
    let mut w = World::new(Profile::Server);
    nginx(&mut w);
    let cg = w.service_cg;
    snap(&mut w, 12, 10, "/usr/bin/python3.13", &["python3", "cgi.py"], cg);
    assert!(rule(&exec(&mut w, 13, 12, "/tmp/yarn--1/node", &["node"], cg), "exec_from_tmp_by_service").is_some());
}

/// I5: commands typed by hand on a desktop never freeze.
#[test]
fn desktop_hand_typed_commands_only_notify() {
    let mut w = World::new(Profile::Desktop);
    snap(&mut w, 1, 0, "/usr/lib/systemd/systemd", &["/sbin/init"], USER_CG);
    snap(&mut w, 20, 1, "/usr/bin/zed", &["zed"], USER_CG);
    snap(&mut w, 21, 20, "/usr/bin/bash", &["bash"], USER_CG);
    snap(&mut w, 22, 21, "/usr/bin/nc", &["nc", "-lk", "9000"], USER_CG);
    assert_eq!(has(&listen(&mut w, 22, "0.0.0.0", 9000), "netcat_listener"), [N]);
    assert_eq!(has(&exec(&mut w, 30, 21, "/usr/bin/chmod", &["chmod", "u+s", "/tmp/x"], USER_CG), "setuid_in_temp"), [N]);
    assert_eq!(has(&exec(&mut w, 31, 21, "/usr/bin/kmod", &["insmod", "/tmp/test.ko"], USER_CG), "kernel_module_from_temp"), [N]);
    // setgid directories in home are shared folders.
    quiet(&exec(&mut w, 32, 21, "/usr/bin/chmod", &["chmod", "g+s", "/home/u/shared"], USER_CG), "setuid_in_temp");
    quiet(&exec(&mut w, 33, 21, "/usr/bin/chmod", &["chmod", "2775", "/home/u/team"], USER_CG), "setuid_in_temp");
}

/// M1: other spellings of setuid.
#[test]
fn setuid_spellings() {
    let mut w = World::new(Profile::Server);
    for mode in ["04755", "u+x,u+s", "ug+s"] {
        assert!(rule(&exec(&mut w, 40, 1, "/usr/bin/chmod", &["chmod", mode, "/tmp/sh"], USER_CG), "setuid_in_temp").is_some(), "{mode}");
    }
}

/// I6: language runtimes in services (CI, app servers) do admin work.
#[test]
fn runtime_services_doing_admin_work_are_not_webshells() {
    let mut w = World::new(Profile::Server);
    let j = w.service("jenkins.service");
    snap(&mut w, 10, 1, "/usr/lib/jvm/java-17-openjdk/bin/java", &["java", "-jar", "jenkins.war"], j);
    snap(&mut w, 11, 10, "/bin/sh", &["sh", "-xe", "/tmp/jenkins123.sh"], j);
    quiet(&exec(&mut w, 12, 11, "/usr/bin/sudo", &["sudo", "systemctl", "restart", "myapp"], j), "privilege_escalation_from_server");
    quiet(&exec(&mut w, 13, 11, "/bin/bash", &["bash", "-c", ". ~/.profile && make deploy"], j), "persistence_by_server");
    // The persistence regex wants writes to shell start files, not reads.
    let mut w = World::new(Profile::Server);
    nginx(&mut w);
    let cg = w.service_cg;
    quiet(&exec(&mut w, 11, 10, "/bin/sh", &["sh", "-c", "cat /etc/profile.d/x.sh; cat cfg.profile.json"], cg), "persistence_by_server");
    assert_eq!(has(&exec(&mut w, 12, 10, "/bin/sh", &["sh", "-c", "echo 'sh -i' >> /root/.bashrc"], cg), "persistence_by_server"), [F]);
}

/// I8: an argv cut by the sensor's cap hides the rest of a shell script.
#[test]
fn a_truncated_shell_command_below_a_server_is_a_finding() {
    let mut w = World::new(Profile::Server);
    nginx(&mut w);
    let cg = w.service_cg;
    let pad = " ".repeat(1000);
    let f = exec_truncated(&mut w, 11, 10, "/bin/bash", &["bash", "-c", &pad], cg);
    assert_eq!(has(&f, "truncated_shell_command"), [F]);
    let mut w = World::new(Profile::Desktop);
    terminal(&mut w);
    quiet(&exec_truncated(&mut w, 30, 21, "/bin/bash", &["bash", "-c", &pad], USER_CG), "truncated_shell_command");
}

/// M3 / M9 / M11: rule spellings and noise.
#[test]
fn rule_spellings_and_noise() {
    let mut w = World::new(Profile::Server);
    let cg = w.service("app.service");
    snap(&mut w, 10, 1, "/usr/bin/app", &["app"], cg);
    for cmd in ["echo aWQK | base64 -w0 -d | sh", "echo aWQK | base64 -i -d | bash", "echo aWQK | openssl base64 -d | sh"] {
        assert!(rule(&exec(&mut w, 11, 10, "/bin/sh", &["sh", "-c", cmd], cg), "base64_pipe_shell").is_some(), "{cmd}");
    }
    let mut w = World::new(Profile::Server);
    snap_as(&mut w, 50, 1, image("/usr/bin/dockerd", 50), &["dockerd"], USER_CG, 0);
    for argv in [&["iptables", "-F", "DOCKER"][..], &["iptables", "-t", "filter", "-X", "f2b-sshd"][..]] {
        quiet(&exec(&mut w, 51, 50, "/usr/sbin/xtables-nft-multi", argv, USER_CG), "defense_evasion");
    }
    assert!(rule(&exec(&mut w, 52, 50, "/usr/sbin/xtables-nft-multi", &["iptables", "-t", "nat", "-F"], USER_CG), "defense_evasion").is_some());
    // GNOME Software / Discover install through packagekitd itself.
    let mut w = World::new(Profile::Desktop);
    snap_as(&mut w, 60, 1, image("/usr/lib/packagekitd", 60), &["packagekitd"], USER_CG, 0);
    let mut del = image("/usr/lib/x/helper", 61);
    del.flags.unlinked = true;
    quiet(&exec_img(&mut w, 61, 60, del, &["helper"], USER_CG), "deleted_binary_exec");
}

#[test]
fn system_binaries_and_libraries_are_never_exec_denied() {
    // Review 1H I1: exec denies now also refuse executable mappings, so a
    // deny of the dynamic loader or libc would stop every new program.
    let set = one_rule("exec", "argc >= 0", "\"deny_exec\", \"notify\"");
    for path in [
        "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        "/lib64/ld-linux-x86-64.so.2",
        "/usr/lib64/libc.so.6",
        "/usr/lib/ld-linux-x86-64.so.2",
        "/usr/bin/bash",
        "/usr/sbin/sshd",
        "/usr/libexec/platform-python",
    ] {
        let mut w = World::with_rules(Profile::Server, set.clone());
        let f = exec(&mut w, 30, 1, path, &["x"], USER_CG);
        let r = rule(&f, "t").unwrap_or_else(|| panic!("{path}: rule did not fire"));
        assert!(!actions(r).contains(&ActionKind::DenyExec), "{path}");
    }
    let mut w = World::with_rules(Profile::Server, set.clone());
    let f = exec(&mut w, 30, 1, "/tmp/payload", &["x"], USER_CG);
    assert!(actions(rule(&f, "t").unwrap()).contains(&ActionKind::DenyExec));
}

#[test]
fn only_public_tcp_peers_are_blocked() {
    // Blocking a LAN or loopback address could cut the owner off; a DNS
    // resolver is contacted before every connect by name (review 2A C1).
    let set = one_rule("connect", "shell", "\"block_remote\", \"notify\"");
    let run = |addr: &str, port: u16, proto: Proto| {
        let mut w = World::with_rules(Profile::Server, set.clone());
        snap(&mut w, 30, 1, "/usr/bin/bash", &["bash"], USER_CG);
        let a: IpAddr = addr.parse().unwrap();
        let n = NetEvent { family: if a.is_ipv4() { Family::Inet } else { Family::Inet6 }, addr: a, port, proto, verdict: Verdict::Allowed, other_net_ns: false, suppressed: 0, rate_limited: false };
        let f = w.run(ev(k(30), USER_CG, EventKind::Connect(n)));
        rule(&f, "t").unwrap().proposals.iter().find(|p| p.action == ActionKind::BlockAddr).map(|p| p.target.clone())
    };
    let v4 = |s: &str| Some(Target::Addr(s.parse().unwrap()));
    assert_eq!(run("203.0.113.7", 443, Proto::Tcp), v4("203.0.113.7"));
    assert_eq!(run("2001:db8::7", 443, Proto::Tcp), v4("2001:db8::7"));
    for a in ["10.0.0.1", "192.168.77.2", "127.0.0.1", "fe80::1"] {
        assert_eq!(run(a, 443, Proto::Tcp), None, "{a}");
    }
    assert_eq!(run("8.8.8.8", 53, Proto::Udp), None, "UDP (DNS) peers are never blocked");
    assert_eq!(run("8.8.8.8", 53, Proto::Tcp), None, "nor port 53 over TCP");
    // I1: an IPv4-mapped address is blocked as IPv4 (its /64 would be ::/64).
    assert_eq!(run("::ffff:203.0.113.7", 443, Proto::Tcp), v4("203.0.113.7"));
    // I2: NAT64 and Teredo /64s cover far more than one host.
    assert_eq!(run("64:ff9b::cb00:7107", 443, Proto::Tcp), None);
    assert_eq!(run("2001:0:4136:e378::1", 443, Proto::Tcp), None);
}
