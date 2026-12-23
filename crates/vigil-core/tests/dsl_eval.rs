// SPDX-License-Identifier: Apache-2.0
//! Semantics of the rule language evaluator.
mod common;
use common::*;

fn hits(w: &mut World, f: Vec<Finding>) -> bool {
    let _ = w;
    f.iter().any(|x| x.rule_id == "t")
}

#[test]
fn negated_list_any_means_no_element_and_holds_without_ancestors() {
    let set = one_rule("exec", "not ancestors.trusted_exe ~ @terminals", "\"notify\"");
    let mut w = World::with_rules(Profile::Desktop, set.clone());
    let f = exec(&mut w, 5, 99, "/usr/bin/x", &["x"], USER_CG);
    assert!(hits(&mut w, f), "no ancestors at all: no terminal above");
    let mut w = World::with_rules(Profile::Desktop, set);
    terminal(&mut w);
    let f = exec(&mut w, 30, 21, "/usr/bin/x", &["x"], USER_CG);
    assert!(!hits(&mut w, f), "a terminal two hops up");
}

#[test]
fn missing_scopes_make_positive_tests_false() {
    for when in ["parent.exe ~ \"/*\"", "prior.exe ~ \"/*\"", "ancestors.uid == 33", "parent.exe.memfd == false"] {
        let mut w = World::with_rules(Profile::Desktop, one_rule("exec", when, "\"notify\""));
        let f = exec(&mut w, 5, 99, "/usr/bin/x", &["x"], USER_CG);
        assert!(!hits(&mut w, f), "{when}");
    }
    // A connect from a process the tree never saw has no image.
    let mut w = World::with_rules(Profile::Desktop, one_rule("connect", "exe ~ \"/*\" or shell", "\"notify\""));
    let f = net(&mut w, 77, false, "203.0.113.1", 80);
    assert!(!hits(&mut w, f));
}

#[test]
fn ancestors_fall_back_to_the_exec_parent() {
    // The tree saw the parent (snapshot) but not the fork of pid 11.
    let mut w = World::with_rules(Profile::Server, one_rule("exec", "parent.exe == \"/usr/sbin/nginx\" and ancestors(2).exe ~ \"/usr/lib/systemd/*\"", "\"notify\""));
    nginx(&mut w);
    let e = ev(k(11), USER_CG, EventKind::Exec(ExecEvent {
        filename: "/bin/sh".into(),
        image: image("/bin/sh", 3),
        interpreter: None,
        argv: vec!["sh".into()],
        argv_truncated: false,
        parent: k(10),
        verdict: Verdict::Allowed,
            stdin: Default::default(), stdout: Default::default(),
        }));
    let f = w.run(e);
    assert!(hits(&mut w, f));
}

#[test]
fn hop_limits_are_respected() {
    let mut w = World::with_rules(Profile::Server, one_rule("exec", "ancestors(1).exe == \"/usr/lib/systemd/systemd\"", "\"notify\""));
    nginx(&mut w);
    let f = exec(&mut w, 11, 10, "/bin/sh", &["sh"], USER_CG);
    assert!(!hits(&mut w, f), "systemd is two hops up");
}

#[test]
fn captures_come_only_from_contributing_branches() {
    let when = "(parent.exe == \"/usr/sbin/nginx\" and argc == 99) or ancestors.exe == \"/usr/lib/systemd/systemd\" or not parent.trusted_exe ~ @terminals";
    let mut w = World::with_rules(Profile::Server, one_rule("exec", when, "\"notify\""));
    nginx(&mut w);
    let f = exec(&mut w, 11, 10, "/bin/sh", &["sh"], USER_CG);
    let anc: Vec<&str> = f[0].evidence.iter().filter(|(k, _)| k == "ancestor").map(|(_, v)| v.as_str()).collect();
    assert_eq!(anc, ["/usr/lib/systemd/systemd"]);
}

#[test]
fn desktop_responses_replace_the_default() {
    let set = rules_with("[[rule]]\nid = \"t\"\ntitle = \"T\"\ntitle_tr = \"T\"\non = \"exec\"\nseverity = \"high\"\nwhen = 'exe == \"/usr/bin/x\"'\nrespond = [\"freeze\"]\nrespond_desktop = [\"notify\"]\n");
    let mut w = World::with_rules(Profile::Desktop, set.clone());
    assert_eq!(actions(&exec(&mut w, 5, 1, "/usr/bin/x", &["x"], USER_CG)[0]), [ActionKind::Notify]);
    let mut w = World::with_rules(Profile::Server, set);
    assert_eq!(actions(&exec(&mut w, 5, 1, "/usr/bin/x", &["x"], USER_CG)[0]), [ActionKind::FreezeProcess]);
}

#[test]
fn deny_exec_is_dropped_for_foreign_and_memfd_images() {
    let set = one_rule("exec", "exe startswith \"/\"", "\"deny_exec\"");
    let mut w = World::with_rules(Profile::Desktop, set);
    let f = exec_img(&mut w, 5, 1, image("/tmp/a", 50), &["a"], USER_CG);
    assert_eq!(actions(&f[0]), [ActionKind::DenyExec]);
    let f = exec_img(&mut w, 6, 1, foreign(image("/tmp/a", 51)), &["a"], USER_CG);
    assert_eq!(actions(&f[0]), [ActionKind::Notify], "nothing left: notify instead");
    assert!(f[0].files.is_empty());
    let mut m = image("/", 52);
    m.flags.memfd = true;
    let f = exec_img(&mut w, 7, 1, m, &["a"], USER_CG);
    assert_eq!(actions(&f[0]), [ActionKind::Notify]);
}

#[test]
fn deny_bind_is_dropped_for_port_zero() {
    let mut w = World::with_rules(Profile::Desktop, one_rule("bind", "local.port >= 0", "\"deny_bind\", \"freeze\""));
    snap(&mut w, 70, 1, "/usr/bin/x", &["x"], USER_CG);
    let f = net(&mut w, 70, true, "0.0.0.0", 0);
    assert_eq!(actions(&f[0]), [ActionKind::FreezeProcess]);
    assert!(f[0].ports.is_empty());
}

#[test]
fn listen_rules_see_the_port_and_the_tree_image() {
    let mut w = World::with_rules(Profile::Desktop, one_rule("listen", "exe ~ @netcats and local.port == 4444 and proto == \"tcp\" and not net.foreign", "\"freeze\""));
    snap(&mut w, 70, 1, "/usr/bin/nc", &["nc", "-l", "4444"], USER_CG);
    let f = listen(&mut w, 70, "0.0.0.0", 4444);
    assert!(f[0].ports.contains(&(Proto::Tcp, 4444)));
    assert!(f[0].evidence.contains(&("listen".to_string(), "0.0.0.0:4444".to_string())));
}

#[test]
fn script_program_is_the_interpreter() {
    let mut w = World::with_rules(Profile::Desktop, one_rule("exec", "shell and program == \"/bin/sh\" and exe == \"/tmp/s.sh\"", "\"notify\""));
    let e = ev(k(5), USER_CG, EventKind::Exec(ExecEvent {
        filename: "/tmp/s.sh".into(),
        image: image("/tmp/s.sh", 3),
        interpreter: Some(image("/bin/sh", 4)),
        argv: vec!["/bin/sh".into(), "/tmp/s.sh".into()],
        argv_truncated: false,
        parent: k(1),
        verdict: Verdict::Allowed,
            stdin: Default::default(), stdout: Default::default(),
        }));
    let f = w.run(e);
    assert!(hits(&mut w, f));
}

#[test]
fn file_access_rules_see_the_file_and_the_opener() {
    let set = one_rule("file_access", "file.class == \"browser_secrets\" and file.path endswith \"/cookies.sqlite\" and not file.write and not trusted_exe ~ [\"/usr/lib/firefox/firefox\"]", "\"freeze\"");
    let mut w = World::with_rules(Profile::Desktop, set);
    snap(&mut w, 40, 1, "/usr/bin/python3.12", &["python3", "steal.py"], USER_CG);
    snap(&mut w, 41, 1, "/usr/lib/firefox/firefox", &["firefox"], USER_CG);
    let f = open_file(&mut w, 40, "/home/u/.mozilla/firefox/a.default/cookies.sqlite", "browser_secrets", false);
    assert_eq!(actions(&f[0]), [ActionKind::FreezeProcess]);
    assert!(f[0].evidence.contains(&("file".to_string(), "/home/u/.mozilla/firefox/a.default/cookies.sqlite".to_string())), "{:?}", f[0].evidence);
    assert!(open_file(&mut w, 41, "/home/u/.mozilla/firefox/a.default/cookies.sqlite", "browser_secrets", false).is_empty());
}
