// SPDX-License-Identifier: Apache-2.0
//! What a shell reads its commands from.
mod common;
use common::*;

fn run(w: &mut World, path: &str, argv: &[&str], service: bool, stdin: Stdio) -> Vec<String> {
    let cg = if service { w.service_cg } else { USER_CG };
    let x = ExecEvent {
        filename: path.into(),
        image: image(path, 900),
        interpreter: None,
        argv: argv.iter().map(|s| s.to_string()).collect(),
        argv_truncated: false,
        parent: k(20),
        verdict: Verdict::Allowed,
        stdin,
        stdout: stdin,
    };
    w.run(ev(k(50), cg, EventKind::Exec(x))).into_iter().map(|f| f.rule_id.to_string()).collect()
}

#[test]
fn a_shell_that_reads_from_a_connection() {
    let has = |path: &str, argv: &[&str], service, stdin, rule: &str| {
        let mut w = World::new(Profile::Desktop);
        run(&mut w, path, argv, service, stdin).iter().any(|r| r == rule)
    };
    for argv in [&["sh"][..], &["[kworker/0:1]"], &["sh", "-i"], &["-bash"]] {
        assert!(has("/usr/bin/bash", argv, false, Stdio::Net, "network_shell"), "{argv:?}");
    }
    assert!(has("/usr/bin/bash", &["sh"], false, Stdio::Loopback, "network_shell"));
    assert!(has("/usr/bin/python3.13", &["python3"], false, Stdio::Net, "network_shell"));
    // A script behind a socket unit, and shells people use.
    assert!(!has("/usr/bin/bash", &["sh", "/usr/local/bin/answer"], false, Stdio::Net, "network_shell"));
    for s in [Stdio::Tty, Stdio::Pipe, Stdio::Local, Stdio::Device, Stdio::Unknown] {
        assert!(!has("/usr/bin/bash", &["bash"], false, s, "network_shell"), "{s:?}");
    }
    assert!(has("/usr/bin/bash", &["sh", "-i"], true, Stdio::Pipe, "piped_interactive_shell"));
    assert!(!has("/usr/bin/bash", &["sh", "-i"], true, Stdio::Tty, "piped_interactive_shell"));
    assert!(!has("/usr/bin/bash", &["sh"], true, Stdio::Pipe, "piped_interactive_shell"));
}
