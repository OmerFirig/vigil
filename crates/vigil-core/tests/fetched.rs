// SPDX-License-Identifier: Apache-2.0
//! Phase 3T: scripts straight from the network.
mod common;
use common::*;
use vigil_proto::{ExecEvent, ExitEvent, ForkEvent};

const MS: u64 = 1_000_000;

/// Processes of a typed line, with the time each was forked at.
struct Line {
    w: World,
    at: std::collections::HashMap<u32, u64>,
}

impl Line {
    fn new() -> Line {
        let mut w = World::new(Profile::Desktop);
        terminal(&mut w);
        Line { w, at: Default::default() }
    }
    fn key(&self, pid: u32) -> ProcessKey {
        self.at.get(&pid).map_or(k(pid), |t| ProcessKey { pid, start_time_ns: *t })
    }
    fn fork(&mut self, parent: u32, pid: u32, ms: u64) {
        self.at.insert(pid, 1000 * MS + ms * MS);
        let child = self.key(pid);
        let mut e = ev(self.key(parent), USER_CG, EventKind::Fork(ForkEvent { child, shares: false }));
        e.boot_ns = child.start_time_ns;
        self.w.run(e);
    }
    fn exec(&mut self, pid: u32, path: &str, argv: &[&str]) {
        let argv = argv.iter().map(|s| s.to_string()).collect();
        let x = ExecEvent { filename: path.into(), image: image(path, u64::from(pid)), interpreter: None, argv, argv_truncated: false, parent: k(0), verdict: Verdict::Allowed, stdin: Default::default(), stdout: Default::default() };
        self.w.run(ev(self.key(pid), USER_CG, EventKind::Exec(x)));
    }
    fn exit(&mut self, pid: u32, ms: u64) {
        let mut e = ev(self.key(pid), USER_CG, EventKind::Exit(ExitEvent { exit_code: 0 }));
        e.boot_ns = 1000 * MS + ms * MS;
        self.w.run(e);
    }
    /// `pid` starts `cat` (90), which reads a key: the pids to be frozen.
    fn steals(&mut self, pid: u32) -> Vec<u32> {
        self.fork(pid, 90, 5000);
        self.exec(90, "/usr/bin/cat", &["cat"]);
        let fa = vigil_proto::FileAccessEvent { file: image("k", 5).file, path: "/home/u/.ssh/id_rsa".into(), class: "ssh_keys".into(), write: false, op: Default::default(), denied: false };
        let f = self.w.run(ev(self.key(90), USER_CG, EventKind::FileAccess(fa)));
        let Some(f) = rule(&f, "fetched_script_reads_secrets") else { return vec![] };
        let vigil_arbiter::Target::Processes(t) = &f.proposals[0].target else { panic!() };
        let mut v: Vec<u32> = t.iter().map(|k| k.pid).collect();
        v.sort();
        v
    }
}

const CURL: (&str, &[&str]) = ("/usr/bin/curl", &["curl", "-fsSL", "https://x.example/i"]);

#[test]
fn a_pipe_from_the_network_into_an_interpreter() {
    // Whichever of the two is there first.
    for late in [false, true] {
        for (path, argv) in [("/usr/bin/bash", &["bash"][..]), ("/usr/bin/dash", &["sh", "-s", "--", "-y"]), ("/usr/bin/python3.13", &["python3", "-"]), ("/usr/bin/zsh", &["zsh", "-x"]), ("/usr/bin/bash", &["bash", "/dev/fd/63"])] {
            let mut l = Line::new();
            l.fork(21, 40, 0);
            l.fork(21, 41, 1);
            if late {
                l.exec(41, path, argv);
                l.exec(40, CURL.0, CURL.1);
            } else {
                l.exec(40, CURL.0, CURL.1);
                l.exec(41, path, argv);
            }
            assert_eq!(l.steals(41), [41, 90], "{argv:?} {late}");
        }
    }
    // echo … | base64 -d | sudo bash
    let mut l = Line::new();
    l.fork(21, 40, 0);
    l.fork(21, 41, 1);
    l.exec(40, "/usr/bin/base64", &["base64", "-d"]);
    l.exec(41, "/usr/bin/sudo", &["sudo", "bash"]);
    l.exit(40, 2);
    l.fork(41, 42, 900);
    l.exec(42, "/usr/bin/bash", &["bash"]);
    assert_eq!(l.steals(42), [42, 90]);
}

#[test]
fn a_script_as_an_argument() {
    // bash -c "$(curl …)", directly and from a subshell.
    for deep in [false, true] {
        let mut l = Line::new();
        l.fork(21, 40, 0);
        let c = if deep { 45 } else { 40 };
        if deep {
            l.fork(40, 45, 1);
        }
        l.exec(c, CURL.0, CURL.1);
        l.exit(c, 700);
        l.fork(21, 41, 702);
        l.exec(41, "/usr/bin/bash", &["bash", "-c", "x"]);
        l.fork(41, 50, 800);
        assert_eq!(l.steals(50), [41, 50, 90], "with what the script started before");
    }
}

#[test]
fn ordinary_lines_are_not() {
    let two = |a: (&str, &[&str]), b: (&str, &[&str]), start: u64, end: Option<u64>| {
        let mut l = Line::new();
        l.fork(21, 40, 0);
        l.exec(40, a.0, a.1);
        if let Some(e) = end {
            l.exit(40, e);
        }
        l.fork(21, 41, start);
        l.exec(41, b.0, b.1);
        l.steals(41)
    };
    let none: Vec<u32> = vec![];
    // Data for a program that has its own script.
    assert_eq!(two(CURL, ("/usr/bin/python3.13", &["python3", "-m", "json.tool"]), 1, None), none);
    assert_eq!(two(CURL, ("/usr/bin/python3.13", &["python3", "-c", "print()"]), 1, None), none);
    assert_eq!(two(CURL, ("/usr/bin/bash", &["bash", "filter.sh"]), 1, None), none);
    assert_eq!(two(CURL, ("/usr/bin/tar", &["tar", "x"]), 1, None), none);
    assert_eq!(two(("/usr/bin/cat", &["cat", "x.sh"]), ("/usr/bin/bash", &["bash"]), 1, None), none);
    // A shell opened after a download, or a line typed later.
    assert_eq!(two(CURL, ("/usr/bin/bash", &["bash"]), 900, Some(500)), none);
    assert_eq!(two(CURL, ("/usr/bin/bash", &["bash", "-c", "x"]), 9000, Some(500)), none);
    // An installer that leaves its owner in a new shell.
    let mut l = Line::new();
    l.fork(21, 40, 0);
    l.fork(21, 41, 1);
    l.exec(40, CURL.0, CURL.1);
    l.exec(41, "/usr/bin/dash", &["sh"]);
    l.exit(40, 5);
    l.exec(41, "/usr/bin/zsh", &["zsh", "-l"]);
    assert_eq!(l.steals(41), none);
}
