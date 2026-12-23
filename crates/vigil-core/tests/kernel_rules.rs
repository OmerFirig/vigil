// SPDX-License-Identifier: Apache-2.0
//! Phase 3C: privilege jumps, foreign memory, BPF loads.
mod common;
use common::*;
use vigil_proto::{BpfLoadEvent, MemoryAccessEvent, PrivilegeJumpEvent};

fn reads(w: &mut World, pid: u32, target: u32) -> Vec<Finding> {
    w.run(ev(k(pid), USER_CG, EventKind::MemoryAccess(MemoryAccessEvent { target: k(target) })))
}

#[test]
fn a_privilege_jump_is_frozen_everywhere() {
    for p in [Profile::Desktop, Profile::Server] {
        let mut w = World::new(p);
        snap(&mut w, 30, 1, "/usr/bin/python3.12", &["python3"], USER_CG);
        let f = w.run(ev(k(30), USER_CG, EventKind::PrivilegeJump(PrivilegeJumpEvent { from_uid: 1000 })));
        let r = rule(&f, "kernel_privilege_jump").expect("found");
        assert!(actions(r).contains(&ActionKind::FreezeProcess));
        assert!(r.evidence.contains(&("privilege".into(), "root, was uid 1000".into())), "{:?}", r.evidence);
    }
}

#[test]
fn only_a_debugger_typed_by_hand_may_read_a_browser() {
    let mut w = World::new(Profile::Desktop);
    terminal(&mut w);
    let ff = "/usr/lib/firefox/firefox";
    snap(&mut w, 50, 1, ff, &["firefox"], USER_CG);
    snap(&mut w, 51, 50, ff, &["firefox", "-contentproc"], USER_CG);
    snap(&mut w, 52, 50, "/usr/lib/firefox/crashhelper", &["crashhelper"], USER_CG);
    snap(&mut w, 60, 1, "/usr/bin/python3.12", &["python3"], USER_CG);
    snap(&mut w, 61, 1, "/usr/bin/gdb", &["gdb"], USER_CG);
    snap(&mut w, 62, 21, "/usr/bin/gdb", &["gdb"], USER_CG);
    assert!(reads(&mut w, 50, 51).is_empty(), "its own processes");
    assert!(reads(&mut w, 52, 50).is_empty(), "its crash handler");
    assert!(reads(&mut w, 62, 50).is_empty(), "a debugger in a terminal");
    // Chromium's handler is nobody's child and reads the tab that crashed.
    snap(&mut w, 53, 1, "/usr/lib/chromium/chromium", &["chromium", "--type=renderer"], USER_CG);
    snap(&mut w, 54, 1, "/usr/lib/chromium/chrome_crashpad_handler", &["chrome_crashpad_handler"], USER_CG);
    assert!(reads(&mut w, 54, 53).is_empty(), "a part of the same application");
    snap(&mut w, 55, 1, "/usr/bin/ssh-agent", &["ssh-agent"], USER_CG);
    assert!(!reads(&mut w, 60, 55).is_empty(), "/usr/bin is no application");
    for pid in [60, 61] {
        let f = reads(&mut w, pid, 50);
        let r = rule(&f, "memory_of_secret_holder").unwrap_or_else(|| panic!("{pid}"));
        assert!(actions(r).contains(&ActionKind::FreezeProcess));
        assert!(r.evidence.iter().any(|(k, v)| k == "memory of" && v.starts_with(ff)), "{:?}", r.evidence);
    }
    snap(&mut w, 70, 1, "/usr/bin/vlc", &["vlc"], USER_CG);
    assert!(reads(&mut w, 60, 70).is_empty(), "nothing secret there");
}

#[test]
fn a_temp_program_may_only_read_its_own_family() {
    let mut w = World::new(Profile::Server);
    snap(&mut w, 60, 1, "/tmp/.x/inject", &["inject"], USER_CG);
    snap(&mut w, 61, 60, "/usr/bin/sleep", &["sleep"], USER_CG);
    snap(&mut w, 70, 1, "/usr/bin/vlc", &["vlc"], USER_CG);
    assert!(reads(&mut w, 60, 61).is_empty());
    let f = reads(&mut w, 60, 70);
    assert!(actions(rule(&f, "temp_program_reads_memory").expect("found")).contains(&ActionKind::FreezeProcess));
}

#[test]
fn bpf_loads_from_user_directories() {
    for (p, freeze) in [(Profile::Desktop, false), (Profile::Server, true)] {
        let mut w = World::new(p);
        snap(&mut w, 60, 1, "/home/u/rootkit", &["rootkit"], USER_CG);
        snap(&mut w, 61, 1, "/usr/bin/bpftool", &["bpftool"], USER_CG);
        let load = |w: &mut World, pid| w.run(ev(k(pid), USER_CG, EventKind::BpfLoad(BpfLoadEvent { prog_type: 2, name: "hook".into() })));
        assert!(load(&mut w, 61).is_empty());
        let f = load(&mut w, 60);
        assert_eq!(actions(rule(&f, "bpf_from_user_directory").expect("found")).contains(&ActionKind::FreezeProcess), freeze);
    }
}
