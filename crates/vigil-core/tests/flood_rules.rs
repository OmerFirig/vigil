// SPDX-License-Identifier: Apache-2.0
//! Phase 1D: a shell or interpreter that hits the kernel's connect rate
//! limit (a scan, or padding to hide a reverse shell's connect).
mod common;
use common::*;

fn connect(w: &mut World, pid: u32, port: u16, suppressed: u32) -> Vec<Finding> {
    // The kernel flags the first connect over the limit once per flood.
    let rate_limited = suppressed == 1;
    let n = NetEvent { family: Family::Inet, addr: "203.0.113.9".parse().unwrap(), port, proto: Proto::Tcp, verdict: Verdict::Allowed, other_net_ns: false, suppressed, rate_limited };
    w.run(ev(k(pid), USER_CG, EventKind::Connect(n)))
}

#[test]
fn a_process_hitting_the_connect_limit_is_reported_once_per_flood() {
    let mut w = World::new(Profile::Server);
    snap(&mut w, 30, 1, "/usr/bin/bash", &["bash"], USER_CG);
    let f = connect(&mut w, 30, 443, 1);
    let r = rule(&f, "connect_flood").expect("connect_flood");
    assert_eq!(actions(r), [ActionKind::Notify]);
    assert!(r.second_signal);
    // Later reports of the same flood carry counts but no flag: no new finding.
    assert!(rule(&connect(&mut w, 30, 443, 40), "connect_flood").is_none());
    // Review I4: any program, not only shells and interpreters (a compiled implant).
    let mut w = World::new(Profile::Desktop);
    snap(&mut w, 30, 1, "/home/u/.cache/x/agent", &["agent"], USER_CG);
    assert!(rule(&connect(&mut w, 30, 80, 1), "connect_flood").is_some());
    // Browsers and torrent clients open many connections.
    for exe in ["/usr/lib/firefox/firefox", "/usr/bin/transmission-gtk", "/usr/bin/qbittorrent"] {
        let mut w = World::new(Profile::Desktop);
        snap(&mut w, 30, 1, exe, &["x"], USER_CG);
        assert!(rule(&connect(&mut w, 30, 443, 1), "connect_flood").is_none(), "{exe}");
    }
}
