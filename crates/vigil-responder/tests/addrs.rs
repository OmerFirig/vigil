// SPDX-License-Identifier: Apache-2.0
//! Addresses the responder never blocks, read from a fixture root.
use std::net::IpAddr;
use vigil_responder::addrs::{covers, system_protected};

fn root(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("vigil-addrs-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(p.join("etc")).unwrap();
    std::fs::create_dir_all(p.join("proc/net")).unwrap();
    std::fs::create_dir_all(p.join("run/systemd/resolve")).unwrap();
    p
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn resolvers_gateways_and_management_peers_are_protected() {
    let r = root("sys");
    std::fs::write(r.join("etc/resolv.conf"), "# x\nnameserver 127.0.0.53\noptions edns0\n").unwrap();
    std::fs::write(r.join("run/systemd/resolve/resolv.conf"), "nameserver 9.9.9.9\nnameserver 2620:fe::fe\n").unwrap();
    // Default route via 192.0.2.1 (hex, little-endian), and a non-default one.
    std::fs::write(
        r.join("proc/net/route"),
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t010200C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\neth0\t000200C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n",
    )
    .unwrap();
    std::fs::write(
        r.join("proc/net/ipv6_route"),
        "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n",
    )
    .unwrap();
    // An inbound SSH session from 203.0.113.50 (port 22 = 0x0016, state 01),
    // and an outbound connection to 198.51.100.7:4444 (not protected).
    std::fs::write(
        r.join("proc/net/tcp"),
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0F02000A:0016 327100CB:D431 01 00000000:00000000 00:00000000 00000000     0        0 1 1\n   1: 0F02000A:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1\n   2: 0F02000A:A001 076433C6:115C 01 00000000:00000000 00:00000000 00000000     0        0 3 1\n",
    )
    .unwrap();
    std::fs::write(r.join("proc/net/tcp6"), "  sl  local_address remote_address st\n").unwrap();
    let got = system_protected(&r, 22, false);
    let has = |a: &str| got.iter().any(|(n, p)| covers(*n, *p, ip(a)));
    assert!(has("9.9.9.9") && has("2620:fe::fe") && has("192.0.2.1") && has("fe80::1"), "{got:?}");
    assert!(has("203.0.113.50"), "the SSH peer: {got:?}");
    assert!(!has("198.51.100.7"), "an outbound peer is not protected: {got:?}");
    // Against guessed passwords the open connection proves nothing: only who
    // is logged in counts.
    std::fs::create_dir_all(r.join("run/systemd/sessions")).unwrap();
    std::fs::write(r.join("run/systemd/sessions/5"), "UID=1000\nREMOTE=1\nREMOTE_HOST=203.0.113.60\n").unwrap();
    // logind keeps a FIFO next to each session: reading it would never end.
    let fifo = std::ffi::CString::new(r.join("run/systemd/sessions/5.ref").to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let got = system_protected(&r, 22, true);
    let has = |a: &str| got.iter().any(|(n, p)| covers(*n, *p, ip(a)));
    assert!(has("203.0.113.60") && has("192.0.2.1") && !has("203.0.113.50"), "{got:?}");
    let _ = std::fs::remove_dir_all(&r);
}

#[test]
fn covers_compares_prefixes() {
    assert!(covers(ip("10.0.0.0"), 8, ip("10.9.9.9")));
    assert!(!covers(ip("10.0.0.0"), 8, ip("11.0.0.1")));
    assert!(covers(ip("2001:db8::"), 32, ip("2001:db8:1::1")));
    assert!(!covers(ip("2001:db8::"), 32, ip("10.0.0.1")));
    assert!(covers(ip("0.0.0.0"), 0, ip("1.2.3.4")));
}

#[test]
fn the_management_port_comes_from_ports_toml() {
    // Review I5: SSH on another port must still protect the admin's session.
    let r = root("mgmt");
    std::fs::write(r.join("etc/ports.toml"), "# x\nallow = []\nmanagement_port = 2222 # ssh\n").unwrap();
    assert_eq!(vigil_responder::addrs::management_port(&r.join("etc/ports.toml")), Some(2222));
    std::fs::write(r.join("etc/ports.toml"), "allow = []\n").unwrap();
    assert_eq!(vigil_responder::addrs::management_port(&r.join("etc/ports.toml")), None);
    let _ = std::fs::remove_dir_all(&r);
}
