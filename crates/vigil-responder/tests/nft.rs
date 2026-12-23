// SPDX-License-Identifier: Apache-2.0
use vigil_proto::Proto;
use vigil_responder::nft::*;

/// Walks a netlink batch: (message type, flags, payload after nfgenmsg).
fn messages(buf: &[u8]) -> Vec<(u16, u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut off = 0;
    while off < buf.len() {
        let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        assert!(len >= 20 && off + len <= buf.len(), "bad nlmsg length {len} at {off}");
        assert_eq!(len % 4, 0, "messages are 4-byte aligned");
        let ty = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
        let flags = u16::from_ne_bytes(buf[off + 6..off + 8].try_into().unwrap());
        out.push((ty, flags, buf[off + 20..off + len].to_vec()));
        off += len;
    }
    out
}

/// Top-level attributes: (type, payload).
fn attrs(mut b: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    while b.len() >= 4 {
        let len = u16::from_ne_bytes([b[0], b[1]]) as usize;
        let ty = u16::from_ne_bytes([b[2], b[3]]) & 0x7fff;
        assert!(len >= 4 && len <= b.len(), "bad attribute length");
        out.push((ty, b[4..len].to_vec()));
        let step = (len + 3) & !3;
        b = &b[step.min(b.len())..];
    }
    out
}

const SUB: u16 = 10 << 8;

#[test]
fn setup_batch_creates_table_chain_sets_and_rules() {
    let m = messages(&setup_batch(1));
    let types: Vec<u16> = m.iter().map(|x| x.0).collect();
    assert_eq!(
        types,
        vec![0x10, SUB, SUB | 3, SUB | 3, SUB | 9, SUB | 9, SUB | 9, SUB | 9, SUB | 9, SUB | 9, SUB | 6, SUB | 6, SUB | 6, SUB | 6, SUB | 6, SUB | 6, 0x11],
        "begin, table, input and output chains, 6 sets, 2 port rules, an output and an input rule per address family, end"
    );
    // Review I5: address rules drop only connections this host starts
    // (ct direction original), so replies to inbound clients behind a
    // blocked address (a CDN edge) still go out.
    // The other way round for addresses that are kept out.
    for (i, chain) in [(12, &b"output\0"[..]), (13, b"prerouting\0"), (14, b"output\0"), (15, b"prerouting\0")] {
        assert!(m[i].2.windows(3).any(|w| w == b"ct\0"), "a ct expression");
        assert!(m[i].2.windows(chain.len()).any(|w| w == chain), "rule {i}");
    }
    assert_eq!(types.len() - 2, SETUP_MESSAGES);
    let table = attrs(&m[1].2);
    assert_eq!(table[0], (1, b"vigil\0".to_vec()));
    let chain = attrs(&m[2].2);
    assert!(chain.contains(&(7, b"filter\0".to_vec())), "chain type filter");
    // Port blocks sit in prerouting before DNAT (priority -150 < -100), so
    // a published container port (Docker) is closed too.
    assert!(chain.contains(&(3, b"prerouting\0".to_vec())), "{chain:?}");
    let hook = m[2].2.windows(16).any(|w| w[..8] == [8, 0, 1, 0, 0, 0, 0, 0] && w[8..] == [8, 0, 2, 0, 0xff, 0xff, 0xff, 0x6a]);
    assert!(hook, "hook prerouting (0), priority -150");
    // Only packets for this host's own addresses: a router's forwarded
    // traffic to other machines on that port passes.
    for r in [&m[10], &m[11], &m[13], &m[15]] {
        assert!(r.2.windows(b"fib\0".len()).any(|w| w == b"fib\0"), "a fib expression");
        // fib daddr (flags 2) type (result 3) != unicast (1): local,
        // broadcast and multicast are this host's; forwarded unicast is not
        // (review M5, M11).
        assert!(r.2.windows(8).any(|w| w == [8, 0, 2, 0, 0, 0, 0, 3]), "result addrtype");
        assert!(r.2.windows(8).any(|w| w == [8, 0, 3, 0, 0, 0, 0, 2]), "flags daddr");
        assert!(r.2.windows(8).any(|w| w == [8, 0, 2, 0, 0, 0, 0, 1]), "cmp op neq");
        assert!(r.2.windows(8).any(|w| w[..4] == [8, 0, 1, 0] && w[4..] == 1u32.to_ne_bytes()), "RTN_UNICAST");
    }
    let set = attrs(&m[4].2);
    assert!(set.contains(&(2, b"blocked_tcp\0".to_vec())));
    assert!(set.contains(&(5, 2u32.to_be_bytes().to_vec())), "key length 2");
    for (_, flags, _) in &m[1..m.len() - 1] {
        assert_eq!(flags & 0x5, 0x5, "request + ack");
    }
}

#[test]
fn element_key_is_the_port_in_network_order() {
    let m = messages(&element_batch(2, Proto::Tcp, 6379, true));
    let types: Vec<u16> = m.iter().map(|x| x.0).collect();
    assert_eq!(types, vec![0x10, SUB | 12, 0x11]);
    let a = attrs(&m[1].2);
    assert!(a.contains(&(2, b"blocked_tcp\0".to_vec())));
    let raw = &m[1].2;
    let needle = 6379u16.to_be_bytes();
    assert!(raw.windows(2).any(|w| w == needle), "big-endian port inside the element");
    let m = messages(&element_batch(3, Proto::Udp, 53, false));
    assert_eq!(m[1].0, SUB | 14, "delete element");
    assert!(attrs(&m[1].2).contains(&(2, b"blocked_udp\0".to_vec())));
}

#[test]
fn delete_table_message() {
    let m = messages(&delete_table_batch(4));
    assert_eq!(m.iter().map(|x| x.0).collect::<Vec<_>>(), vec![0x10, SUB | 2, 0x11]);
}

#[test]
fn other_protocols_are_refused() {
    assert!(set_name(Proto::Other(132)).is_none());
}

#[test]
fn tcp_rule_drops_syn_only_without_conntrack() {
    // Connections that existed before Vigil's first block are not tracked
    // yet; a conntrack "new" test would cut them. TCP matches SYN without ACK.
    let m = messages(&setup_batch(1));
    let (tcp, udp) = (&m[10].2, &m[11].2);
    let has = |b: &[u8], s: &[u8]| b.windows(s.len()).any(|w| w == s);
    assert!(!has(tcp, b"ct\0"), "the TCP rule must not depend on conntrack");
    assert!(has(tcp, b"bitwise\0") && has(tcp, &[0x12, 0, 0, 0]), "flags & (syn|ack)");
    assert!(has(udp, b"ct\0"), "UDP has no flags: ct state new");
}

#[test]
fn rules_never_match_loopback() {
    // Local clients keep working; only traffic from the network is blocked.
    let m = messages(&setup_batch(1));
    for rule in [&m[10].2, &m[11].2, &m[13].2, &m[15].2] {
        let iiftype_key = [8u8, 0, 2, 0, 0, 0, 0, 8];
        assert!(rule.windows(8).any(|w| w == iiftype_key), "meta iiftype");
        assert!(rule.windows(2).any(|w| w == 772u16.to_ne_bytes()), "ARPHRD_LOOPBACK");
    }
}

#[test]
fn sync_batch_rebuilds_atomically() {
    let m = messages(&sync_batch(1, true, &[(Proto::Tcp, 8080), (Proto::Udp, 53)], &[]));
    let types: Vec<u16> = m.iter().map(|x| x.0).collect();
    assert_eq!(types.len(), 2 + 1 + SETUP_MESSAGES + 2);
    assert_eq!((types[1], types[2]), (SUB | 2, SUB), "delete, then create");
    assert_eq!(&types[types.len() - 3..], &[SUB | 12, SUB | 12, 0x11]);
    let m = messages(&sync_batch(1, false, &[], &[]));
    assert_eq!(m[1].0, SUB, "no delete when the table is missing");
}


#[test]
fn address_elements_block_ipv4_hosts_and_ipv6_64s() {
    let m = messages(&addr_element_batch(3, ("203.0.113.7".parse().unwrap(), false), true));
    let types: Vec<u16> = m.iter().map(|x| x.0).collect();
    assert_eq!(types, vec![0x10, SUB | 12, 0x11]);
    let a = attrs(&m[1].2);
    assert!(a.contains(&(2, b"blocked_v4\0".to_vec())));
    assert!(m[1].2.windows(4).any(|w| w == [203, 0, 113, 7]));
    // IPv6: the /64 the address is in (DESIGN §22 phase 2).
    let m = messages(&addr_element_batch(4, ("2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().unwrap(), false), false));
    assert_eq!(m[1].0, SUB | 14, "delete");
    let a = attrs(&m[1].2);
    assert!(a.contains(&(2, b"blocked_v6\0".to_vec())));
    let prefix = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(m[1].2.windows(16).any(|w| w == prefix), "masked to /64");
}

#[test]
fn sync_restores_ports_and_addresses() {
    let m = messages(&sync_batch(1, false, &[(Proto::Tcp, 22)], &[("198.51.100.4".parse().unwrap(), true)]));
    assert_eq!(m.len(), 2 + SETUP_MESSAGES + 2);
    assert!(m.iter().any(|x| x.2.windows(4).any(|w| w == [198, 51, 100, 4])));
}
