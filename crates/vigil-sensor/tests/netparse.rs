// SPDX-License-Identifier: Apache-2.0
use vigil_sensor::netparse::{ja4, parse_client_hello, parse_dns_query, ClientHello};

fn u16s(v: &[u16]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_be_bytes()).collect()
}

fn ext(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut v = kind.to_be_bytes().to_vec();
    v.extend((body.len() as u16).to_be_bytes());
    v.extend(body);
    v
}

/// A TLS record holding a ClientHello with these ciphers and extensions.
fn hello(ciphers: &[u16], exts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend([7u8; 32]); // random
    body.push(32);
    body.extend([9u8; 32]); // session id
    body.extend(((ciphers.len() * 2) as u16).to_be_bytes());
    body.extend(u16s(ciphers));
    body.extend([1, 0]); // compression: null
    let e: Vec<u8> = exts.concat();
    body.extend((e.len() as u16).to_be_bytes());
    body.extend(e);
    let mut hs = vec![1u8];
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

fn sni(name: &str) -> Vec<u8> {
    let mut list = vec![0u8];
    list.extend((name.len() as u16).to_be_bytes());
    list.extend(name.as_bytes());
    let mut b = (list.len() as u16).to_be_bytes().to_vec();
    b.extend(list);
    ext(0x0000, &b)
}

fn alpn(protos: &[&str]) -> Vec<u8> {
    let mut list = Vec::new();
    for p in protos {
        list.push(p.len() as u8);
        list.extend(p.as_bytes());
    }
    let mut b = (list.len() as u16).to_be_bytes().to_vec();
    b.extend(list);
    ext(0x0010, &b)
}

fn list16(kind: u16, v: &[u16]) -> Vec<u8> {
    let mut b = ((v.len() * 2) as u16).to_be_bytes().to_vec();
    b.extend(u16s(v));
    ext(kind, &b)
}

fn versions(v: &[u16]) -> Vec<u8> {
    let mut b = vec![(v.len() * 2) as u8];
    b.extend(u16s(v));
    ext(0x002b, &b)
}

const CIPHERS: [u16; 15] = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035];
const SIGALGS: [u16; 8] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];

/// The FoxIO worked example: same ciphers, extensions and signature algorithms.
fn foxio_example() -> Vec<u8> {
    let mut exts = Vec::new();
    for k in [0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015u16] {
        exts.push(match k {
            0x0000 => sni("example.com"),
            0x0010 => alpn(&["h2", "http/1.1"]),
            0x000d => list16(0x000d, &SIGALGS),
            0x002b => versions(&[0x0a0a, 0x0304, 0x0303]),
            other => ext(other, &[]),
        });
    }
    // A GREASE cipher and extension: ignored by JA4.
    let mut ciphers = vec![0x2a2a];
    ciphers.extend(CIPHERS);
    exts.insert(0, ext(0x3a3a, &[]));
    hello(&ciphers, &exts)
}

#[test]
fn ja4_matches_the_foxio_example() {
    let h = parse_client_hello(&foxio_example()).expect("parses");
    assert!(h.complete);
    assert_eq!(h.sni.as_deref(), Some("example.com"));
    assert_eq!(h.alpn.first().map(Vec::as_slice), Some(&b"h2"[..]));
    assert_eq!(ja4(&h), "t13d1516h2_8daaf6152771_e5627efa2ab1");
}

#[test]
fn ja4_edge_cases() {
    // No SNI, no ALPN, no signature algorithms, TLS 1.2 from the legacy version.
    let h = parse_client_hello(&hello(&[0x002f], &[ext(0x0017, &[])])).unwrap();
    let j = ja4(&h);
    assert!(j.starts_with("t12i010100_"), "{j}");
    // Extension hash without signature algorithms: no underscore in the hashed string.
    assert_eq!(j.len(), "t12i010100_".len() + 12 + 1 + 12);
    // No ciphers and no extensions: zero hashes.
    let h = parse_client_hello(&hello(&[], &[])).unwrap();
    assert_eq!(ja4(&h), "t12i000000_000000000000_000000000000");
    // A non-alphanumeric ALPN uses hex nibbles: 0x30 0xAB -> "3b".
    let h = parse_client_hello(&hello(&[0x002f], &[ext(0x0010, &[0, 3, 2, 0x30, 0xab])])).unwrap();
    assert_eq!(&ja4(&h)[6..10], "013b");
}

#[test]
fn a_cut_client_hello_keeps_what_it_read() {
    let full = foxio_example();
    let cut = &full[..full.len() - 10];
    let h = parse_client_hello(cut).expect("partial");
    assert!(!h.complete);
    assert_eq!(h.sni.as_deref(), Some("example.com"), "SNI comes early");
    assert!(parse_client_hello(&full[..20]).is_none(), "nothing useful before the ciphers");
}

#[test]
fn hostile_hellos_never_panic() {
    let full = foxio_example();
    let mut seed = 0x2545F4914F6CDD1Du64;
    for i in 0..20_000 {
        let mut b = full.clone();
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let n = (seed % 8) as usize + 1;
        for j in 0..n {
            let pos = ((seed >> (j * 7)) as usize) % b.len();
            b[pos] = (seed >> (j * 5 + 3)) as u8;
        }
        b.truncate(((seed >> 20) as usize % (b.len() + 1)).max(i % 3));
        let _ = parse_client_hello(&b).map(|h| ja4(&h));
        let _ = parse_dns_query(&b);
    }
    assert!(parse_client_hello(&[]).is_none());
    assert!(parse_client_hello(&[0x16, 0x03, 0x01, 0xff, 0xff, 0x01, 0xff, 0xff, 0xff]).is_none());
}

fn dns(name: &[&[u8]], qtype: u16) -> Vec<u8> {
    let mut b = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name {
        b.push(l.len() as u8);
        b.extend(*l);
    }
    b.push(0);
    b.extend(qtype.to_be_bytes());
    b.extend([0, 1]);
    b
}

#[test]
fn dns_queries_name_and_type() {
    let q = parse_dns_query(&dns(&[b"Api", b"Telegram", b"org"], 1)).unwrap();
    assert_eq!((q.name.as_str(), q.qtype), ("api.telegram.org", 1));
    let q = parse_dns_query(&dns(&[b"x\x1b[2J", b"com"], 28)).unwrap();
    assert_eq!(q.name, "x\\x1b[2j.com", "control bytes are escaped");
    // Responses, compression pointers, no question, cut names: not a query.
    let mut r = dns(&[b"a", b"com"], 1);
    r[2] |= 0x80;
    assert!(parse_dns_query(&r).is_none());
    let mut p = dns(&[b"a"], 1);
    p[12] = 0xc0;
    assert!(parse_dns_query(&p).is_none());
    let mut z = dns(&[b"a"], 1);
    z[5] = 0;
    assert!(parse_dns_query(&z).is_none());
    assert!(parse_dns_query(&dns(&[b"abc"], 1)[..14]).is_none());
}

#[test]
fn client_hello_struct_is_plain_data() {
    let h = ClientHello::default();
    assert!(h.ciphers.is_empty() && !h.complete);
}

#[test]
fn a_hello_split_into_several_records_is_reassembled_or_refused() {
    // Review 1E I3: the inner record headers must not be read as hello bytes.
    let full = foxio_example();
    let hs = &full[5..];
    let (a, b) = hs.split_at(40);
    let mut split = vec![0x16, 0x03, 0x01];
    split.extend((a.len() as u16).to_be_bytes());
    split.extend(a);
    split.extend([0x16, 0x03, 0x01]);
    split.extend((b.len() as u16).to_be_bytes());
    split.extend(b);
    let h = parse_client_hello(&split).expect("reassembled");
    assert_eq!(h.sni.as_deref(), Some("example.com"));
    assert_eq!(ja4(&h), "t13d1516h2_8daaf6152771_e5627efa2ab1");
    // A record that is not a handshake in the middle: nothing is believed.
    let mut bad = split.clone();
    bad[5 + 40] = 0x17;
    let r = parse_client_hello(&bad);
    assert!(r.as_ref().is_none_or(|h| h.sni.is_none() && !h.complete), "{r:?}");
}

#[test]
fn names_are_normalised_for_matching() {
    // Review 1E M6: a trailing dot is the same name; M7: a dot inside a label is not a separator.
    let h = parse_client_hello(&hello(&[0x1301], &[sni("x.ngrok.io.")])).unwrap();
    assert_eq!(h.sni.as_deref(), Some("x.ngrok.io"));
    let q = parse_dns_query(&dns(&[b"a.b", b"com"], 1)).unwrap();
    assert_eq!(q.name, "a\\x2eb.com");
}
