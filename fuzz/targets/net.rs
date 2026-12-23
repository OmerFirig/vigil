// SPDX-License-Identifier: Apache-2.0
//! The first bytes a program sends: a DNS question or a TLS ClientHello.
#![no_main]
use vigil_sensor::netparse::*;

libfuzzer_sys::fuzz_target!(|d: &[u8]| {
    for q in [parse_dns_query(d), parse_dns_tcp(d)].into_iter().flatten() {
        assert!(q.name.bytes().all(|c| c.is_ascii_graphic()), "{:?}", q.name);
        // 255 bytes, each written as \xNN at worst.
        assert!(q.name.len() <= 4 * 255, "{}", q.name.len());
    }
    if let Some(h) = parse_client_hello(d) {
        assert!(ja4(&h).is_ascii());
    }
});
