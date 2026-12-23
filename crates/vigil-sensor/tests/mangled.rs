// SPDX-License-Identifier: Apache-2.0
//! Packets and kernel records that are broken on purpose.
#[path = "../../vigil-cli/tests/mangle/mod.rs"]
mod mangle;
use vigil_sensor::{convert, netparse};

#[test]
fn packets_and_records() {
    let dns = [&b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0"[..], b"\x03www\x07example\x03org\0\0\x01\0\x01"].concat();
    let ext = [&b"\0\0\0\x10\0\x0e\0\0\x0bexample.org"[..], b"\0\x10\0\x05\0\x03\x02h2", b"\0\x2b\0\x05\x04\x03\x04\x03\x03", b"\0\x0d\0\x06\0\x04\x04\x03\x08\x04"].concat();
    let body = [&b"\x03\x03"[..], &[7; 32], b"\0", b"\0\x04\x13\x01\x13\x02", b"\x01\0", &(ext.len() as u16).to_be_bytes(), &ext].concat();
    let hello = [&b"\x16\x03\x01"[..], &(body.len() as u16 + 4).to_be_bytes(), b"\x01\0", &(body.len() as u16).to_be_bytes(), &body].concat();
    assert!(netparse::parse_dns_query(&dns).is_some() && netparse::parse_client_hello(&hello).is_some());
    mangle::survive("packet", &[dns, hello], 1000, |d| {
        netparse::parse_dns_query(d);
        if let Some(h) = netparse::parse_client_hello(d) {
            netparse::ja4(&h);
        }
    });
    // Of every kind and length the kernel side could hand over.
    let records: Vec<Vec<u8>> = (0..40u8).flat_map(|k| [100, 600, 3000, 9000].map(|n| { let mut v = vec![k.wrapping_mul(7); n]; v[0] = k; v })).collect();
    mangle::survive("record", &records, 1000, |d| {
        convert::record_to_event(d, 1);
        convert::split_argv(d);
    });
}
