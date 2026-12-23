// SPDX-License-Identifier: Apache-2.0
//! Addresses the responder never blocks (phase 2D): blocking them could cut
//! the owner off or break name resolution. Read from the host's network
//! namespace at the moment of a block (core runs with PrivateNetwork and
//! cannot see these).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

pub use vigil_proto::net::{blocks_protected, covers};

fn read(root: &Path, rel: &str) -> String {
    std::fs::read_to_string(root.join(rel.trim_start_matches('/'))).unwrap_or_default()
}

fn nameservers(text: &str, out: &mut Vec<(IpAddr, u8)>) {
    for l in text.lines() {
        let mut it = l.split_whitespace();
        if it.next() == Some("nameserver") {
            if let Some(a) = it.next().and_then(|s| s.split('%').next()).and_then(|s| s.parse::<IpAddr>().ok()) {
                out.push(host(a));
            }
        }
    }
}

fn host(a: IpAddr) -> (IpAddr, u8) {
    let a = a.to_canonical();
    (a, if a.is_ipv4() { 32 } else { 128 })
}

/// /proc/net/tcp prints the address's network-order bytes read as a host
/// u32 (`%08X`), IPv6 as four such words: the host's own byte order gives
/// the bytes back (review M9: not only little-endian hosts).
fn proc_addr(hex: &str) -> Option<IpAddr> {
    match hex.len() {
        8 => Some(IpAddr::V4(Ipv4Addr::from(u32::from_str_radix(hex, 16).ok()?.to_ne_bytes()))),
        32 => {
            let mut b = [0u8; 16];
            for w in 0..4 {
                let v = u32::from_str_radix(&hex[w * 8..w * 8 + 8], 16).ok()?;
                b[w * 4..w * 4 + 4].copy_from_slice(&v.to_ne_bytes());
            }
            Some(IpAddr::V6(Ipv6Addr::from(b)))
        }
        _ => None,
    }
}

fn gateways(root: &Path, out: &mut Vec<(IpAddr, u8)>) {
    for l in read(root, "/proc/net/route").lines().skip(1) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() > 2 && f[2] != "00000000" {
            if let Some(a) = proc_addr(f[2]) {
                out.push(host(a));
            }
        }
    }
    for l in read(root, "/proc/net/ipv6_route").lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        // dest, dest_len, src, src_len, next hop, ...: big-endian hex here.
        if f.len() > 4 && f[4].len() == 32 && f[4] != "0".repeat(32) {
            if let Ok(v) = u128::from_str_radix(f[4], 16) {
                out.push(host(IpAddr::V6(Ipv6Addr::from(v))));
            }
        }
    }
}

fn management_peers(root: &Path, port: u16, out: &mut Vec<(IpAddr, u8)>) {
    for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        for l in read(root, file).lines().skip(1) {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 || f[3] != "01" {
                continue; // ESTABLISHED only
            }
            let (Some((_, lport)), Some((raddr, _))) = (f[1].split_once(':'), f[2].split_once(':')) else { continue };
            if u16::from_str_radix(lport, 16).ok() == Some(port) {
                if let Some(a) = proc_addr(raddr) {
                    out.push(host(a));
                }
            }
        }
    }
}

/// The host's own addresses.
fn own_addresses(out: &mut Vec<(IpAddr, u8)>) {
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills a list we free with freeifaddrs below.
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return;
    }
    let mut p = ifap;
    while !p.is_null() {
        // SAFETY: p walks the list returned by getifaddrs.
        let ifa = unsafe { &*p };
        if !ifa.ifa_addr.is_null() {
            // SAFETY: ifa_addr points at a sockaddr of the family it names.
            let fam = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
            if fam == libc::AF_INET {
                // SAFETY: AF_INET: a sockaddr_in.
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                out.push(host(IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))));
            } else if fam == libc::AF_INET6 {
                // SAFETY: AF_INET6: a sockaddr_in6.
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                out.push(host(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr))));
            }
        }
        p = ifa.ifa_next;
    }
    // SAFETY: the list from getifaddrs above.
    unsafe { libc::freeifaddrs(ifap) };
}

/// Where users who are logged in now came from (systemd-logind). An open
/// connection to the SSH port is not enough here: whoever guesses passwords
/// has one too.
fn session_peers(root: &Path, out: &mut Vec<(IpAddr, u8)>) {
    for e in std::fs::read_dir(root.join("run/systemd/sessions")).into_iter().flatten().flatten() {
        // Each session has a FIFO next to it; reading that never ends.
        if !e.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let text = std::fs::read_to_string(e.path()).unwrap_or_default();
        let peer = text.lines().find_map(|l| l.strip_prefix("REMOTE_HOST="));
        out.extend(peer.and_then(|p| p.trim_matches('"').split('%').next()?.parse().ok()).map(host));
    }
}

/// Resolvers, gateways and administrators' sessions under `root`: for a block
/// of what the address starts (`source`) logged-in users, else peers of
/// established connections to the management port.
pub fn system_protected(root: &Path, management_port: u16, source: bool) -> Vec<(IpAddr, u8)> {
    let mut out = Vec::new();
    nameservers(&read(root, "/etc/resolv.conf"), &mut out);
    nameservers(&read(root, "/run/systemd/resolve/resolv.conf"), &mut out);
    gateways(root, &mut out);
    session_peers(root, &mut out);
    if !source {
        management_peers(root, management_port, &mut out);
    }
    out
}

/// Everything the live host protects: [`system_protected`] of `/` plus the
/// host's own addresses.
pub fn live_protected(management_port: u16, source: bool) -> Vec<(IpAddr, u8)> {
    let mut v = system_protected(Path::new("/"), management_port, source);
    own_addresses(&mut v);
    v
}

/// `management_port = N` from Vigil's `ports.toml` (the responder has no
/// TOML parser; the key is a plain top-level integer).
pub fn management_port(ports_toml: &Path) -> Option<u16> {
    let text = std::fs::read_to_string(ports_toml).ok()?;
    text.lines().find_map(|l| {
        let l = l.split('#').next()?.trim();
        let (k, v) = l.split_once('=')?;
        (k.trim() == "management_port").then(|| v.trim().parse().ok()).flatten()
    })
}
