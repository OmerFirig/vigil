// SPDX-License-Identifier: Apache-2.0
//! Address ranges shared by the arbiter (the owner's protected addresses)
//! and the responder (resolvers, gateways, the management session).

use std::net::IpAddr;

/// True when `net/prefix` contains `a` (same family only).
pub fn covers(net: IpAddr, prefix: u8, a: IpAddr) -> bool {
    match (net.to_canonical(), a.to_canonical()) {
        (IpAddr::V4(n), IpAddr::V4(x)) => {
            let p = u32::from(prefix.min(32));
            let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
            u32::from(n) & mask == u32::from(x) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(x)) => {
            let p = u32::from(prefix.min(128));
            let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
            u128::from(n) & mask == u128::from(x) & mask
        }
        _ => false,
    }
}

/// True when blocking `a` would also block a protected range: IPv4 by the
/// address, IPv6 by its /64 (Vigil blocks IPv6 /64s).
pub fn blocks_protected(a: IpAddr, protected: &[(IpAddr, u8)]) -> bool {
    let a = a.to_canonical();
    protected.iter().any(|&(n, p)| match a {
        IpAddr::V4(_) => covers(n, p, a),
        IpAddr::V6(_) => covers(n, p.min(64), a),
    })
}

/// `"203.0.113.7"` or `"203.0.113.0/24"`, `"2001:db8::/48"`.
pub fn parse_cidr(s: &str) -> Result<(IpAddr, u8), String> {
    let (a, p) = match s.trim().split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s.trim(), None),
    };
    let addr: IpAddr = a.parse().map_err(|_| format!("{s}: not an IP address"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match p {
        None => max,
        Some(p) => p.parse::<u8>().ok().filter(|v| *v <= max).ok_or_else(|| format!("{s}: bad prefix length"))?,
    };
    Ok((addr.to_canonical(), prefix))
}
