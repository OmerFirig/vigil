// SPDX-License-Identifier: Apache-2.0
//! Addresses that guess passwords (phase 3H): how long each is kept out.

use std::collections::HashMap;
use std::net::IpAddr;

const SEC: u64 = 1_000_000_000;
/// A first offence is forgotten after this long.
const FORGET_NS: u64 = 7 * 24 * 3600 * SEC;
/// Each time longer: 1, 6, 24 times the configured minutes.
const STEPS: [u64; 3] = [1, 6, 24];
const MAX_KNOWN: usize = 50_000;
/// Blocks in force at once; more would slow the responder down.
pub const MAX_BLOCKS: usize = 500;

struct Past {
    times: usize,
    until_ns: u64,
    /// The owner lifted the block early.
    forgiven: bool,
}

#[derive(Default)]
pub struct Logins {
    past: HashMap<IpAddr, Past>,
}

/// One entry per block: an IPv4 address or an IPv6 /64.
fn key(a: IpAddr) -> IpAddr {
    match a.to_canonical() {
        IpAddr::V6(v) => IpAddr::V6((u128::from(v) & !u128::from(u64::MAX)).into()),
        v => v,
    }
}

impl Logins {
    /// Still kept out, or lifted by the owner: nothing to do.
    pub fn settled(&self, a: IpAddr, now_ns: u64) -> bool {
        self.past.get(&key(a)).is_some_and(|p| now_ns < p.until_ns || p.forgiven && now_ns < p.until_ns.saturating_add(FORGET_NS))
    }

    /// Seconds the next block of `a` lasts.
    pub fn next(&self, a: IpAddr, now_ns: u64, base_secs: u64) -> u64 {
        let times = self.past.get(&key(a)).filter(|p| now_ns < p.until_ns.saturating_add(FORGET_NS)).map_or(0, |p| p.times);
        base_secs.saturating_mul(STEPS[times.min(STEPS.len() - 1)])
    }

    pub fn blocked(&mut self, a: IpAddr, now_ns: u64, secs: u64) {
        if self.past.len() >= MAX_KNOWN {
            self.past.retain(|_, p| now_ns < p.until_ns);
        }
        let p = self.past.entry(key(a)).or_insert(Past { times: 0, until_ns: 0, forgiven: false });
        if now_ns >= p.until_ns.saturating_add(FORGET_NS) {
            p.times = 0;
        }
        p.times += 1;
        p.until_ns = now_ns.saturating_add(secs.saturating_mul(SEC));
        p.forgiven = false;
    }

    /// The owner asked to let this address in.
    pub fn forgive(&mut self, a: IpAddr) {
        if let Some(p) = self.past.get_mut(&key(a)) {
            p.forgiven = true;
        }
    }

    /// The block ended, by itself or by the owner.
    pub fn lifted(&mut self, a: IpAddr, now_ns: u64) {
        if let Some(p) = self.past.get_mut(&key(a)) {
            p.until_ns = p.until_ns.min(now_ns);
        }
    }

    /// The block could not be put in place.
    pub fn failed(&mut self, a: IpAddr) {
        self.past.remove(&key(a));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_get_longer_and_are_forgotten() {
        let mut l = Logins::default();
        let a: IpAddr = "203.0.113.9".parse().unwrap();
        let mut now = 5 * SEC;
        for want in [3600, 6 * 3600, 24 * 3600, 24 * 3600] {
            let s = l.next(a, now, 3600);
            assert_eq!(s, want);
            l.blocked(a, now, s);
            assert!(l.settled(a, now + SEC));
            now += (s + 1) * SEC;
            l.lifted(a, now);
            assert!(!l.settled(a, now), "over by itself: not forgiven");
        }
        assert_eq!(l.next(a, now + FORGET_NS + SEC, 3600), 3600);
        // Lifted by the owner: not blocked again for days.
        l.blocked(a, now, 3600);
        l.forgive(a);
        l.lifted(a, now + 10 * SEC);
        assert!(l.settled(a, now + 7200 * SEC));
        // An IPv6 /64 is one attacker.
        l.blocked("2001:db8:1:2::5".parse().unwrap(), now, 60);
        assert!(l.settled("2001:db8:1:2:9::1".parse().unwrap(), now) && !l.settled("2001:db8:1:3::5".parse().unwrap(), now));
    }
}
