// SPDX-License-Identifier: Apache-2.0
//! Looking for other machines to move to: one port on many addresses of the
//! local network, or many ports of one address, within a minute. Counted for
//! the process and for its parent, because a shell loop starts a new `nc`
//! for every address.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use vigil_proto::ProcessKey;

const WINDOW_NS: u64 = 60 * 1_000_000_000;
const PROCESSES: usize = 1024;
/// Entries of one process; more than enough to be told.
const SEEN: usize = 4096;
/// Addresses, then ports, before it is told; again each time it has doubled.
pub const HOSTS: u32 = 64;
pub const PORTS: u32 = 40;

struct Seen {
    since: u64,
    pairs: HashSet<(IpAddr, u16)>,
    hosts: HashMap<u16, u32>,
    ports: HashMap<IpAddr, u32>,
    told: u32,
}

#[derive(Default)]
pub struct Sweep {
    by: HashMap<ProcessKey, Seen>,
}

/// An address of this or a neighbouring network, not this machine's own.
fn near(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v) => v.is_private() || v.is_link_local() || (v.octets()[0] == 100 && v.octets()[1] & 0xc0 == 64),
        IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(m) => near(IpAddr::V4(m)),
            None => matches!(v.segments()[0] & 0xffc0, 0xfe80) || v.segments()[0] & 0xfe00 == 0xfc00,
        },
    }
}

impl Sweep {
    /// (addresses with this port, low ports of this address), when that is
    /// worth telling now; else zeros.
    pub fn connect(&mut self, who: impl IntoIterator<Item = ProcessKey>, addr: IpAddr, port: u16, now: u64) -> (u32, u32) {
        if addr.is_loopback() || (!near(addr) && port >= 1024) {
            return (0, 0);
        }
        who.into_iter().map(|k| self.one(k, addr, port, now)).fold((0, 0), |a, b| (a.0.max(b.0), a.1.max(b.1)))
    }

    fn one(&mut self, key: ProcessKey, addr: IpAddr, port: u16, now: u64) -> (u32, u32) {
        if !self.by.contains_key(&key) && self.by.len() >= PROCESSES {
            self.by.retain(|_, s| now.saturating_sub(s.since) < WINDOW_NS);
            if self.by.len() >= PROCESSES {
                let least = self.by.iter().min_by_key(|(_, s)| (s.pairs.len(), s.since)).map(|(k, _)| *k);
                self.by.remove(&least.expect("not empty"));
            }
        }
        let new = || Seen { since: now, pairs: HashSet::new(), hosts: HashMap::new(), ports: HashMap::new(), told: 0 };
        let s = self.by.entry(key).or_insert_with(new);
        if now.saturating_sub(s.since) >= WINDOW_NS {
            *s = new();
        }
        if s.pairs.len() >= SEEN || !s.pairs.insert((addr, port)) {
            return (0, 0);
        }
        let mut told = (0, 0);
        if near(addr) {
            let n = s.hosts.entry(port).or_default();
            *n += 1;
            told.0 = *n;
        }
        if port < 1024 {
            let n = s.ports.entry(addr).or_default();
            *n += 1;
            told.1 = *n;
        }
        // One scale for both: how many times over the limit.
        let level = (told.0 / HOSTS).max(told.1 / PORTS);
        if level == 0 || level < s.told.saturating_mul(2) {
            return (0, 0);
        }
        s.told = level;
        (if told.0 >= HOSTS { told.0 } else { 0 }, if told.1 >= PORTS { told.1 } else { 0 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;

    fn k(pid: u32) -> ProcessKey {
        ProcessKey { pid, start_time_ns: 1 }
    }

    fn a(i: u32) -> IpAddr {
        IpAddr::V4((0x0a00_0000 + i).into())
    }

    #[test]
    fn one_port_on_many_addresses() {
        let mut s = Sweep::default();
        let told: Vec<_> = (0..300).map(|i| s.connect([k(1)], a(i), 22, S)).filter(|t| *t != (0, 0)).collect();
        assert_eq!(told, [(64, 0), (128, 0), (256, 0)]);
        // A loop that starts a program for each address: the shell above.
        let mut s = Sweep::default();
        assert!((0..100).any(|i| s.connect([k(100 + i), k(5)], a(i), 445, S).0 >= HOSTS));
    }

    #[test]
    fn many_ports_of_one_address() {
        let mut s = Sweep::default();
        let far = "192.0.2.1".parse().unwrap();
        assert_eq!((1..200).map(|p| s.connect([k(1)], far, p, S)).find(|t| *t != (0, 0)), Some((0, PORTS)));
    }

    #[test]
    fn ordinary_programs_stay_quiet() {
        let mut s = Sweep::default();
        for i in 0..5000 {
            // A browser, a file transfer with many data ports, one busy server.
            assert_eq!(s.connect([k(1)], IpAddr::V4((0x5db8_0000 + i).into()), 443, S), (0, 0));
            assert_eq!(s.connect([k(2)], a(9), 20_000 + i as u16, S), (0, 0));
            assert_eq!(s.connect([k(3)], a(9), 5432, S), (0, 0));
            // A monitor that asks fifty machines all day.
            assert_eq!(s.connect([k(4)], a(i % 50), 9100, u64::from(i) * S), (0, 0));
        }
    }

    #[test]
    fn it_is_bounded() {
        let mut s = Sweep::default();
        for i in 0..10_000 {
            s.connect([k(i)], a(i), 22, S);
        }
        assert!(s.by.len() <= PROCESSES);
    }
}
