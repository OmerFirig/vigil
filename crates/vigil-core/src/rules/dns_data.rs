// SPDX-License-Identifier: Apache-2.0
//! Data carried in DNS names. Whoever runs the name server of a domain reads
//! every name asked for beneath it: `<piece of a file>.evil.example` leaves
//! the machine even where only DNS may. Counted per domain, over all
//! programs: a script asks with a new `dig` for every piece, and a resolver
//! asks again for what a program asked it.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use vigil_proto::DnsEvent;

const WINDOW_NS: u64 = 3600 * 1_000_000_000;
const DOMAINS: usize = 2048;
const NAMES: usize = 4096;
/// Characters of data under one domain before it is told, then again each
/// time it has doubled.
pub const FIRST: u32 = 1000;
/// NULL and the private type iodine asks for: nothing else uses them.
const TUNNEL_TYPES: [u16; 2] = [10, 65399];

struct Domain {
    since: u64,
    names: HashSet<u64>,
    score: u32,
    told: u32,
}

#[derive(Default)]
pub struct DnsData {
    domains: HashMap<String, Domain>,
    hash: RandomState,
}

/// Second labels under which countries register names (`com.tr`). One that is
/// missing here only counts its names together.
const SECOND: [&str; 16] = ["ac", "co", "com", "edu", "gen", "go", "gov", "info", "ltd", "me", "ne", "net", "nom", "or", "org", "web"];

/// The domain somebody registered, and what stands before it.
pub fn split(name: &str) -> Option<(&str, &str)> {
    let mut dots = name.rmatch_indices('.').map(|d| d.0);
    let (tld, second) = (dots.next()?, dots.next()?);
    let cut = if name.len() - tld == 3 && SECOND.iter().any(|s| s.eq_ignore_ascii_case(&name[second + 1..tld])) { dots.next()? } else { second };
    Some((&name[..cut], &name[cut + 1..]))
}

/// Characters in labels that look encoded, not written by a person.
fn encoded(sub: &str) -> u32 {
    let of = |l: &str| l.len() >= 40 || (l.len() >= 16 && l.bytes().filter(u8::is_ascii_digit).count() * 8 >= l.len());
    sub.split('.').filter(|l| of(l)).map(|l| l.len() as u32).sum()
}

impl DnsData {
    /// Characters of data that left under the name's domain within the hour,
    /// when that is worth telling now; else 0.
    pub fn ask(&mut self, d: &DnsEvent, now: u64) -> u32 {
        let Some((sub, domain)) = split(&d.name) else { return 0 };
        let score = match encoded(sub) {
            _ if TUNNEL_TYPES.contains(&d.qtype) => FIRST,
            n @ 50.. => n,
            // Hashes and ids are asked for by honest programs too.
            n @ 24.. => n / 4,
            _ => return 0,
        };
        let domain = domain.to_ascii_lowercase();
        if !self.domains.contains_key(&domain) && self.domains.len() >= DOMAINS {
            self.domains.retain(|_, d| now.saturating_sub(d.since) < WINDOW_NS);
            if self.domains.len() >= DOMAINS {
                let least = self.domains.iter().min_by_key(|(_, d)| (d.score, d.since)).map(|(n, _)| n.clone());
                self.domains.remove(&least.expect("not empty"));
            }
        }
        let new = || Domain { since: now, names: HashSet::new(), score: 0, told: 0 };
        let e = self.domains.entry(domain).or_insert_with(new);
        if now.saturating_sub(e.since) >= WINDOW_NS {
            *e = new();
        }
        if e.names.len() >= NAMES || !e.names.insert(self.hash.hash_one(sub.to_ascii_lowercase())) {
            return 0;
        }
        e.score = e.score.saturating_add(score);
        if e.score < FIRST.max(e.told.saturating_mul(2)) {
            return 0;
        }
        e.told = e.score;
        e.score
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(d: &mut DnsData, name: &str, qtype: u16, s: u64) -> u32 {
        d.ask(&DnsEvent { name: name.into(), qtype, server: "192.0.2.53".parse().unwrap(), port: 53 }, s * 1_000_000_000)
    }

    #[test]
    fn the_registered_domain_is_found() {
        for (n, want) in [("a.b.example.com", ("a.b", "example.com")), ("x.example.co.uk", ("x", "example.co.uk")), ("x.t.co", ("x", "t.co"))] {
            assert_eq!(split(n), Some(want));
        }
        assert_eq!(split("example.com"), None);
    }

    #[test]
    fn a_file_in_names_is_told_when_it_grows_and_not_for_every_name() {
        let mut d = DnsData::default();
        let told: Vec<u32> = (0..60).map(|i| ask(&mut d, &format!("{i:063x}.{i:040x}.evil.example"), 1, i)).filter(|n| *n > 0).collect();
        assert_eq!(told, [1030, 2060, 4120]);
        // The same names again (a resolver, a retry) are no new data.
        assert_eq!((0..60).map(|i| ask(&mut d, &format!("{i:063x}.{i:040X}.evil.example"), 1, 60)).max(), Some(0));
        // Short pieces count for less, and still add up.
        assert!((0..200).any(|i| ask(&mut d, &format!("{i:032x}.slow.example"), 16, 100) > 0));
        assert_eq!(ask(&mut d, "aa.t.example.com", 10, 100), FIRST);
    }

    #[test]
    fn ordinary_names_are_not_data() {
        let mut d = DnsData::default();
        for i in 0..5000 {
            for n in [format!("host-{i}.example.com"), format!("rr{i}---sn-4g5e6nsz.video.example"), format!("prometheus-kube-alertmanager-{i}.monitoring.example.org"), format!("{i}.2.0.192.list.example.net")] {
                assert_eq!(ask(&mut d, &n, 1, 1), 0, "{n}");
            }
        }
        // Spread over a day, a few ids an hour stay quiet.
        for i in 0..1000 {
            assert_eq!(ask(&mut d, &format!("{i:036x}.id.example"), 1, i * 90), 0);
        }
    }

    #[test]
    fn many_domains_do_not_push_out_the_one_that_matters() {
        let mut d = DnsData::default();
        for i in 0..9 {
            ask(&mut d, &format!("{i:063x}.{i:040x}.evil.example"), 1, 1);
        }
        for i in 0..10_000 {
            ask(&mut d, &format!("{i:063x}.noise{i}.example"), 1, 2);
        }
        assert!(d.domains.len() <= DOMAINS && ask(&mut d, &format!("{:063x}.{:040x}.evil.example", 99, 99), 1, 3) > 0);
    }
}
