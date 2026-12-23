// SPDX-License-Identifier: Apache-2.0
//! Broken input for everything that reads what an attacker can write: bytes
//! changed, cut, doubled and mixed. The same inputs every time; more of them
//! with VIGIL_FUZZ=<rounds>.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

pub struct Dice(u64);

impl Dice {
    pub fn new(seed: u64) -> Dice {
        Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }
    pub fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n.max(1)
    }
}

fn mangle(d: &mut Dice, seeds: &[Vec<u8>]) -> Vec<u8> {
    let mut v = seeds[d.below(seeds.len())].clone();
    for _ in 0..=d.below(6) {
        let at = d.below(v.len() + 1);
        let end = (at + 1 + d.below(40)).min(v.len());
        match d.below(8) {
            0 if at < v.len() => v[at] ^= 1 << d.below(8),
            1 if at < v.len() => v[at] = [0, 0xff, 0x7f, 0x80, b'"', b'\\', b'(', b'{', b'\n', b'9'][d.below(10)],
            2 => drop(v.drain(at.min(end)..end)),
            3 => {
                let part = v[at.min(end)..end].to_vec();
                for _ in 0..=d.below(50) {
                    v.splice(at..at, part.iter().copied());
                }
            }
            4 => v.truncate(at),
            5 => {
                let o = &seeds[d.below(seeds.len())];
                let a = d.below(o.len() + 1);
                v.splice(at..at, o[a..(a + d.below(200)).min(o.len())].iter().copied());
            }
            6 if at + 4 <= v.len() => v[at..at + 4].copy_from_slice(&[[0xff; 4], [0, 0, 0, 0x80], [0; 4], [0xff, 0xff, 0xff, 0x7f]][d.below(4)]),
            _ => v.insert(at, d.below(256) as u8),
        }
    }
    v
}

/// Neither a panic nor more than `ms` for one input.
pub fn survive(name: &str, seeds: &[Vec<u8>], ms: u128, run: impl Fn(&[u8])) {
    let rounds: u64 = std::env::var("VIGIL_FUZZ").ok().and_then(|n| n.parse().ok()).unwrap_or(400);
    let mut worst = (0, Vec::new());
    for n in 0..rounds {
        let input = mangle(&mut Dice::new(n + 1), seeds);
        let t = Instant::now();
        if catch_unwind(AssertUnwindSafe(|| run(&input))).is_err() {
            let f = std::env::temp_dir().join(format!("vigil-fuzz-{name}-{n}"));
            std::fs::write(&f, &input).unwrap();
            panic!("{name}: input {n} (kept in {})", f.display());
        }
        let took = t.elapsed().as_millis();
        if took > worst.0 {
            worst = (took, input);
        }
    }
    if worst.0 > ms {
        let f = std::env::temp_dir().join(format!("vigil-fuzz-{name}-slow"));
        std::fs::write(&f, &worst.1).unwrap();
        panic!("{name}: {} ms for one input (kept in {})", worst.0, f.display());
    }
    println!("{name}: {rounds} inputs, slowest {} ms", worst.0);
}
