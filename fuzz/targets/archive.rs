// SPDX-License-Identifier: Apache-2.0
//! Archives, up to three levels deep as the scanner opens them. No panic, and
//! the budget holds: never more bytes or members than it allows.
#![no_main]
use vigil_cli::archive::{members, Budget};

const BYTES: usize = 1 << 20;

fn inside(d: &[u8], depth: usize, b: &mut Budget, seen: &mut (usize, usize)) {
    members(d, b, &mut |_, body, b| {
        seen.0 += body.len();
        seen.1 += 1;
        if depth < 3 {
            inside(body, depth + 1, b, seen);
        }
    });
}

libfuzzer_sys::fuzz_target!(|d: &[u8]| {
    let mut b = Budget::new(BYTES);
    b.members = 1000;
    let mut seen = (0, 0);
    inside(d, 1, &mut b, &mut seen);
    // A compressed tar gives its bytes twice: unpacked, then as members.
    assert!(seen.0 <= BYTES && seen.1 <= 1000, "{} bytes, {} members", seen.0, seen.1);
});
