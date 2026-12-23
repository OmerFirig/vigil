// SPDX-License-Identifier: Apache-2.0
//! A rule file and a file to search, split at the first zero byte. Rule
//! collections are downloaded; the files searched are anybody's.
#![no_main]
use vigil_yara::{Rules, Vars};

const OWN: &str = r#"
rule text { strings: $a = "abc" nocase wide ascii  $b = { 41 ?? 42 [1-4] 43 }  $c = /x[a-f0-9]{2,8}y/ condition: any of them }
rule place { strings: $a = "MZ" condition: $a at 0 or #a > 3 or for any i in (1..#a) : ( @a[i] < 100 ) }
rule number { condition: uint32(0) == 0x464c457f and filesize < 1MB and uint16be(filesize - 2) != 0 }
"#;

libfuzzer_sys::fuzz_target!(|d: &[u8]| {
    let (text, data) = match d.iter().position(|c| *c == 0) {
        Some(i) => (&d[..i], &d[i + 1..]),
        None => (d, d),
    };
    let text = String::from_utf8_lossy(text);
    if let Ok((r, _)) = Rules::new([OWN, &text], &|_| true) {
        r.scan(data, data.len() as u64, &Vars::default());
        r.scan(data, data.len() as u64 + 1000, &Vars::default());
    }
});
