// SPDX-License-Identifier: Apache-2.0
//! The answers here are those of YARA 4.5.4 (checked with yara-python).

use vigil_yara::{windows_only, Rules, Vars};

fn all(src: &str) -> Rules {
    let (r, skipped) = Rules::new([src], &|_| true).unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    r
}

fn hits(src: &str, data: &[u8]) -> Vec<String> {
    all(src).scan(data, data.len() as u64, &Vars::default()).iter().map(|r| r.name.clone()).collect()
}

/// Processor time of this thread: a busy machine must not fail a test.
fn worked() -> u64 {
    let s = std::fs::read_to_string("/proc/thread-self/stat").unwrap();
    // After the name, which may hold anything: utime and stime are the 12th and 13th.
    s.rsplit(") ").next().unwrap().split(' ').skip(11).take(2).map(|t| t.parse::<u64>().unwrap()).sum::<u64>() / 100
}

/// One rule with these strings and this condition: does it match?
fn yes(strings: &str, cond: &str, data: &[u8]) -> bool {
    let s = if strings.is_empty() { String::new() } else { format!("strings:\n{strings}\n") };
    !hits(&format!("rule t {{\n{s}condition:\n{cond}\n}}"), data).is_empty()
}

#[test]
fn text_modifiers() {
    assert!(yes("$a = \"needle\"", "$a", b"a needle!"));
    assert!(!yes("$a = \"needle\"", "$a", b"a Needle!"));
    assert!(yes("$a = \"needle\" nocase", "$a", b"a NeEdLE!"));
    assert!(!yes("$a = \"needle\" wide", "$a", b"a needle!"));
    assert!(yes("$a = \"needle\" wide ascii", "$a", b"a needle!"));
    assert!(yes("$a = \"needle\" wide", "$a", b"n\0e\0e\0d\0l\0e\0"));
    for (d, y) in [(&b"x needle."[..], true), (b"xneedle", false), (b"needles", false), (b"needle", true), (b"_needle_", true)] {
        assert_eq!(yes("$a = \"needle\" fullword", "$a", d), y, "{d:?}");
    }
    assert!(!yes("$a = \"needle\" wide fullword", "$a", b"x\0n\0e\0e\0d\0l\0e\0"));
    assert!(yes("$a = \"needle\" xor", "$a", &b"..needle..".map(|b| b ^ 0x5a)));
    assert!(!yes("$a = \"needle\" xor(1-16)", "$a", &b"..needle..".map(|b| b ^ 0x5a)));
    assert!(yes(r#"$a = "a\"\\\x41\tz""#, "$a", b"a\"\\A\tz"));
    // base64 at each of the three offsets
    for d in [&b"VGhpcyBwcm9ncmFtIGNhbm5vdA=="[..], b"eFRoaXMgcHJvZ3JhbSBjYW5ub3Q=", b"eHhUaGlzIHByb2dyYW0gY2Fubm90"] {
        assert!(yes("$a = \"This program cannot\" base64", "$a", d), "{d:?}");
    }
}

#[test]
fn hex_strings() {
    let d = b"\x01\x02\x03\x04\x05\x06\x07\x08";
    for (h, y) in [
        ("{ 01 02 03 }", true),
        ("{ 02 ?? 04 }", true),
        ("{ 02 0? 04 05 }", true),
        ("{ 02 1? 04 05 }", false),
        ("{ 02 ~03 04 05 }", false),
        ("{ 02 ~09 04 05 }", true),
        ("{ 01 02 [2] 05 }", true),
        ("{ 01 02 [3-4] 05 }", false),
        ("{ 01 02 [0-4] 07 }", true),
        ("{ 01 02 [-] 07 08 }", true),
        ("{ 07 08 [-] 01 02 }", false),
        ("{ 01 02 [5-] 07 08 }", false),
        ("{ 01 02 ( 09 | 03 04 ) 05 }", true),
        ("{ 01 02 ( 09 | 0A ) 05 }", false),
        ("{ 01 /* a */ 02 // b\n 03 }", true),
    ] {
        assert_eq!(yes(&format!("$a = {h}"), "$a", d), y, "{h}");
    }
    // Ignoring case in the search must not reach the result.
    assert!(!yes("$a = { 41 42 43 44 }", "$a", b"abcd"));
}

#[test]
fn regular_expressions() {
    assert!(yes("$a = /ab{2,3}c/", "$a", b"xabbc"));
    assert!(yes("$a = /AB+C/i", "$a", b"xabbc"));
    assert!(yes("$a = /a.c/s", "$a", b"a\nc"));
    assert!(!yes("$a = /a.c/", "$a", b"a\nc"));
    assert!(yes("$a = /user=[a-z]{3}/ wide", "$a", b"\x01u\0s\0e\0r\0=\0a\0b\0c\0"));
    assert!(yes("$a = /x{y/", "$a", b"x{y"), "a brace that repeats nothing");
    assert!(yes("$a = /[[]a/", "$a", b"[a"));
    assert!(yes(r"$a = /https?:\/\/[^\/]{1,20}\//", "$a", b"http://h/x"));
}

#[test]
fn conditions() {
    let s = "$a = \"aaaa\"\n$b = \"bbbb\"\n$c1 = \"cccc\"\n$c2 = \"dddd\"";
    let d = b"\x7fELFaaaa bbbb aaaa cccc";
    for (c, y) in [
        ("any of them", true),
        ("all of them", false),
        ("3 of them", true),
        ("4 of them", false),
        ("50% of them", true),
        ("80% of them", false),
        ("none of ($c2)", true),
        ("1 of ($c*) and not $c2", true),
        ("all of ($a, $b)", true),
        ("#a == 2 and #b < 2", true),
        ("@a == 4 and @a[2] == 14 and !a[1] == 4", true),
        ("$a at 4", true),
        ("$b at 4", false),
        ("$b in (5..12)", true),
        ("$b in (10..filesize)", false),
        ("#a in (0..10) == 1", true),
        ("uint32(0) == 0x464c457f and uint16be(0) == 0x7f45", true),
        ("uint32(1000) == 0 or uint32(1000) != 0", false),
        ("not defined uint32(1000)", true),
        ("not uint32(1000) == 0", false),
        ("filesize < 1KB and filesize > 5", true),
        ("(1 + 2 * 3) == 7 and 7 % 4 == 3 and 7 \\ 2 == 3 and 1 << 4 == 16 and (6 & 3) == 2", true),
        ("for any of ($c*) : ( # > 0 )", true),
        ("for all of them : ( $ )", false),
        ("for any i in (1..#a) : ( @a[i] == 14 )", true),
        ("for all i in (1, 2) : ( @a[i] > 4 )", false),
        ("for 2 i in (0..3) : ( uint8(i) >= 0x46 )", true),
        ("\"Abc\" icontains \"bC\" and \"abc\" startswith \"ab\" and \"abc\" matches /B./i", true),
        ("true and not false", true),
        ("math.entropy(0, filesize) > 2.0 and math.mean(4, 4) == 97", true),
    ] {
        assert_eq!(yes(s, c, d), y, "{c}");
    }
}

#[test]
fn rules_refer_to_others_of_their_file() {
    let src = "private rule elf { condition: uint32(0) == 0x464c457f }\nrule a : x y { meta: threat_name = \"T\" severity = 100 strings: $a = \"evil\" condition: elf and $a }\nrule b { condition: not a }";
    assert_eq!(hits(src, b"\x7fELF evil"), ["a"]);
    assert_eq!(hits(src, b"MZ evil"), ["b"]);
    // Left out by the filter, but still asked by the one that needs it.
    let (r, _) = Rules::new([src], &|r| r.name == "a").unwrap();
    let m = r.scan(b"\x7fELF evil", 9, &Vars::default());
    assert_eq!((r.len(), m.len(), m[0].text("threat_name"), m[0].int("severity")), (1, 1, Some("T"), Some(100)));
    // Names count per file; a global rule rules its own file only.
    let (r, s) = Rules::new(["global rule g { condition: filesize > 100 }\nrule a { condition: true }", "rule a { condition: true }"], &|_| true).unwrap();
    assert!(s.is_empty());
    assert_eq!(r.scan(b"x", 1, &Vars::default()).len(), 1);
}

#[test]
fn what_is_not_understood_is_skipped_alone() {
    let src = "import \"pe\"\nrule a { condition: pe.is_dll() }\nrule b { condition: true }\nrule c {\n condition: %%% }\nrule d { condition: true }\n";
    let (r, s) = Rules::new([src], &|_| true).unwrap();
    assert_eq!(r.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["b", "d"]);
    assert_eq!(s.iter().map(|s| s.rule.as_str()).collect::<Vec<_>>(), ["a", "c"]);
    // A rule that needs a skipped one is skipped too.
    let (r, _) = Rules::new(["private rule p { condition: pe.x }\nrule q { condition: p }"], &|_| true).unwrap();
    assert!(r.is_empty());
}

#[test]
fn rules_for_windows_programs_are_known() {
    let w = |c: &str| windows_only(&all(&format!("rule t {{ strings: $a = \"aaaa\" condition: {c} }}")).iter().next().unwrap().condition);
    assert!(w("uint16(0) == 0x5a4d and $a"));
    assert!(w("(uint16be(0) == 0x4d5a and filesize < 1MB) and ($a)"));
    assert!(!w("uint16(0) == 0x5a4d or $a"));
    assert!(!w("uint32(0) == 0x464c457f and $a"));
}

/// Rules and files come from strangers: nothing may panic or run for long.
#[test]
fn hostile_input_ends() {
    let t = worked();
    let deep = format!("rule a {{ condition: {}true{} }}", "(".repeat(100_000), ")".repeat(100_000));
    let nots = format!("rule a {{ condition: {} true }}", "not ".repeat(100_000));
    let alts = format!("rule a {{ strings: $a = {{ 01 02 {} 03 }} condition: $a }}", "(".repeat(100_000));
    for src in [&deep, &nots, &alts, "rule", "rule a {", "rule a { strings: $a = \"", "rule a { strings: $a = {", "/*", "rule a { strings: $a = { 01 [", "rule \u{fc} { condition: true }", "rule a { condition: \u{1F600} }"] {
        let (r, s) = Rules::new([src.as_ref()], &|_| true).unwrap();
        assert!(r.is_empty() && s.len() < 3, "{:?}", &src[..src.len().min(40)]);
    }
    let zeros = vec![0u8; 1 << 20];
    let a = vec![b'a'; 1 << 20];
    assert!(!yes("$a = \"aaaaaaaa\"", "for all i in (1..#a) : ( for all j in (1..100000000) : ( @a[i] + j > 0 ) )", &a));
    // Work over the whole file, once for every match.
    let own = worked();
    assert!(!yes("$a = \"aaaaaaaa\"", "for any i in (1..#a) : ( math.entropy(0, 1048576) > 9.0 )", &a));
    assert!(!yes("$a = \"aaaaaaaa\"", "for any i in (1..#a) : ( #a in (0..filesize) < 0 )", &a));
    assert!(worked() - own < 20, "{} s", worked() - own);
    yes("$a = { 00 00 00 [0-1000] 00 00 01 [0-1000] 02 }", "$a", &zeros);
    yes("$a = { 61 61 61 [-] 61 61 [-] 61 61 }", "#a > 5", &a);
    yes("$a = /(a+)+$/", "$a", &a);
    assert!(worked() - t < 60, "{} s", worked() - t);
    // Every beginning of a real rule, and one damaged byte everywhere.
    let src = "rule a : t { meta: x = \"y\" n = -1 strings: $a = \"b\\x41\" wide $h = { 01 (02 | 0?) [2-3] ~04 } $r = /a[b\\/]c{1,2}/i condition: for any i in (1..#a) : ( @a[i] > uint8(2) ) and 2 of ($a, $h) or math.mean(0, 1) > 1.5 }";
    for i in 0..src.len() {
        let _ = Rules::new([&src[..i]], &|_| true).unwrap();
        for c in ["{", "\"", "/", "(", "\u{e9}", "0", "*"] {
            let s = format!("{}{c}{}", &src[..i], &src[i + 1..]);
            let (r, _) = Rules::new([s.as_str()], &|_| true).unwrap();
            r.scan(b"bA\0 abc \x01\x02\x02\x03\x05", 14, &Vars::default());
        }
    }
}

#[test]
fn a_file_made_to_keep_the_search_busy() {
    let rule = "rule a { strings: $a = { 41 42 43 44 [0-4000] 45 46 47 [0-4000] 48 49 } $b = \"found\" condition: any of them }";
    let (r, skipped) = Rules::new([rule], &|_| true).unwrap();
    assert!(skipped.is_empty());
    let mut d = b"ABCDEFG".repeat(200_000);
    d.extend(b"found");
    let t = worked();
    // The other strings still count.
    assert_eq!(r.scan(&d, d.len() as u64, &Default::default()).len(), 1);
    assert!(worked() - t < 20, "{} s", worked() - t);
}

#[test]
fn a_rule_file_made_to_keep_the_parser_busy() {
    let start = worked();
    // Slashes in a set that never ends, all on one line.
    let slashes = format!("rule a {{ strings: $a = /[{}\n/ condition: $a }}\n", "/".repeat(2 << 20));
    let sets = format!("rule b {{ strings: {} condition: any of ({}$*) }}\n", (0..4000).map(|i| format!("$s{i} = \"x{i}\" ")).collect::<String>(), "$*,".repeat(200_000));
    let number = "rule c { meta: x = -0x8000000000000000 condition: true }\n";
    let (r, skipped) = Rules::new([slashes.as_str(), sets.as_str(), number].into_iter(), &|_| true).unwrap();
    assert_eq!((r.len(), skipped.len()), (1, 2), "{:?}", skipped.iter().map(|s| &s.reason).collect::<Vec<_>>());
    assert!(worked() - start < 20, "{} s", worked() - start);
}
