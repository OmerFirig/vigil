// SPDX-License-Identifier: Apache-2.0
//! Files, archives, web pages and log lines that are broken on purpose.
mod mangle;
use mangle::survive;
use std::io::Write;
use std::path::Path;

const SLOW: u128 = 4000;

fn gz(d: &[u8]) -> Vec<u8> {
    let mut w = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    w.write_all(d).unwrap();
    w.finish().unwrap()
}

/// One stored member; sizes and checksums as they should be.
fn zip(name: &str, d: &[u8]) -> Vec<u8> {
    let (n, l) = (name.len() as u16, d.len() as u32);
    let mut c = flate2::Crc::new();
    c.update(d);
    let head: Vec<u8> = [&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0][..], &c.sum().to_le_bytes(), &l.to_le_bytes(), &l.to_le_bytes(), &n.to_le_bytes(), &[0, 0]].concat();
    let local = [b"PK\x03\x04", &head[..], name.as_bytes(), d].concat();
    let central = [b"PK\x01\x02\x14\0", &head[..], &[0; 14], name.as_bytes()].concat();
    let end = [b"PK\x05\x06\0\0\0\0\x01\0\x01\0", &(central.len() as u32).to_le_bytes()[..], &(local.len() as u32).to_le_bytes(), &[0, 0]].concat();
    [local, central, end].concat()
}

fn tar(name: &str, d: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..107].copy_from_slice(b"0000644");
    h[124..135].copy_from_slice(format!("{:011o}", d.len()).as_bytes());
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[148..156].fill(b' ');
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    let mut v = [&h[..], d].concat();
    v.resize(v.len().div_ceil(512) * 512 + 1024, 0);
    v
}

fn bz(d: &[u8]) -> Vec<u8> {
    let mut e = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

/// `echo hello from an xz file | xz -9 --check=crc32`
fn xz() -> Vec<u8> {
    let h = "fd377a585a0000016922de3604c01f1b21011c000000000000000000c63496a001001a6563686f2068656c6c6f2066726f6d20616e20787a2066696c650a0000629548bb0001371bf3dce43a9042990d010000000001595a";
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
}

fn ar(name: &str, d: &[u8]) -> Vec<u8> {
    [format!("!<arch>\n{:<16}{:<32}{:<10}`\n", format!("{name}/"), 0, d.len()).as_bytes(), d].concat()
}

fn cpio(d: &[u8]) -> Vec<u8> {
    let mut v = format!("070701{:08x}{:08x}{}{:08x}{}{:08x}{:08x}a\0", 1, 0o100644, "0".repeat(32), d.len(), "0".repeat(32), 2, 0).into_bytes();
    v.extend(d);
    v
}

fn rpm(payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0xed, 0xab, 0xee, 0xdb];
    v.resize(96, 0);
    for _ in 0..2 {
        v.extend([0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
    v.extend(payload);
    v
}

fn pages() -> Vec<Vec<u8>> {
    let t = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/web.txt")).unwrap();
    // The marks stand for what no file here may contain.
    t.replace('§', "$_").replace('¤', "eval").split("\n===").map(|p| p.as_bytes().to_vec()).collect()
}

#[test]
fn archives() {
    let text = b"hello ".repeat(50);
    let inner = tar("a/b.txt", &text);
    let seeds = [gz(&inner), inner.clone(), zip("a.txt", &text), zip("in.tar", &inner), gz(&zip("x", &gz(&text))), xz(), bz(&inner), ar("d.tar", &inner), ar("x.xz", &xz()), cpio(&text), rpm(&cpio(&text)), rpm(&xz())];
    survive("archive", &seeds, SLOW, |d| {
        let mut b = vigil_cli::archive::Budget::new(16 << 20);
        vigil_cli::archive::members(d, &mut b, &mut |_, _, _| {});
        vigil_cli::archive::untar(d, &mut b, &mut |_, _, _| {});
    });
}

#[test]
fn web_pages() {
    let seeds = pages();
    survive("web page", &seeds, SLOW, |d| {
        for n in ["/srv/www/x.php", "/srv/www/x.jsp", "/srv/www/.htaccess"] {
            vigil_cli::webshell::look(Path::new(n), d);
        }
    });
}

#[test]
fn journal_lines() {
    let line = |m: &str| format!(r#"{{"MESSAGE":"{m}","SYSLOG_IDENTIFIER":"sshd","_UID":"0","_EXE":"/usr/sbin/sshd","__REALTIME_TIMESTAMP":"1790000000000000"}}"#).into_bytes();
    let seeds = [line("Failed password for invalid user a from 203.0.113.9 port 4022 ssh2"), line("Accepted publickey for o from 2001:db8::1 port 22 ssh2: ED25519 SHA256:x"), line("PAM 5 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root")];
    survive("journal", &seeds, SLOW, |d| {
        vigil_cli::logins::parse(&String::from_utf8_lossy(d));
        vigil_cli::logins::Logins::load(&String::from_utf8_lossy(d));
    });
}

const RULES: &str = r#"
import "elf"
private rule a : t u { meta: x = 1 y = "z" strings: $a = "te" + "" $b = { 4? 11 22 [2-9] ( 11 | 22 33 ) ~00 } $c = /ab{1,9}(c|d)*[^x]\w/is $d = "wide" wide ascii xor(1-9) fullword condition: any of them }
rule b { strings: $s1 = "abc" $s2 = "def" condition: a and 2 of ($s*) and #s1 > 1 + 2 * 3 and @s1[1] < filesize and for any i in (1..#s2) : ( @s2[i] - uint16(0) & 0xff != 3 ) and uint32be(4) == 0x7f454c46 or not $s1 at 0 and $s2 in (0..100) }
"#;

#[test]
fn rules_and_what_they_search() {
    let rules = [RULES.replace(" + \"\"", "").into_bytes()];
    let data = [b"abc def abcdef \x40\0\0\x11\0 abbbbbcccd".repeat(20), b"\x7fELF\x02\x01\x01\0".repeat(9)];
    survive("rule file", &rules, SLOW, |d| {
        let t = String::from_utf8_lossy(d);
        if let Ok((r, _)) = vigil_yara::Rules::new([t.as_ref()], &|_| true) {
            for x in &data {
                r.scan(x, x.len() as u64, &Default::default());
            }
        }
    });
    let whole = String::from_utf8_lossy(&rules[0]).into_owned();
    let (r, skipped) = vigil_yara::Rules::new([whole.as_str()], &|_| true).unwrap();
    assert!(skipped.is_empty(), "the seed itself is a valid file: {skipped:?}");
    survive("searched file", &data, SLOW, |d| drop(r.scan(d, d.len() as u64, &Default::default())));
}
