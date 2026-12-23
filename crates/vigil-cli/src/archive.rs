// SPDX-License-Identifier: Apache-2.0
//! Looks into zip, tar, ar (.deb), cpio (.rpm), gzip, zstd, xz and bzip2
//! files in memory, for the scanner and for downloaded rule collections.
//! Nothing is written to a disk, so names such as `../../etc/passwd` do no
//! harm. Files come from strangers: every size a header states is only a
//! claim, and a budget bounds the work.

use anyhow::{bail, ensure, Result};
use std::io::Read;

/// How much may be unpacked, over all levels.
pub struct Budget {
    pub bytes: usize,
    /// How much may be read for it: a stream can be long and unpack to
    /// nothing, and a zip directory can name one body 20,000 times.
    pub input: usize,
    pub members: usize,
    /// Largest single member.
    pub member: usize,
    /// False: something was left out (too large, encrypted, unknown method).
    pub complete: bool,
}

impl Budget {
    pub fn new(bytes: usize) -> Budget {
        Budget { bytes, input: bytes.saturating_mul(2), members: 20_000, member: 32 << 20, complete: true }
    }

    /// Reads a member; a larger one is cut.
    fn read(&mut self, r: impl Read) -> Vec<u8> {
        let max = self.member.min(self.bytes);
        let mut out = Vec::new();
        // What came before an error is still worth a look.
        let r = r.take(max as u64 + 1).read_to_end(&mut out);
        if r.is_err() || out.len() > max {
            self.complete = false;
            out.truncate(max);
        }
        self.bytes -= out.len();
        out
    }

    fn inflate(&mut self, body: &[u8]) -> Vec<u8> {
        let part = &body[..body.len().min(self.input)];
        let mut z = flate2::read::DeflateDecoder::new(part);
        let out = self.read(&mut z);
        self.input -= (z.total_in() as usize).min(part.len());
        out
    }

    fn next(&mut self) -> bool {
        let go = self.members > 0 && self.bytes > 0 && self.input > 0;
        self.members = self.members.saturating_sub(1);
        self.complete &= go;
        go
    }
}

fn le(d: &[u8], at: usize, n: usize) -> Option<usize> {
    let b = d.get(at..at.checked_add(n)?)?;
    Some(b.iter().rev().fold(0, |v, b| v << 8 | *b as usize))
}

/// Position of the first central directory entry, and how far all stated
/// offsets are off (something before the archive: `#!/usr/bin/python3`).
fn zip_directory(d: &[u8]) -> Option<(usize, usize)> {
    let from = d.len().saturating_sub(66_000);
    let mut end = d.len();
    while let Some(i) = d[from..end].windows(4).rposition(|w| w == b"PK\x05\x06") {
        let e = from + i;
        if let (Some(size), Some(off)) = (le(d, e + 12, 4), le(d, e + 16, 4)) {
            if let Some(start) = e.checked_sub(size) {
                if d[start..].starts_with(b"PK\x01\x02") && off <= start {
                    return Some((start, start - off));
                }
            }
        }
        end = e + 3;
        if end < from + 4 {
            break;
        }
    }
    None
}

fn unzip(d: &[u8], b: &mut Budget, each: &mut dyn FnMut(&str, &[u8], &mut Budget)) {
    let mut one = |name: &[u8], method: usize, flags: usize, body: &[u8], b: &mut Budget| {
        let name = String::from_utf8_lossy(name).into_owned();
        if name.ends_with('/') {
            return;
        }
        let data = match method {
            _ if flags & 1 != 0 => {
                b.complete = false;
                return;
            }
            0 => b.read(body),
            8 => b.inflate(body),
            _ => {
                b.complete = false;
                return;
            }
        };
        each(&name, &data, b);
    };
    if let Some((mut at, shift)) = zip_directory(d) {
        while d[at..].starts_with(b"PK\x01\x02") && b.next() {
            let f = |o, n| le(d, at + o, n).unwrap_or(0);
            let (flags, method, size, name, extra, comment, local) = (f(8, 2), f(10, 2), f(20, 4), f(28, 2), f(30, 2), f(32, 2), f(42, 4) + shift);
            let Some(n) = d.get(at + 46..at + 46 + name) else { break };
            at += 46 + name + extra + comment;
            // The local header has lengths of its own.
            let body = le(d, local + 26, 2).zip(le(d, local + 28, 2)).map(|(a, e)| local + 30 + a + e).filter(|s| *s <= d.len() && d[local..].starts_with(b"PK\x03\x04"));
            match body {
                Some(s) => one(n, method, flags, &d[s..s.saturating_add(size).min(d.len())], b),
                None => b.complete = false,
            }
            if at >= d.len() {
                break;
            }
        }
        return;
    }
    // No directory (cut off, or only the start was read): the files in order.
    b.complete = false;
    let mut at = 0;
    while d[at..].starts_with(b"PK\x03\x04") && b.next() {
        let f = |o, n| le(d, at + o, n).unwrap_or(0);
        let (flags, method, size, name, extra) = (f(6, 2), f(8, 2), f(18, 4), f(26, 2), f(28, 2));
        let s = at + 30 + name + extra;
        let Some(n) = d.get(at + 30..at + 30 + name).filter(|_| s <= d.len()) else { break };
        // Unknown size (bit 3): the stream knows its own end.
        let e = if flags & 8 != 0 && size == 0 { d.len() } else { s.saturating_add(size).min(d.len()) };
        one(n, method, flags, &d[s..e], b);
        if flags & 8 != 0 {
            match d[s..].windows(4).position(|w| w == b"PK\x03\x04") {
                Some(p) => at = s + p,
                None => break,
            }
        } else {
            at = e;
        }
        if at >= d.len() {
            break;
        }
    }
}

fn octal(b: &[u8]) -> Option<usize> {
    if b.first().is_some_and(|c| c & 0x80 != 0) {
        return b[1..].iter().try_fold(0usize, |v, c| v.checked_mul(256)?.checked_add(*c as usize));
    }
    let t: String = b.iter().map(|c| *c as char).filter(|c| c.is_digit(8)).collect();
    if t.is_empty() { Some(0) } else { usize::from_str_radix(&t, 8).ok() }
}

fn cstr(b: &[u8]) -> String {
    String::from_utf8_lossy(b.split(|c| *c == 0).next().unwrap_or(b"")).into_owned()
}

fn is_tar(d: &[u8]) -> bool {
    d.get(257..262) == Some(b"ustar")
}

pub fn untar(d: &[u8], b: &mut Budget, each: &mut dyn FnMut(&str, &[u8], &mut Budget)) {
    let mut at = 0;
    let mut long: Option<String> = None;
    while let Some(h) = d.get(at..at + 512).filter(|h| h.iter().any(|c| *c != 0)) {
        let Some(size) = octal(&h[124..136]) else {
            b.complete = false;
            return;
        };
        let body = at + 512;
        let end = body.saturating_add(size).min(d.len());
        let whole = body.saturating_add(size) <= d.len();
        match h[156] {
            b'L' => long = Some(cstr(&d[body..end])),
            // Extended header: "<length> path=<name>\n"
            b'x' => {
                let t = String::from_utf8_lossy(&d[body..end]).into_owned();
                long = t.lines().find_map(|l| l.split_once(" path=").map(|(_, p)| p.to_string())).or(long);
            }
            b'0' | 0 | b'7' => {
                if !b.next() {
                    return;
                }
                let (name, prefix) = (cstr(&h[..100]), cstr(&h[345..500]));
                let name = long.take().unwrap_or(if prefix.is_empty() { name } else { format!("{prefix}/{name}") });
                b.complete &= whole;
                // Already in memory: only as much as the budget says.
                let n = (end - body).min(b.member).min(b.bytes);
                b.complete &= n == end - body;
                b.bytes -= n;
                each(&name, &d[body..body + n], b);
            }
            _ => long = None,
        }
        let Some(next) = size.checked_next_multiple_of(512).and_then(|s| body.checked_add(s)) else { return };
        at = next;
    }
}

const AR: &[u8] = b"!<arch>\n";

/// Files of a `.deb`, or of a static library.
fn unar(d: &[u8], b: &mut Budget, each: &mut dyn FnMut(&str, &[u8], &mut Budget)) {
    let mut at = AR.len();
    while let Some(h) = d.get(at..at + 60).filter(|h| h.ends_with(b"`\n")) {
        let text = |r: std::ops::Range<usize>| String::from_utf8_lossy(&h[r]).trim_end().to_string();
        let Ok(size) = text(48..58).parse::<usize>() else { break };
        let body = at + 60;
        let Some(next) = body.checked_add(size).and_then(|e| e.checked_next_multiple_of(2)) else { break };
        // "/" and "//" are lists of names.
        let name = text(0..16);
        if !name.starts_with('/') {
            if !b.next() {
                return;
            }
            held(d, name.trim_end_matches('/'), body, size, b, each);
        }
        at = next;
    }
    b.complete &= at >= d.len();
}

/// `size` bytes at `body`, already in memory: as much as the budget says.
fn held(d: &[u8], name: &str, body: usize, size: usize, b: &mut Budget, each: &mut dyn FnMut(&str, &[u8], &mut Budget)) {
    let there = d.get(body..).unwrap_or(&[]);
    let n = size.min(there.len()).min(b.member).min(b.bytes);
    b.complete &= n == size;
    b.bytes -= n;
    each(name, &there[..n], b);
}

fn is_cpio(d: &[u8]) -> bool {
    d.starts_with(b"070701") || d.starts_with(b"070702")
}

fn uncpio(d: &[u8], b: &mut Budget, each: &mut dyn FnMut(&str, &[u8], &mut Budget)) {
    let mut at = 0;
    while let Some(h) = d.get(at..at + 110).filter(|h| is_cpio(h)) {
        let f = |n: usize| std::str::from_utf8(&h[6 + 8 * n..14 + 8 * n]).ok().and_then(|t| usize::from_str_radix(t, 16).ok());
        let (Some(mode), Some(size), Some(len)) = (f(1), f(6), f(11)) else { break };
        // Each at most 32 bits: no overflow.
        let body = (at + 110 + len).next_multiple_of(4);
        let Some(name) = d.get(at + 110..at + 110 + len).map(cstr) else { break };
        if name == "TRAILER!!!" {
            return;
        }
        if mode & 0o170000 == 0o100000 {
            if !b.next() {
                return;
            }
            held(d, &name, body, size, b, each);
        }
        at = (body + size).next_multiple_of(4);
    }
    b.complete = false;
}

/// Where the files of an `.rpm` begin: behind the lead and two headers.
fn rpm_payload(d: &[u8]) -> Option<&[u8]> {
    let mut at = 96;
    for sig in [true, false] {
        let h = d.get(at..at + 16).filter(|h| h.starts_with(&[0x8e, 0xad, 0xe8]))?;
        let n = |o: usize| u32::from_be_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]) as usize;
        at += 16 + 16 * n(8) + n(12);
        if sig {
            at = at.next_multiple_of(8);
        }
    }
    d.get(at..)
}

/// Memory for the dictionary of an xz file, KiB: `xz -9` needs 65 MiB.
const XZ_KIB: u32 = 80 << 10;

pub fn gunzip(d: &[u8], max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::MultiGzDecoder::new(d).take(max as u64 + 1).read_to_end(&mut out)?;
    ensure!(out.len() <= max, "larger than {} MiB when unpacked", max >> 20);
    Ok(out)
}

/// Calls `each` for every file in `d`. False: `d` is no archive we know.
/// A compressed single file has the name "".
pub fn members(d: &[u8], b: &mut Budget, each: &mut dyn FnMut(&str, &[u8], &mut Budget)) -> bool {
    let stream = |b: &mut Budget| -> Option<Vec<u8>> {
        if d.starts_with(&[0x1f, 0x8b, 8]) {
            Some(b.read(flate2::read::MultiGzDecoder::new(d)))
        } else if d.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            match ruzstd::decoding::StreamingDecoder::new(d) {
                Ok(r) => Some(b.read(r)),
                Err(_) => {
                    b.complete = false;
                    None
                }
            }
        } else if d.starts_with(b"\xfd7zXZ\0") {
            Some(b.read(lzma_rust2::XzReader::new_mem_limit(d, true, XZ_KIB)))
        } else if d.starts_with(b"BZh") && d.get(4..10) == Some(b"1AY&SY") {
            Some(b.read(bzip2::read::MultiBzDecoder::new(d)))
        } else {
            None
        }
    };
    if d.starts_with(&[0xed, 0xab, 0xee, 0xdb]) {
        match rpm_payload(d) {
            // One level only: a payload is no package.
            Some(p) if !p.starts_with(&[0xed, 0xab]) => return members(p, b, each) || { b.complete = false; true },
            _ => b.complete = false,
        }
    } else if d.starts_with(AR) {
        unar(d, b, each);
    } else if is_cpio(d) {
        uncpio(d, b, each);
    } else if is_tar(d) {
        untar(d, b, each);
    } else if d.starts_with(b"PK\x03\x04") || zip_directory(d).is_some() {
        unzip(d, b, each);
    } else {
        let member = b.member;
        // A compressed tar may be larger than one member may be.
        b.member = b.member.max(b.bytes / 2);
        let out = stream(b);
        b.member = member;
        let Some(out) = out else { return false };
        if is_tar(&out) || is_cpio(&out) {
            // Already counted when it was unpacked.
            b.bytes += out.len();
            if is_tar(&out) { untar(&out, b, each) } else { uncpio(&out, b, each) }
        } else if b.next() {
            each("", &out[..out.len().min(b.member)], b);
        }
    }
    true
}

/// The files of a `.tar.gz` whose name, without its first directory, begins
/// with one of `include` and ends in `suffix`.
pub fn pick(tgz: &[u8], include: &[String], suffix: &str) -> Result<Vec<(String, String)>> {
    let tar = gunzip(tgz, 256 << 20)?;
    if !is_tar(&tar) {
        bail!("not a tar archive");
    }
    let mut out = Vec::new();
    let mut b = Budget::new(usize::MAX / 2);
    untar(&tar, &mut b, &mut |name, body, _| {
        let n = name.split_once('/').map_or(name, |(_, n)| n);
        if n.ends_with(suffix) && (include.is_empty() || include.iter().any(|i| n.starts_with(i.as_str()))) {
            out.push((n.to_string(), String::from_utf8_lossy(body).into_owned()));
        }
    });
    ensure!(b.complete, "the archive is damaged");
    out.sort();
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;

    pub fn gz(d: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(d).unwrap();
        e.finish().unwrap()
    }

    pub fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (n, d) in files {
            let mut h = [0u8; 512];
            h[..n.len()].copy_from_slice(n.as_bytes());
            h[124..135].copy_from_slice(format!("{:011o}", d.len()).as_bytes());
            h[156] = b'0';
            h[257..262].copy_from_slice(b"ustar");
            out.extend(h);
            out.extend(*d);
            out.resize(out.len().next_multiple_of(512), 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    pub fn zip(files: &[(&str, &[u8])], deflate: bool) -> Vec<u8> {
        let (mut out, mut dir) = (Vec::new(), Vec::new());
        for (n, d) in files {
            let body = if deflate {
                let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
                e.write_all(d).unwrap();
                e.finish().unwrap()
            } else {
                d.to_vec()
            };
            let mut common = vec![20, 0, 0, 0, if deflate { 8 } else { 0 }, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            common.extend((body.len() as u32).to_le_bytes());
            common.extend((d.len() as u32).to_le_bytes());
            common.extend((n.len() as u16).to_le_bytes());
            common.extend([0, 0]);
            let at = out.len() as u32;
            out.extend(b"PK\x03\x04");
            out.extend(&common);
            out.extend(n.as_bytes());
            out.extend(&body);
            dir.extend(b"PK\x01\x02\x14\0");
            dir.extend(&common);
            dir.extend([0; 10]);
            dir.extend(at.to_le_bytes());
            dir.extend(n.as_bytes());
        }
        let (at, len) = (out.len() as u32, dir.len() as u32);
        out.extend(dir);
        out.extend(b"PK\x05\x06\0\0\0\0");
        out.extend([(files.len() as u16).to_le_bytes(), (files.len() as u16).to_le_bytes()].concat());
        out.extend(len.to_le_bytes());
        out.extend(at.to_le_bytes());
        out.extend([0, 0]);
        out
    }

    fn bz(d: &[u8]) -> Vec<u8> {
        let mut e = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        e.write_all(d).unwrap();
        e.finish().unwrap()
    }

    /// `echo hello from an xz file | xz -9 --check=crc32`
    fn xz() -> Vec<u8> {
        hex("fd377a585a0000016922de3604c01f1b21011c000000000000000000c63496a001001a6563686f2068656c6c6f2066726f6d20616e20787a2066696c650a0000629548bb0001371bf3dce43a9042990d010000000001595a")
    }

    fn hex(h: &str) -> Vec<u8> {
        (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
    }

    fn cpio(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (n, d) in files.iter().chain(&[("TRAILER!!!", &b""[..])]) {
            let mode = if d.is_empty() { 0 } else { 0o100755 };
            let f = [1, mode, 0, 0, 1, 0, d.len(), 0, 0, 0, 0, n.len() + 1, 0];
            out.extend(b"070701");
            out.extend(f.iter().flat_map(|v| format!("{v:08x}").into_bytes()));
            out.extend(n.as_bytes());
            out.push(0);
            out.resize(out.len().next_multiple_of(4), 0);
            out.extend(*d);
            out.resize(out.len().next_multiple_of(4), 0);
        }
        out
    }

    fn ar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = b"!<arch>\n".to_vec();
        for (n, d) in files {
            out.extend(format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", format!("{n}/"), 0, 0, 0, "100644", d.len()).into_bytes());
            out.extend(*d);
            out.resize(out.len().next_multiple_of(2), b'\n');
        }
        out
    }

    fn rpm(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0xed, 0xab, 0xee, 0xdb];
        out.resize(96, 0);
        // Signature (one entry, three bytes, filled up to eight), header.
        for fill in [5, 0] {
            out.extend([0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 3]);
            out.extend([0; 19]);
            out.extend(vec![0; fill]);
        }
        out.extend(payload);
        out
    }

    fn list(d: &[u8]) -> (Vec<(String, Vec<u8>)>, bool) {
        let mut b = Budget::new(64 << 20);
        let mut v = Vec::new();
        members(d, &mut b, &mut |n, d, _| v.push((n.to_string(), d.to_vec())));
        (v, b.complete)
    }

    #[test]
    fn every_kind_is_read() {
        let files: &[(&str, &[u8])] = &[("a/x.sh", b"#!/bin/sh\n"), ("y", &[7; 2000])];
        let want: Vec<(String, Vec<u8>)> = files.iter().map(|(n, d)| (n.to_string(), d.to_vec())).collect();
        for (d, what) in [(tar(files), "tar"), (gz(&tar(files)), "tgz"), (zip(files, true), "zip"), (zip(files, false), "stored"), ([b"#!/usr/bin/python3\n".to_vec(), zip(files, true)].concat(), "zipapp")] {
            assert_eq!(list(&d), (want.clone(), true), "{what}");
        }
        assert_eq!(list(&gz(b"text")), (vec![(String::new(), b"text".to_vec())], true));
        for (d, what) in [(bz(&tar(files)), "tar.bz2"), (cpio(files), "cpio"), (ar(files), "ar"), (rpm(&gz(&cpio(files))), "rpm")] {
            assert_eq!(list(&d), (want.clone(), true), "{what}");
        }
        assert_eq!(list(&xz()), (vec![(String::new(), b"echo hello from an xz file\n".to_vec())], true));
        assert_eq!(list(&bz(b"text")), (vec![(String::new(), b"text".to_vec())], true));
        // `xz --lzma2=dict=1GiB`: more memory than this program may take.
        assert!(!list(&hex("fd377a585a0000016922de3604c00703210124000000000000000000e7a15d6001000268690a00007a7a6fed00011f030fead5749042990d010000000001595a")).1);
        assert!(!members(b"\x7fELF plain", &mut Budget::new(1000), &mut |_, _, _| panic!()));
        // Cut off: what is there is read, and the rest is said to be missing.
        let z = zip(files, false);
        let (v, whole) = list(&z[..z.len() / 2]);
        assert!(v[0] == want[0] && !whole);
    }

    #[test]
    fn a_bomb_is_cut() {
        let bomb = gz(&vec![0; 40 << 20]);
        let mut b = Budget::new(10 << 20);
        let mut got = 0;
        members(&bomb, &mut b, &mut |_, d, _| got += d.len());
        assert!(got <= 10 << 20 && !b.complete);
        let many = zip(&vec![("x", &[0u8; 1 << 20][..]); 50], true);
        let (mut b, mut got) = (Budget::new(10 << 20), 0);
        members(&many, &mut b, &mut |_, d, _| got += d.len());
        assert!((9 << 20..=10 << 20).contains(&got) && !b.complete);
        assert!(gunzip(&bomb, 1 << 20).is_err());
    }

    #[test]
    fn damaged_archives_do_not_panic() {
        let files: &[(&str, &[u8])] = &[("a/x.sh", b"#!/bin/sh\n"), ("y", &[7; 50])];
        for d in [tar(files), gz(&tar(files)), zip(files, true), zip(files, false), xz(), bz(&tar(files)), cpio(files), ar(files), rpm(&cpio(files))] {
            for i in 0..d.len() {
                let mut x = d.clone();
                for v in [0, 0xff, 0x80, d[i] ^ 1] {
                    x[i] = v;
                    list(&x);
                }
                list(&d[..i]);
            }
        }
    }

    #[test]
    fn rule_files_are_picked_by_name() {
        let t = gz(&tar(&[("repo-main/yara/Linux_a.yar", b"A"), ("repo-main/yara/Windows_a.yar", b"B"), ("repo-main/yara/Linux_a.txt", b"C")]));
        assert_eq!(pick(&t, &["yara/Linux_".into()], ".yar").unwrap(), [("yara/Linux_a.yar".to_string(), "A".to_string())]);
        assert!(pick(b"junk", &[], ".yar").is_err());
    }

    #[test]
    fn work_without_a_result_is_counted_too() {
        // Every entry of the directory names the same body: empty blocks that
        // unpack to nothing.
        let mut body = [0u8, 0, 0, 0xff, 0xff].repeat(200_000);
        body.extend([1, 0, 0, 0xff, 0xff]);
        let mut z = b"PK\x03\x04\x14\0\0\0\x08\0".to_vec();
        z.resize(26, 0);
        z.extend([1, 0, 0, 0, b'a']);
        z.extend(&body);
        let at = z.len() as u32;
        for _ in 0..200 {
            let mut e = b"PK\x01\x02\x14\0\x14\0\0\0\x08\0".to_vec();
            e.resize(20, 0);
            e.extend((body.len() as u32).to_le_bytes());
            e.resize(46, 0);
            e[28] = 1;
            e.push(b'a');
            z.extend(e);
        }
        let len = z.len() as u32 - at;
        z.extend(b"PK\x05\x06\0\0\0\0\xc8\0\xc8\0");
        z.extend([len.to_le_bytes(), at.to_le_bytes()].concat());
        z.extend([0, 0]);
        let (mut b, mut seen) = (Budget::new(10 << 20), 0);
        assert!(members(&z, &mut b, &mut |_, d, _| {
            assert!(d.is_empty());
            seen += 1;
        }));
        assert!(!b.complete && seen < 50, "{seen} times one MiB was read for nothing");
    }
}
