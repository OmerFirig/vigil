// SPDX-License-Identifier: Apache-2.0
//! Finding the strings of all rules in one pass: of each string a short,
//! rare piece (its atom) goes into one Aho-Corasick automaton; where an atom
//! is found, the whole string is compared.

use crate::ast::*;
use aho_corasick::{AhoCorasick, AhoCorasickKind};
use anyhow::{bail, ensure, Result};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

const ATOM: usize = 6;
/// Matches kept of one string; more change no real rule's outcome.
pub const MAX_MATCHES: usize = 10_000;
/// Positions followed at once through the jumps of a hex string.
const MAX_WAYS: usize = 1 << 16;
/// Positions looked at for one hex string, and for all of them, in one file.
/// A file made of the beginning of a string with jumps would keep the search
/// busy for hours; such a string then counts as not found.
const STEPS_ONE: usize = 20_000_000;
const STEPS_ALL: usize = 300_000_000;
/// Time for one expression that matches again and again.
const REGEX_TIME: std::time::Duration = std::time::Duration::from_secs(2);

pub type Span = (u32, u32); // start, length

enum Check {
    Text { bytes: Arc<[u8]>, nocase: bool, fullword: bool, wide: bool, key: u8 },
    /// `before` is reversed: matched backwards from the atom.
    Hex { before: Arc<[Hex]>, after: Arc<[Hex]> },
}

struct Candidate {
    slot: u32,
    /// Where the atom lies in the string (text).
    offset: u32,
    len: u32,
    check: Check,
}

/// How the matches of one string come about.
pub enum Search {
    /// Slots of the parts between unbounded jumps, with the least distance to
    /// the part before.
    Parts(Vec<(u32, u32)>),
    /// `gate`: a slot that is found when the expression can match at all.
    Regex { pattern: Pattern, compiled: OnceLock<Option<regex::bytes::Regex>>, gate: Option<u32> },
}

#[derive(Default)]
pub struct Builder {
    atoms: HashMap<Vec<u8>, u32>,
    owners: Vec<Vec<u32>>,
    candidates: Vec<Candidate>,
    slots: u32,
}

pub struct Index {
    ac: AhoCorasick,
    owners: Vec<Vec<u32>>,
    candidates: Vec<Candidate>,
}

/// Bytes that are everywhere make bad atoms.
fn worth(atom: &[u8]) -> i32 {
    let mut seen = [false; 256];
    let mut n = 0;
    for b in atom {
        n += match b {
            0 | 0xff | 0x20 | 0x90 | 0xcc => 1,
            _ if seen[*b as usize] => 2,
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => 8,
            _ => 9,
        };
        seen[*b as usize] = true;
    }
    n
}

/// Offset and length of the best atom.
fn atom_of(bytes: &[u8]) -> (usize, usize) {
    let len = bytes.len().min(ATOM);
    let best = (0..=bytes.len() - len).max_by_key(|i| (worth(&bytes[*i..i + len]), std::cmp::Reverse(*i))).unwrap_or(0);
    (best, len)
}

fn widen(b: &[u8]) -> Vec<u8> {
    b.iter().flat_map(|c| [*c, 0]).collect()
}

/// The three ways a text can look inside base64, without the characters its
/// neighbours have a part in.
fn base64_forms(text: &[u8]) -> Result<Vec<Vec<u8>>> {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    ensure!(text.len() >= 3, "too short for base64");
    let mut out = Vec::new();
    for shift in 0..3usize {
        let mut raw = vec![b'A'; shift];
        raw.extend_from_slice(text);
        let odd = raw.len() % 3;
        let mut enc = Vec::new();
        for c in raw.chunks(3) {
            let v = (c[0] as usize) << 16 | (*c.get(1).unwrap_or(&0) as usize) << 8 | *c.get(2).unwrap_or(&0) as usize;
            for k in 0..c.len() + 1 {
                enc.push(ABC[v >> (18 - 6 * k) & 63]);
            }
        }
        // The last character also holds bits of what follows.
        let end = enc.len() - usize::from(odd != 0);
        let start = [0, 2, 3][shift];
        ensure!(end > start, "too short for base64");
        out.push(enc[start..end].to_vec());
    }
    Ok(out)
}

impl Builder {
    fn add(&mut self, atom: &[u8], c: Candidate) {
        let next = self.owners.len() as u32;
        let id = *self.atoms.entry(atom.to_ascii_lowercase()).or_insert(next);
        if id == next {
            self.owners.push(Vec::new());
        }
        self.owners[id as usize].push(self.candidates.len() as u32);
        self.candidates.push(c);
    }

    fn slot(&mut self) -> u32 {
        self.slots += 1;
        self.slots - 1
    }

    fn text(&mut self, slot: u32, bytes: Vec<u8>, p: &Pattern, wide: bool, key: u8) {
        let hidden: Vec<u8> = bytes.iter().map(|b| b ^ key).collect();
        let (off, len) = atom_of(&hidden);
        let check = Check::Text { bytes: hidden.clone().into(), nocase: p.nocase, fullword: p.fullword, wide, key };
        self.add(&hidden[off..off + len], Candidate { slot, offset: off as u32, len: hidden.len() as u32, check });
    }

    pub fn string(&mut self, p: &Pattern) -> Result<Search> {
        match &p.kind {
            Kind::Text(t) => {
                let slot = self.slot();
                let mut forms = Vec::new();
                if p.ascii || !p.wide {
                    forms.push((t.clone(), false));
                }
                if p.wide {
                    forms.push((widen(t), true));
                }
                if p.base64 || p.base64wide {
                    for (f, _) in forms {
                        for e in base64_forms(&f)? {
                            if p.base64 {
                                self.text(slot, e.clone(), &Pattern::default(), false, 0);
                            }
                            if p.base64wide {
                                self.text(slot, widen(&e), &Pattern::default(), true, 0);
                            }
                        }
                    }
                    return Ok(Search::Parts(vec![(slot, 0)]));
                }
                let (lo, hi) = p.xor.unwrap_or((0, 0));
                for (f, wide) in forms {
                    for key in lo..=hi {
                        self.text(slot, f.clone(), p, wide, key);
                    }
                }
                Ok(Search::Parts(vec![(slot, 0)]))
            }
            Kind::Hex(toks) => {
                let mut parts = Vec::new();
                let mut gap = 0;
                let mut rest: &[Hex] = toks;
                loop {
                    let cut = rest.iter().position(|t| matches!(t, Hex::Jump(_, None)));
                    let part = &rest[..cut.unwrap_or(rest.len())];
                    let slot = self.slot();
                    self.hex(slot, part)?;
                    parts.push((slot, gap));
                    let Some(c) = cut else { break };
                    let Hex::Jump(g, _) = rest[c] else { unreachable!() };
                    gap = g;
                    rest = &rest[c + 1..];
                }
                Ok(Search::Parts(parts))
            }
            Kind::Regex(_) => {
                // Compiled once to know that it works, kept only when used.
                compile(p)?;
                Ok(Search::Regex { pattern: p.clone(), compiled: OnceLock::new(), gate: self.gate(p) })
            }
        }
    }

    /// Texts of which every match has one: most files have none, and the
    /// expression need not run over them.
    fn gate(&mut self, p: &Pattern) -> Option<u32> {
        let Kind::Regex(r) = &p.kind else { return None };
        let hir = regex_syntax::ParserBuilder::new().unicode(false).utf8(false).dot_matches_new_line(true).build().parse(&translate(r).0).ok()?;
        let needs = required(&hir)?;
        let slot = self.slot();
        let any_case = Pattern { nocase: true, ..Pattern::default() };
        for n in needs {
            if p.ascii || !p.wide {
                self.text(slot, n.clone(), &any_case, false, 0);
            }
            if p.wide {
                self.text(slot, widen(&n), &any_case, true, 0);
            }
        }
        Some(slot)
    }

    fn hex(&mut self, slot: u32, toks: &[Hex]) -> Result<()> {
        let exact = |t: &Hex| match t {
            Hex::Byte { value, mask: 0xff, not: false } => Some(*value),
            _ => None,
        };
        // The best atom among the runs of plain bytes.
        let mut best: Option<(i32, usize, Vec<u8>)> = None;
        let mut i = 0;
        while i < toks.len() {
            let run: Vec<u8> = toks[i..].iter().map_while(exact).collect();
            if run.is_empty() {
                i += 1;
                continue;
            }
            let (o, n) = atom_of(&run);
            let a = run[o..o + n].to_vec();
            if best.as_ref().is_none_or(|(w, ..)| worth(&a) > *w) {
                best = Some((worth(&a), i + o, a));
            }
            i += run.len();
        }
        let Some((w, at, atom)) = best else { bail!("a hex string without a plain byte") };
        ensure!(w > 8, "a hex string with only one plain byte");
        ensure!(!toks.iter().any(|t| matches!(t, Hex::Jump(_, Some(h)) if *h > MAX_WAYS as u32)), "jump too long");
        let before: Vec<Hex> = reversed(&toks[..at]);
        let after = toks[at + atom.len()..].to_vec();
        let len = atom.len() as u32;
        // The automaton ignores case; a hex string does not.
        let mut whole: Vec<Hex> = atom.iter().map(|b| Hex::Byte { value: *b, mask: 0xff, not: false }).collect();
        whole.extend(after);
        self.add(&atom, Candidate { slot, offset: 0, len, check: Check::Hex { before: before.into(), after: whole.into() } });
        Ok(())
    }

    pub fn finish(self) -> Result<Index> {
        let mut atoms: Vec<(Vec<u8>, u32)> = self.atoms.into_iter().collect();
        atoms.sort_by_key(|(_, i)| *i);
        let ac = AhoCorasick::builder().ascii_case_insensitive(true).kind(Some(AhoCorasickKind::ContiguousNFA)).build(atoms.iter().map(|(a, _)| a))?;
        Ok(Index { ac, owners: self.owners, candidates: self.candidates })
    }
}

/// A set of texts, one of which is in every match; None: nothing useful.
fn required(h: &regex_syntax::hir::Hir) -> Option<Vec<Vec<u8>>> {
    use regex_syntax::hir::HirKind;
    match h.kind() {
        HirKind::Literal(l) if l.0.len() >= 3 => Some(vec![l.0.to_vec()]),
        HirKind::Capture(c) => required(&c.sub),
        HirKind::Repetition(r) if r.min > 0 => required(&r.sub),
        HirKind::Alternation(v) => {
            let all: Vec<Vec<u8>> = v.iter().map(required).collect::<Option<Vec<_>>>()?.concat();
            (all.len() <= 64).then_some(all)
        }
        HirKind::Concat(v) => v.iter().filter_map(required).max_by_key(|s| (s.iter().map(Vec::len).min().unwrap_or(0).min(ATOM), std::cmp::Reverse(s.len()))),
        _ => None,
    }
}

fn reversed(t: &[Hex]) -> Vec<Hex> {
    t.iter()
        .rev()
        .map(|t| match t {
            Hex::Alt(w) => Hex::Alt(w.iter().map(|w| reversed(w)).collect()),
            t => t.clone(),
        })
        .collect()
}

/// Follows `toks` from the positions `from`; `back` walks to the left.
/// Positions are boundaries between bytes; returned sorted. `steps` counts
/// the work.
fn follow(toks: &[Hex], data: &[u8], from: Vec<usize>, back: bool, steps: &mut usize) -> Vec<usize> {
    let mut at = from;
    for t in toks {
        *steps += at.len();
        let mut next = Vec::with_capacity(at.len());
        match t {
            Hex::Byte { value, mask, not } => {
                for p in at {
                    let b = if back { p.checked_sub(1).and_then(|i| data.get(i)) } else { data.get(p) };
                    if b.is_some_and(|b| (b & mask == *value) != *not) {
                        next.push(if back { p - 1 } else { p + 1 });
                    }
                }
            }
            Hex::Jump(lo, hi) => {
                let hi = hi.unwrap_or(*lo);
                'all: for p in at {
                    for n in *lo as usize..=hi as usize {
                        let q = if back { p.checked_sub(n) } else { Some(p + n).filter(|q| *q <= data.len()) };
                        let Some(q) = q else { break };
                        next.push(q);
                        if next.len() >= MAX_WAYS {
                            break 'all;
                        }
                    }
                }
                *steps += next.len();
            }
            Hex::Alt(ways) => {
                for w in ways {
                    next.extend(follow(w, data, at.clone(), back, steps));
                }
            }
        }
        next.sort_unstable();
        next.dedup();
        if next.is_empty() {
            return next;
        }
        at = next;
    }
    at
}

fn alnum_next(data: &[u8], start: usize, end: usize, wide: bool, key: u8) -> bool {
    let is = |i: Option<usize>| i.and_then(|i| data.get(i)).is_some_and(|b| (b ^ key).is_ascii_alphanumeric());
    let zero = |i: Option<usize>| i.and_then(|i| data.get(i)).is_some_and(|b| b ^ key == 0);
    if wide {
        zero(start.checked_sub(1)) && is(start.checked_sub(2)) || is(Some(end)) && zero(Some(end + 1))
    } else {
        is(start.checked_sub(1)) || is(Some(end))
    }
}

fn push(found: &mut HashMap<u32, Vec<Span>>, slot: u32, m: Span) {
    let v = found.entry(slot).or_default();
    if v.len() < MAX_MATCHES {
        v.push(m);
    }
}

impl Index {
    /// Every part found, by slot.
    pub fn search(&self, data: &[u8]) -> HashMap<u32, Vec<Span>> {
        let mut found: HashMap<u32, Vec<Span>> = HashMap::new();
        let mut spent: HashMap<u32, usize> = HashMap::new();
        let mut all = 0;
        for m in self.ac.find_overlapping_iter(data) {
            for c in &self.owners[m.pattern().as_usize()] {
                let c = &self.candidates[*c as usize];
                match &c.check {
                    Check::Text { bytes, nocase, fullword, wide, key } => {
                        let Some(start) = m.start().checked_sub(c.offset as usize) else { continue };
                        let end = start + c.len as usize;
                        let Some(d) = data.get(start..end) else { continue };
                        let same = if *nocase { d.eq_ignore_ascii_case(bytes) } else { *d == **bytes };
                        if same && !(*fullword && alnum_next(data, start, end, *wide, *key)) {
                            push(&mut found, c.slot, (start as u32, c.len));
                        }
                    }
                    Check::Hex { before, after } => {
                        let own = spent.entry(c.slot).or_default();
                        if *own > STEPS_ONE || all > STEPS_ALL {
                            continue;
                        }
                        let mut steps = 0;
                        let ends = follow(after, data, vec![m.start()], false, &mut steps);
                        let starts = if ends.is_empty() { Vec::new() } else { follow(before, data, vec![m.start()], true, &mut steps) };
                        *own += steps;
                        all += steps;
                        for start in starts {
                            push(&mut found, c.slot, (start as u32, (ends[0] - start) as u32));
                        }
                    }
                }
            }
        }
        for v in found.values_mut() {
            v.sort_unstable();
            v.dedup_by_key(|m| m.0);
        }
        found
    }

    pub fn atoms(&self) -> usize {
        self.owners.len()
    }

    pub fn memory(&self) -> usize {
        self.ac.memory_usage()
    }
}

/// YARA's regular expressions in the words of the regex crate: a `{` that
/// begins no repetition and a `[` in a set are plain characters.
/// Also says whether it is anchored (`^`, `$`).
fn translate(p: &str) -> (String, bool) {
    let mut anchored = false;
    let c: Vec<char> = p.chars().collect();
    let mut out = String::new();
    let (mut i, mut set) = (0, false);
    while i < c.len() {
        match c[i] {
            '\\' if i + 1 < c.len() => {
                if !matches!(c[i + 1], '<' | '>') {
                    out.push('\\');
                }
                out.push(c[i + 1]);
                i += 1;
            }
            '[' if set => out.push_str("\\["),
            '[' => {
                set = true;
                out.push('[');
                if c.get(i + 1) == Some(&'^') {
                    out.push('^');
                    i += 1;
                }
                if c.get(i + 1) == Some(&']') {
                    out.push_str("\\]");
                    i += 1;
                }
            }
            ']' if set => {
                set = false;
                out.push(']');
            }
            x @ ('&' | '~') if set => {
                out.push('\\');
                out.push(x);
            }
            '{' if !set => {
                let end = c[i..].iter().position(|c| *c == '}').map(|n| i + n);
                let inner: String = end.map(|e| c[i + 1..e].iter().collect()).unwrap_or_default();
                let count = !inner.is_empty() && inner != "," && inner.chars().all(|c| c.is_ascii_digit() || c == ',') && inner.matches(',').count() <= 1;
                match (count, inner.strip_prefix(',')) {
                    (true, Some(n)) => {
                        out.push_str(&format!("{{0,{n}}}"));
                        i = end.expect("counted");
                    }
                    (true, None) => out.push('{'),
                    _ => out.push_str("\\{"),
                }
            }
            x => {
                anchored |= !set && matches!(x, '^' | '$');
                out.push(x);
            }
        }
        i += 1;
    }
    (out, anchored)
}

pub fn compile(p: &Pattern) -> Result<regex::bytes::Regex> {
    let Kind::Regex(r) = &p.kind else { bail!("not a regular expression") };
    let (text, anchored) = translate(r);
    ensure!(!(p.wide && anchored), "anchors in a wide regular expression");
    Ok(regex::bytes::RegexBuilder::new(&text)
        .unicode(false)
        .case_insensitive(p.nocase)
        .dot_matches_new_line(p.dotall)
        .size_limit(4 << 20)
        .dfa_size_limit(1 << 20)
        .build()?)
}

fn regex_spans(p: &Pattern, re: &regex::bytes::Regex, data: &[u8]) -> Vec<Span> {
    let mut out = Vec::new();
    let began = std::time::Instant::now();
    if p.ascii || !p.wide {
        for m in re.find_iter(data) {
            if began.elapsed() > REGEX_TIME {
                break;
            }
            if !m.is_empty() && !(p.fullword && alnum_next(data, m.start(), m.end(), false, 0)) {
                out.push((m.start() as u32, m.len() as u32));
                if out.len() >= MAX_MATCHES {
                    break;
                }
            }
        }
    }
    if p.wide {
        // Runs of characters followed by a zero, on even and odd offsets.
        for odd in 0..2usize {
            let mut i = odd;
            let mut text = Vec::new();
            while i + 1 < data.len() {
                text.clear();
                let start = i;
                while i + 1 < data.len() && data[i + 1] == 0 {
                    text.push(data[i]);
                    i += 2;
                }
                if text.len() > 1 && began.elapsed() <= REGEX_TIME {
                    for m in re.find_iter(&text) {
                        let (s, e) = (start + 2 * m.start(), start + 2 * m.end());
                        if !m.is_empty() && out.len() < MAX_MATCHES && !(p.fullword && alnum_next(data, s, e, true, 0)) {
                            out.push((s as u32, (e - s) as u32));
                        }
                    }
                }
                i += 2;
            }
        }
    }
    out.sort_unstable();
    out
}

impl Search {
    pub fn spans(&self, parts: &HashMap<u32, Vec<Span>>, data: &[u8]) -> Vec<Span> {
        match self {
            Search::Regex { gate: Some(g), .. } if !parts.contains_key(g) => Vec::new(),
            Search::Regex { pattern, compiled, .. } => match compiled.get_or_init(|| compile(pattern).ok()) {
                Some(re) => regex_spans(pattern, re, data),
                None => Vec::new(),
            },
            Search::Parts(p) => {
                let none = Vec::new();
                let of = |i: usize| parts.get(&p[i].0).unwrap_or(&none);
                let mut last = of(p.len() - 1).clone();
                // From the end: a part counts when the next one follows it.
                for i in (0..p.len() - 1).rev() {
                    let Some((far, len)) = last.last().copied() else { return last };
                    let gap = p[i + 1].1;
                    let end = far + len;
                    last = of(i).iter().filter(|(s, l)| s + l + gap <= far).map(|(s, _)| (*s, end - s)).collect();
                }
                last
            }
        }
    }
}
