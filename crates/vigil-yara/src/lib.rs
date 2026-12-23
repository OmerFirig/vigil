// SPDX-License-Identifier: Apache-2.0
//! YARA rules in plain Rust: the libraries for it need a C compiler or a
//! WebAssembly runtime, which Vigil's static build has no room for. Rules
//! that import modules (`pe`, `math`, …) are skipped; the rest gives the same
//! answers as YARA 4.5 (see `docs/specs`, phase 3G).

mod ast;
mod eval;
mod parse;
mod search;

pub use ast::{Expr, Meta, Rule, Skipped};
pub use eval::Vars;

use anyhow::Result;
use ast::*;
use std::collections::HashSet;

struct Compiled {
    rule: Rule,
    /// Index of the first rule of the same file: references count from there.
    base: usize,
    strings: Vec<search::Search>,
    /// Left out: never matches, never reported.
    off: bool,
}

pub struct Rules {
    rules: Vec<Compiled>,
    index: search::Index,
}

/// Is the rule only about Windows programs (`uint16(0) == 0x5A4D`)?
pub fn windows_only(e: &Expr) -> bool {
    let read = |e: &Expr, s: u8, b: bool, v: i64, n: i64| matches!(e, Expr::Read { size, big, at, .. } if *size == s && *big == b && matches!(**at, Expr::Int(0))) && v == n;
    match e {
        Expr::All(v) => v.iter().any(windows_only),
        Expr::Any(v) => v.iter().all(windows_only),
        Expr::Bin(Op::Eq, a, b) => match (&**a, &**b) {
            (r, Expr::Int(n)) | (Expr::Int(n), r) => read(r, 2, false, *n, 0x5a4d) || read(r, 2, true, *n, 0x4d5a) || matches!(r, Expr::Read { size: 4, big: false, at, .. } if matches!(**at, Expr::Read { .. })) && *n == 0x4550,
            _ => false,
        },
        _ => false,
    }
}

fn refers(e: &Expr, out: &mut HashSet<usize>) {
    let place = |p: &Place, out: &mut HashSet<usize>| match p {
        Place::Anywhere => {}
        Place::At(a) => refers(a, out),
        Place::In(a, b) => {
            refers(a, out);
            refers(b, out);
        }
    };
    let quant = |q: &Quant, out: &mut HashSet<usize>| {
        if let Quant::Count(e) | Quant::Percent(e) = q {
            refers(e, out);
        }
    };
    match e {
        Expr::Rule(i) => {
            out.insert(*i);
        }
        Expr::All(v) | Expr::Any(v) => v.iter().for_each(|e| refers(e, out)),
        Expr::Not(a) | Expr::Defined(a) | Expr::Neg(a) | Expr::BitNot(a) | Expr::Matches(a, _) | Expr::Read { at: a, .. } | Expr::Offset(_, a) | Expr::Length(_, a) => refers(a, out),
        Expr::Bin(_, a, b) => {
            refers(a, out);
            refers(b, out);
        }
        Expr::Found(_, p) | Expr::Count(_, p) => place(p, out),
        Expr::Of(q, s, p) => {
            quant(q, out);
            place(p, out);
            if let Set::Rules(r) = s {
                out.extend(r);
            }
        }
        Expr::ForOf(q, _, b) => {
            quant(q, out);
            refers(b, out);
        }
        Expr::ForIn(q, o, b) => {
            quant(q, out);
            refers(b, out);
            match o {
                Over::Range(a, b) => {
                    refers(a, out);
                    refers(b, out);
                }
                Over::List(v) => v.iter().for_each(|e| refers(e, out)),
            }
        }
        Expr::Math(_, v) => v.iter().for_each(|e| refers(e, out)),
        Expr::Int(_) | Expr::Float(_) | Expr::Text(_) | Expr::Filesize | Expr::Extern(_) | Expr::Loop(_) => {}
    }
}

impl Rules {
    /// Reads the files (their texts) and keeps the rules `keep` says yes to,
    /// besides those others refer to. What cannot be used is returned.
    pub fn new<'a>(files: impl IntoIterator<Item = &'a str>, keep: &dyn Fn(&Rule) -> bool) -> Result<(Rules, Vec<Skipped>)> {
        let mut out: Vec<Compiled> = Vec::new();
        let mut skipped = Vec::new();
        let mut b = search::Builder::default();
        for text in files {
            let (rules, s) = parse::file(text);
            skipped.extend(s);
            let base = out.len();
            let mut needed = HashSet::new();
            for r in rules.iter().rev().zip((0..rules.len()).rev()).filter(|(r, i)| r.global || keep(r) || needed_by(&rules, *i, keep)).map(|(r, _)| r) {
                refers(&r.condition, &mut needed);
            }
            for (i, mut rule) in rules.into_iter().enumerate() {
                let wanted = keep(&rule);
                let used = wanted || rule.global || needed.contains(&i);
                let mut strings = Vec::new();
                let mut bad = None;
                if used {
                    for p in &rule.strings {
                        match b.string(p) {
                            Ok(s) => strings.push(s),
                            Err(e) => bad = Some(e),
                        }
                    }
                    let mut others = HashSet::new();
                    refers(&rule.condition, &mut others);
                    if bad.is_none() {
                        bad = check_patterns(&rule.condition).err();
                    }
                    if bad.is_none() && others.iter().any(|o| out[base + o].off) {
                        bad = Some(anyhow::anyhow!("it needs a rule that was left out"));
                    }
                }
                if let Some(e) = &bad {
                    skipped.push(Skipped { rule: rule.name.clone(), reason: format!("{e:#}").lines().last().unwrap_or("").to_string() });
                }
                cheap_first(&mut rule.condition, &strings);
                let off = !used || bad.is_some();
                rule.private |= !wanted;
                rule.strings = Vec::new();
                if off {
                    strings.clear();
                    rule.meta.clear();
                    rule.condition = Expr::Int(0);
                }
                out.push(Compiled { rule, base, strings, off });
            }
        }
        Ok((Rules { rules: out, index: b.finish()? }, skipped))
    }

    /// Rules that can be reported.
    pub fn len(&self) -> usize {
        self.rules.iter().filter(|r| !r.off && !r.rule.private).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = &Rule> {
        self.rules.iter().filter(|r| !r.off && !r.rule.private).map(|r| &r.rule)
    }

    /// (atoms, bytes of the automaton)
    pub fn cost(&self) -> (usize, usize) {
        (self.index.atoms(), self.index.memory())
    }

    /// The rules that match. `size` is the size of the file, which may be
    /// larger than `data`, its beginning.
    pub fn scan<'r>(&'r self, data: &[u8], size: u64, vars: &Vars) -> Vec<&'r Rule> {
        eval::Scan::new(self, data, size, vars).run()
    }
}

/// The order of `and`, `or` and sets does not change the result: what needs a
/// regular expression comes last, what needs no string first.
fn cheap_first(e: &mut Expr, strings: &[search::Search]) -> u8 {
    let slow = |i: &usize| if matches!(strings.get(*i), Some(search::Search::Regex { .. })) { 3u8 } else { 1 };
    let one = |s: &StrRef| match s {
        StrRef::Index(i) => slow(i),
        StrRef::Current => 1,
    };
    match e {
        Expr::All(v) | Expr::Any(v) => {
            let mut c: Vec<(u8, Expr)> = v.drain(..).map(|mut e| (cheap_first(&mut e, strings), e)).collect();
            c.sort_by_key(|(c, _)| *c);
            let worst = c.last().map_or(0, |(c, _)| *c);
            v.extend(c.into_iter().map(|(_, e)| e));
            worst
        }
        Expr::Not(a) | Expr::Defined(a) | Expr::Neg(a) | Expr::BitNot(a) => cheap_first(a, strings),
        Expr::Bin(_, a, b) => cheap_first(a, strings).max(cheap_first(b, strings)),
        Expr::Found(s, _) | Expr::Count(s, _) | Expr::Offset(s, _) | Expr::Length(s, _) => one(s),
        Expr::Of(_, Set::Strings(s), _) | Expr::ForOf(_, s, _) => {
            s.sort_by_key(slow);
            s.iter().map(slow).max().unwrap_or(0)
        }
        Expr::Of(_, Set::Rules(_), _) | Expr::Rule(_) | Expr::ForIn(..) => 2,
        Expr::Math(..) => 2,
        _ => 0,
    }
}

/// Does a kept rule lead to rule `i`, over others?
fn needed_by(rules: &[Rule], i: usize, keep: &dyn Fn(&Rule) -> bool) -> bool {
    let mut open: Vec<usize> = (0..rules.len()).filter(|k| rules[*k].global || keep(&rules[*k])).collect();
    let mut seen = HashSet::new();
    // Most files have no references at all.
    if !rules.iter().any(|r| {
        let mut s = HashSet::new();
        refers(&r.condition, &mut s);
        !s.is_empty()
    }) {
        return false;
    }
    while let Some(k) = open.pop() {
        if k == i {
            return true;
        }
        if seen.insert(k) {
            let mut s = HashSet::new();
            refers(&rules[k].condition, &mut s);
            open.extend(s);
        }
    }
    false
}

/// The regular expressions in a condition work.
fn check_patterns(e: &Expr) -> Result<()> {
    match e {
        Expr::Matches(a, p) => {
            search::compile(p)?;
            check_patterns(a)
        }
        Expr::All(v) | Expr::Any(v) => v.iter().try_for_each(check_patterns),
        Expr::Not(a) | Expr::Defined(a) | Expr::ForOf(_, _, a) | Expr::ForIn(_, _, a) => check_patterns(a),
        Expr::Bin(_, a, b) => check_patterns(a).and(check_patterns(b)),
        _ => Ok(()),
    }
}
