// SPDX-License-Identifier: Apache-2.0
//! Does a condition hold for a file? Values that cannot be known (a read
//! behind the end, a match that is not there) are undefined and make a
//! comparison fail, as in YARA.

use crate::ast::*;
use crate::search::{self, Span};
use crate::Rules;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

/// What a rule can know about the file besides its content.
#[derive(Clone, Debug, Default)]
pub struct Vars {
    pub filename: String,
    pub filepath: String,
    pub extension: String,
    pub filetype: String,
    pub owner: String,
}

/// Steps of loops for one file: a rule from the network must not stop the
/// scanner. Out of steps, nothing more matches.
const STEPS: u64 = 20_000_000;

#[derive(Clone, Debug)]
enum V {
    Undefined,
    Int(i64),
    Float(f64),
    Text(Rc<[u8]>),
}

impl V {
    fn yes(&self) -> bool {
        match self {
            V::Undefined => false,
            V::Int(n) => *n != 0,
            V::Float(n) => *n != 0.0,
            V::Text(t) => !t.is_empty(),
        }
    }

    fn int(&self) -> Option<i64> {
        match self {
            V::Int(n) => Some(*n),
            _ => None,
        }
    }
}

fn truth(b: bool) -> V {
    V::Int(i64::from(b))
}

pub struct Scan<'r, 'd> {
    rules: &'r Rules,
    data: &'d [u8],
    size: u64,
    vars: &'d Vars,
    parts: OnceCell<HashMap<u32, Vec<Span>>>,
    strings: RefCell<HashMap<(usize, usize), Rc<Vec<Span>>>>,
    results: RefCell<Vec<Option<bool>>>,
    steps: Cell<u64>,
}

/// One rule at work.
struct Frame {
    rule: usize,
    current: Vec<usize>,
    loops: Vec<V>,
}

impl<'r, 'd> Scan<'r, 'd> {
    pub fn new(rules: &'r Rules, data: &'d [u8], size: u64, vars: &'d Vars) -> Scan<'r, 'd> {
        Scan {
            rules,
            data: &data[..data.len().min(u32::MAX as usize / 2)],
            size,
            vars,
            parts: OnceCell::new(),
            strings: RefCell::default(),
            results: RefCell::new(vec![None; rules.rules.len()]),
            steps: Cell::new(STEPS),
        }
    }

    pub fn run(self) -> Vec<&'r Rule> {
        let mut out = Vec::new();
        let rules = self.rules;
        let mut at = 0;
        while at < rules.rules.len() {
            // One file: its global rules first.
            let base = rules.rules[at].base;
            let end = rules.rules[at..].iter().position(|r| r.base != base).map_or(rules.rules.len(), |n| at + n);
            let file = at..end;
            at = end;
            if !file.clone().filter(|i| rules.rules[*i].rule.global && !rules.rules[*i].off).all(|i| self.rule(i)) {
                continue;
            }
            out.extend(file.filter(|i| !rules.rules[*i].rule.private && !rules.rules[*i].off && self.rule(*i)).map(|i| &rules.rules[i].rule));
        }
        out
    }

    fn rule(&self, i: usize) -> bool {
        if let Some(r) = self.results.borrow()[i] {
            return r;
        }
        let r = &self.rules.rules[i];
        let y = !r.off && self.eval(&r.rule.condition, &mut Frame { rule: i, current: Vec::new(), loops: Vec::new() }).yes();
        self.results.borrow_mut()[i] = Some(y);
        y
    }

    fn step(&self) -> bool {
        self.pay(1)
    }

    fn pay(&self, steps: usize) -> bool {
        let n = self.steps.get();
        self.steps.set(n.saturating_sub(steps as u64));
        n > 0
    }

    fn spans(&self, f: &Frame, s: usize) -> Rc<Vec<Span>> {
        if let Some(v) = self.strings.borrow().get(&(f.rule, s)) {
            return v.clone();
        }
        let parts = self.parts.get_or_init(|| self.rules.index.search(self.data));
        let v = Rc::new(self.rules.rules[f.rule].strings[s].spans(parts, self.data));
        self.strings.borrow_mut().insert((f.rule, s), v.clone());
        v
    }

    fn string(&self, f: &Frame, s: StrRef) -> Option<usize> {
        match s {
            StrRef::Index(i) => Some(i),
            StrRef::Current => f.current.last().copied(),
        }
    }

    /// Matches of a string at a place; None: the place is undefined.
    fn count(&self, f: &mut Frame, s: usize, p: &Place) -> Option<usize> {
        match p {
            Place::Anywhere => Some(self.spans(f, s).len()),
            Place::At(e) => {
                let at = self.eval(e, f).int()?;
                Some(usize::from(self.spans(f, s).binary_search_by_key(&at, |m| i64::from(m.0)).is_ok()))
            }
            Place::In(a, b) => {
                let (a, b) = (self.eval(a, f).int()?, self.eval(b, f).int()?);
                let spans = self.spans(f, s);
                if !self.pay(spans.len() / 16) {
                    return None;
                }
                Some(spans.iter().filter(|m| (a..=b).contains(&i64::from(m.0))).count())
            }
        }
    }

    /// Do enough of `n` things hold? Stops as soon as that is known.
    fn enough(&self, f: &mut Frame, q: &Quant, n: usize, mut holds: impl FnMut(&Self, &mut Frame, usize) -> bool) -> V {
        let need = match q {
            Quant::All => n,
            Quant::None => 0,
            Quant::Count(e) => match self.eval(e, f).int() {
                Some(k) => k.max(0) as usize,
                None => return V::Undefined,
            },
            Quant::Percent(e) => match self.eval(e, f).int() {
                Some(k) => (k.max(0) as usize).saturating_mul(n).div_ceil(100),
                None => return V::Undefined,
            },
        };
        let none = matches!(q, Quant::None) || need == 0 && !matches!(q, Quant::All);
        let mut have = 0;
        for i in 0..n {
            if !none && (have >= need || have + (n - i) < need) {
                break;
            }
            if !self.step() {
                return truth(false);
            }
            if holds(self, f, i) {
                have += 1;
                if none {
                    return truth(false);
                }
            }
        }
        // `all` of nothing holds for nothing.
        truth(none || have >= need && n > 0)
    }

    fn read(&self, at: i64, size: u8, signed: bool, big: bool) -> Option<i64> {
        let at = usize::try_from(at).ok()?;
        let b = self.data.get(at..at.checked_add(size as usize)?)?;
        let v = b.iter().enumerate().fold(0u32, |v, (i, b)| if big { v << 8 | u32::from(*b) } else { v | u32::from(*b) << (8 * i) });
        Some(match (size, signed) {
            (1, true) => i64::from(v as u8 as i8),
            (2, true) => i64::from(v as u16 as i16),
            (4, true) => i64::from(v as i32),
            _ => i64::from(v),
        })
    }

    fn math(&self, m: Math, args: &[Expr], f: &mut Frame) -> Option<f64> {
        let (at, n) = (self.eval(&args[0], f).int()?, self.eval(&args[1], f).int()?);
        let (at, n) = (usize::try_from(at).ok()?, usize::try_from(n).ok()?);
        // The end may lie behind the file; the start may not.
        let d = self.data.get(at..).filter(|d| !d.is_empty())?;
        if !self.pay(n.min(d.len()) / 16) {
            return None;
        }
        let mut count = [0u64; 256];
        d[..n.min(d.len())].iter().for_each(|b| count[*b as usize] += 1);
        let total = count.iter().sum::<u64>() as f64;
        let sum = |of: &dyn Fn(f64, f64) -> f64| (0..256).filter(|b| count[*b] > 0).map(|b| of(b as f64, count[b] as f64)).sum::<f64>();
        Some(match m {
            Math::Entropy => -sum(&|_, c| c / total * (c / total).log2()),
            Math::Mean => sum(&|b, c| b * c) / total,
            Math::Deviation => {
                let mean = match self.eval(&args[2], f) {
                    V::Float(x) => x,
                    v => v.int()? as f64,
                };
                sum(&|b, c| (b - mean).abs() * c) / total
            }
        })
    }

    fn eval(&self, e: &Expr, f: &mut Frame) -> V {
        let int = |v: Option<i64>| v.map_or(V::Undefined, V::Int);
        match e {
            Expr::Int(n) => V::Int(*n),
            Expr::Float(n) => V::Float(*n),
            Expr::Math(m, args) => self.math(*m, args, f).map_or(V::Undefined, V::Float),
            Expr::Text(t) => V::Text(t.as_slice().into()),
            Expr::Filesize => V::Int(self.size as i64),
            Expr::Extern(x) => {
                let v = self.vars;
                let s = match x {
                    Extern::Filename => &v.filename,
                    Extern::Filepath => &v.filepath,
                    Extern::Extension => &v.extension,
                    Extern::Filetype => &v.filetype,
                    Extern::Owner => &v.owner,
                };
                V::Text(s.as_bytes().into())
            }
            Expr::Found(s, p) => match self.string(f, *s) {
                Some(s) => self.count(f, s, p).map_or(V::Undefined, |n| truth(n > 0)),
                None => V::Undefined,
            },
            Expr::Count(s, p) => int(self.string(f, *s).and_then(|s| self.count(f, s, p)).map(|n| n as i64)),
            Expr::Offset(s, n) | Expr::Length(s, n) => {
                let Some(s) = self.string(f, *s) else { return V::Undefined };
                let n = self.eval(n, f).int().and_then(|n| usize::try_from(n.checked_sub(1)?).ok());
                let m = n.and_then(|n| self.spans(f, s).get(n).copied());
                int(m.map(|m| i64::from(if matches!(e, Expr::Offset(..)) { m.0 } else { m.1 })))
            }
            Expr::Read { size, signed, big, at } => int(self.eval(at, f).int().and_then(|at| self.read(at, *size, *signed, *big))),
            Expr::Not(a) => match self.eval(a, f) {
                V::Undefined => V::Undefined,
                v => truth(!v.yes()),
            },
            Expr::Defined(a) => truth(!matches!(self.eval(a, f), V::Undefined)),
            Expr::Neg(a) => match self.eval(a, f) {
                V::Float(n) => V::Float(-n),
                v => int(v.int().map(i64::wrapping_neg)),
            },
            Expr::BitNot(a) => int(self.eval(a, f).int().map(|n| !n)),
            Expr::All(v) => truth(v.iter().all(|e| self.eval(e, f).yes())),
            Expr::Any(v) => truth(v.iter().any(|e| self.eval(e, f).yes())),
            Expr::Bin(op, a, b) => {
                let (a, b) = (self.eval(a, f), self.eval(b, f));
                binary(*op, a, b)
            }
            Expr::Matches(a, p) => match self.eval(a, f) {
                V::Text(t) => truth(search::compile(p).is_ok_and(|r| r.is_match(&t))),
                _ => V::Undefined,
            },
            Expr::Of(q, Set::Strings(set), place) => self.enough(f, q, set.len(), |s, f, i| s.count(f, set[i], place).is_some_and(|n| n > 0)),
            Expr::Of(q, Set::Rules(set), _) => {
                let base = self.rules.rules[f.rule].base;
                self.enough(f, q, set.len(), |s, _, i| s.rule(base + set[i]))
            }
            Expr::ForOf(q, set, body) => self.enough(f, q, set.len(), |s, f, i| {
                f.current.push(set[i]);
                let y = s.eval(body, f).yes();
                f.current.pop();
                y
            }),
            Expr::ForIn(q, over, body) => {
                let one = |s: &Self, f: &mut Frame, v: V| {
                    f.loops.push(v);
                    let y = s.eval(body, f).yes();
                    f.loops.pop();
                    y
                };
                match over {
                    Over::List(v) => self.enough(f, q, v.len(), |s, f, i| {
                        let x = s.eval(&v[i], f);
                        one(s, f, x)
                    }),
                    Over::Range(a, b) => {
                        let (Some(a), Some(b)) = (self.eval(a, f).int(), self.eval(b, f).int()) else { return V::Undefined };
                        let n = b.saturating_sub(a).saturating_add(1);
                        if n <= 0 {
                            return truth(false);
                        }
                        self.enough(f, q, n as usize, |s, f, i| one(s, f, V::Int(a + i as i64)))
                    }
                }
            }
            Expr::Loop(i) => f.loops.get(*i).cloned().unwrap_or(V::Undefined),
            Expr::Rule(i) => truth(self.rule(self.rules.rules[f.rule].base + i)),
        }
    }
}

fn binary(op: Op, a: V, b: V) -> V {
    let has = |a: &[u8], b: &[u8]| b.is_empty() || a.windows(b.len()).any(|w| w == b);
    match (a, b) {
        (V::Int(a), V::Int(b)) => {
            let n = match op {
                Op::BitOr => Some(a | b),
                Op::BitXor => Some(a ^ b),
                Op::BitAnd => Some(a & b),
                Op::Shl | Op::Shr if b < 0 => None,
                Op::Shl | Op::Shr if b > 63 => Some(0),
                Op::Shl => Some(a << b),
                Op::Shr => Some(a >> b),
                Op::Add => Some(a.wrapping_add(b)),
                Op::Sub => Some(a.wrapping_sub(b)),
                Op::Mul => Some(a.wrapping_mul(b)),
                Op::Div => a.checked_div(b),
                Op::Mod => a.checked_rem(b),
                _ => return compare(op, a.cmp(&b)),
            };
            n.map_or(V::Undefined, V::Int)
        }
        (V::Text(a), V::Text(b)) => {
            let (la, lb) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
            truth(match op {
                Op::Contains => has(&a, &b),
                Op::IContains => has(&la, &lb),
                Op::StartsWith => a.starts_with(&b),
                Op::IStartsWith => la.starts_with(&lb),
                Op::EndsWith => a.ends_with(&b),
                Op::IEndsWith => la.ends_with(&lb),
                Op::IEquals => la == lb,
                _ => return compare(op, a.cmp(&b)),
            })
        }
        (V::Float(a), b) => number(op, a, b),
        (V::Int(a), b @ V::Float(_)) => number(op, a as f64, b),
        _ => V::Undefined,
    }
}

fn number(op: Op, a: f64, b: V) -> V {
    let b = match b {
        V::Float(b) => b,
        V::Int(b) => b as f64,
        _ => return V::Undefined,
    };
    match op {
        Op::Add => V::Float(a + b),
        Op::Sub => V::Float(a - b),
        Op::Mul => V::Float(a * b),
        Op::Div => V::Float(a / b),
        _ => a.partial_cmp(&b).map_or(V::Undefined, |o| compare(op, o)),
    }
}

fn compare(op: Op, o: std::cmp::Ordering) -> V {
    use std::cmp::Ordering::*;
    match op {
        Op::Eq => truth(o == Equal),
        Op::Ne => truth(o != Equal),
        Op::Lt => truth(o == Less),
        Op::Le => truth(o != Greater),
        Op::Gt => truth(o == Greater),
        Op::Ge => truth(o != Less),
        _ => V::Undefined,
    }
}
