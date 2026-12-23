// SPDX-License-Identifier: Apache-2.0
//! Text of YARA rules → syntax tree. A rule that uses something unknown is
//! skipped with a reason; the others of its file still count.

use crate::ast::*;
use anyhow::{bail, ensure, Result};
use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    /// `$a`, `$` or `$a*`; the sigil is one of `$ # @ !`.
    Var(char, String),
    Num(i64),
    Float(f64),
    Str(Vec<u8>),
    Regex(String, String),
    Sym(&'static str),
    End,
}

const SYMBOLS: &[&str] = &[
    "..", "==", "!=", "<=", ">=", "<<", ">>", "{", "}", "(", ")", "[", "]", ":", "=", ",", "<", ">", "+", "-", "*", "\\", "%", "&", "|", "^", "~", ".",
];
/// Deeper nesting than any real rule; the parser and the evaluator recurse.
const MAX_DEPTH: usize = 30;
const MAX_STRINGS: usize = 5000;

pub struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
    tok: Tok,
    /// Where `tok` begins.
    at: usize,
    depth: usize,
    /// Of the rule being read.
    names: Vec<String>,
    /// Loop variables, innermost last.
    vars: Vec<String>,
    /// Rules of this file so far, by name.
    rules: HashMap<String, usize>,
    /// Name of the rule being read, for the list of skipped ones.
    name: String,
}

fn ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Parser<'a> {
        Parser { src: src.as_bytes(), pos: 0, tok: Tok::End, at: 0, depth: 0, names: Vec::new(), vars: Vec::new(), rules: HashMap::new(), name: String::new() }
    }

    fn peek(&self, n: usize) -> u8 {
        self.src.get(self.pos + n).copied().unwrap_or(0)
    }

    fn blank(&mut self) -> Result<()> {
        loop {
            match (self.peek(0), self.peek(1)) {
                (b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c, _) => self.pos += 1,
                (b'/', b'/') => {
                    while self.pos < self.src.len() && self.src[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                }
                (b'/', b'*') => match self.src[self.pos + 2..].windows(2).position(|w| w == b"*/") {
                    Some(n) => self.pos += n + 4,
                    None => bail!("comment without an end"),
                },
                _ => return Ok(()),
            }
        }
    }

    fn word(&mut self) -> String {
        let s = self.pos;
        while ident_byte(self.peek(0)) {
            self.pos += 1;
        }
        String::from_utf8_lossy(&self.src[s..self.pos]).into_owned()
    }

    /// `slash`: a `/` begins a regular expression.
    fn next(&mut self) -> Result<()> {
        self.blank()?;
        self.at = self.pos;
        let c = self.peek(0);
        self.tok = if self.pos >= self.src.len() {
            Tok::End
        } else if c.is_ascii_digit() {
            self.number()?
        } else if ident_byte(c) {
            Tok::Ident(self.word())
        } else if c == b'"' {
            Tok::Str(self.quoted()?)
        } else if c == b'/' {
            self.regex()?
        } else if matches!(c, b'$' | b'#' | b'@') || c == b'!' && self.peek(1) != b'=' {
            self.pos += 1;
            let mut w = self.word();
            if c == b'$' && self.peek(0) == b'*' {
                self.pos += 1;
                w.push('*');
            }
            Tok::Var(c as char, w)
        } else {
            let rest = &self.src[self.pos..];
            match SYMBOLS.iter().find(|s| rest.starts_with(s.as_bytes())) {
                Some(s) => {
                    self.pos += s.len();
                    Tok::Sym(s)
                }
                None => bail!("unexpected character {:?}", c as char),
            }
        };
        Ok(())
    }

    fn number(&mut self) -> Result<Tok> {
        let w = self.word();
        if self.peek(0) == b'.' && self.peek(1).is_ascii_digit() {
            self.pos += 1;
            let f = self.word();
            return Ok(Tok::Float(format!("{w}.{f}").parse()?));
        }
        let (digits, unit) = if let Some(d) = w.strip_suffix("KB") {
            (d, 1i64 << 10)
        } else if let Some(d) = w.strip_suffix("MB") {
            (d, 1 << 20)
        } else {
            (w.as_str(), 1)
        };
        let v = if let Some(h) = digits.strip_prefix("0x") {
            u64::from_str_radix(h, 16).map(|v| v as i64)
        } else if let Some(o) = digits.strip_prefix("0o") {
            i64::from_str_radix(o, 8)
        } else {
            digits.parse()
        };
        match v.ok().and_then(|v| v.checked_mul(unit)) {
            Some(v) => Ok(Tok::Num(v)),
            None => bail!("bad number {w}"),
        }
    }

    fn quoted(&mut self) -> Result<Vec<u8>> {
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            let c = self.peek(0);
            ensure!(self.pos < self.src.len() && c != b'\n', "string without an end");
            self.pos += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = self.peek(0);
                    self.pos += 1;
                    out.push(match e {
                        b'n' => b'\n',
                        b't' => b'\t',
                        b'r' => b'\r',
                        b'"' | b'\\' => e,
                        b'x' => {
                            let h = std::str::from_utf8(self.src.get(self.pos..self.pos + 2).unwrap_or(b"")).unwrap_or("");
                            self.pos += 2;
                            match u8::from_str_radix(h, 16) {
                                Ok(b) => b,
                                Err(_) => bail!("bad \\x in a string"),
                            }
                        }
                        _ => bail!("unknown escape \\{} in a string", e as char),
                    });
                }
                _ => out.push(c),
            }
        }
    }

    fn regex(&mut self) -> Result<Tok> {
        self.pos += 1;
        let s = self.pos;
        let mut set = false;
        // The last slash of the line, looked for once.
        let mut last = None;
        loop {
            let c = self.peek(0);
            ensure!(self.pos < self.src.len() && c != b'\n', "regular expression without an end");
            match c {
                b'\\' => self.pos += 1,
                b'[' => set = true,
                b']' => set = false,
                b'/' if !set => break,
                b'/' => {
                    let here = self.pos;
                    let line = || self.src[here..].split(|b| *b == b'\n').next().unwrap_or(b"");
                    if *last.get_or_insert_with(|| here + line().iter().rposition(|b| *b == b'/').unwrap_or(0)) <= here {
                        break;
                    }
                }
                _ => {}
            }
            self.pos += 1;
        }
        let pattern = String::from_utf8(self.src[s..self.pos].to_vec())?;
        self.pos += 1;
        let f = self.pos;
        while matches!(self.peek(0), b'i' | b's') {
            self.pos += 1;
        }
        Ok(Tok::Regex(pattern, String::from_utf8_lossy(&self.src[f..self.pos]).into_owned()))
    }

    fn is(&self, s: &str) -> bool {
        matches!(&self.tok, Tok::Sym(x) if *x == s) || matches!(&self.tok, Tok::Ident(x) if x == s)
    }

    fn eat(&mut self, s: &str) -> Result<bool> {
        let y = self.is(s);
        if y {
            self.next()?;
        }
        Ok(y)
    }

    fn need(&mut self, s: &str) -> Result<()> {
        ensure!(self.is(s), "expected {s}, found {:?}", self.tok);
        self.next()
    }

    fn ident(&mut self) -> Result<String> {
        match std::mem::replace(&mut self.tok, Tok::End) {
            Tok::Ident(s) => {
                self.next()?;
                Ok(s)
            }
            t => bail!("expected a name, found {t:?}"),
        }
    }

    fn rule(&mut self) -> Result<Rule> {
        let (mut global, mut private) = (false, false);
        loop {
            if self.eat("global")? {
                global = true;
            } else if self.eat("private")? {
                private = true;
            } else {
                break;
            }
        }
        self.need("rule")?;
        let name = self.ident()?;
        self.name = name.clone();
        self.names.clear();
        self.vars.clear();
        let mut rule = Rule { name, global, private, tags: Vec::new(), meta: Vec::new(), strings: Vec::new(), condition: Expr::Int(0) };
        if self.eat(":")? {
            while !self.is("{") {
                rule.tags.push(self.ident()?);
            }
        }
        self.need("{")?;
        if self.eat("meta")? {
            self.need(":")?;
            while !self.is("strings") && !self.is("condition") {
                let key = self.ident()?;
                self.need("=")?;
                let neg = self.eat("-")?;
                let v = match std::mem::replace(&mut self.tok, Tok::End) {
                    Tok::Str(s) => Meta::Text(String::from_utf8_lossy(&s).into_owned()),
                    Tok::Num(n) => Meta::Int(if neg { n.wrapping_neg() } else { n }),
                    Tok::Ident(b) if b == "true" || b == "false" => Meta::Int(i64::from(b == "true")),
                    t => bail!("bad meta value {t:?}"),
                };
                self.next()?;
                rule.meta.push((key, v));
            }
        }
        if self.is("strings") {
            self.next()?;
            ensure!(self.is(":"), "expected :");
            self.next()?;
            while let Tok::Var('$', id) = &self.tok {
                let id = id.clone();
                ensure!(!id.ends_with('*') && (id.is_empty() || !self.names.contains(&id)), "string ${id} twice");
                ensure!(rule.strings.len() < MAX_STRINGS, "too many strings");
                rule.strings.push(self.string()?);
                self.names.push(id);
            }
        }
        self.need("condition")?;
        self.need(":")?;
        rule.condition = self.expr(0)?;
        // Not `need`: what follows may be another file's problem.
        ensure!(self.is("}"), "expected }}, found {:?}", self.tok);
        Ok(rule)
    }

    /// At the name of a string; ends behind its modifiers.
    fn string(&mut self) -> Result<Pattern> {
        self.next()?;
        ensure!(self.is("="), "expected =");
        self.blank()?;
        let mut p = if self.peek(0) == b'{' {
            self.pos += 1;
            let mut toks = Vec::new();
            self.hex(&mut toks, false, 0)?;
            ensure!(!matches!(toks.first(), None | Some(Hex::Jump(..))) && !matches!(toks.last(), Some(Hex::Jump(..))), "a hex string must begin and end with bytes");
            Pattern { kind: Kind::Hex(toks), ..Pattern::default() }
        } else {
            self.next()?;
            match std::mem::replace(&mut self.tok, Tok::End) {
                Tok::Str(s) => {
                    ensure!(!s.is_empty(), "empty string");
                    Pattern { kind: Kind::Text(s), ..Pattern::default() }
                }
                Tok::Regex(r, f) => Pattern { kind: Kind::Regex(r), nocase: f.contains('i'), dotall: f.contains('s'), ..Pattern::default() },
                t => bail!("bad string value {t:?}"),
            }
        };
        self.next()?;
        while let Tok::Ident(m) = &self.tok {
            match m.as_str() {
                "ascii" => p.ascii = true,
                "wide" => p.wide = true,
                "nocase" => p.nocase = true,
                "fullword" => p.fullword = true,
                "private" => {}
                "xor" => {
                    self.next()?;
                    p.xor = Some((0, 255));
                    if self.eat("(")? {
                        let lo = self.byte()?;
                        let hi = if self.eat("-")? { self.byte()? } else { lo };
                        ensure!(lo <= hi, "bad xor range");
                        p.xor = Some((lo, hi));
                        self.need(")")?;
                    }
                    continue;
                }
                "base64" | "base64wide" => {
                    if m == "base64" {
                        p.base64 = true;
                    } else {
                        p.base64wide = true;
                    }
                    self.next()?;
                    ensure!(!self.is("("), "a base64 alphabet of its own is not supported");
                    continue;
                }
                _ => break,
            }
            self.next()?;
        }
        let text = matches!(p.kind, Kind::Text(_));
        ensure!(text || p.xor.is_none() && !p.base64 && !p.base64wide, "xor and base64 are for text strings");
        ensure!(!(p.nocase && (p.xor.is_some() || p.base64 || p.base64wide)), "nocase does not go with xor or base64");
        Ok(p)
    }

    fn byte(&mut self) -> Result<u8> {
        match self.tok {
            Tok::Num(n @ 0..=255) => {
                self.next()?;
                Ok(n as u8)
            }
            _ => bail!("expected a byte"),
        }
    }

    fn nibble(&mut self) -> Result<(u8, u8)> {
        let c = self.peek(0);
        self.pos += 1;
        match (c as char).to_digit(16) {
            Some(d) => Ok((d as u8, 0xf)),
            None if c == b'?' => Ok((0, 0)),
            None => bail!("unexpected {:?} in a hex string", c as char),
        }
    }

    /// Up to the closing `}`, or inside an alternative up to `|` or `)`.
    fn hex(&mut self, out: &mut Vec<Hex>, alt: bool, depth: usize) -> Result<()> {
        ensure!(depth < 10, "hex alternatives too deep");
        loop {
            self.blank()?;
            match self.peek(0) {
                b'}' if !alt => {
                    self.pos += 1;
                    return Ok(());
                }
                b'|' | b')' if alt => return Ok(()),
                b'(' => {
                    let mut ways = Vec::new();
                    loop {
                        self.pos += 1;
                        let mut w = Vec::new();
                        self.hex(&mut w, true, depth + 1)?;
                        ensure!(!w.is_empty(), "empty alternative in a hex string");
                        ways.push(w);
                        if self.peek(0) == b')' {
                            self.pos += 1;
                            break;
                        }
                    }
                    out.push(Hex::Alt(ways));
                }
                b'[' => {
                    self.pos += 1;
                    let end = self.src[self.pos..].iter().position(|b| *b == b']').map(|n| self.pos + n);
                    let Some(end) = end else { bail!("jump without an end") };
                    let t: String = String::from_utf8_lossy(&self.src[self.pos..end]).split_whitespace().collect();
                    self.pos = end + 1;
                    let num = |s: &str| if s.is_empty() { None } else { s.parse::<u32>().ok() };
                    let (lo, hi) = match t.split_once('-') {
                        Some((a, "")) => (if a.is_empty() { Some(0) } else { num(a) }, None),
                        Some((a, b)) => (if a.is_empty() { Some(0) } else { num(a) }, Some(num(b))),
                        None => (num(&t), Some(num(&t))),
                    };
                    match (lo, hi) {
                        (Some(l), None) => out.push(Hex::Jump(l, None)),
                        (Some(l), Some(Some(h))) if l <= h => out.push(Hex::Jump(l, Some(h))),
                        _ => bail!("bad jump [{t}]"),
                    }
                }
                _ => {
                    let not = self.peek(0) == b'~';
                    if not {
                        self.pos += 1;
                    }
                    let (a, b) = (self.nibble()?, self.nibble()?);
                    let (value, mask) = (a.0 << 4 | b.0, a.1 << 4 | b.1);
                    ensure!(!(not && mask == 0), "~?? matches nothing");
                    out.push(Hex::Byte { value, mask, not });
                }
            }
        }
    }

    /// Operators by how tightly they bind, loosest first.
    fn expr(&mut self, level: usize) -> Result<Expr> {
        self.depth += 1;
        let r = if self.depth > MAX_DEPTH * 12 { Err(anyhow::anyhow!("nested too deep")) } else { self.expr_at(level) };
        self.depth -= 1;
        r
    }

    fn expr_at(&mut self, level: usize) -> Result<Expr> {
        const LEVELS: &[&[(&str, Op)]] = &[
            &[("or", Op::Or)],
            &[("and", Op::And)],
            &[], // not, defined
            &[
                ("==", Op::Eq),
                ("!=", Op::Ne),
                ("contains", Op::Contains),
                ("icontains", Op::IContains),
                ("startswith", Op::StartsWith),
                ("istartswith", Op::IStartsWith),
                ("endswith", Op::EndsWith),
                ("iendswith", Op::IEndsWith),
                ("iequals", Op::IEquals),
            ],
            &[("<=", Op::Le), (">=", Op::Ge), ("<", Op::Lt), (">", Op::Gt)],
            &[("|", Op::BitOr)],
            &[("^", Op::BitXor)],
            &[("&", Op::BitAnd)],
            &[("<<", Op::Shl), (">>", Op::Shr)],
            &[("+", Op::Add), ("-", Op::Sub)],
            &[("*", Op::Mul), ("\\", Op::Div), ("%", Op::Mod)],
        ];
        if level == 2 {
            if self.eat("not")? {
                return Ok(Expr::Not(Box::new(self.expr(2)?)));
            }
            if self.eat("defined")? {
                return Ok(Expr::Defined(Box::new(self.expr(2)?)));
            }
            return self.expr(3);
        }
        let Some(ops) = LEVELS.get(level) else { return self.unary() };
        let mut left = self.expr(level + 1)?;
        let mut n = 0;
        loop {
            n += 1;
            ensure!(n < 5000, "too long");
            if level == 3 && self.is("matches") {
                self.next()?;
                let Tok::Regex(r, f) = std::mem::replace(&mut self.tok, Tok::End) else { bail!("matches needs a regular expression") };
                self.next()?;
                left = Expr::Matches(Box::new(left), Pattern { kind: Kind::Regex(r), nocase: f.contains('i'), dotall: f.contains('s'), ..Pattern::default() });
                continue;
            }
            // `50% of`: not a remainder.
            let Some((_, op)) = ops.iter().find(|(s, _)| self.is(s)) else { return Ok(left) };
            self.next()?;
            let right = self.expr(level + 1)?;
            left = match (left, op) {
                // Long chains stay flat: the evaluator recurses.
                (Expr::All(mut v), Op::And) => {
                    v.push(right);
                    Expr::All(v)
                }
                (Expr::Any(mut v), Op::Or) => {
                    v.push(right);
                    Expr::Any(v)
                }
                (l, Op::And) => Expr::All(vec![l, right]),
                (l, Op::Or) => Expr::Any(vec![l, right]),
                (l, op) => Expr::Bin(*op, Box::new(l), Box::new(right)),
            };
        }
    }

    fn unary(&mut self) -> Result<Expr> {
        if self.eat("-")? {
            return Ok(Expr::Neg(Box::new(self.expr(11)?)));
        }
        if self.eat("~")? {
            return Ok(Expr::BitNot(Box::new(self.expr(11)?)));
        }
        let e = self.primary()?;
        // `<number> of`, `<number>% of`
        if self.is("of") {
            return self.of(Quant::Count(Box::new(e)));
        }
        if self.is("%") && self.src[self.pos..].trim_ascii_start().starts_with(b"of") {
            self.next()?;
            return self.of(Quant::Percent(Box::new(e)));
        }
        Ok(e)
    }

    fn string_index(&self, id: &str) -> Result<StrRef> {
        if id.is_empty() {
            return Ok(StrRef::Current);
        }
        match self.names.iter().position(|n| n == id) {
            Some(i) => Ok(StrRef::Index(i)),
            None => bail!("unknown string ${id}"),
        }
    }

    fn range(&mut self) -> Result<(Box<Expr>, Box<Expr>)> {
        self.need("(")?;
        let a = self.expr(5)?;
        self.need("..")?;
        let b = self.expr(5)?;
        self.need(")")?;
        Ok((Box::new(a), Box::new(b)))
    }

    /// `at <offset>` or `in (<from>..<to>)` behind a string or a set.
    fn place(&mut self) -> Result<Place> {
        if self.eat("at")? {
            return Ok(Place::At(Box::new(self.expr(5)?)));
        }
        if self.eat("in")? {
            let (a, b) = self.range()?;
            return Ok(Place::In(a, b));
        }
        Ok(Place::Anywhere)
    }

    fn primary(&mut self) -> Result<Expr> {
        match self.tok.clone() {
            Tok::Num(n) => {
                self.next()?;
                Ok(Expr::Int(n))
            }
            Tok::Float(n) => {
                self.next()?;
                Ok(Expr::Float(n))
            }
            Tok::Str(s) => {
                self.next()?;
                Ok(Expr::Text(s))
            }
            Tok::Var('$', id) => {
                self.next()?;
                ensure!(!id.ends_with('*'), "${id} outside of a set");
                let s = self.string_index(&id)?;
                Ok(Expr::Found(s, self.place()?))
            }
            Tok::Var('#', id) => {
                self.next()?;
                let s = self.string_index(&id)?;
                Ok(Expr::Count(s, if self.is("in") { self.place()? } else { Place::Anywhere }))
            }
            Tok::Var(c, id) => {
                self.next()?;
                let s = self.string_index(&id)?;
                let n = if self.eat("[")? {
                    let n = self.expr(0)?;
                    self.need("]")?;
                    n
                } else {
                    Expr::Int(1)
                };
                Ok(if c == '@' { Expr::Offset(s, Box::new(n)) } else { Expr::Length(s, Box::new(n)) })
            }
            Tok::Sym("(") => {
                self.next()?;
                let e = self.expr(0)?;
                self.need(")")?;
                Ok(e)
            }
            Tok::Ident(w) => self.word_expr(&w),
            t => bail!("unexpected {t:?} in the condition"),
        }
    }

    fn word_expr(&mut self, w: &str) -> Result<Expr> {
        self.next()?;
        if let Some(i) = self.vars.iter().rposition(|v| v == w) {
            return Ok(Expr::Loop(i));
        }
        let int = |size, signed, big| Some((size, signed, big));
        let read = match w {
            "uint8" | "uint8be" => int(1, false, false),
            "uint16" => int(2, false, false),
            "uint32" => int(4, false, false),
            "uint16be" => int(2, false, true),
            "uint32be" => int(4, false, true),
            "int8" | "int8be" => int(1, true, false),
            "int16" => int(2, true, false),
            "int32" => int(4, true, false),
            "int16be" => int(2, true, true),
            "int32be" => int(4, true, true),
            _ => None,
        };
        if let Some((size, signed, big)) = read {
            self.need("(")?;
            let at = Box::new(self.expr(5)?);
            self.need(")")?;
            return Ok(Expr::Read { size, signed, big, at });
        }
        Ok(match w {
            "true" => Expr::Int(1),
            "false" => Expr::Int(0),
            "filesize" => Expr::Filesize,
            "filename" => Expr::Extern(Extern::Filename),
            "filepath" => Expr::Extern(Extern::Filepath),
            "extension" => Expr::Extern(Extern::Extension),
            "filetype" => Expr::Extern(Extern::Filetype),
            "owner" => Expr::Extern(Extern::Owner),
            "any" => return self.of(Quant::Count(Box::new(Expr::Int(1)))),
            "all" => return self.of(Quant::All),
            "none" => return self.of(Quant::None),
            "for" => return self.for_loop(),
            "math" => return self.math(),
            _ => match self.rules.get(w) {
                Some(i) => Expr::Rule(*i),
                None => bail!("{w} is not supported"),
            },
        })
    }

    fn math(&mut self) -> Result<Expr> {
        self.need(".")?;
        let name = self.ident()?;
        let (f, n) = match name.as_str() {
            "entropy" => (Math::Entropy, 2),
            "mean" => (Math::Mean, 2),
            "deviation" => (Math::Deviation, 3),
            _ => bail!("math.{name} is not supported"),
        };
        self.need("(")?;
        let mut args = vec![self.expr(5)?];
        while self.eat(",")? {
            args.push(self.expr(5)?);
        }
        self.need(")")?;
        ensure!(args.len() == n, "math.{name} of a string is not supported");
        Ok(Expr::Math(f, args))
    }

    /// The strings or rules of `of <set>`.
    fn set(&mut self) -> Result<Set> {
        if self.eat("them")? {
            ensure!(!self.names.is_empty(), "no strings");
            return Ok(Set::Strings((0..self.names.len()).collect()));
        }
        self.need("(")?;
        let mut strings = Vec::new();
        let mut rules = Vec::new();
        loop {
            match self.tok.clone() {
                Tok::Var('$', id) => {
                    let before = strings.len();
                    match id.strip_suffix('*') {
                        Some(p) => strings.extend((0..self.names.len()).filter(|i| self.names[*i].starts_with(p))),
                        None => strings.extend((0..self.names.len()).filter(|i| self.names[*i] == id)),
                    }
                    ensure!(strings.len() > before, "no string ${id}");
                    ensure!(strings.len() <= 4 * MAX_STRINGS, "too many strings in a set");
                    self.next()?;
                }
                Tok::Ident(w) => {
                    self.next()?;
                    if self.eat("*")? {
                        rules.extend(self.rules.iter().filter(|(n, _)| n.starts_with(&w)).map(|(_, i)| *i));
                    } else {
                        rules.extend(self.rules.get(&w));
                    }
                    ensure!(!rules.is_empty(), "no rule {w}");
                }
                t => bail!("unexpected {t:?} in a set"),
            }
            if !self.eat(",")? {
                break;
            }
        }
        self.need(")")?;
        ensure!(strings.is_empty() || rules.is_empty(), "strings and rules in one set");
        Ok(if rules.is_empty() { Set::Strings(strings) } else { Set::Rules(rules) })
    }

    fn of(&mut self, q: Quant) -> Result<Expr> {
        self.need("of")?;
        let set = self.set()?;
        let place = self.place()?;
        Ok(Expr::Of(q, set, place))
    }

    fn for_loop(&mut self) -> Result<Expr> {
        let q = if self.eat("any")? {
            Quant::Count(Box::new(Expr::Int(1)))
        } else if self.eat("all")? {
            Quant::All
        } else if self.eat("none")? {
            Quant::None
        } else {
            Quant::Count(Box::new(self.expr(5)?))
        };
        if self.eat("of")? {
            let Set::Strings(set) = self.set()? else { bail!("for … of needs strings") };
            self.need(":")?;
            self.need("(")?;
            let body = self.expr(0)?;
            self.need(")")?;
            return Ok(Expr::ForOf(q, set, Box::new(body)));
        }
        let var = self.ident()?;
        self.need("in")?;
        self.need("(")?;
        let first = self.expr(5)?;
        let over = if self.eat("..")? {
            Over::Range(Box::new(first), Box::new(self.expr(5)?))
        } else {
            let mut v = vec![first];
            while self.eat(",")? {
                v.push(self.expr(5)?);
            }
            Over::List(v)
        };
        self.need(")")?;
        self.need(":")?;
        self.need("(")?;
        self.vars.push(var);
        let body = self.expr(0);
        self.vars.pop();
        let body = body?;
        self.need(")")?;
        Ok(Expr::ForIn(q, over, Box::new(body)))
    }
}

/// Where the next rule begins, at or behind `from`: a line that starts with
/// `rule`, `private` or `global`.
fn next_rule(src: &str, from: usize) -> usize {
    let mut at = from;
    while let Some(n) = src.as_bytes()[at..].iter().position(|b| *b == b'\n') {
        at += n + 1;
        let l = &src.as_bytes()[at..];
        if [&b"rule "[..], b"private ", b"global "].iter().any(|w| l.starts_with(w)) {
            return at;
        }
    }
    src.len()
}

/// The rules of one file, and what was left out and why. `keep` decides by
/// the finished rule; one that others refer to cannot be left out by it.
pub fn file(src: &str) -> (Vec<Rule>, Vec<Skipped>) {
    let mut p = Parser::new(src);
    let (mut rules, mut skipped): (Vec<Rule>, Vec<Skipped>) = (Vec::new(), Vec::new());
    let mut first = true;
    loop {
        let start = p.pos;
        let r = (|| {
            if std::mem::replace(&mut first, false) || p.is("}") || p.tok == Tok::End {
                p.next()?;
            }
            while p.is("import") || p.is("include") {
                ensure!(!p.is("include"), "include is not supported");
                p.next()?;
                p.next()?;
            }
            if p.tok == Tok::End {
                return Ok(None);
            }
            p.rule().map(Some)
        })();
        match r {
            Ok(None) => return (rules, skipped),
            Ok(Some(r)) => {
                if p.rules.contains_key(&r.name) {
                    skipped.push(Skipped { rule: r.name, reason: "there is another rule with this name".into() });
                } else {
                    p.rules.insert(r.name.clone(), rules.len());
                    rules.push(r);
                }
            }
            Err(e) => {
                let e: anyhow::Error = e;
                let line = &src[floor(src, p.at.min(src.len()))..];
                let near: String = line.chars().take(30).filter(|c| !c.is_control()).collect();
                skipped.push(Skipped { rule: std::mem::take(&mut p.name), reason: format!("{e} near {near:?}") });
                p.pos = next_rule(src, p.at.max(start).min(src.len()));
                p.depth = 0;
                p.tok = Tok::End;
            }
        }
    }
}

fn floor(s: &str, mut i: usize) -> usize {
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}
