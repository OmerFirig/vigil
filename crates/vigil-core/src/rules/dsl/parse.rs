// SPDX-License-Identifier: Apache-2.0
//! Lexer and recursive-descent parser for rule conditions.
//!
//! `#` starts a comment that runs to the end of the line.
//!
//! ```text
//! expr    := and ("or" and)*
//! and     := unary ("and" unary)*
//! unary   := "not" unary | primary
//! primary := "(" expr ")" | "$" name | field [op value]
//! field   := [("parent" | "prior" | "ancestors" ["(" int ")"]) "."] name ("." name)*
//! value   := string | int | "true" | "false" | "@" name | "[" value ("," value)* "]"
//! ```

use std::fmt;

/// Hops `ancestors` looks at when no number is given.
pub const DEFAULT_ANCESTOR_HOPS: usize = 16;
/// Upper bound for `ancestors(N)`.
pub const MAX_ANCESTOR_HOPS: usize = 64;
/// Deepest nesting of parentheses and `not` (keeps the recursive parser,
/// checker and evaluator far from the stack limit).
pub const MAX_NESTING: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Subject,
    Parent,
    Prior,
    Ancestors(usize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldRef {
    pub scope: Scope,
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    Glob,
    Under,
    StartsWith,
    EndsWith,
    Contains,
    IContains,
    Matches,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
    List(Vec<Value>),
    ListRef(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
    Cmp { field: FieldRef, op: Op, value: Value },
    Bool(FieldRef),
    Macro(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    /// Byte offset in the condition.
    pub pos: usize,
    pub msg: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "at {}: {}", self.pos, self.msg)
    }
}

impl std::error::Error for ParseError {}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Str(String),
    Int(i64),
    ListRef(String),
    Macro(String),
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Dot,
    Op(Op),
    Eof,
}

fn err<T>(pos: usize, msg: impl Into<String>) -> Result<T, ParseError> {
    Err(ParseError { pos, msg: msg.into() })
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn lex(src: &str) -> Result<Vec<(usize, Tok)>, ParseError> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let word = |i: &mut usize| {
        let s = *i;
        while *i < b.len() && is_ident(b[*i]) {
            *i += 1;
        }
        src[s..*i].to_string()
    };
    while i < b.len() {
        let c = b[i];
        let start = i;
        match c {
            b' ' | b'\t' | b'\n' | b'\r' => {
                i += 1;
                continue;
            }
            // A comment runs to the end of the line.
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'(' => (i += 1, out.push((start, Tok::LParen))).1,
            b')' => (i += 1, out.push((start, Tok::RParen))).1,
            b'[' => (i += 1, out.push((start, Tok::LBracket))).1,
            b']' => (i += 1, out.push((start, Tok::RBracket))).1,
            b',' => (i += 1, out.push((start, Tok::Comma))).1,
            b'.' => (i += 1, out.push((start, Tok::Dot))).1,
            b'~' => (i += 1, out.push((start, Tok::Op(Op::Glob)))).1,
            b'=' | b'!' | b'<' | b'>' => {
                let two = b.get(i + 1) == Some(&b'=');
                let op = match (c, two) {
                    (b'=', true) => Op::Eq,
                    (b'!', true) => Op::Ne,
                    (b'<', true) => Op::Le,
                    (b'>', true) => Op::Ge,
                    (b'<', false) => Op::Lt,
                    (b'>', false) => Op::Gt,
                    _ => return err(start, format!("unexpected character {:?}", c as char)),
                };
                i += if two { 2 } else { 1 };
                out.push((start, Tok::Op(op)));
            }
            b'"' => {
                i += 1;
                let mut s = String::new();
                loop {
                    let Some(ch) = src[i..].chars().next() else { return err(start, "unterminated string") };
                    i += ch.len_utf8();
                    match ch {
                        '"' => break,
                        '\\' => {
                            let Some(e) = src[i..].chars().next() else { return err(start, "unterminated string") };
                            i += e.len_utf8();
                            match e {
                                '"' | '\\' => s.push(e),
                                // Other escapes stay as written, so regular
                                // expressions read naturally (`\s`, `\|`).
                                _ => {
                                    s.push('\\');
                                    s.push(e);
                                }
                            }
                        }
                        _ => s.push(ch),
                    }
                }
                out.push((start, Tok::Str(s)));
            }
            b'@' | b'$' => {
                i += 1;
                if i >= b.len() || !is_ident_start(b[i]) {
                    return err(start, "expected a name");
                }
                let w = word(&mut i);
                out.push((start, if c == b'@' { Tok::ListRef(w) } else { Tok::Macro(w) }));
            }
            b'0'..=b'9' | b'-' => {
                i += 1;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
                let n: i64 = src[start..i].parse().map_err(|_| ParseError { pos: start, msg: "bad integer".into() })?;
                out.push((start, Tok::Int(n)));
            }
            _ if is_ident_start(c) => {
                let w = word(&mut i);
                let tok = match w.as_str() {
                    "in" => Tok::Op(Op::In),
                    "under" => Tok::Op(Op::Under),
                    "startswith" => Tok::Op(Op::StartsWith),
                    "endswith" => Tok::Op(Op::EndsWith),
                    "contains" => Tok::Op(Op::Contains),
                    "icontains" => Tok::Op(Op::IContains),
                    "matches" => Tok::Op(Op::Matches),
                    _ => Tok::Ident(w),
                };
                out.push((start, tok));
            }
            _ => return err(start, format!("unexpected character {:?}", src[i..].chars().next().unwrap_or('?'))),
        }
    }
    out.push((src.len(), Tok::Eof));
    Ok(out)
}

struct Parser {
    toks: Vec<(usize, Tok)>,
    i: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.i].1
    }

    fn pos(&self) -> usize {
        self.toks[self.i].0
    }

    fn next(&mut self) -> Tok {
        let t = self.toks[self.i].1.clone();
        if self.i + 1 < self.toks.len() {
            self.i += 1;
        }
        t
    }

    fn keyword(&self, k: &str) -> bool {
        matches!(self.peek(), Tok::Ident(w) if w == k)
    }

    fn expect(&mut self, t: Tok, what: &str) -> Result<(), ParseError> {
        if *self.peek() == t {
            self.next();
            Ok(())
        } else {
            err(self.pos(), format!("expected {what}"))
        }
    }

    fn expr(&mut self) -> Result<Expr, ParseError> {
        let mut v = vec![self.and()?];
        while self.keyword("or") {
            self.next();
            v.push(self.and()?);
        }
        Ok(if v.len() == 1 { v.pop().unwrap() } else { Expr::Or(v) })
    }

    fn and(&mut self) -> Result<Expr, ParseError> {
        let mut v = vec![self.unary()?];
        while self.keyword("and") {
            self.next();
            v.push(self.unary()?);
        }
        Ok(if v.len() == 1 { v.pop().unwrap() } else { Expr::And(v) })
    }

    fn enter(&mut self) -> Result<(), ParseError> {
        self.depth += 1;
        if self.depth > MAX_NESTING {
            return err(self.pos(), format!("conditions may nest at most {MAX_NESTING} levels"));
        }
        Ok(())
    }

    fn unary(&mut self) -> Result<Expr, ParseError> {
        if self.keyword("not") {
            self.next();
            self.enter()?;
            let e = Expr::Not(Box::new(self.unary()?));
            self.depth -= 1;
            return Ok(e);
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, ParseError> {
        match self.peek().clone() {
            Tok::LParen => {
                self.next();
                self.enter()?;
                let e = self.expr()?;
                self.expect(Tok::RParen, "')'")?;
                self.depth -= 1;
                Ok(e)
            }
            Tok::Macro(m) => {
                self.next();
                Ok(Expr::Macro(m))
            }
            Tok::Ident(_) => {
                let field = self.field()?;
                if let Tok::Op(op) = *self.peek() {
                    self.next();
                    let value = self.value()?;
                    Ok(Expr::Cmp { field, op, value })
                } else {
                    Ok(Expr::Bool(field))
                }
            }
            _ => err(self.pos(), "expected a condition"),
        }
    }

    fn name(&mut self) -> Result<String, ParseError> {
        match self.peek().clone() {
            Tok::Ident(w) if !matches!(w.as_str(), "and" | "or" | "not" | "true" | "false") => {
                self.next();
                Ok(w)
            }
            _ => err(self.pos(), "expected a field name"),
        }
    }

    fn field(&mut self) -> Result<FieldRef, ParseError> {
        let first = self.name()?;
        let scope = match first.as_str() {
            "parent" => Some(Scope::Parent),
            "prior" => Some(Scope::Prior),
            "ancestors" => {
                let mut hops = DEFAULT_ANCESTOR_HOPS;
                if *self.peek() == Tok::LParen {
                    self.next();
                    let at = self.pos();
                    match self.next() {
                        Tok::Int(n) if n >= 1 && n as usize <= MAX_ANCESTOR_HOPS => hops = n as usize,
                        _ => return err(at, format!("ancestors(N) needs 1 <= N <= {MAX_ANCESTOR_HOPS}")),
                    }
                    self.expect(Tok::RParen, "')'")?;
                }
                Some(Scope::Ancestors(hops))
            }
            _ => None,
        };
        let mut parts = Vec::new();
        match scope {
            Some(_) => {
                self.expect(Tok::Dot, "'.' after the scope")?;
                parts.push(self.name()?);
            }
            None => parts.push(first),
        }
        while *self.peek() == Tok::Dot {
            self.next();
            parts.push(self.name()?);
        }
        Ok(FieldRef { scope: scope.unwrap_or(Scope::Subject), name: parts.join(".") })
    }

    fn value(&mut self) -> Result<Value, ParseError> {
        let at = self.pos();
        if *self.peek() == Tok::Eof {
            return err(at, "expected a value");
        }
        match self.next() {
            Tok::Str(s) => Ok(Value::Str(s)),
            Tok::Int(n) => Ok(Value::Int(n)),
            Tok::Ident(w) if w == "true" => Ok(Value::Bool(true)),
            Tok::Ident(w) if w == "false" => Ok(Value::Bool(false)),
            Tok::ListRef(l) => Ok(Value::ListRef(l)),
            Tok::LBracket => {
                let mut v = vec![self.value()?];
                while *self.peek() == Tok::Comma {
                    self.next();
                    v.push(self.value()?);
                }
                self.expect(Tok::RBracket, "']'")?;
                Ok(Value::List(v))
            }
            _ => err(at, "expected a value"),
        }
    }
}

/// Parses one condition.
pub fn parse(src: &str) -> Result<Expr, ParseError> {
    let mut p = Parser { toks: lex(src)?, i: 0, depth: 0 };
    let e = p.expr()?;
    if *p.peek() != Tok::Eof {
        return err(p.pos(), "unexpected text after the condition");
    }
    Ok(e)
}
