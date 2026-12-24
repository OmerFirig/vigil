// SPDX-License-Identifier: Apache-2.0
//! Web shells: pages that run what a visitor sends. PHP is split into
//! tokens, constant strings are put together and unpacked (`'as'.'sert'`,
//! base64, gzip, rot13, chr), `eval` of such a string is read in its place,
//! and then the data of the request is followed through variables and
//! functions to what runs code or commands. No list of known shells is
//! needed. JSP pages and `.htaccess` files get a simpler look.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;

/// Code read of one file; the rest of a longer one is left out.
const MAX_CODE: usize = 4 << 20;
/// Bytes copied or unpacked while strings are put together.
const MAX_WORK: usize = 64 << 20;
const MAX_STR: usize = 4 << 20;
const MAX_TOKENS: usize = 2_000_000;
const MAX_DEPTH: usize = 50;
const ROUNDS: usize = 8;
/// Tokens looked at while the request is followed; a page that needs more is
/// built to waste time.
const MAX_STEPS: usize = 60_000_000;
/// Functions of one name in a file.
const MAX_SAME: usize = 16;
/// How deep brackets may be nested before a file is given up.
const MAX_NEST: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hit {
    Code,
    Command,
    /// A file whose name and content the visitor chooses.
    Write,
    /// Includes any file or address the visitor names.
    Include,
    /// Runs code that is packed so that nobody can read it.
    Hidden,
    /// A server setting that runs pictures or a request as PHP.
    Setting,
}

impl Hit {
    pub fn title(self) -> &'static str {
        match self {
            Hit::Code => "Web shell: runs code that is sent to it",
            Hit::Command => "Web shell: runs commands that are sent to it",
            Hit::Include => "Web page that runs any file a visitor names",
            Hit::Hidden => "Web page that runs hidden code",
            Hit::Write => "Web page that writes any file a visitor sends",
            Hit::Setting => "Web server setting that runs other files as PHP",
        }
    }

    pub fn severity(self) -> &'static str {
        if matches!(self, Hit::Write | Hit::Include | Hit::Hidden) { "medium" } else { "high" }
    }
}

enum Kind {
    Php,
    Jsp,
    Setting,
}

const PHP: &[&str] = &["php", "phtml", "pht", "phar", "php3", "php4", "php5", "php7", "php8", "phps", "inc"];
const PICTURES: &[&str] = &["jpg", "jpeg", "png", "gif", "ico", "bmp", "webp", "svg"];

fn ending(path: &Path) -> String {
    path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default()
}

fn kind(path: &Path, d: &[u8]) -> Option<Kind> {
    let name = path.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let ext = ending(path);
    // `x.php.jpg`: some servers run it for the ending in the middle.
    let inner = name.split('.').skip(1).any(|p| PHP.contains(&p) && p != "inc");
    if name == ".htaccess" || name == ".user.ini" {
        Some(Kind::Setting)
    } else if inner || PHP.contains(&ext.as_str()) || (PICTURES.contains(&ext.as_str()) && opens_php(d)) {
        Some(Kind::Php)
    } else if ["jsp", "jspx", "jspf"].contains(&ext.as_str()) {
        Some(Kind::Jsp)
    } else if ext.is_empty() && (d.starts_with(b"<?php") || (d.starts_with(b"#!") && d[..d.len().min(80)].windows(3).any(|w| w == b"php"))) {
        Some(Kind::Php)
    } else {
        None
    }
}

fn opens_php(d: &[u8]) -> bool {
    memfind(d, b"<?php").is_some() || memfind(d, b"<?=").is_some()
}

/// A file that is no program by its name or first bytes, but that a web
/// server may run, or that tells it to.
pub fn worth_a_look(path: &Path, read: impl Read) -> bool {
    let name = path.file_name().unwrap_or_default();
    if name == ".htaccess" || name == ".user.ini" {
        return true;
    }
    let mut d = Vec::new();
    PICTURES.contains(&ending(path).as_str()) && read.take(MAX_CODE as u64).read_to_end(&mut d).is_ok() && opens_php(&d)
}

pub fn look(path: &Path, d: &[u8]) -> Option<Hit> {
    let k = kind(path, d)?;
    let d = &d[..d.len().min(MAX_CODE)];
    match k {
        Kind::Php => php(d),
        Kind::Jsp => jsp(d),
        Kind::Setting => setting(d),
    }
}

fn memfind(d: &[u8], what: &[u8]) -> Option<usize> {
    let first = what[0];
    let mut at = 0;
    while let Some(i) = d.get(at..)?.iter().position(|c| *c == first) {
        if d[at + i..].starts_with(what) {
            return Some(at + i);
        }
        at += i + 1;
    }
    None
}

// ---- PHP: tokens ----

#[derive(Clone, Debug, PartialEq)]
enum T {
    Var(String),
    /// A name, in lower case, without a leading backslash.
    Id(String),
    Str(Vec<u8>),
    Num(i64),
    /// `=`
    Set,
    /// `.=`
    Add,
    /// `+=`, `??=` and the like
    Change,
    Compare,
    /// `->` and `?->`
    Arrow,
    /// `::`
    Scope,
    /// `=>`
    Fat,
    Coalesce,
    P(u8),
}

fn word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80
}

struct Lexer<'a> {
    d: &'a [u8],
    at: usize,
    out: Vec<T>,
}

fn lex(d: &[u8], code: bool) -> Vec<T> {
    let mut l = Lexer { d, at: 0, out: Vec::new() };
    if !code {
        l.html();
    }
    while l.at < d.len() && l.out.len() < MAX_TOKENS {
        l.step();
    }
    l.out
}

impl Lexer<'_> {
    fn rest(&self) -> &[u8] {
        &self.d[self.at.min(self.d.len())..]
    }

    fn peek(&self, n: usize) -> u8 {
        self.d.get(self.at + n).copied().unwrap_or(0)
    }

    /// Skips what is outside `<?php … ?>`.
    fn html(&mut self) {
        loop {
            let Some(i) = memfind(self.rest(), b"<?") else {
                self.at = self.d.len();
                return;
            };
            self.at += i + 2;
            let r = self.rest();
            if r.len() >= 3 && r[..3].eq_ignore_ascii_case(b"php") {
                self.at += 3;
                return;
            }
            if r.first() == Some(&b'=') {
                self.at += 1;
                return;
            }
            if !(r.len() >= 3 && r[..3].eq_ignore_ascii_case(b"xml")) {
                return;
            }
        }
    }

    fn until(&mut self, end: &[u8]) {
        self.at = memfind(self.rest(), end).map_or(self.d.len(), |i| self.at + i + end.len());
    }

    fn word(&mut self) -> String {
        let start = self.at;
        while self.at < self.d.len() && (word(self.d[self.at]) || (self.d[self.at] == b'\\' && word(self.peek(1)))) {
            self.at += 1;
        }
        String::from_utf8_lossy(&self.d[start..self.at]).into_owned()
    }

    fn step(&mut self) {
        let c = self.peek(0);
        let r = self.rest();
        match c {
            b'?' if r.starts_with(b"?>") => {
                self.at += 2;
                self.out.push(T::P(b';'));
                self.html();
            }
            b'#' if self.peek(1) != b'[' => self.line(),
            b'/' if self.peek(1) == b'/' => self.line(),
            b'/' if self.peek(1) == b'*' => {
                self.at += 2;
                self.until(b"*/");
            }
            b'$' if word(self.peek(1)) => {
                self.at += 1;
                let start = self.at;
                while self.at < self.d.len() && word(self.d[self.at]) {
                    self.at += 1;
                }
                self.out.push(T::Var(String::from_utf8_lossy(&self.d[start..self.at]).into_owned()));
            }
            b'\'' => {
                self.at += 1;
                let mut s = Vec::new();
                while self.at < self.d.len() && self.d[self.at] != b'\'' {
                    if self.d[self.at] == b'\\' && matches!(self.peek(1), b'\'' | b'\\') {
                        self.at += 1;
                    }
                    s.push(self.d[self.at]);
                    self.at += 1;
                }
                self.at += 1;
                self.out.push(T::Str(s));
            }
            b'"' | b'`' => {
                self.at += 1;
                let start = self.at;
                while self.at < self.d.len() && self.d[self.at] != c {
                    self.at += if self.d[self.at] == b'\\' { 2 } else { 1 };
                }
                let end = self.at.min(self.d.len());
                self.at = end + 1;
                if c == b'`' {
                    self.out.push(T::Id("shell_exec".into()));
                }
                self.text(start, end, c == b'`');
            }
            // `$x{4}`, an index until PHP 8.
            b'{' if self.at > 0 && (word(self.d[self.at - 1]) || matches!(self.d[self.at - 1], b'}' | b']')) && r[1..].iter().take(9).take_while(|c| c.is_ascii_digit()).count() > 0 && {
                let n = r[1..].iter().take_while(|c| c.is_ascii_digit()).count();
                r.get(1 + n) == Some(&b'}')
            } =>
            {
                let n = r[1..].iter().take_while(|c| c.is_ascii_digit()).count();
                let i = std::str::from_utf8(&r[1..1 + n]).ok().and_then(|s| s.parse().ok()).unwrap_or(-1);
                self.at += n + 2;
                self.out.extend([T::P(b'['), T::Num(i), T::P(b']')]);
            }
            b'<' if r.starts_with(b"<<<") => self.heredoc(),
            b'0'..=b'9' => {
                let w = self.word().replace('_', "").to_ascii_lowercase();
                let n = match w.as_bytes() {
                    [b'0', b'x', ..] => i64::from_str_radix(&w[2..], 16),
                    [b'0', b'b', ..] => i64::from_str_radix(&w[2..], 2),
                    [b'0', _, ..] => i64::from_str_radix(w[1..].trim_start_matches('o'), 8),
                    _ => w.parse(),
                };
                self.out.push(T::Num(n.unwrap_or(-1)));
            }
            _ if word(c) || (c == b'\\' && word(self.peek(1))) => {
                self.at += usize::from(c == b'\\');
                let w = self.word().to_ascii_lowercase();
                // PHP reads no further either; in a phar the files follow.
                if w == "__halt_compiler" {
                    self.at = self.d.len();
                }
                self.out.push(T::Id(w));
            }
            _ if c.is_ascii_whitespace() || c == b'@' || c == b'&' && self.peek(1) != b'&' && matches!(self.peek(1), b'$') => self.at += 1,
            _ => {
                const OPS: &[(&[u8], T)] = &[
                    (b"<=>", T::Compare),
                    (b"===", T::Compare),
                    (b"!==", T::Compare),
                    (b"??=", T::Change),
                    (b"**=", T::Change),
                    (b"<<=", T::Change),
                    (b">>=", T::Change),
                    (b"?->", T::Arrow),
                    (b"==", T::Compare),
                    (b"!=", T::Compare),
                    (b"<>", T::Compare),
                    (b"<=", T::Compare),
                    (b">=", T::Compare),
                    (b"=>", T::Fat),
                    (b"->", T::Arrow),
                    (b"::", T::Scope),
                    (b"??", T::Coalesce),
                    (b".=", T::Add),
                    (b"+=", T::Change),
                    (b"-=", T::Change),
                    (b"*=", T::Change),
                    (b"/=", T::Change),
                    (b"%=", T::Change),
                    (b"&=", T::Change),
                    (b"|=", T::Change),
                    (b"^=", T::Change),
                    (b"&&", T::P(b'&')),
                    (b"||", T::P(b'&')),
                ];
                let (n, t) = OPS.iter().find(|(o, _)| r.starts_with(o)).map(|(o, t)| (o.len(), t.clone())).unwrap_or_else(|| {
                    (1, match c {
                        b'=' => T::Set,
                        b'<' | b'>' => T::Compare,
                        _ => T::P(c),
                    })
                });
                self.at += n;
                self.out.push(t);
            }
        }
    }

    /// To the end of the line or of the PHP part, whichever is first.
    fn line(&mut self) {
        while self.at < self.d.len() && self.d[self.at] != b'\n' && !self.rest().starts_with(b"?>") {
            self.at += 1;
        }
    }

    fn heredoc(&mut self) {
        self.at += 3;
        while matches!(self.peek(0), b' ' | b'\t') {
            self.at += 1;
        }
        let quote = self.peek(0);
        self.at += usize::from(matches!(quote, b'\'' | b'"'));
        let start = self.at;
        while self.at < self.d.len() && word(self.d[self.at]) {
            self.at += 1;
        }
        let label = self.d[start..self.at].to_vec();
        if label.is_empty() {
            return;
        }
        self.until(b"\n");
        let (body, mut line) = (self.at, self.at);
        loop {
            let l = &self.d[line.min(self.d.len())..];
            let indent = l.iter().take_while(|c| matches!(c, b' ' | b'\t')).count();
            if l.is_empty() || (l[indent..].starts_with(&label) && !l.get(indent + label.len()).is_some_and(|c| word(*c))) {
                let end = line.min(self.d.len());
                self.at = (end + indent + label.len()).min(self.d.len());
                if quote == b'\'' {
                    self.out.push(T::Str(self.d[body..end].to_vec()));
                } else {
                    self.text(body, end, false);
                }
                return;
            }
            line += l.iter().position(|c| *c == b'\n').map_or(l.len(), |i| i + 1);
        }
    }

    /// A string with variables in it: `(part . $var . part)`.
    fn text(&mut self, start: usize, end: usize, call: bool) {
        let d = self.d;
        let mut parts: Vec<Vec<T>> = Vec::new();
        let mut s = Vec::new();
        let mut i = start;
        while i < end {
            let next = |n: usize| if i + n < end { d[i + n] } else { 0 };
            match d[i] {
                b'\\' => {
                    let hex = |from: usize, max: usize| (from..end.min(from + max)).take_while(|j| d[*j].is_ascii_hexdigit()).count();
                    let num = |from: usize, n: usize, radix| std::str::from_utf8(&d[from..from + n]).ok().and_then(|t| u32::from_str_radix(t, radix).ok()).unwrap_or(0);
                    let c = next(1);
                    i += 2;
                    match c {
                        b'n' => s.push(b'\n'),
                        b't' => s.push(b'\t'),
                        b'r' => s.push(b'\r'),
                        b'e' => s.push(0x1b),
                        b'x' if hex(i, 2) > 0 => {
                            let n = hex(i, 2);
                            s.push(num(i, n, 16) as u8);
                            i += n;
                        }
                        b'0'..=b'7' => {
                            let n = 1 + (i..end.min(i + 2)).take_while(|j| (b'0'..=b'7').contains(&d[*j])).count();
                            s.push(num(i - 1, n, 8) as u8);
                            i += n - 1;
                        }
                        b'u' if d.get(i..end).is_some_and(|r| r.starts_with(b"{")) => {
                            let n = hex(i + 1, 6);
                            let c = char::from_u32(num(i + 1, n, 16)).unwrap_or('?');
                            s.extend_from_slice(c.to_string().as_bytes());
                            i = (i + n + 2).min(end);
                        }
                        b'\\' | b'$' | b'"' | b'`' => s.push(c),
                        _ => s.extend([b'\\', c]),
                    }
                }
                b'$' if word(next(1)) || next(1) == b'{' => {
                    parts.push(vec![T::Str(std::mem::take(&mut s))]);
                    let brace = next(1) == b'{';
                    i += if brace { 2 } else { 1 };
                    let from = i;
                    while i < end && word(d[i]) {
                        i += 1;
                    }
                    let mut v = vec![T::Var(String::from_utf8_lossy(&d[from..i]).into_owned())];
                    if i < end && d[i] == b'[' {
                        let close = (i..end).find(|j| d[*j] == b']').unwrap_or(end - 1);
                        let key = d[i + 1..close.max(i + 1)].iter().copied().filter(|c| !matches!(c, b'\'' | b'"')).collect();
                        v.extend([T::P(b'['), T::Str(key), T::P(b']')]);
                        i = close + 1;
                    }
                    if brace && i < end && d[i] == b'}' {
                        i += 1;
                    }
                    parts.push(v);
                }
                b'{' if next(1) == b'$' => {
                    parts.push(vec![T::Str(std::mem::take(&mut s))]);
                    let (from, mut depth) = (i + 1, 0);
                    while i < end {
                        depth += i32::from(d[i] == b'{') - i32::from(d[i] == b'}');
                        i += 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    parts.push(inner(&d[from..i.saturating_sub(1).max(from)]));
                }
                c => {
                    s.push(c);
                    i += 1;
                }
            }
        }
        if parts.is_empty() && !call {
            self.out.push(T::Str(s));
            return;
        }
        parts.push(vec![T::Str(s)]);
        self.out.push(T::P(b'('));
        for (n, p) in parts.into_iter().filter(|p| *p != [T::Str(Vec::new())]).enumerate() {
            if n > 0 {
                self.out.push(T::P(b'.'));
            }
            self.out.extend(p);
        }
        self.out.push(T::P(b')'));
    }
}

/// `{$…}` in a string. No strings with variables of their own in there:
/// they would nest without end.
fn inner(d: &[u8]) -> Vec<T> {
    let mut l = Lexer { d, at: 0, out: Vec::new() };
    while l.at < d.len() {
        if matches!(l.peek(0), b'"' | b'`' | b'<') {
            l.at += 1;
        } else {
            l.step();
        }
    }
    l.out
}

// ---- PHP: constant strings ----

#[derive(Default)]
struct Folder {
    out: Vec<T>,
    /// Variables that hold a known string here.
    known: HashMap<String, Vec<u8>>,
    /// Assigned in this statement.
    changed: Vec<String>,
    /// The string at the end has an index to come: `.` waits for it.
    hold: bool,
    /// Code that runs somewhere in this statement: read after it.
    later: Vec<Vec<T>>,
    /// `create_function`: parameters and body, by the name given here.
    lambdas: Vec<(Vec<String>, Vec<u8>)>,
    work: usize,
}

fn base64(s: &[u8]) -> Vec<u8> {
    let (mut out, mut acc, mut bits) = (Vec::with_capacity(s.len() / 4 * 3), 0u32, 0);
    for c in s {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => continue,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

fn unpack(r: impl Read) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    // What came out before an error counts: PHP is as patient with some.
    let _ = r.take(MAX_STR as u64).read_to_end(&mut out);
    (!out.is_empty()).then_some(out)
}

/// What a function makes of a constant string.
fn apply(f: &str, s: &[u8]) -> Option<Vec<u8>> {
    let from_hex = |s: &[u8]| s.chunks_exact(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect::<Option<Vec<u8>>>();
    Some(match f {
        "base64_decode" => base64(s),
        "str_rot13" => s
            .iter()
            .map(|c| match c {
                b'a'..=b'z' => (c - b'a' + 13) % 26 + b'a',
                b'A'..=b'Z' => (c - b'A' + 13) % 26 + b'A',
                c => *c,
            })
            .collect(),
        "strrev" => s.iter().rev().copied().collect(),
        "hex2bin" => from_hex(s)?,
        "gzinflate" => unpack(flate2::read::DeflateDecoder::new(s))?,
        "gzuncompress" => unpack(flate2::read::ZlibDecoder::new(s))?,
        "gzdecode" => unpack(flate2::read::GzDecoder::new(s))?,
        "strtolower" => s.to_ascii_lowercase(),
        "strtoupper" => s.to_ascii_uppercase(),
        "trim" => s.trim_ascii().to_vec(),
        "stripslashes" => s.iter().copied().filter(|c| *c != b'\\').collect(),
        "urldecode" | "rawurldecode" => {
            let (mut out, mut i) = (Vec::with_capacity(s.len()), 0);
            while i < s.len() {
                match (s[i], s.get(i + 1..i + 3).and_then(from_hex)) {
                    (b'%', Some(b)) => {
                        out.extend(b);
                        i += 3;
                    }
                    (b'+', _) if f == "urldecode" => {
                        out.push(b' ');
                        i += 1;
                    }
                    (c, _) => {
                        out.push(c);
                        i += 1;
                    }
                }
            }
            out
        }
        _ => return None,
    })
}

fn replace(what: &[u8], with: &[u8], s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(i) = memfind(&s[at..], what) {
        out.extend_from_slice(&s[at..at + i]);
        out.extend_from_slice(with);
        at += i + what.len();
        if out.len() > MAX_STR {
            break;
        }
    }
    out.extend_from_slice(&s[at..]);
    out
}

impl Folder {
    /// The bytes may be copied: too much work means the file is left as it is.
    fn pay(&mut self, n: usize) -> bool {
        self.work += n + 1;
        self.work <= MAX_WORK
    }

    /// `->name`, `::name`, `function name` and `new name` are no builtins.
    fn builtin(&self, at: usize) -> bool {
        at == 0 || !matches!(&self.out[at - 1], T::Arrow | T::Scope) && !matches!(&self.out[at - 1], T::Id(i) if i == "function" || i == "new")
    }

    fn push(&mut self, t: T) {
        let t = match t {
            // `$f(`, `('sys'.'tem')(`
            T::P(b'(') => {
                if let Some(T::Str(s)) = self.out.last() {
                    let name = String::from_utf8_lossy(s).trim_start_matches('\\').to_ascii_lowercase();
                    if !name.is_empty() && (name.bytes().all(word) || name.starts_with("lambda ")) {
                        *self.out.last_mut().expect("just seen") = T::Id(name);
                    }
                }
                T::P(b'(')
            }
            T::Set | T::Add | T::Change => {
                if let Some(T::Var(v)) = self.out.last() {
                    self.changed.push(v.clone());
                }
                t
            }
            T::P(b';' | b'{' | b'}') => {
                self.end_of_statement();
                t
            }
            // Another function: other variables.
            T::Id(ref i) if i == "function" => {
                self.known.clear();
                t
            }
            t => t,
        };
        self.out.push(t);
        while !(self.hold && matches!(self.out.last(), Some(T::Str(_)))) && self.reduce() {}
    }

    /// A variable; `after` is the token behind it.
    fn var(&mut self, v: String, after: Option<&T>) {
        let read = !matches!(after, Some(T::Set | T::Add | T::Change | T::Arrow)) && !matches!(self.out.last(), Some(T::Scope | T::Arrow));
        match self.known.get(&v).filter(|_| read).cloned() {
            Some(s) if self.pay(s.len()) => {
                if self.out.last() == Some(&T::P(b'$')) {
                    self.out.pop();
                    self.push(T::Var(String::from_utf8_lossy(&s).into_owned()));
                } else {
                    self.push(T::Str(s));
                }
            }
            _ => self.push(T::Var(v)),
        }
    }

    fn end_of_statement(&mut self) {
        let value = match self.out.as_slice() {
            [.., T::Var(v), op @ (T::Set | T::Add), T::Str(s)] => match op {
                T::Set => Some((v.clone(), s.clone())),
                _ => self.known.get(v).map(|old| (v.clone(), [&old[..], s].concat())),
            },
            _ => None,
        };
        for v in std::mem::take(&mut self.changed) {
            self.known.remove(&v);
        }
        if let Some((v, s)) = value.filter(|(_, s)| s.len() <= MAX_STR) {
            if self.pay(s.len()) {
                self.known.insert(v, s);
            }
        }
    }

    /// One step at the end of `out`; true: something became simpler.
    fn reduce(&mut self) -> bool {
        let n = self.out.len();
        let (cut, new) = match self.out.as_slice() {
            [.., T::Str(_), T::P(b'.'), T::Str(b)] => {
                // In place: a string made of a million pieces stays cheap.
                if b.len() > MAX_STR {
                    return false;
                }
                let Some(T::Str(b)) = self.out.pop() else { unreachable!() };
                self.out.pop();
                if let Some(T::Str(a)) = self.out.last_mut() {
                    if a.len() < MAX_STR {
                        a.extend_from_slice(&b);
                    }
                }
                return false;
            }
            [.., T::P(b'$'), T::P(b'{'), T::Str(s), T::P(b'}')] => {
                let v = T::Var(String::from_utf8_lossy(s).into_owned());
                self.out.truncate(n - 4);
                self.out.push(v);
                return false;
            }
            [.., T::Str(a), T::P(b'^'), T::Str(b)] => {
                let r = a.iter().zip(b).map(|(a, b)| a ^ b).collect();
                (3, T::Str(r))
            }
            [.., T::Str(s), T::P(b'['), T::Num(i), T::P(b']')] => {
                let Some(c) = usize::try_from(*i).ok().and_then(|i| s.get(i)) else { return false };
                (4, T::Str(vec![*c]))
            }
            [.., T::Id(f), T::P(b'('), T::Num(c), T::P(b')')] if f == "chr" && self.builtin(n - 4) => (4, T::Str(vec![*c as u8])),
            [.., T::Id(f), T::P(b'('), T::Str(a), T::P(b','), T::Str(b), T::P(b','), T::Str(s), T::P(b')')] if f == "str_replace" && !a.is_empty() && self.builtin(n - 8) => {
                let r = replace(a, b, s);
                (8, T::Str(r))
            }
            [.., T::Id(f), T::P(b'('), T::Str(a), T::P(b','), T::Str(s), T::P(b')')] if f == "pack" && a.eq_ignore_ascii_case(b"h*") && self.builtin(n - 6) => match apply("hex2bin", s) {
                Some(r) => (6, T::Str(r)),
                None => return false,
            },
            [.., T::Id(f), T::P(b'('), T::Str(a), T::P(b','), T::Str(b), T::P(b')')] if f == "create_function" && self.builtin(n - 6) => {
                let params = lex(a, true).into_iter().filter_map(|t| if let T::Var(v) = t { Some(v) } else { None }).collect::<Vec<_>>();
                let (name, b) = (format!("lambda {}", self.lambdas.len()), b.clone());
                if self.lambdas.len() > 1000 || !self.pay(b.len() * 2) {
                    return false;
                }
                let mut code = vec![T::P(b';'), T::Id("function".into()), T::Id(name.clone()), T::P(b'(')];
                code.extend(params.iter().flat_map(|p| [T::Var(p.clone()), T::P(b',')]));
                code.extend([T::P(b')'), T::P(b'{')]);
                code.extend(lex(&b, true));
                code.extend([T::P(b';'), T::P(b'}')]);
                self.later.push(code);
                self.lambdas.push((params, b));
                (6, T::Str(name.into_bytes()))
            }
            [.., T::Id(f), T::P(b'('), T::Str(s), T::P(b')')] => match apply(f, s).filter(|_| self.builtin(n - 4)) {
                Some(r) => (4, T::Str(r)),
                None => return false,
            },
            // Plain brackets around it. A name or variable before them calls.
            [.., before, T::P(b'('), T::Str(s), T::P(b')')] if !matches!(before, T::Var(_) | T::Str(_) | T::P(b')' | b']' | b'}')) => (3, T::Str(s.clone())),
            _ => return false,
        };
        let T::Str(s) = &new else { return false };
        if !self.pay(s.len() + 1) {
            return false;
        }
        self.out.truncate(n - cut);
        self.out.push(new);
        true
    }

    /// Code in constant strings that runs without `eval`.
    fn aside(&mut self) {
        let n = self.out.len();
        match self.out.as_slice() {
            // `preg_replace('/x/e', 'code', …)`
            [.., T::Id(f), T::P(b'('), T::Str(p), T::P(b','), T::Str(code), T::P(b',')] if f == "preg_replace" && runs_replacement(p) && self.builtin(n - 6) => {
                let code = code.clone();
                if self.pay(code.len()) {
                    self.later.push(lex(&code, true));
                }
            }
            // A `create_function` that gets constant strings: they are unpacked in it.
            [.., T::P(b')')] => {
                let Some(open) = self.out.iter().rposition(|t| *t == T::P(b'(')).filter(|o| *o > 0 && n - o < 12) else { return };
                let T::Id(f) = &self.out[open - 1] else { return };
                let Some((params, body)) = f.strip_prefix("lambda ").and_then(|i| self.lambdas.get(i.parse::<usize>().ok()?)).cloned() else { return };
                let args: Vec<T> = self.out[open + 1..n - 1].iter().filter(|t| **t != T::P(b',')).cloned().collect();
                let size = body.len() + args.iter().map(|a| if let T::Str(s) = a { s.len() } else { 0 }).sum::<usize>();
                if args.is_empty() || !args.iter().all(|a| matches!(a, T::Str(_))) || !self.pay(size) {
                    return;
                }
                let mut code: Vec<T> = params.into_iter().zip(args).flat_map(|(p, a)| [T::Var(p), T::Set, a, T::P(b';')]).collect();
                code.extend(lex(&body, true));
                self.later.push(code);
            }
            _ => {}
        }
    }

    /// `eval('…')`: the code itself takes its place.
    fn unpacked(&mut self) -> Option<Vec<u8>> {
        let [.., T::Id(f), T::P(b'('), T::Str(_), T::P(b')')] = self.out.as_slice() else { return None };
        if f != "eval" && f != "assert" {
            return None;
        }
        self.out.pop();
        let Some(T::Str(s)) = self.out.pop() else { return None };
        self.out.truncate(self.out.len() - 2);
        Some(s)
    }

    fn feed(&mut self, tokens: Vec<T>, depth: usize) {
        let mut it = tokens.into_iter().peekable();
        while let Some(t) = it.next() {
            if self.out.len() > MAX_TOKENS {
                return;
            }
            self.hold = matches!(it.peek(), Some(T::P(b'[')));
            match t {
                T::Var(v) => self.var(v, it.peek()),
                t => self.push(t),
            }
            if depth < MAX_DEPTH {
                if let Some(code) = self.unpacked().filter(|c| self.pay(c.len())) {
                    self.out.push(T::P(b';'));
                    self.feed(lex(&code, true), depth + 1);
                    self.push(T::P(b';'));
                }
                self.aside();
                if self.out.last() == Some(&T::P(b';')) {
                    for code in std::mem::take(&mut self.later) {
                        let known = self.known.clone();
                        self.feed(code, depth + 1);
                        self.push(T::P(b';'));
                        self.known = known;
                    }
                }
            }
        }
    }
}

// ---- PHP: where the request goes ----

const SOURCES: &[&str] = &["_GET", "_POST", "_REQUEST", "_COOKIE", "HTTP_RAW_POST_DATA", "HTTP_POST_VARS", "HTTP_GET_VARS", "HTTP_COOKIE_VARS"];
/// Of `$_SERVER`, what the visitor writes.
const SERVER: &[&str] = &["QUERY_STRING", "REQUEST_URI", "PATH_INFO", "PHP_SELF", "PHP_AUTH_USER", "PHP_AUTH_PW"];
/// Functions whose result still is what went in. Any other cleans it: a
/// number, a hash, a quoted argument.
const SAME: &[&str] = &[
    "base64_decode", "str_rot13", "strrev", "hex2bin", "gzinflate", "gzuncompress", "gzdecode", "strtolower", "strtoupper", "trim", "ltrim", "rtrim", "stripslashes", "urldecode",
    "rawurldecode", "str_replace", "substr", "implode", "join", "array", "json_decode", "unserialize", "convert_uudecode", "array_values", "array_merge", "array_pop", "array_shift",
    "current", "end", "file_get_contents", "fgets", "fread", "socket_read", "stream_get_contents", "stream_socket_recvfrom", "stream_get_line", "reset", "key", "next", "each", "sprintf", "strval", "html_entity_decode", "pack", "explode", "openssl_decrypt", "mcrypt_decrypt", "strtr", "stripcslashes", "utf8_decode",
    "iconv", "mb_convert_encoding", "array_reverse", "str_split", "nl2br", "chop", "filter_input", "list", "print", "echo", "return", "strstr", "stripos", "gzuncompress",
];
const COMMANDS: &[&str] = &["system", "exec", "shell_exec", "passthru", "popen", "proc_open", "pcntl_exec", "expect_popen"];
const CONNECTS: &[&str] = &["fsockopen", "pfsockopen", "stream_socket_client", "stream_socket_accept", "socket_create", "socket_accept"];
/// Call the function that one of their arguments names.
const CALLERS: &[(&str, usize)] = &[
    ("call_user_func", 0), ("call_user_func_array", 0), ("array_map", 0), ("register_shutdown_function", 0), ("forward_static_call", 0), ("array_filter", 1), ("array_walk", 1),
    ("array_reduce", 1), ("usort", 1), ("uasort", 1), ("uksort", 1), ("iterator_apply", 1), ("array_walk_recursive", 1), ("preg_replace_callback", 1), ("array_diff_ukey", 2),
    ("array_udiff", 2), ("array_uintersect", 2),
];

/// Which part of an array is meant.
#[derive(Clone, Debug, PartialEq)]
enum Index {
    Whole,
    /// `[$i]`
    Some,
    Of(Vec<u8>),
}

struct Write {
    at: usize,
    /// The first token of the value.
    value: usize,
    index: Index,
    /// `=` to the variable itself: what was there before is gone.
    whole: bool,
}

struct Flow {
    t: Vec<T>,
    /// The other end of each bracket.
    pair: Vec<usize>,
    /// The named function each token is in (0: none).
    scope: Vec<u32>,
    /// Name to (scope, parameters).
    functions: HashMap<String, Vec<(u32, Vec<String>)>>,
    names: Vec<String>,
    dirty: HashSet<(u32, String)>,
    /// Functions that return the request.
    returns: HashSet<u32>,
    /// `extract($_POST)`: any variable nobody set may be the visitor's.
    extracted: HashSet<u32>,
    set: HashSet<(u32, String)>,
    /// `global $x` in a function: the one outside.
    globals: HashSet<(u32, String)>,
    /// Opened connections, and pipes to programs.
    sockets: HashSet<(u32, String)>,
    pipes: HashSet<(u32, String)>,
    /// Every `=` and `.=` of a variable, in order.
    writes: HashMap<(u32, String), Vec<Write>>,
    /// Also written in other ways (foreach, list): order says nothing.
    loose: HashSet<(u32, String)>,
    /// The innermost `{` around each token.
    block: Vec<usize>,
    /// `'_POST'` is in a string: `$$name` may be the request.
    named: bool,
    /// What a write brings, in this round.
    memo: std::cell::RefCell<HashMap<usize, bool>>,
    depth: std::cell::Cell<usize>,
    steps: std::cell::Cell<usize>,
}

impl Flow {
    /// False: the file is given up.
    fn step(&self, n: usize) -> bool {
        self.steps.set(self.steps.get().saturating_add(n + 1));
        self.steps.get() < MAX_STEPS
    }

    fn new(t: Vec<T>) -> Option<Flow> {
        let mut pair: Vec<usize> = (0..t.len()).collect();
        let mut open: Vec<usize> = Vec::new();
        for (i, x) in t.iter().enumerate() {
            match x {
                T::P(b'(' | b'[' | b'{') => {
                    open.push(i);
                    if open.len() > MAX_NEST {
                        return None;
                    }
                }
                T::P(c @ (b')' | b']' | b'}')) => {
                    let want = match c {
                        b')' => b'(',
                        b']' => b'[',
                        _ => b'{',
                    };
                    // One that does not fit is left alone.
                    if let Some(p) = open.iter().rposition(|o| t[*o] == T::P(want)) {
                        let o = open[p];
                        open.truncate(p);
                        pair[o] = i;
                        pair[i] = o;
                    }
                }
                _ => {}
            }
        }
        for o in open {
            pair[o] = t.len();
        }
        let mut f = Flow { scope: vec![0; t.len()], pair, functions: HashMap::new(), names: vec![String::new()], dirty: HashSet::new(), returns: HashSet::new(), extracted: HashSet::new(), set: HashSet::new(),
            globals: HashSet::new(), sockets: HashSet::new(), pipes: HashSet::new(), writes: HashMap::new(), loose: HashSet::new(), block: Vec::new(), named: false,
            memo: Default::default(), depth: Default::default(), steps: Default::default(), t };
        f.find_functions();
        f.find_writes();
        Some(f)
    }

    fn find_functions(&mut self) {
        // The class around, by name and end.
        let mut class = (String::new(), 0);
        for i in 0..self.t.len() {
            if let (T::Id(k), Some(T::Id(name))) = (&self.t[i], self.t.get(i + 1)) {
                if k == "class" && !matches!(i.checked_sub(1).map(|b| &self.t[b]), Some(T::Scope)) {
                    if let Some(open) = (i + 2..self.t.len().min(i + 60)).find(|j| self.t[*j] == T::P(b'{')) {
                        class = (name.clone(), self.pair[open]);
                    }
                }
            }
            let (T::Id(k), Some(T::Id(name)), Some(T::P(b'('))) = (&self.t[i], self.t.get(i + 1), self.t.get(i + 2)) else { continue };
            if k != "function" {
                continue;
            }
            let close = self.pair[i + 2];
            // `: type` may be in between; `;` is an interface.
            let Some(body) = (close..self.t.len().min(close + 12)).find(|j| matches!(self.t[*j], T::P(b'{' | b';'))).filter(|j| self.t[*j] == T::P(b'{')) else { continue };
            let id = self.names.len() as u32;
            let params: Vec<String> = self.args(i + 2).iter().map(|(a, b)| self.t[*a..*b].iter().find_map(|t| if let T::Var(v) = t { Some(v.clone()) } else { None }).unwrap_or_default()).collect();
            for p in &params {
                self.set.insert((id, p.clone()));
            }
            // `new X(…)`, and an object that is called.
            let special = match name.as_str() {
                "__construct" => Some("new"),
                "__invoke" => Some("call"),
                _ => None,
            };
            if let Some(s) = special.filter(|_| i < class.1) {
                self.functions.insert(format!("{s} {}", class.0), vec![(id, params.clone())]);
            }
            let same = self.functions.entry(name.clone()).or_default();
            if same.len() < MAX_SAME {
                same.push((id, params));
            }
            self.names.push(name.clone());
            let end = self.pair[body].min(self.t.len());
            self.scope[i + 2..end].fill(id);
        }
    }

    fn find_writes(&mut self) {
        let mut around: Vec<usize> = Vec::new();
        for i in 0..self.t.len() {
            while around.last().is_some_and(|b| self.pair[*b] <= i) {
                around.pop();
            }
            self.block.push(around.last().copied().unwrap_or(usize::MAX));
            let vars = |from: usize, to: usize| (from..to.min(self.t.len()).min(from + 200)).filter_map(|j| if let T::Var(v) = &self.t[j] { Some((self.scope[j], v.clone())) } else { None }).collect::<Vec<_>>();
            match &self.t[i] {
                T::P(b'{') => around.push(i),
                T::Str(s) if SOURCES.iter().any(|x| x.as_bytes() == &s[..]) => self.named = true,
                T::Id(f) if f == "global" => {
                    let found = vars(i + 1, self.expression(i + 1).max(i + 2));
                    // `global $a, $b;`
                    let end = (i..self.t.len().min(i + 200)).find(|j| self.t[*j] == T::P(b';')).unwrap_or(i);
                    self.globals.extend(found.into_iter().chain(vars(i, end)));
                }
                T::Id(f) if (f == "foreach" || f == "list") && matches!(self.t.get(i + 1), Some(T::P(b'('))) => {
                    let found = vars(i + 2, self.pair[i + 1]);
                    self.loose.extend(found);
                }
                T::P(b'[') if matches!(self.t.get(self.pair[i].saturating_add(1)), Some(T::Set)) && !matches!(i.checked_sub(1).map(|b| &self.t[b]), Some(T::Var(_) | T::Id(_) | T::P(b']'))) => {
                    let found = vars(i + 1, self.pair[i]);
                    self.loose.extend(found);
                }
                T::Var(_) => {
                    let (name, index, end) = self.place(i);
                    if i > 0 && self.t[i - 1] == T::P(b'$') {
                        continue;
                    }
                    if let Some(op @ (T::Set | T::Add | T::Change)) = self.t.get(end) {
                        let whole = *op == T::Set && index == Index::Whole;
                        let (k, index) = self.target(i, name, index);
                        self.set.insert(k.clone());
                        self.writes.entry(k).or_default().push(Write { at: i, value: end + 1, index, whole });
                    }
                }
                _ => {}
            }
        }
    }

    /// The arguments between a bracket and its other end.
    fn args(&self, open: usize) -> Vec<(usize, usize)> {
        let end = self.pair[open].min(self.t.len());
        let mut out = Vec::new();
        let (mut i, mut from) = (open + 1, open + 1);
        while i < end && self.step(0) {
            match self.t[i] {
                T::P(b'(' | b'[' | b'{') => i = self.pair[i].min(end),
                T::P(b',') => {
                    out.push((from, i));
                    from = i + 1;
                }
                _ => {}
            }
            i += 1;
        }
        if from < end {
            out.push((from, end));
        }
        out
    }

    /// The variable at `i` with `[…]` and `->name` behind it: its name, the
    /// first index, and the token after it.
    fn place(&self, i: usize) -> (String, Index, usize) {
        let T::Var(v) = &self.t[i] else { return (String::new(), Index::Whole, i + 1) };
        let (mut name, mut index, mut j) = (v.clone(), Index::Whole, i + 1);
        loop {
            match (self.t.get(j), self.t.get(j + 1)) {
                (Some(T::P(b'[')), k) => {
                    if index == Index::Whole {
                        index = match k {
                            Some(T::Str(s)) if self.pair[j] == j + 2 && s.len() < 200 => Index::Of(s.clone()),
                            Some(T::Num(n)) if self.pair[j] == j + 2 => Index::Of(n.to_string().into_bytes()),
                            _ => Index::Some,
                        };
                    }
                    j = self.pair[j] + 1;
                }
                (Some(T::Arrow), Some(T::Id(p) | T::Var(p))) if !matches!(self.t.get(j + 2), Some(T::P(b'('))) => {
                    if !self.step(name.len()) {
                        return (name, index, j);
                    }
                    name.push_str("->");
                    name.push_str(p);
                    j += 2;
                }
                _ => return (name, index, j.min(self.t.len())),
            }
        }
    }

    /// The variable that is meant. Properties of `$this` are the same in
    /// every method.
    fn target(&self, i: usize, name: String, index: Index) -> ((u32, String), Index) {
        match index {
            Index::Of(g) if name == "GLOBALS" => ((0, String::from_utf8_lossy(&g).into_owned()), Index::Some),
            index => {
                let k = (self.scope[i], name);
                (if k.1.starts_with("this->") || self.globals.contains(&k) { (0, k.1) } else { k }, index)
            }
        }
    }

    fn mark(&mut self, i: usize, name: String, index: Index) {
        let ((scope, name), index) = self.target(i, name, index);
        match index {
            Index::Of(x) => {
                self.dirty.insert((scope, format!("{name}[{}", String::from_utf8_lossy(&x))));
                self.dirty.insert((scope, format!("{name}[")));
            }
            _ => {
                self.dirty.insert((scope, name));
            }
        }
    }

    fn source(&self, i: usize, name: &str, index: &Index) -> bool {
        if SOURCES.contains(&name) {
            return true;
        }
        if name == "_SERVER" {
            return matches!(index, Index::Of(x) if x.starts_with(b"HTTP_") || SERVER.iter().any(|s| s.as_bytes() == &x[..]));
        }
        if i > 0 && self.t[i - 1] == T::P(b'$') || i > 1 && self.t[i - 1] == T::P(b'{') && self.t[i - 2] == T::P(b'$') {
            return self.named;
        }
        let (k, index) = self.target(i, name.to_string(), index.clone());
        if self.depth.get() < 60 {
            self.depth.set(self.depth.get() + 1);
            let last = self.last_write(i, &k, &index);
            self.depth.set(self.depth.get() - 1);
            if let Some(sent) = last {
                return sent;
            }
        }
        let part = match &index {
            Index::Of(x) => format!("{}[{}", k.1, String::from_utf8_lossy(x)),
            _ => format!("{}[", k.1),
        };
        self.dirty.contains(&k) || self.dirty.contains(&(k.0, part)) || (self.extracted.contains(&k.0) && !self.set.contains(&k) && name != "this" && !name.starts_with('_'))
    }

    /// What the variable holds at `i`, if the code before says it: the last
    /// `=` that always ran, and every other write since.
    fn last_write(&self, i: usize, k: &(u32, String), index: &Index) -> Option<bool> {
        if k.0 != self.scope[i] || k.1.starts_with("this->") || self.loose.contains(k) {
            return None;
        }
        let w = self.writes.get(k)?;
        for w in w[..w.partition_point(|w| w.at < i)].iter().rev() {
            if !self.step(0) {
                return None;
            }
            // `$x = f($x)`: the write is not done yet.
            if self.expression(w.value) > i {
                continue;
            }
            if matches!((&w.index, index), (Index::Of(a), Index::Of(b)) if a != b) {
                continue;
            }
            let known = self.memo.borrow().get(&w.value).copied();
            let sent = known.unwrap_or_else(|| self.sent(w.value, self.expression(w.value)));
            self.memo.borrow_mut().insert(w.value, sent);
            if sent {
                return Some(true);
            }
            let b = self.block[w.at];
            if w.whole && (b == usize::MAX || self.pair[b] > i) {
                return Some(false);
            }
        }
        None
    }

    /// One of the variables in these tokens is in `set`.
    fn holds(&self, (from, to): (usize, usize), set: &HashSet<(u32, String)>) -> bool {
        (from..to.min(from + 50)).any(|j| {
            matches!(self.t[j], T::Var(_)) && {
                let (name, index, _) = self.place(j);
                set.contains(&self.target(j, name, index).0)
            }
        })
    }

    /// Is the name at `i` a plain function that is called there?
    fn call(&self, i: usize) -> Option<&str> {
        let (T::Id(f), Some(T::P(b'('))) = (&self.t[i], self.t.get(i + 1)) else { return None };
        let before = i.checked_sub(1).map(|b| &self.t[b]);
        let other = matches!(before, Some(T::Arrow | T::Scope)) || matches!(before, Some(T::Id(b)) if b == "function" || b == "new");
        (!other).then_some(f)
    }

    /// Does the value of these tokens carry what the visitor sent?
    fn sent(&self, from: usize, to: usize) -> bool {
        let to = to.min(self.t.len());
        let mut i = from;
        while i < to && self.step(0) {
            match &self.t[i] {
                T::Var(_) => {
                    let (name, index, end) = self.place(i);
                    let after = self.t.get(end).filter(|_| end < to);
                    // A method or a function in a variable: its result is
                    // somebody else's.
                    if matches!(after, Some(T::P(b'('))) {
                        i = self.pair[end] + 1;
                        continue;
                    }
                    let compared = matches!(after, Some(T::Compare | T::P(b'?'))) || (i > from && matches!(self.t[i - 1], T::Compare | T::P(b'!')));
                    let number = i >= from + 3 && self.t[i - 1] == T::P(b')') && self.t[i - 3] == T::P(b'(') && matches!(&self.t[i - 2], T::Id(c) if ["int", "integer", "float", "double", "bool", "boolean"].contains(&c.as_str()));
                    if !compared && !number && self.source(i, &name, &index) {
                        return true;
                    }
                    if matches!(after, Some(T::Arrow | T::Scope)) {
                        // `$x->name(…)`
                        i = end + 2;
                        if let Some(T::P(b'(')) = self.t.get(i) {
                            if self.method_returns(i - 1) {
                                return true;
                            }
                            i = self.pair[i] + 1;
                        }
                        continue;
                    }
                    i = end;
                }
                // What a closure does is not its value.
                T::Id(f) if f == "fn" => return false,
                T::Id(f) if f == "function" => i = (i..to).find(|j| self.t[*j] == T::P(b'{')).map_or(to, |j| self.pair[j] + 1),
                T::Id(f) => {
                    if !matches!(self.t.get(i + 1), Some(T::P(b'('))) || i + 1 >= to {
                        i += 1;
                        continue;
                    }
                    let close = self.pair[i + 1];
                    let env = f == "getenv" && self.call(i).is_some() && matches!(self.t.get(i + 2), Some(T::Str(s)) if (s.starts_with(b"HTTP_") && s != b"HTTP_PROXY") || s.starts_with(b"QUERY_"));
                    let read = ["fgets", "fread", "fgetc", "socket_read", "stream_get_contents", "stream_get_line", "stream_socket_recvfrom"].contains(&f.as_str()) && self.args(i + 1).first().is_some_and(|a| self.holds(*a, &self.sockets));
                    if f == "getallheaders" || f == "apache_request_headers" || env || read {
                        return true;
                    }
                    if ["file_get_contents", "fopen", "file", "stream_get_contents", "readfile"].contains(&f.as_str()) && matches!(self.t.get(i + 2), Some(T::Str(s)) if s.eq_ignore_ascii_case(b"php://input")) {
                        return true;
                    }
                    if self.method_returns(i) || (self.call(i).is_some() && SAME.contains(&f.as_str()) && self.sent(i + 2, close)) {
                        return true;
                    }
                    i = close + 1;
                }
                _ => i += 1,
            }
        }
        false
    }

    /// A function of this file with the name at `i` returns the request.
    fn method_returns(&self, i: usize) -> bool {
        if i > 0 && self.t[i - 1] == T::Id("new".into()) {
            return false;
        }
        let T::Id(f) = &self.t[i] else { return false };
        self.functions.get(f).is_some_and(|v| v.iter().any(|(id, _)| self.returns.contains(id)))
    }

    /// The end of the expression that starts at `i`.
    fn expression(&self, mut i: usize) -> usize {
        while i < self.t.len() && self.step(0) {
            match self.t[i] {
                T::P(b'(' | b'[' | b'{') => i = self.pair[i],
                T::P(b';' | b',' | b')' | b']' | b'}') => return i,
                _ => {}
            }
            i += 1;
        }
        self.t.len()
    }

    /// One round over the file; true: something new was learned.
    fn round(&mut self) -> bool {
        let before = (self.dirty.len(), self.returns.len(), self.extracted.len(), self.sockets.len(), self.pipes.len());
        self.memo.borrow_mut().clear();
        for i in 0..self.t.len() {
            if !self.step(0) {
                return false;
            }
            match &self.t[i] {
                T::Var(_) => {
                    let (name, index, end) = self.place(i);
                    if !matches!(self.t.get(end), Some(T::Set | T::Add | T::Change)) {
                        continue;
                    }
                    let to = self.expression(end + 1);
                    if let Some(f) = (end + 1..to.min(end + 6)).find_map(|j| self.call(j)) {
                        let opens = CONNECTS.contains(&f);
                        if opens || f == "popen" {
                            let k = self.target(i, name.clone(), index.clone()).0;
                            if opens { self.sockets.insert(k) } else { self.pipes.insert(k) };
                        }
                    }
                    if self.sent(end + 1, to) {
                        if i > 0 && self.t[i - 1] == T::P(b'$') {
                            self.extracted.insert(self.scope[i]);
                        } else {
                            self.mark(i, name, index);
                        }
                    }
                }
                T::Id(f) if f == "return" => {
                    if self.scope[i] != 0 && self.sent(i + 1, self.expression(i + 1)) {
                        self.returns.insert(self.scope[i]);
                    }
                }
                T::Id(f) if f == "foreach" => {
                    let Some(T::P(b'(')) = self.t.get(i + 1) else { continue };
                    let end = self.pair[i + 1].min(self.t.len());
                    let Some(at) = (i + 2..end).take(2000).find(|j| self.t[*j] == T::Id("as".into())) else { continue };
                    if self.sent(i + 2, at) {
                        for j in at..end {
                            if let T::Var(v) = &self.t[j] {
                                self.dirty.insert((self.scope[j], v.clone()));
                            }
                        }
                    }
                }
                T::Id(f) if f == "list" => {
                    let Some(T::P(b'(')) = self.t.get(i + 1) else { continue };
                    let end = self.pair[i + 1];
                    if self.t.get(end + 1) == Some(&T::Set) && self.sent(end + 2, self.expression(end + 2)) {
                        for j in i + 2..end {
                            if let T::Var(v) = &self.t[j] {
                                self.dirty.insert((self.scope[j], v.clone()));
                            }
                        }
                    }
                }
                T::Id(f) if matches!(self.t.get(i + 1), Some(T::P(b'('))) && !(i > 0 && self.t[i - 1] == T::Id("function".into())) => {
                    let args = self.args(i + 1);
                    if self.call(i).is_some() && args.first().is_some_and(|a| self.sent(a.0, a.1)) {
                        if f == "extract" || (f == "parse_str" && args.len() == 1) {
                            self.extracted.insert(self.scope[i]);
                        } else if let (true, Some(T::Var(v))) = (f == "parse_str", args.get(1).map(|a| &self.t[a.0])) {
                            self.dirty.insert((self.scope[i], v.clone()));
                        }
                    }
                    if f == "proc_open" && self.call(i).is_some() {
                        if let Some(T::Var(v)) = args.get(2).map(|a| &self.t[a.0]) {
                            self.pipes.insert((self.scope[i], v.clone()));
                        }
                    }
                    if let Some((_, callee)) = CALLERS.iter().find(|c| c.0 == f).filter(|_| self.call(i).is_some()) {
                        let named = match args.get(*callee).map(|a| &self.t[a.0..a.1]) {
                            Some([T::Str(s)]) => String::from_utf8_lossy(s).to_ascii_lowercase(),
                            Some([T::Id(new), T::Id(class), ..]) if new == "new" => format!("call {class}"),
                            Some([T::Id(array), T::P(b'('), .., T::Str(s), T::P(b')')]) if array == "array" => String::from_utf8_lossy(s).to_ascii_lowercase(),
                            Some([T::P(b'['), .., T::Str(s), T::P(b']')]) => String::from_utf8_lossy(s).to_ascii_lowercase(),
                            _ => continue,
                        };
                        let Some(def) = self.functions.get(&named).cloned() else { continue };
                        if (0..args.len()).any(|n| n != *callee && self.sent(args[n].0, args[n].1)) {
                            self.dirty.extend(def.into_iter().flat_map(|(id, p)| p.into_iter().map(move |p| (id, p))));
                        }
                        continue;
                    }
                    let new = i > 0 && self.t[i - 1] == T::Id("new".into());
                    let Some(def) = (if new { self.functions.get(&format!("new {f}")) } else { self.functions.get(f) }).cloned() else { continue };
                    for (n, (a, b)) in args.into_iter().enumerate() {
                        if self.sent(a, b) {
                            for (id, params) in &def {
                                if let Some(p) = params.get(n) {
                                    self.dirty.insert((*id, p.clone()));
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        before != (self.dirty.len(), self.returns.len(), self.extracted.len(), self.sockets.len(), self.pipes.len())
    }

    /// Runs code made of a long string nobody can read, and could not be
    /// unpacked here.
    fn hides(&self) -> bool {
        let long = self.t.iter().any(|t| matches!(t, T::Str(s) if packed(s)));
        long && (0..self.t.len()).any(|i| {
            self.call(i).is_some_and(|f| f == "eval" || f == "assert" || f == "create_function") && self.args(i + 1).iter().any(|a| (a.0..a.1).any(|j| matches!(self.t[j], T::Var(_)) || matches!(&self.t[j], T::Str(s) if packed(s))))
        })
    }

    /// What running the function `f` with something sent means.
    fn runs(f: &str) -> Option<Hit> {
        match f {
            "eval" | "assert" | "create_function" => Some(Hit::Code),
            f if COMMANDS.contains(&f) => Some(Hit::Command),
            _ => None,
        }
    }

    fn hits(&self) -> Option<Hit> {
        let mut found: Option<Hit> = None;
        for i in 0..self.t.len() {
            if !self.step(0) {
                return found;
            }
            let hit = match &self.t[i] {
                T::Var(_) => {
                    // `$_GET['f']($_GET['a'])`
                    let (name, index, end) = self.place(i);
                    let calls = matches!(self.t.get(end), Some(T::P(b'('))) && !matches!(i.checked_sub(1).map(|b| &self.t[b]), Some(T::Arrow | T::Scope));
                    (calls && self.source(i, &name, &index) && self.args(end).iter().any(|a| self.sent(a.0, a.1))).then_some(Hit::Code)
                }
                T::Id(f) if ["include", "include_once", "require", "require_once"].contains(&f.as_str()) => {
                    let (mut a, mut b) = (i + 1, self.expression(i + 1));
                    while a < b && self.t[a] == T::P(b'(') && self.pair[a] + 1 == b {
                        (a, b) = (a + 1, b - 1);
                    }
                    let named = match self.t.get(a) {
                        Some(T::Str(s)) => b == a + 1 && (s.starts_with(b"php://input") || s.starts_with(b"data:")),
                        Some(T::Var(v)) => SOURCES.contains(&v.as_str()) && self.place(a).2 == b,
                        _ => false,
                    };
                    named.then_some(Hit::Include)
                }
                T::Id(_) => {
                    let Some(f) = self.call(i) else { continue };
                    let a = self.args(i + 1);
                    let sent = |n: usize| a.get(n).is_some_and(|a| self.sent(a.0, a.1));
                    let any = || (0..a.len()).any(sent);
                    match (f, Self::runs(f)) {
                        // A function of the page's own with that name.
                        _ if self.functions.contains_key(f) => None,
                        ("create_function" | "pcntl_exec", h) => h.filter(|_| any()),
                        (_, Some(h)) => sent(0).then_some(h),
                        ("preg_replace" | "mb_ereg_replace", _) => {
                            let e = match a.first().map(|a| &self.t[a.0..a.1]) {
                                Some([T::Str(p)]) if f == "preg_replace" => runs_replacement(p),
                                _ => f == "mb_ereg_replace" && matches!(a.get(3).map(|a| &self.t[a.0..a.1]), Some([T::Str(o)]) if o.contains(&b'e')),
                            };
                            (e && any()).then_some(Hit::Code)
                        }
                        ("fwrite" | "fputs", _) => (sent(1) && a.first().is_some_and(|a| self.holds(*a, &self.pipes))).then_some(Hit::Command),
                        ("file_put_contents", _) => (sent(0) && sent(1)).then_some(Hit::Write),
                        _ => CALLERS.iter().find(|c| c.0 == f).and_then(|(_, n)| {
                            let others = (0..a.len()).any(|x| x != *n && sent(x));
                            match a.get(*n).map(|a| &self.t[a.0..a.1]) {
                                Some([T::Str(name)]) if others => Self::runs(&String::from_utf8_lossy(name).trim_start_matches('\\').to_ascii_lowercase()),
                                // Without quotes: PHP 7 took it for the name.
                                Some([T::Id(name)]) if others => Self::runs(name),
                                Some(_) if others && sent(*n) => Some(Hit::Code),
                                _ => None,
                            }
                        }),
                    }
                }
                _ => None,
            };
            match hit {
                Some(Hit::Write | Hit::Include) | None => found = found.or(hit),
                h => return h,
            }
        }
        found
    }
}

/// `/…/e`: the replacement is run as code (PHP 5).
fn runs_replacement(p: &[u8]) -> bool {
    let Some(end) = p.first().map(|c| match c {
        b'(' => b')',
        b'{' => b'}',
        b'[' => b']',
        c => *c,
    }) else {
        return false;
    };
    p.iter().rposition(|c| *c == end).is_some_and(|i| i > 0 && p[i + 1..].contains(&b'e') && p[i + 1..].iter().all(u8::is_ascii_alphabetic))
}

fn php(d: &[u8]) -> Option<Hit> {
    let mut f = Folder::default();
    f.feed(lex(d, false), 0);
    let mut flow = Flow::new(f.out)?;
    for _ in 0..ROUNDS {
        if !flow.round() {
            break;
        }
    }
    flow.hits().or_else(|| flow.hides().then_some(Hit::Hidden))
}

/// Text nobody can read: base64, hex or bytes, without a space.
fn packed(s: &[u8]) -> bool {
    let n = s.len().min(4000);
    let s = &s[..n];
    n >= 1000 && (s.iter().all(|c| c.is_ascii_alphanumeric() || b"+/=_-\r\n".contains(c)) || s.iter().filter(|c| **c >= 0x80 || (**c < 32 && !c.is_ascii_whitespace())).count() * 4 > n)
}

// ---- JSP and server settings ----

fn jsp(d: &[u8]) -> Option<Hit> {
    let text = String::from_utf8_lossy(d);
    // `\u0065` is a letter anywhere in Java.
    let mut s = String::with_capacity(text.len());
    let mut rest = &text[..];
    while let Some(i) = rest.find("\\u") {
        s.push_str(&rest[..i]);
        let hex = rest[i + 1..].trim_start_matches('u');
        match hex.get(..4).and_then(|h| u32::from_str_radix(h, 16).ok()).and_then(char::from_u32) {
            Some(c) => {
                s.push(c);
                rest = &hex[4..];
            }
            None => {
                s.push_str("\\u");
                rest = &rest[i + 2..];
            }
        }
    }
    s.push_str(rest);
    let mut code = String::with_capacity(s.len());
    let mut rest = &s[..];
    while let Some(i) = rest.find("/*") {
        code.push_str(&rest[..i]);
        rest = rest[i..].find("*/").map_or("", |e| &rest[i + e + 2..]);
    }
    code.push_str(rest);
    let code: String = code.lines().map(|l| l.split_once("//").filter(|(a, _)| !a.ends_with(':')).map_or(l, |(a, _)| a)).collect::<Vec<_>>().join("\n");
    let has = |w: &str| code.contains(w);
    if !["getParameter", "getHeader", "getReader", "getInputStream", "getQueryString", "getCookies", "${param"].iter().any(|w| has(w)) {
        return None;
    }
    if has("defineClass") {
        return Some(Hit::Code);
    }
    // Variables that hold something of the request.
    let mut dirty: HashSet<&str> = HashSet::new();
    let sent = |s: &str, dirty: &HashSet<&str>| s.contains("getParameter") || s.contains("getHeader") || s.split(|c: char| !(c.is_alphanumeric() || c == '_')).any(|w| dirty.contains(w));
    for _ in 0..3 {
        for s in code.split([';', '{', '}']) {
            let Some((to, value)) = s.split_once('=').filter(|(_, v)| !v.starts_with('=')) else { continue };
            if sent(value, &dirty) {
                dirty.extend(to.split_whitespace().next_back().filter(|w| w.chars().all(|c| c.is_alphanumeric() || c == '_')));
            }
        }
    }
    let invokes = has(".invoke(") && (has("forName(new String(") || has("java.lang.Runtime") || has("\"exec\"") || has("getDeclaredConstructors") || has("Runtime.class"));
    // A fixed command in quotes is the page's own.
    let own = |after: &str| after.trim_start().starts_with('"') && after.split(')').next().is_some_and(|a| !a.contains('+'));
    let runs = code.match_indices(".exec(").any(|(i, m)| (has("getRuntime") || has("Runtime ")) && !own(&code[i + m.len()..])) || code.match_indices("ProcessBuilder(").any(|(i, m)| !own(&code[i + m.len()..]));
    if runs || invokes {
        return Some(Hit::Command);
    }
    let to_name = code.match_indices("FileOutputStream(").chain(code.match_indices("FileWriter(")).any(|(i, m)| sent(code[i + m.len()..].split(';').next().unwrap_or(""), &dirty));
    let content = code.match_indices(".write(").any(|(i, m)| sent(code[i + m.len()..].split(';').next().unwrap_or(""), &dirty));
    (to_name && content).then_some(Hit::Write)
}

fn setting(d: &[u8]) -> Option<Hit> {
    let text = String::from_utf8_lossy(&d[..d.len().min(1 << 20)]).to_ascii_lowercase();
    let picture = |s: &str| s.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| PICTURES.contains(&w) || w == "txt");
    let mut files = String::new();
    for l in text.lines().map(str::trim).filter(|l| !l.starts_with(['#', ';'])) {
        if l.starts_with("<files") {
            files = l.to_string();
        } else if l.starts_with("</files") {
            files.clear();
        }
        let php = l.contains("x-httpd-php") || l.contains("php-script") || l.contains("php-fpm") || l.contains("php5-script");
        let hit = match l.split_whitespace().next().unwrap_or("") {
            "addtype" | "addhandler" => php && picture(l),
            "sethandler" => php && picture(&files),
            _ => (l.starts_with("auto_prepend_file") || l.starts_with("auto_append_file") || l.contains(" auto_prepend_file") || l.contains(" auto_append_file")) && (l.contains("php://") || l.contains("data:") || picture(l)),
        };
        if hit {
            return Some(Hit::Setting);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pages() -> Vec<(String, String)> {
        let t = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/web.txt")).unwrap().replace('§', "$_").replace('¤', &["ev", "al"].concat());
        t.split("\n== ").skip(1).map(|p| p.split_once('\n').unwrap()).map(|(n, b)| (n.to_string(), b.to_string())).collect()
    }

    #[test]
    fn pages_that_run_the_request_are_found_and_others_are_not() {
        let mut wrong = Vec::new();
        for (name, body) in pages() {
            let file = match name.split(' ').next().unwrap() {
                "badjsp" | "goodjsp" => "a.jsp",
                "badht" | "goodht" => ".htaccess",
                _ => "a.php",
            };
            let got = look(Path::new(file), body.as_bytes());
            let want = match &name {
                n if n.starts_with("good") => None,
                n if n.starts_with("badht") => Some(Hit::Setting),
                n if n.starts_with("bad code") || n.ends_with("class") => Some(Hit::Code),
                n if n.starts_with("bad include") => Some(Hit::Include),
                n if n.starts_with("bad file") || n.starts_with("badjsp upload") => Some(Hit::Write),
                _ => Some(Hit::Command),
            };
            if got != want {
                wrong.push(format!("{name}: {got:?}, not {want:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn packed_pages_are_unpacked() {
        use std::io::Write;
        let (e, src) = (["ev", "al"].concat(), ["$_PO", "ST"].concat());
        let mut code = format!("{e}({src}['x']);");
        for _ in 0..5 {
            let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
            z.write_all(code.as_bytes()).unwrap();
            let hex: String = z.finish().unwrap().iter().map(|b| format!("{b:02x}")).collect();
            code = format!("$q = 'gzin'.'flate'; {e}($q(hex2bin('{hex}')));");
        }
        assert_eq!(look(Path::new("a.php"), format!("<?php {code}").as_bytes()), Some(Hit::Code));
        // In a picture, and by its name.
        let gif = format!("GIF89a....<?php {code}");
        assert_eq!(look(Path::new("a.gif"), gif.as_bytes()), Some(Hit::Code));
        assert!(worth_a_look(Path::new("a.gif"), gif.as_bytes()) && !worth_a_look(Path::new("a.gif"), &b"GIF89a"[..]) && !worth_a_look(Path::new("a.txt"), gif.as_bytes()));
        assert_eq!(look(Path::new("a.txt"), gif.as_bytes()), None);
    }

    #[test]
    fn deep_calls_through_many_variables_do_not_end_the_stack() {
        let deep = |v: &str| format!("{}{v}{}", "trim(".repeat(190), ")".repeat(190));
        let chain = |order: Vec<usize>| order.iter().map(|i| format!("$a{}={};", i + 1, deep(&format!("$a{i}")))).collect::<String>();
        for code in [
            chain((0..80).collect()),
            chain((0..80).rev().collect()),
            format!("while(1){{{}}}", chain((0..80).rev().collect())),
            // Seen first where nothing is assigned.
            format!("function f($a0){{{} return $a80;}} f($b);", chain((0..80).collect())),
            format!("$x={}; {}", deep("$a80"), chain((0..80).collect())),
        ] {
            let small = std::thread::Builder::new().stack_size(1 << 20);
            small.spawn(move || php(format!("<?php {code} trim($a80);").as_bytes())).unwrap().join().unwrap();
        }
    }

    /// Processor time of this thread: a busy machine must not fail a test.
    fn worked() -> u64 {
        let s = std::fs::read_to_string("/proc/thread-self/stat").unwrap();
        // After the name, which may hold anything: utime and stime are the 12th and 13th.
        s.rsplit(") ").next().unwrap().split(' ').skip(11).take(2).map(|t| t.parse::<u64>().unwrap()).sum::<u64>() / 100
    }

    #[test]
    fn broken_and_huge_files_end() {
        let pages: String = pages().into_iter().map(|p| p.1).collect();
        let b = pages.as_bytes();
        // Cut anywhere, and with bytes changed.
        for i in 0..b.len() {
            let mut d = b"<?php ".to_vec();
            d.extend_from_slice(&b[i..b.len().min(i + 300)]);
            php(&d);
            let n = d.len();
            d[(i * 7) % n] = (i * 31) as u8;
            php(&d);
            jsp(&d);
            setting(&d);
        }
        let t = worked();
        for unit in ["(", "[", "{", "$a.", "'a'.", "$a='x';", "$a=$a.$a;", "$a.='aaaaaaaa';", "f(", "function f($a){", "\"{$a", "<<<A\n", "$a[", "$a->", "if($a){}", "f($a);", "function f($a){return f($a);}", "$a=$_GET[1];"] {
            php(format!("<?php $a='aaaaaaaaaaaaaaaa';{}", unit.repeat((1 << 20) / unit.len())).as_bytes());
            assert!(worked() - t < 60, "{unit}");
        }
    }
}
