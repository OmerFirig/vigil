// SPDX-License-Identifier: Apache-2.0
//! What a YARA rule says.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Meta {
    Text(String),
    Int(i64),
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub name: String,
    /// Every global rule of a file must hold for any rule of it to match.
    pub global: bool,
    /// Only there for others to refer to: never reported.
    pub private: bool,
    pub tags: Vec<String>,
    pub meta: Vec<(String, Meta)>,
    pub strings: Vec<Pattern>,
    pub condition: Expr,
}

impl Rule {
    pub fn text(&self, key: &str) -> Option<&str> {
        self.meta.iter().find_map(|(k, v)| match v {
            Meta::Text(t) if k == key => Some(t.as_str()),
            _ => None,
        })
    }

    pub fn int(&self, key: &str) -> Option<i64> {
        self.meta.iter().find_map(|(k, v)| match v {
            Meta::Int(n) if k == key => Some(*n),
            _ => None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    pub rule: String,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub enum Kind {
    Text(Vec<u8>),
    Hex(Vec<Hex>),
    Regex(String),
}

#[derive(Clone, Debug)]
pub enum Hex {
    Byte { value: u8, mask: u8, not: bool },
    Jump(u32, Option<u32>),
    Alt(Vec<Vec<Hex>>),
}

#[derive(Clone, Debug)]
pub struct Pattern {
    pub kind: Kind,
    pub ascii: bool,
    pub wide: bool,
    pub nocase: bool,
    pub fullword: bool,
    pub dotall: bool,
    pub xor: Option<(u8, u8)>,
    pub base64: bool,
    pub base64wide: bool,
}

impl Default for Pattern {
    fn default() -> Pattern {
        Pattern { kind: Kind::Text(Vec::new()), ascii: false, wide: false, nocase: false, fullword: false, dotall: false, xor: None, base64: false, base64wide: false }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrRef {
    Index(usize),
    /// `$` inside `for … of`.
    Current,
}

#[derive(Clone, Debug)]
pub enum Place {
    Anywhere,
    At(Box<Expr>),
    In(Box<Expr>, Box<Expr>),
}

#[derive(Clone, Debug)]
pub enum Quant {
    All,
    None,
    /// At least so many.
    Count(Box<Expr>),
    Percent(Box<Expr>),
}

#[derive(Clone, Debug)]
pub enum Set {
    Strings(Vec<usize>),
    Rules(Vec<usize>),
}

#[derive(Clone, Debug)]
pub enum Over {
    Range(Box<Expr>, Box<Expr>),
    List(Vec<Expr>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extern {
    Filename,
    Filepath,
    Extension,
    Filetype,
    Owner,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
    IContains,
    StartsWith,
    IStartsWith,
    EndsWith,
    IEndsWith,
    IEquals,
    BitOr,
    BitXor,
    BitAnd,
    Shl,
    Shr,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

/// The functions of YARA's `math` module that public rules use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Math {
    Entropy,
    Mean,
    Deviation,
}

#[derive(Clone, Debug)]
pub enum Expr {
    Int(i64),
    Float(f64),
    /// Over (offset, size) of the file; the third is the mean to compare with.
    Math(Math, Vec<Expr>),
    Text(Vec<u8>),
    Filesize,
    Extern(Extern),
    Found(StrRef, Place),
    Count(StrRef, Place),
    Offset(StrRef, Box<Expr>),
    Length(StrRef, Box<Expr>),
    Read { size: u8, signed: bool, big: bool, at: Box<Expr> },
    Not(Box<Expr>),
    Defined(Box<Expr>),
    Neg(Box<Expr>),
    BitNot(Box<Expr>),
    All(Vec<Expr>),
    Any(Vec<Expr>),
    Bin(Op, Box<Expr>, Box<Expr>),
    Matches(Box<Expr>, Pattern),
    Of(Quant, Set, Place),
    ForOf(Quant, Vec<usize>, Box<Expr>),
    ForIn(Quant, Over, Box<Expr>),
    /// A loop variable, by depth.
    Loop(usize),
    /// An earlier rule of the same file.
    Rule(usize),
}
