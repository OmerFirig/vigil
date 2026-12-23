// SPDX-License-Identifier: Apache-2.0
//! Rule files → a checked, compiled `RuleSet`. Every check runs at load:
//! a rule that would misbehave at run time is rejected instead.

use super::parse::{parse, Expr, FieldRef, Op, Scope, Value};
use crate::module::Severity;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

/// The shipped rule file (`packaging/etc/rules.toml`).
pub const DEFAULT_RULES_TOML: &str = include_str!("../../../../../packaging/etc/rules.toml");

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum On {
    Exec,
    Connect,
    Bind,
    Listen,
    FileAccess,
    Dns,
    Tls,
    /// Many files read and then destroyed (spec 3B).
    FileChurn,
    ModuleLoad,
    /// Root without a system call that gives root (spec 3C).
    PrivilegeJump,
    /// Another process's memory.
    MemoryAccess,
    BpfLoad,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Resp {
    Notify,
    Freeze,
    Kill,
    DenyExec,
    DenyBind,
    /// Block the remote address (connect rules; public TCP peers only).
    BlockRemote,
    /// Refuse the open in the kernel (file_access rules of the form "this
    /// class, except these programs"); a freeze comes after the read.
    Refuse,
    /// Take the executed file into quarantine (exec rules; user-writable
    /// directories only).
    Quarantine,
}

/// Per-process fields; valid in every scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PField {
    Exe,
    TrustedExe,
    RootExe,
    Program,
    Argv,
    ArgvTruncated,
    Argv0,
    Argc,
    Cmdline,
    /// What a `sh -c` command runs itself (dsl::script).
    Script,
    Uid,
    Shell,
    /// The file started with `#!`: an interpreter from disk runs it.
    IsScript,
    /// A shell without a script or `-c`: someone types into it, or its
    /// input is piped. Only as strong as what stands above it.
    BareShell,
    Memfd,
    Deleted,
    Foreign,
    /// Runs, or was started by, a script straight from the network.
    Fetched,
    /// What it reads from and writes to: `tty`, `file`, `pipe`, `device`,
    /// `local`, `loopback`, `net` (`vigil_proto::Stdio`).
    Stdin,
    Stdout,
}

/// Event and context fields; subject scope only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EField {
    RemoteAddr,
    RemotePort,
    RemotePublic,
    LocalAddr,
    LocalPort,
    LocalLoopback,
    Proto,
    Profile,
    Service,
    Reexec,
    /// The subject's systemd unit when it runs in a system service
    /// (`/system.slice/…/x.service`), else empty. Users cannot create these.
    Unit,
    /// The socket lives in a network namespace other than PID 1's.
    NetForeign,
    NetSuppressed,
    NetRateLimited,
    FilePath,
    FileClass,
    FileWrite,
    /// `open`, `rename`, `link`, `symlink` or `mkdir`.
    FileOp,
    ChurnFiles,
    /// How many kinds of documents, pictures and archives were among them.
    ChurnDocuments,
    /// Of those, kinds that only people make (no game assets).
    ChurnPersonal,
    /// Read by one child, destroyed in bulk by another.
    ChurnApart,
    /// The module was loaded from a file (else from memory).
    ModuleFromFile,
    /// Its path is the host's own (no private mount namespace).
    ModuleTrustedPath,
    /// The user the process should have been.
    PrivilegeFromUid,
    /// The program whose memory was opened ("" when unknown).
    TargetExe,
    /// A part of the same application as the subject (eval::same_app).
    TargetSameApp,
    /// The target is an ancestor of the subject (a crash handler's parent).
    TargetAncestor,
    TargetDescendant,
    BpfType,
    DnsName,
    /// Characters of data sent in names beneath this domain (`dns_data`).
    DnsData,
    /// Addresses of the local network this program, or programs started by
    /// its parent, asked on this port within a minute (`sweep`); 0 until many.
    SweepHosts,
    /// Ports below 1024 of this address, likewise.
    SweepPorts,
    DnsType,
    TlsSni,
    TlsAlpn,
    TlsJa4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldId {
    Proc(Scope, PField),
    Ev(EField),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ty {
    Str,
    StrList,
    Int,
    Bool,
}

#[derive(Clone, Debug)]
pub enum Pred {
    StrEq(String),
    StrIn(Vec<String>),
    Glob(Vec<String>),
    Under(Vec<String>),
    StartsWith(Vec<String>),
    EndsWith(Vec<String>),
    Contains(Vec<String>),
    /// Needles already lower-cased.
    IContains(Vec<String>),
    Matches(regex_lite::Regex),
    IntCmp(Op, i64),
    IntIn(Vec<i64>),
    BoolEq(bool),
}

#[derive(Clone, Debug)]
pub enum Cond {
    And(Vec<Cond>),
    Or(Vec<Cond>),
    Not(Box<Cond>),
    Test(FieldId, Pred),
}

#[derive(Clone, Debug)]
pub struct CompiledRule {
    pub id: &'static str,
    /// (English, Turkish)
    pub title: (String, String),
    pub on: On,
    pub severity: Severity,
    pub respond: Vec<Resp>,
    pub respond_desktop: Option<Vec<Resp>>,
    pub second_signal: bool,
    /// Freeze and kill take in the ancestor that matched, with everything
    /// below it: the program that did it may be gone already (`cat`), and
    /// what started it goes on.
    pub with_ancestor: bool,
    /// Exec rules: also judge processes already running when Vigil starts.
    pub at_start: bool,
    pub cond: Cond,
    /// What `refuse` needs to know, when it is among the responses.
    pub refusal: Option<Refusal>,
    /// Set by `disable` / `notify_only` in a later file (the last one wins).
    pub state: RuleState,
    /// The file that set `state`, else the file that defined the rule.
    pub source: String,
}

/// The condition of a refusing rule, as lists the kernel can look up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub class: String,
    pub readers: Vec<String>,
    /// Exempt with everything they start, three generations deep.
    pub above: Vec<String>,
}

/// Generations of parents the kernel remembers (`guard_who.above`).
const GUARD_HOPS: usize = 3;

/// Reads `file.class == "x" and not trusted_exe ~ … [and not
/// ancestors(3).trusted_exe ~ …]`. Anything else the kernel could not judge
/// as the rule does.
fn refusal(c: &Cond) -> Option<Refusal> {
    fn parts<'a>(c: &'a Cond, out: &mut Vec<&'a Cond>) {
        match c {
            Cond::And(v) => v.iter().for_each(|x| parts(x, out)),
            other => out.push(other),
        }
    }
    let mut all = Vec::new();
    parts(c, &mut all);
    let (mut class, mut readers, mut above) = (None, Vec::new(), Vec::new());
    for p in all {
        match p {
            Cond::Test(FieldId::Ev(EField::FileClass), Pred::StrEq(x)) if class.is_none() => class = Some(x.clone()),
            Cond::Not(n) => match &**n {
                Cond::Test(FieldId::Proc(Scope::Subject, PField::TrustedExe), Pred::Glob(v)) => readers.extend(v.iter().cloned()),
                Cond::Test(FieldId::Proc(Scope::Ancestors(GUARD_HOPS), PField::TrustedExe), Pred::Glob(v)) => above.extend(v.iter().cloned()),
                _ => return None,
            },
            _ => return None,
        }
    }
    Some(Refusal { class: class?, readers, above }).filter(|r| !r.readers.is_empty())
}

/// What the owner's rule files made of a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleState {
    Default,
    /// Findings and cases as usual; the only response is a notification.
    NotifyOnly,
    Off,
}

/// Whether `c` can hold because of a parent or ancestor (not under `not`).
fn matches_ancestor(c: &Cond) -> bool {
    match c {
        Cond::And(v) | Cond::Or(v) => v.iter().any(matches_ancestor),
        Cond::Not(_) => false,
        Cond::Test(f, _) => matches!(f, FieldId::Proc(Scope::Parent | Scope::Ancestors(_), _) | FieldId::Proc(_, PField::Fetched)),
    }
}

/// Most `*` in one path pattern: the glob matcher backtracks.
const MAX_GLOB_STARS: usize = 8;

/// Lists used by built-in fields rather than by name in conditions.
const BUILTIN_LISTS: &[&str] = &["shells", "busybox_paths", "busybox_shell_applets"];

fn list_refs(e: &Expr, out: &mut HashSet<String>) {
    match e {
        Expr::And(v) | Expr::Or(v) => v.iter().for_each(|x| list_refs(x, out)),
        Expr::Not(x) => list_refs(x, out),
        Expr::Cmp { value, .. } => value_refs(value, out),
        Expr::Bool(_) | Expr::Macro(_) => {}
    }
}

fn value_refs(v: &Value, out: &mut HashSet<String>) {
    match v {
        Value::ListRef(l) => {
            out.insert(l.clone());
        }
        Value::List(items) => items.iter().for_each(|i| value_refs(i, out)),
        _ => {}
    }
}

/// The lists the `shell` field needs.
#[derive(Clone, Debug, Default)]
pub struct ShellLists {
    pub shells: Vec<String>,
    pub busybox_paths: Vec<String>,
    pub busybox_shell_applets: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct RuleSet {
    /// Rules that are not off, in definition order.
    rules: Vec<CompiledRule>,
    /// Every rule, off ones included (listing, titles).
    all: Vec<CompiledRule>,
    /// Problems that do not stop loading (unknown ids in the app's file).
    warnings: Vec<String>,
    lists: BTreeMap<String, Vec<String>>,
    pub shell: ShellLists,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleDef {
    id: String,
    title: String,
    title_tr: String,
    on: On,
    severity: Severity,
    when: String,
    respond: Vec<Resp>,
    #[serde(default)]
    respond_desktop: Option<Vec<Resp>>,
    #[serde(default)]
    second_signal: bool,
    #[serde(default)]
    with_ancestor: bool,
    #[serde(default)]
    at_start: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    #[serde(default)]
    lists: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    macros: BTreeMap<String, String>,
    #[serde(default)]
    rule: Vec<RuleDef>,
    #[serde(default)]
    disable: Vec<String>,
    #[serde(default)]
    notify_only: Vec<String>,
}

fn field_id(f: &FieldRef) -> Option<FieldId> {
    let p = match f.name.as_str() {
        "exe" => Some(PField::Exe),
        "trusted_exe" => Some(PField::TrustedExe),
        "root_exe" => Some(PField::RootExe),
        "program" => Some(PField::Program),
        "argv" => Some(PField::Argv),
        "argv.truncated" => Some(PField::ArgvTruncated),
        "argv0" => Some(PField::Argv0),
        "argc" => Some(PField::Argc),
        "cmdline" => Some(PField::Cmdline),
        "script" => Some(PField::Script),
        "uid" => Some(PField::Uid),
        "shell" => Some(PField::Shell),
        "shell.bare" => Some(PField::BareShell),
        "exe.memfd" => Some(PField::Memfd),
        "exe.script" => Some(PField::IsScript),
        "exe.deleted" => Some(PField::Deleted),
        "exe.foreign" => Some(PField::Foreign),
        "fetched" => Some(PField::Fetched),
        "stdin" => Some(PField::Stdin),
        "stdout" => Some(PField::Stdout),
        _ => None,
    };
    if let Some(p) = p {
        return Some(FieldId::Proc(f.scope, p));
    }
    if f.scope != Scope::Subject {
        return None;
    }
    let e = match f.name.as_str() {
        "remote.addr" => EField::RemoteAddr,
        "remote.port" => EField::RemotePort,
        "remote.public" => EField::RemotePublic,
        "local.addr" => EField::LocalAddr,
        "local.port" => EField::LocalPort,
        "local.loopback" => EField::LocalLoopback,
        "proto" => EField::Proto,
        "profile" => EField::Profile,
        "service" => EField::Service,
        "reexec" => EField::Reexec,
        "unit" => EField::Unit,
        "net.foreign" => EField::NetForeign,
        "net.suppressed" => EField::NetSuppressed,
        "net.rate_limited" => EField::NetRateLimited,
        "file.path" => EField::FilePath,
        "file.class" => EField::FileClass,
        "file.write" => EField::FileWrite,
        "file.op" => EField::FileOp,
        "churn.files" => EField::ChurnFiles,
        "churn.documents" => EField::ChurnDocuments,
        "churn.personal" => EField::ChurnPersonal,
        "churn.apart" => EField::ChurnApart,
        "module.trusted_path" => EField::ModuleTrustedPath,
        "module.from_file" => EField::ModuleFromFile,
        "privilege.from_uid" => EField::PrivilegeFromUid,
        "target.exe" => EField::TargetExe,
        "target.same_app" => EField::TargetSameApp,
        "target.ancestor" => EField::TargetAncestor,
        "target.descendant" => EField::TargetDescendant,
        "bpf.type" => EField::BpfType,
        "dns.name" => EField::DnsName,
        "dns.data" => EField::DnsData,
        "sweep.hosts" => EField::SweepHosts,
        "sweep.ports" => EField::SweepPorts,
        "dns.type" => EField::DnsType,
        "tls.sni" => EField::TlsSni,
        "tls.alpn" => EField::TlsAlpn,
        "tls.ja4" => EField::TlsJa4,
        _ => return None,
    };
    Some(FieldId::Ev(e))
}

fn ty(f: FieldId) -> Ty {
    match f {
        FieldId::Proc(_, p) => match p {
            PField::Exe | PField::TrustedExe | PField::RootExe | PField::Program | PField::Argv0 | PField::Cmdline | PField::Script | PField::Stdin | PField::Stdout => Ty::Str,
            PField::Argv => Ty::StrList,
            PField::Argc | PField::Uid => Ty::Int,
            PField::Shell | PField::BareShell | PField::IsScript | PField::Memfd | PField::Deleted | PField::Foreign | PField::Fetched | PField::ArgvTruncated => Ty::Bool,
        },
        FieldId::Ev(e) => match e {
            EField::RemoteAddr | EField::LocalAddr | EField::Proto | EField::Profile | EField::Unit | EField::FilePath | EField::FileClass | EField::FileOp | EField::TargetExe => Ty::Str,
            EField::DnsName | EField::TlsSni | EField::TlsAlpn | EField::TlsJa4 => Ty::Str,
            EField::DnsType | EField::DnsData | EField::SweepHosts | EField::SweepPorts | EField::ChurnFiles | EField::ChurnDocuments | EField::ChurnPersonal | EField::PrivilegeFromUid | EField::BpfType => Ty::Int,
            EField::RemotePort | EField::LocalPort | EField::NetSuppressed => Ty::Int,
            EField::RemotePublic | EField::LocalLoopback | EField::Service | EField::Reexec | EField::NetForeign | EField::NetRateLimited | EField::FileWrite | EField::ModuleFromFile | EField::ModuleTrustedPath | EField::ChurnApart | EField::TargetSameApp | EField::TargetAncestor | EField::TargetDescendant => Ty::Bool,
        },
    }
}

fn display(f: &FieldRef) -> String {
    match f.scope {
        Scope::Subject => f.name.clone(),
        Scope::Parent => format!("parent.{}", f.name),
        Scope::Prior => format!("prior.{}", f.name),
        Scope::Ancestors(n) => format!("ancestors({n}).{}", f.name),
    }
}

/// Whether `f` may be used in a rule for `on`.
fn allowed(f: FieldId, on: On) -> bool {
    match f {
        FieldId::Proc(Scope::Prior, _) => on == On::Exec,
        FieldId::Proc(..) => true,
        FieldId::Ev(e) => match e {
            EField::RemoteAddr | EField::RemotePort | EField::RemotePublic => matches!(on, On::Connect | On::Dns | On::Tls),
            EField::NetSuppressed => on == On::Connect,
            EField::DnsName | EField::DnsType | EField::DnsData => on == On::Dns,
            EField::SweepHosts | EField::SweepPorts => on == On::Connect,
            EField::TlsSni | EField::TlsAlpn | EField::TlsJa4 => on == On::Tls,
            EField::LocalAddr | EField::LocalPort | EField::LocalLoopback => matches!(on, On::Bind | On::Listen),
            EField::Proto | EField::NetForeign | EField::NetRateLimited => matches!(on, On::Connect | On::Bind | On::Listen),
            EField::FilePath => matches!(on, On::FileAccess | On::ModuleLoad),
            EField::FileClass | EField::FileWrite | EField::FileOp => on == On::FileAccess,
            EField::ChurnFiles | EField::ChurnDocuments | EField::ChurnPersonal | EField::ChurnApart => on == On::FileChurn,
            EField::ModuleFromFile | EField::ModuleTrustedPath => on == On::ModuleLoad,
            EField::PrivilegeFromUid => on == On::PrivilegeJump,
            EField::TargetExe | EField::TargetSameApp | EField::TargetAncestor | EField::TargetDescendant => on == On::MemoryAccess,
            EField::BpfType => on == On::BpfLoad,
            EField::Reexec => on == On::Exec,
            EField::Profile | EField::Service | EField::Unit => true,
        },
    }
}

struct Compiler<'a> {
    lists: &'a BTreeMap<String, Vec<String>>,
    macros: &'a HashMap<String, Expr>,
    on: On,
    stack: Vec<String>,
    uses_shell: bool,
}

impl Compiler<'_> {
    fn strings(&self, v: &Value, what: &str) -> Result<Vec<String>> {
        match v {
            Value::Str(s) => Ok(vec![s.clone()]),
            Value::ListRef(l) => self.lists.get(l).cloned().ok_or_else(|| anyhow!("unknown list {l}")),
            Value::List(items) => items
                .iter()
                .map(|i| match i {
                    Value::Str(s) => Ok(s.clone()),
                    _ => bail!("{what}: list items must be strings"),
                })
                .collect(),
            _ => bail!("{what}: needs a string or a list of strings"),
        }
    }

    fn pred(&self, f: &FieldRef, id: FieldId, op: Op, v: &Value) -> Result<Pred> {
        let name = display(f);
        match ty(id) {
            Ty::Str | Ty::StrList => Ok(match op {
                Op::Eq | Op::Ne => match v {
                    Value::Str(s) => Pred::StrEq(s.clone()),
                    _ => bail!("{name}: compare with a string"),
                },
                Op::In => match v {
                    Value::Str(_) => bail!("{name}: `in` needs a list"),
                    _ => Pred::StrIn(self.strings(v, &name)?),
                },
                Op::Glob => {
                    let pats = self.strings(v, &name)?;
                    if let Some(p) = pats.iter().find(|p| p.matches('*').count() > MAX_GLOB_STARS) {
                        bail!("{name}: pattern {p:?} has more than {MAX_GLOB_STARS} `*` (slow to match); use `matches`");
                    }
                    Pred::Glob(pats)
                }
                Op::Under => Pred::Under(self.strings(v, &name)?),
                Op::StartsWith => Pred::StartsWith(self.strings(v, &name)?),
                Op::EndsWith => Pred::EndsWith(self.strings(v, &name)?),
                Op::Contains => Pred::Contains(self.strings(v, &name)?),
                Op::IContains => Pred::IContains(self.strings(v, &name)?.into_iter().map(|s| s.to_lowercase()).collect()),
                Op::Matches => match v {
                    Value::Str(s) => Pred::Matches(regex_lite::Regex::new(s).with_context(|| format!("{name}: bad regular expression {s:?}"))?),
                    _ => bail!("{name}: `matches` needs one string"),
                },
                Op::Lt | Op::Le | Op::Gt | Op::Ge => bail!("{name}: strings cannot be ordered"),
            }),
            Ty::Int => Ok(match (op, v) {
                (Op::Eq | Op::Ne | Op::Lt | Op::Le | Op::Gt | Op::Ge, Value::Int(n)) => Pred::IntCmp(if op == Op::Ne { Op::Eq } else { op }, *n),
                (Op::In, Value::List(items)) => Pred::IntIn(
                    items
                        .iter()
                        .map(|i| match i {
                            Value::Int(n) => Ok(*n),
                            _ => bail!("{name}: list items must be integers"),
                        })
                        .collect::<Result<_>>()?,
                ),
                _ => bail!("{name}: an integer field takes ==, !=, <, <=, >, >= with an integer or `in` with a list of integers"),
            }),
            Ty::Bool => match (op, v) {
                (Op::Eq | Op::Ne, Value::Bool(b)) => Ok(Pred::BoolEq(*b)),
                _ => bail!("{name}: a boolean field takes == or != with true or false"),
            },
        }
    }

    fn field(&mut self, f: &FieldRef) -> Result<FieldId> {
        let id = field_id(f).ok_or_else(|| anyhow!("unknown field {}", display(f)))?;
        if !allowed(id, self.on) {
            bail!("field {} cannot be used in a rule on {:?} events", display(f), self.on);
        }
        if matches!(id, FieldId::Proc(_, PField::Shell | PField::BareShell)) {
            self.uses_shell = true;
        }
        Ok(id)
    }

    fn check_trust(f: &FieldRef, id: FieldId, negated: bool) -> Result<()> {
        if negated && matches!(id, FieldId::Proc(_, PField::Exe | PField::Program)) {
            bail!(
                "{} is used as an exemption (under `not` or `!=`); use trusted_exe or root_exe, because paths from private mount namespaces can be faked",
                display(f)
            );
        }
        if negated && matches!(id, FieldId::Proc(_, PField::Argv | PField::Argv0 | PField::Cmdline | PField::Script | PField::Stdin | PField::Stdout)) {
            bail!("{} is used as an exemption (under `not` or `!=`), but the attacker chooses the command line and the standard input", display(f));
        }
        Ok(())
    }

    fn compile(&mut self, e: &Expr, negated: bool) -> Result<Cond> {
        Ok(match e {
            Expr::And(v) => Cond::And(v.iter().map(|x| self.compile(x, negated)).collect::<Result<_>>()?),
            Expr::Or(v) => Cond::Or(v.iter().map(|x| self.compile(x, negated)).collect::<Result<_>>()?),
            Expr::Not(x) => Cond::Not(Box::new(self.compile(x, !negated)?)),
            Expr::Bool(f) => {
                let id = self.field(f)?;
                if ty(id) != Ty::Bool {
                    bail!("{} is not a boolean field; compare it with a value", display(f));
                }
                Cond::Test(id, Pred::BoolEq(true))
            }
            Expr::Cmp { field, op, value } => {
                let id = self.field(field)?;
                let flips = *op == Op::Ne;
                Self::check_trust(field, id, negated ^ flips)?;
                let t = Cond::Test(id, self.pred(field, id, *op, value)?);
                if flips {
                    Cond::Not(Box::new(t))
                } else {
                    t
                }
            }
            Expr::Macro(m) => {
                let body = self.macros.get(m).ok_or_else(|| anyhow!("unknown macro {m}"))?;
                if self.stack.contains(m) {
                    bail!("recursive macro {m}");
                }
                self.stack.push(m.clone());
                let c = self.compile(body, negated).with_context(|| format!("in macro {m}"))?;
                self.stack.pop();
                c
            }
        })
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

impl RuleSet {
    /// Compiles rule files in order. Later files extend lists, add macros
    /// and rules, and may disable earlier rules by id.
    pub fn compile(files: &[(String, String)]) -> Result<RuleSet> {
        let mut parsed = Vec::new();
        for (name, text) in files {
            let f: RuleFile = toml::from_str(text).with_context(|| name.clone())?;
            parsed.push((name, f));
        }
        let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut macro_src: BTreeMap<String, String> = BTreeMap::new();
        for (name, f) in &mut parsed {
            for (k, v) in std::mem::take(&mut f.lists) {
                lists.entry(k).or_default().extend(v);
            }
            for (k, v) in std::mem::take(&mut f.macros) {
                if macro_src.insert(k.clone(), v).is_some() {
                    bail!("{name}: macro {k} is defined twice");
                }
            }
        }
        for key in ["disable", "notify_only"] {
            if lists.contains_key(key) {
                bail!("a list is named `{key}`: put `{key} = [...]` before any [lists] or [macros] header, or TOML reads it as part of that table");
            }
        }
        let mut used: HashSet<String> = BUILTIN_LISTS.iter().map(|s| s.to_string()).collect();
        let mut macros = HashMap::new();
        for (k, v) in &macro_src {
            let e = parse(v).map_err(|e| anyhow!("macro {k}: {e}"))?;
            list_refs(&e, &mut used);
            macros.insert(k.clone(), e);
        }
        let mut rules: Vec<CompiledRule> = Vec::new();
        let mut uses_shell = false;
        // (file, rule id, state) in file order: the last mention wins.
        let mut marks: Vec<(String, String, RuleState)> = Vec::new();
        for (name, f) in parsed {
            for d in f.rule {
                let ctx = || format!("{name}: rule {}", d.id);
                if !valid_id(&d.id) {
                    bail!("{name}: rule id {:?} must be lower-case letters, digits and _", d.id);
                }
                if rules.iter().any(|r| r.id == d.id) {
                    bail!("{name}: duplicate rule id {}", d.id);
                }
                if d.title.trim().is_empty() || d.title_tr.trim().is_empty() {
                    bail!("{}: title and title_tr are required", ctx());
                }
                for set in std::iter::once(&d.respond).chain(d.respond_desktop.as_ref()) {
                    if set.is_empty() {
                        bail!("{}: respond needs at least one response", ctx());
                    }
                    if set.contains(&Resp::DenyExec) && d.on != On::Exec {
                        bail!("{}: deny_exec is only valid on exec rules", ctx());
                    }
                    if set.contains(&Resp::Quarantine) && d.on != On::Exec {
                        bail!("{}: quarantine is only valid on exec rules", ctx());
                    }
                    if set.contains(&Resp::DenyBind) && d.on != On::Bind {
                        bail!("{}: deny_bind is only valid on bind rules", ctx());
                    }
                    if set.contains(&Resp::BlockRemote) && d.on != On::Connect {
                        bail!("{}: block_remote is only valid on connect rules", ctx());
                    }
                }
                if d.at_start.is_some() && d.on != On::Exec {
                    bail!("{}: at_start is for exec rules only", ctx());
                }
                let expr = parse(&d.when).map_err(|e| anyhow!("{}: {e}", ctx()))?;
                list_refs(&expr, &mut used);
                let mut c = Compiler { lists: &lists, macros: &macros, on: d.on, stack: Vec::new(), uses_shell: false };
                let cond = c.compile(&expr, false).with_context(ctx)?;
                uses_shell |= c.uses_shell;
                if d.with_ancestor && !matches_ancestor(&cond) {
                    bail!("{}: with_ancestor needs a condition on an ancestor, the parent or `fetched`", ctx());
                }
                let refuses = d.respond.contains(&Resp::Refuse) || d.respond_desktop.as_ref().is_some_and(|r| r.contains(&Resp::Refuse));
                let refusal = if refuses {
                    let r = refusal(&cond).filter(|_| d.on == On::FileAccess).with_context(|| {
                        format!("{}: refuse needs a file_access rule of the form file.class == \"…\" and not trusted_exe ~ @list (also: and not ancestors({GUARD_HOPS}).trusted_exe ~ @list)", ctx())
                    })?;
                    if let Some(other) = rules.iter().find(|o| o.refusal.as_ref().is_some_and(|x| x.class == r.class)) {
                        bail!("{}: rule {} already refuses files of class {}", ctx(), other.id, r.class);
                    }
                    Some(r)
                } else {
                    None
                };
                rules.push(CompiledRule {
                    refusal,
                    id: Box::leak(d.id.into_boxed_str()),
                    title: (d.title, d.title_tr),
                    on: d.on,
                    severity: d.severity,
                    respond: d.respond,
                    respond_desktop: d.respond_desktop,
                    second_signal: d.second_signal,
                    with_ancestor: d.with_ancestor,
                    at_start: d.at_start.unwrap_or(true),
                    cond,
                    state: RuleState::Default,
                    source: name.clone(),
                });
            }
            if let Some(both) = f.disable.iter().find(|d| f.notify_only.contains(d)) {
                bail!("{name}: rule {both} is both in disable and in notify_only");
            }
            marks.extend(f.disable.into_iter().map(|d| (name.clone(), d, RuleState::Off)));
            marks.extend(f.notify_only.into_iter().map(|d| (name.clone(), d, RuleState::NotifyOnly)));
        }
        if let Some(l) = lists.keys().find(|l| !used.contains(*l)) {
            bail!("list {l} is not used by any rule or macro (a typo in its name?)");
        }
        let mut warnings = Vec::new();
        for (name, d, state) in &marks {
            let key = if *state == RuleState::Off { "disable" } else { "notify_only" };
            let Some(r) = rules.iter_mut().find(|r| r.id == d.as_str()) else {
                // The desktop app's file may name a rule whose own file was
                // removed later: skip it rather than leave core down.
                if name.ends_with("/90-gui.toml") || name.as_str() == "90-gui.toml" {
                    warnings.push(format!("{name}: {key} names an unknown rule {d} (skipped)"));
                    continue;
                }
                bail!("{name}: {key} names an unknown rule {d}");
            };
            r.state = *state;
            r.source = name.to_string();
        }
        let all = rules.clone();
        rules.retain(|r| r.state != RuleState::Off);
        let get = |k: &str| lists.get(k).cloned();
        let shell = match (get("shells"), get("busybox_paths"), get("busybox_shell_applets")) {
            (Some(shells), Some(busybox_paths), Some(busybox_shell_applets)) => ShellLists { shells, busybox_paths, busybox_shell_applets },
            _ if uses_shell => bail!("the shell field needs the lists shells, busybox_paths and busybox_shell_applets"),
            _ => ShellLists::default(),
        };
        Ok(RuleSet { rules, all, warnings, lists, shell })
    }

    /// Rules that act or notify (off rules left out).
    pub fn rules(&self) -> &[CompiledRule] {
        &self.rules
    }

    /// Every rule, off ones included.
    pub fn all_rules(&self) -> &[CompiledRule] {
        &self.all
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub fn list(&self, name: &str) -> Option<&[String]> {
        self.lists.get(name).map(Vec::as_slice)
    }

    /// Rule id → (English, Turkish) title.
    pub fn titles(&self) -> HashMap<&'static str, (String, String)> {
        self.all.iter().map(|r| (r.id, r.title.clone())).collect()
    }
}

impl Default for RuleSet {
    fn default() -> Self {
        RuleSet::compile(&[("rules.toml".into(), DEFAULT_RULES_TOML.into())]).expect("shipped rules.toml compiles")
    }
}
