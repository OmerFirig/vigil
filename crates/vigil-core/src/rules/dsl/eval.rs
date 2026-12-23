// SPDX-License-Identifier: Apache-2.0
//! Evaluates compiled conditions against one event and the process tree
//! as it was before the event.

use super::check::{Cond, EField, FieldId, PField, Pred, ShellLists};
use super::parse::{Op, Scope, MAX_ANCESTOR_HOPS};
use crate::cgroups::CgroupNames;
use crate::module::Profile;
use crate::rules::config::{any_match, path_matches, under_any};
use crate::rules::net::is_public;
use crate::tree::{Process, ProcessTree};
use std::cell::OnceCell;
use vigil_proto::{FileAccessEvent, Image, NetEvent, ProcessKey};

/// One process as rules see it.
#[derive(Clone, Copy)]
pub struct View<'a> {
    pub image: Option<&'a Image>,
    pub interpreter: Option<&'a Image>,
    /// See [`Process::script`].
    pub script: Option<&'a Image>,
    pub argv: &'a [String],
    pub argv_truncated: bool,
    pub uid: u32,
    pub fetched: bool,
    pub stdio: (vigil_proto::Stdio, vigil_proto::Stdio),
}

impl<'a> View<'a> {
    pub fn of(p: &'a Process) -> View<'a> {
        View { image: p.image.as_ref(), interpreter: p.interpreter.as_ref(), script: p.script.as_ref(), argv: &p.argv, argv_truncated: p.argv_truncated, uid: p.uid, fetched: p.fetched, stdio: p.stdio }
    }

    pub fn program(&self) -> Option<&'a str> {
        self.interpreter.or(self.image).map(|i| i.path.as_str())
    }

    fn trusted(&self) -> Option<&'a str> {
        self.image.map(|i| if i.flags.other_mnt_ns { "" } else { i.path.as_str() })
    }

    /// Its script, when env(1) started it: counts as `trusted_exe` too.
    fn trusted_script(&self) -> Option<&'a str> {
        self.script.filter(|i| !i.flags.other_mnt_ns).map(|i| i.path.as_str())
    }
}

/// The innermost `*.service` component of a cgroup path below
/// `/system.slice/`, or "" (user units and scopes do not count).
pub fn system_unit(path: &str) -> &str {
    match path.strip_prefix("/system.slice/") {
        Some(rest) => rest.split('/').filter(|c| c.ends_with(".service")).last().unwrap_or(""),
        None => "",
    }
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// The arguments from the applet on: `busybox sh -c x` runs `sh -c x`.
pub fn from_applet(argv: &[String]) -> &[String] {
    match argv {
        [a0, rest @ ..] if !rest.is_empty() && basename(a0).starts_with("busybox") => rest,
        _ => argv,
    }
}

pub fn is_shell(lists: &ShellLists, program: &str, argv: &[String]) -> bool {
    any_match(&lists.shells, program)
        || (any_match(&lists.busybox_paths, program)
            && from_applet(argv).first().is_some_and(|a0| lists.busybox_shell_applets.iter().any(|x| x == basename(a0))))
}

/// Files people make themselves. Games and programs do not ship these.
const PERSONAL_KINDS: &[&str] = &[
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "odt", "ods", "odp", "odg", "pdf", "rtf", "epub", "heic", "cr2", "cr3", "nef",
    "arw", "dng", "psd", "xcf", "kra", "kdbx", "eml", "pst", "mbox", "dwg", "dxf", "blend", "mdb", "accdb",
];
/// Kept by people, but also game assets that an update replaces. No source
/// code or plain text in either list: tools rewrite those in bulk.
const MEDIA_KINDS: &[&str] =
    &["jpg", "jpeg", "png", "gif", "webp", "tif", "tiff", "bmp", "mp3", "flac", "m4a", "mp4", "mov", "mkv", "avi", "webm", "zip", "rar", "7z"];

/// Directories full of unrelated programs.
const SHARED_DIRS: &[&str] = &["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec", "/lib", "/lib64"];

/// Two parts of one application: the same program (also after an update
/// replaced the file), or programs in a directory of its own, such as a
/// browser and its crash handler.
fn same_app(a: &Image, b: &Image) -> bool {
    if a.file.same_inode(&b.file) {
        return true;
    }
    let dir = |p: &str| p.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default();
    let d = dir(&a.path);
    !a.flags.other_mnt_ns && !b.flags.other_mnt_ns && (a.path == b.path || (d == dir(&b.path) && !d.is_empty() && !SHARED_DIRS.contains(&d.as_str())))
}

/// What a condition is evaluated against.
pub struct Subject<'a, 't> {
    pub tree: &'t ProcessTree,
    pub cgroups: &'a mut CgroupNames,
    pub shell: &'a ShellLists,
    pub profile: Profile,
    pub key: ProcessKey,
    /// The exec event's parent, used when the tree never saw the fork.
    pub exec_parent: Option<ProcessKey>,
    pub cgroup_id: u64,
    pub current: Option<View<'a>>,
    pub prior: Option<View<'t>>,
    pub net: Option<&'a NetEvent>,
    pub file: Option<&'a FileAccessEvent>,
    pub dns: Option<&'a vigil_proto::DnsEvent>,
    pub dns_data: u32,
    pub sweep: (u32, u32),
    pub tls: Option<&'a vigil_proto::TlsEvent>,
    pub churn: Option<&'a vigil_proto::FileChurnEvent>,
    pub module: Option<&'a vigil_proto::ModuleLoadEvent>,
    pub jump: Option<&'a vigil_proto::PrivilegeJumpEvent>,
    /// Whose memory was opened.
    pub target: Option<ProcessKey>,
    pub bpf: Option<&'a vigil_proto::BpfLoadEvent>,
    pub reexec: bool,
    lineage: OnceCell<Vec<&'t Process>>,
    /// The subject's command line, joined once per event.
    cmdline: OnceCell<String>,
    service: Option<bool>,
}

enum Val<'v> {
    Str(&'v str),
    Owned(String),
    Strs(&'v [String]),
    Int(i64),
    Bool(bool),
}

impl<'a, 't> Subject<'a, 't> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tree: &'t ProcessTree,
        cgroups: &'a mut CgroupNames,
        shell: &'a ShellLists,
        profile: Profile,
        key: ProcessKey,
        exec_parent: Option<ProcessKey>,
        cgroup_id: u64,
        current: Option<View<'a>>,
        prior: Option<View<'t>>,
        net: Option<&'a NetEvent>,
        file: Option<&'a FileAccessEvent>,
        reexec: bool,
    ) -> Self {
        Subject { tree, cgroups, shell, profile, key, exec_parent, cgroup_id, current, prior, net, file, dns: None, dns_data: 0, sweep: (0, 0), tls: None, churn: None, module: None, jump: None, target: None, bpf: None, reexec, lineage: OnceCell::new(), cmdline: OnceCell::new(), service: None }
    }

    /// Ancestors nearest first, falling back to the exec event's parent
    /// when the tree has no parent link for the subject.
    pub fn lineage(&self) -> &[&'t Process] {
        self.lineage.get_or_init(|| {
            let tree = self.tree;
            if tree.get(self.key).is_some_and(|p| p.parent.is_some()) {
                return tree.ancestors(self.key, MAX_ANCESTOR_HOPS);
            }
            match self.exec_parent.and_then(|pk| tree.get(pk)) {
                Some(pp) => {
                    let mut v = vec![pp];
                    v.extend(tree.ancestors(pp.key, MAX_ANCESTOR_HOPS - 1));
                    v
                }
                None => Vec::new(),
            }
        })
    }

    fn unit(&mut self) -> String {
        self.cgroups.resolve(self.cgroup_id).map(|p| system_unit(&p).to_string()).unwrap_or_default()
    }

    fn service(&mut self) -> bool {
        if let Some(s) = self.service {
            return s;
        }
        let s = self.cgroups.resolve(self.cgroup_id).is_some_and(|p| CgroupNames::is_system_service(&p));
        self.service = Some(s);
        s
    }

    fn proc_val<'v>(&self, v: &View<'v>, f: PField) -> Option<Val<'v>> {
        Some(match f {
            PField::Exe => Val::Str(&v.image?.path),
            PField::TrustedExe => Val::Str(v.trusted()?),
            PField::RootExe => Val::Str(if v.uid == 0 { v.trusted()? } else { "" }),
            PField::Program => Val::Str(v.program()?),
            PField::Argv => Val::Strs(v.argv),
            PField::ArgvTruncated => Val::Bool(v.argv_truncated),
            PField::Argv0 => Val::Str(v.argv.first().map_or("", String::as_str)),
            PField::Argc => Val::Int(v.argv.len() as i64),
            PField::Cmdline => Val::Owned(v.argv.join(" ")),
            PField::Script => Val::Owned(match v.program() {
                Some(p) if is_shell(self.shell, p, v.argv) => super::script::script_of(v.argv),
                _ => String::new(),
            }),
            PField::Uid => Val::Int(i64::from(v.uid)),
            PField::Shell => Val::Bool(v.program().is_some_and(|p| is_shell(self.shell, p, v.argv))),
            PField::IsScript => Val::Bool(v.interpreter.is_some()),
            PField::BareShell => {
                let plain = from_applet(v.argv).iter().skip(1).all(|a| matches!(a.as_str(), "-i" | "-l" | "-il" | "-li" | "--login" | "--interactive"));
                Val::Bool(plain && v.program().is_some_and(|p| is_shell(self.shell, p, v.argv)))
            }
            PField::Memfd => Val::Bool(v.image?.flags.memfd),
            PField::Deleted => Val::Bool(v.image?.flags.unlinked),
            PField::Stdin => Val::Str(v.stdio.0.name()),
            PField::Stdout => Val::Str(v.stdio.1.name()),
            PField::Fetched => Val::Bool(v.fetched),
            PField::Foreign => Val::Bool(v.image?.flags.other_mnt_ns),
        })
    }

    fn proc_test(&self, v: &View, f: PField, p: &Pred) -> bool {
        self.proc_val(v, f).is_some_and(|x| test(p, &x)) || (f == PField::TrustedExe && v.trusted_script().is_some_and(|x| str_test(p, x)))
    }

    fn ev_val(&mut self, f: EField) -> Option<Val<'static>> {
        let n = self.net;
        Some(match f {
            EField::RemoteAddr | EField::LocalAddr => Val::Owned(n?.addr.to_string()),
            EField::RemotePort | EField::LocalPort => Val::Int(i64::from(n?.port)),
            EField::RemotePublic => Val::Bool(is_public(n?.addr)),
            EField::LocalLoopback => Val::Bool(n?.addr.is_loopback()),
            EField::NetForeign => Val::Bool(n?.other_net_ns),
            EField::NetSuppressed => Val::Int(i64::from(n?.suppressed)),
            EField::NetRateLimited => Val::Bool(n?.rate_limited),
            EField::Proto => Val::Str(match n?.proto {
                vigil_proto::Proto::Tcp => "tcp",
                vigil_proto::Proto::Udp => "udp",
                vigil_proto::Proto::Other(_) => "other",
            }),
            EField::Profile => Val::Str(match self.profile {
                Profile::Desktop => "desktop",
                Profile::Server => "server",
            }),
            EField::Service => Val::Bool(self.service()),
            EField::Reexec => Val::Bool(self.reexec),
            EField::Unit => Val::Owned(self.unit()),
            EField::FilePath => Val::Owned(match (self.file, self.module) {
                (Some(f), _) => f.path.clone(),
                // A path from another mount namespace may be a disguise.
                (_, Some(m)) => m.image.as_ref().filter(|i| (!i.flags.other_mnt_ns || i.flags.sandbox) && !i.path_truncated).map(|i| i.path.clone()).unwrap_or_default(),
                _ => return None,
            }),
            EField::ChurnFiles => Val::Int(i64::from(self.churn?.files)),
            EField::ChurnDocuments => {
                Val::Int(self.churn?.kinds.iter().filter(|k| PERSONAL_KINDS.contains(&k.as_str()) || MEDIA_KINDS.contains(&k.as_str())).count() as i64)
            }
            EField::ChurnApart => Val::Bool(self.churn?.apart),
            EField::ChurnPersonal => Val::Int(self.churn?.kinds.iter().filter(|k| PERSONAL_KINDS.contains(&k.as_str())).count() as i64),
            EField::ModuleTrustedPath => Val::Bool(self.module?.image.as_ref().is_some_and(|i| (!i.flags.other_mnt_ns || i.flags.sandbox) && !i.path_truncated)),
            EField::PrivilegeFromUid => Val::Int(i64::from(self.jump?.from_uid)),
            EField::BpfType => Val::Int(i64::from(self.bpf?.prog_type)),
            EField::TargetExe => Val::Owned(self.tree.get(self.target?).and_then(|p| p.image.as_ref()).map(|i| i.path.clone()).unwrap_or_default()),
            EField::TargetSameApp => {
                let target = self.tree.get(self.target?).and_then(|p| p.image.as_ref());
                Val::Bool(target.zip(self.current.and_then(|c| c.image)).is_some_and(|(a, b)| same_app(a, b)))
            }
            EField::TargetAncestor => {
                let t = self.target?;
                Val::Bool(self.lineage().iter().any(|p| p.key == t))
            }
            EField::TargetDescendant => Val::Bool(self.tree.ancestors(self.target?, 32).iter().any(|p| p.key == self.key)),
            EField::ModuleFromFile => Val::Bool(self.module?.image.is_some()),
            EField::FileClass => Val::Owned(self.file?.class.clone()),
            EField::FileWrite => Val::Bool(self.file?.write),
            EField::FileOp => Val::Str(self.file?.op.name()),
            EField::DnsName => Val::Owned(self.dns?.name.clone()),
            EField::DnsData => Val::Int(i64::from(self.dns_data)),
            EField::SweepHosts => Val::Int(i64::from(self.sweep.0)),
            EField::SweepPorts => Val::Int(i64::from(self.sweep.1)),
            EField::DnsType => Val::Int(i64::from(self.dns?.qtype)),
            EField::TlsSni => Val::Owned(self.tls?.sni.clone().unwrap_or_default()),
            EField::TlsAlpn => Val::Owned(self.tls?.alpn.clone().unwrap_or_default()),
            EField::TlsJa4 => Val::Owned(self.tls?.ja4.clone().unwrap_or_default()),
        })
    }
}

fn str_test(p: &Pred, s: &str) -> bool {
    match p {
        Pred::StrEq(x) => s == x,
        Pred::StrIn(v) => v.iter().any(|x| x == s),
        Pred::Glob(v) => v.iter().any(|x| path_matches(x, s)),
        Pred::Under(v) => under_any(v, s),
        Pred::StartsWith(v) => v.iter().any(|x| s.starts_with(x.as_str())),
        Pred::EndsWith(v) => v.iter().any(|x| s.ends_with(x.as_str())),
        Pred::Contains(v) => v.iter().any(|x| s.contains(x.as_str())),
        Pred::IContains(v) => {
            let l = s.to_lowercase();
            v.iter().any(|x| l.contains(x.as_str()))
        }
        Pred::Matches(r) => r.is_match(s),
        _ => false,
    }
}

fn test(p: &Pred, v: &Val) -> bool {
    match v {
        Val::Str(s) => str_test(p, s),
        Val::Owned(s) => str_test(p, s),
        Val::Strs(list) => list.iter().any(|s| str_test(p, s)),
        Val::Int(n) => match p {
            Pred::IntCmp(op, x) => match op {
                Op::Eq => n == x,
                Op::Lt => n < x,
                Op::Le => n <= x,
                Op::Gt => n > x,
                Op::Ge => n >= x,
                _ => false,
            },
            Pred::IntIn(v) => v.contains(n),
            _ => false,
        },
        Val::Bool(b) => matches!(p, Pred::BoolEq(x) if x == b),
    }
}

/// Evaluates `c`. `captures` collects the parent or ancestor
/// processes, with their paths, that made a positive match; entries from branches that did
/// not contribute to the result are removed.
pub fn eval(c: &Cond, s: &mut Subject, captures: &mut Vec<(ProcessKey, String)>) -> bool {
    match c {
        Cond::And(v) => {
            let mark = captures.len();
            for x in v {
                if !eval(x, s, captures) {
                    captures.truncate(mark);
                    return false;
                }
            }
            true
        }
        Cond::Or(v) => {
            for x in v {
                let mark = captures.len();
                if eval(x, s, captures) {
                    return true;
                }
                captures.truncate(mark);
            }
            false
        }
        Cond::Not(x) => {
            let mark = captures.len();
            let r = eval(x, s, captures);
            captures.truncate(mark);
            !r
        }
        Cond::Test(FieldId::Ev(f), p) => s.ev_val(*f).is_some_and(|v| test(p, &v)),
        Cond::Test(FieldId::Proc(scope, f), p) => match scope {
            Scope::Subject if *f == PField::Cmdline => match s.current {
                Some(v) => str_test(p, s.cmdline.get_or_init(|| v.argv.join(" "))),
                None => false,
            },
            Scope::Subject => s.current.is_some_and(|v| s.proc_test(&v, *f, p)),
            Scope::Prior => s.prior.is_some_and(|v| s.proc_test(&v, *f, p)),
            Scope::Parent | Scope::Ancestors(_) => {
                let hops = if let Scope::Ancestors(n) = scope { *n } else { 1 };
                let lineage: Vec<&Process> = s.lineage().iter().take(hops).copied().collect();
                for anc in lineage {
                    let view = View::of(anc);
                    if s.proc_test(&view, *f, p) {
                        if let Some(img) = view.image {
                            captures.push((anc.key, img.path.clone()));
                        }
                        return true;
                    }
                }
                false
            }
        },
    }
}
