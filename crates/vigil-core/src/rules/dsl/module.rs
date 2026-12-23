// SPDX-License-Identifier: Apache-2.0
//! The rule-language module. It keeps the name `behaviour` of the phase 1A
//! module it replaces, so proposals and decision logs read the same.

use super::check::{CompiledRule, On, Resp, RuleSet, RuleState, ShellLists};
use super::eval::{eval, is_shell, Subject, View};
use super::script::runs_script;
use crate::tree::ProcessTree;
use crate::module::{Ctx, Finding, Manifest, Module, Profile};
use vigil_arbiter::{ActionKind, Level, Proposal, Target};
use vigil_proto::{Event, EventKind, Image, NetEvent, Verdict};

pub const MODULE: &str = "behaviour";
const PROPOSES: &[ActionKind] =
    &[ActionKind::Notify, ActionKind::FreezeProcess, ActionKind::KillProcessTree, ActionKind::DenyExec, ActionKind::DenyBind, ActionKind::BlockAddr, ActionKind::QuarantineFile];

/// Shells running scripts above a program that read a secret: how many are
/// stopped with it.
const SCRIPT_HOPS: usize = 4;

pub struct DslModule {
    set: RuleSet,
    manifest: Manifest,
    dns_data: crate::rules::dns_data::DnsData,
    sweep: crate::rules::sweep::Sweep,
}

fn proposal(action: ActionKind, target: Target) -> Proposal {
    Proposal { module: MODULE.into(), action, target, rule_ceiling: Level::Full }
}

/// The peer of a connect that may be blocked (review 2A): a public TCP peer
/// outside other network namespaces, never a DNS server (port 53 is
/// contacted before every connect by name), as its canonical address
/// (IPv4-mapped IPv6 as IPv4), and never inside NAT64 or Teredo prefixes,
/// whose /64 covers far more than one host.
fn blockable(n: &vigil_proto::NetEvent) -> Option<std::net::IpAddr> {
    if n.proto != vigil_proto::Proto::Tcp || n.other_net_ns || n.port == 53 {
        return None;
    }
    public_host(n.addr)
}

/// A public address that stands for one host (IPv6: one /64).
pub(crate) fn public_host(a: std::net::IpAddr) -> Option<std::net::IpAddr> {
    let a = a.to_canonical();
    if let std::net::IpAddr::V6(v6) = a {
        let s = v6.segments();
        let nat64 = s[0] == 0x64 && s[1] == 0xff9b;
        let teredo = s[0] == 0x2001 && s[1] == 0;
        if nat64 || teredo || s[..4] == [0, 0, 0, 0] {
            return None;
        }
    }
    crate::rules::net::is_public(a).then_some(a)
}

/// System binaries, libraries and the dynamic loader are never exec-denied:
/// a deny also refuses executable mappings (phase 1H), so denying `ld.so`
/// or libc would stop every new program on the machine (review 1H I1).
pub(crate) fn system_file(path: &str) -> bool {
    const DIRS: [&str; 10] = ["/usr/lib/", "/usr/lib64/", "/usr/lib32/", "/usr/libexec/", "/lib/", "/lib64/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"];
    let base = path.rsplit('/').next().unwrap_or(path);
    DIRS.iter().any(|d| path.starts_with(d)) || base.starts_with("ld-linux") || base.starts_with("ld-musl") || base.starts_with("libc.so")
}

impl DslModule {
    pub fn new(set: RuleSet) -> DslModule {
        DslModule { set, manifest: Manifest { name: MODULE, version: env!("CARGO_PKG_VERSION"), proposes: PROPOSES, max_level: Level::Full }, dns_data: Default::default(), sweep: Default::default() }
    }

    pub fn rules(&self) -> &RuleSet {
        &self.set
    }

    fn finding(r: &CompiledRule, shell: &ShellLists, ev: &Event, image: Option<&Image>, captures: Vec<(vigil_proto::ProcessKey, String)>, tree: &ProcessTree, profile: Profile) -> Finding {
        let subject = ev.process.key();
        let root = if r.with_ancestor { captures.first().map(|(k, _)| *k).or_else(|| tree.fetched_root(subject)).unwrap_or(subject) } else { subject };
        let mut targets = vec![subject];
        targets.extend(tree.descendants(subject));
        // Whoever has its memory or its descriptors goes on with what it
        // got. Not at an exec: that is where the sharing ends.
        let joined = if matches!(ev.kind, EventKind::Exec(_)) { subject } else { tree.joined_root(subject) };
        if joined != subject {
            let live = tree.get(joined).is_some_and(|p| p.exited_at_ns.is_none());
            for k in live.then_some(joined).into_iter().chain(tree.descendants(joined)) {
                if !targets.contains(&k) {
                    targets.push(k);
                }
            }
        }
        if root != subject {
            let live = tree.get(root).is_some_and(|p| p.exited_at_ns.is_none());
            for k in live.then_some(root).into_iter().chain(tree.descendants(root)) {
                if !targets.contains(&k) {
                    targets.push(k);
                }
            }
        }
        // `cat` that read a secret is gone before it can be frozen; the script
        // that started it goes on. A session's start
        // script has the whole session below it, so not as a target.
        let mut scripts = Vec::new();
        if matches!(&ev.kind, EventKind::FileAccess(f) if !f.write) {
            for p in tree.ancestors(root, SCRIPT_HOPS) {
                let v = View::of(p);
                if !v.program().is_some_and(|x| is_shell(shell, x, v.argv)) || !(p.interpreter.is_some() || runs_script(v.argv)) {
                    break;
                }
                if p.exited_at_ns.is_none() {
                    scripts.push(p.key);
                }
            }
        }
        let responses = match (&r.respond_desktop, profile) {
            (Some(d), Profile::Desktop) => d,
            _ => &r.respond,
        };
        // An unknown program (its fork or exec event was lost) fails every
        // `not trusted_exe ~ …` exemption: report it, never contain it.
        let responses: &[Resp] = if image.is_none() || r.state == RuleState::NotifyOnly { &[Resp::Notify] } else { responses };
        let mut f = Finding {
            rule_id: r.id,
            severity: r.severity,
            subject,
            files: Vec::new(),
            ports: Vec::new(),
            proposals: Vec::new(),
            evidence: Vec::new(),
            second_signal: r.second_signal,
            scripts,
        };
        if let Some(i) = image {
            f.evidence.push(("image".into(), i.path.clone()));
        }
        match &ev.kind {
            // Evidence is stored: mask secrets (the rule matched the raw argv).
            EventKind::Exec(x) => f.evidence.push(("argv".into(), vigil_store::redact::redact_argv(&x.argv).join(" "))),
            EventKind::Connect(n) => f.evidence.push(("remote".into(), format!("{}:{}", n.addr, n.port))),
            EventKind::Dns(d) => f.evidence.push(("dns".into(), format!("{} via {}", d.name, d.server))),
            EventKind::Tls(t) => f.evidence.push(("tls".into(), format!("{} at {}:{}", t.sni.as_deref().unwrap_or("-"), t.addr, t.port))),
            EventKind::FileAccess(fa) => {
                f.evidence.push(("file".into(), fa.path.clone()));
                f.evidence.push(("class".into(), fa.class.clone()));
                if fa.denied {
                    f.evidence.push(("open".into(), "refused by the kernel, nothing was read".into()));
                }
                if fa.write {
                    f.evidence.push(("change".into(), if fa.op == vigil_proto::FileOp::Open { "write" } else { fa.op.name() }.into()));
                }
            }
            EventKind::FileChurn(c) => f.evidence.push(("files destroyed".into(), format!("{} ({})", c.files, c.kinds.join(", ")))),
            EventKind::PrivilegeJump(j) => f.evidence.push(("privilege".into(), format!("root, was uid {}", j.from_uid))),
            EventKind::MemoryAccess(m) => {
                let exe = tree.get(m.target).and_then(|p| p.image.as_ref()).map_or("?", |i| i.path.as_str());
                f.evidence.push(("memory of".into(), format!("{exe} (pid {})", m.target.pid)));
            }
            EventKind::BpfLoad(b) => f.evidence.push(("bpf program".into(), format!("{} (type {})", b.name, b.prog_type))),
            EventKind::ModuleLoad(m) => f.evidence.push(("module".into(), m.image.as_ref().map_or("from memory".into(), |i| i.path.clone()))),
            EventKind::Bind(n) | EventKind::Listen(n) => {
                f.evidence.push(("listen".into(), format!("{}:{}", n.addr, n.port)));
                if n.port != 0 {
                    f.ports.push((n.proto, n.port));
                }
            }
            _ => {}
        }
        let mut seen = Vec::new();
        for (_, c) in captures {
            if !seen.contains(&c) {
                f.evidence.push(("ancestor".into(), c.clone()));
                seen.push(c);
            }
        }
        for resp in responses {
            match resp {
                Resp::Notify => f.proposals.push(proposal(ActionKind::Notify, Target::None)),
                // Done already, in the kernel (`Engine::guards`).
                Resp::Refuse => {}
                Resp::Freeze => f.proposals.push(proposal(ActionKind::FreezeProcess, Target::Processes(targets.clone()))),
                Resp::Kill => f.proposals.push(proposal(ActionKind::KillProcessTree, Target::Processes(targets.clone()))),
                // From a private mount namespace the path may disguise a
                // system binary, and a memfd has no file to deny.
                // Only files in user-writable directories; never a path from
                // a private mount namespace, a memfd or a deleted file.
                Resp::Quarantine => {
                    if let Some(i) = image.filter(|i| !i.flags.other_mnt_ns && !i.flags.memfd && !i.flags.unlinked && !i.path_truncated && !system_file(&i.path)) {
                        f.proposals.push(proposal(ActionKind::QuarantineFile, Target::File(i.file.clone())));
                        if !f.files.contains(&i.file) {
                            f.files.push(i.file.clone());
                        }
                    }
                }
                Resp::DenyExec => {
                    if let Some(i) = image.filter(|i| !i.flags.other_mnt_ns && !i.flags.memfd && !system_file(&i.path)) {
                        f.proposals.push(proposal(ActionKind::DenyExec, Target::File(i.file.clone())));
                        f.files.push(i.file.clone());
                    }
                }
                // Port 0 asks for an ephemeral port: denying it would break
                // every explicit bind(…:0) on the system.
                Resp::DenyBind => {
                    if let EventKind::Bind(n) = &ev.kind {
                        if n.port != 0 {
                            f.proposals.push(proposal(ActionKind::DenyBind, Target::Port(n.proto, n.port)));
                        }
                    }
                }
                // Public addresses only: blocking a LAN, loopback or
                // link-local address could cut the owner off; a socket in
                // another network namespace is not the host's traffic.
                Resp::BlockRemote => {
                    if let EventKind::Connect(n) = &ev.kind {
                        if let Some(a) = blockable(n) {
                            f.proposals.push(proposal(ActionKind::BlockAddr, Target::Addr(a)));
                        }
                    }
                }
            }
        }
        if f.proposals.is_empty() {
            f.proposals.push(proposal(ActionKind::Notify, Target::None));
        }
        f
    }
}

impl Module for DslModule {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn judge_running(&mut self, key: vigil_proto::ProcessKey, ctx: &mut Ctx) -> Vec<Finding> {
        let tree = ctx.tree;
        let Some(p) = tree.get(key) else { return Vec::new() };
        let Some(img) = p.image.as_ref() else { return Vec::new() };
        if !self.set.rules().iter().any(|r| r.on == On::Exec && r.at_start) {
            return Vec::new();
        }
        // The snapshot as an exec event, for evidence and targets.
        let ev = Event {
            schema: vigil_proto::SCHEMA_VERSION.to_string(),
            seq: 0,
            boot_ns: ctx.now_ns,
            process: vigil_proto::ProcessRef { pid: key.pid, tid: key.pid, start_time_ns: key.start_time_ns, uid: p.uid, gid: 0, cgroup_id: p.cgroup_id, comm: String::new() },
            kind: EventKind::Exec(vigil_proto::ExecEvent {
                filename: img.path.clone(),
                image: img.clone(),
                interpreter: p.interpreter.clone(),
                argv: p.argv.clone(),
                argv_truncated: p.argv_truncated,
                parent: p.parent.unwrap_or(key),
                verdict: Verdict::Allowed,
                stdin: p.stdio.0,
                stdout: p.stdio.1,
            }),
        };
        let mut s = Subject::new(tree, ctx.cgroups, &self.set.shell, ctx.profile, key, p.parent, p.cgroup_id, Some(View::of(p)), None, None, None, false);
        let mut hits = Vec::new();
        for (i, r) in self.set.rules().iter().enumerate() {
            if r.on != On::Exec || !r.at_start {
                continue;
            }
            let mut captures = Vec::new();
            if eval(&r.cond, &mut s, &mut captures) {
                hits.push((i, captures));
            }
        }
        drop(s);
        hits.into_iter()
            .map(|(i, c)| {
                let mut f = Self::finding(&self.set.rules()[i], &self.set.shell, &ev, Some(img), c, tree, ctx.profile);
                // Already running: report, never contain (spec 1G).
                f.proposals = vec![proposal(ActionKind::Notify, Target::None)];
                f.files.clear();
                f.ports.clear();
                f.evidence.push(("seen".into(), "running at start".into()));
                f
            })
            .collect()
    }

    fn on_event(&mut self, ev: &Event, ctx: &mut Ctx) -> Vec<Finding> {
        let key = ev.process.key();
        let tree = ctx.tree;
        let (on, net): (On, Option<&NetEvent>) = match &ev.kind {
            EventKind::Exec(x) if x.verdict == Verdict::Allowed => (On::Exec, None),
            EventKind::Connect(n) if n.verdict == Verdict::Allowed => (On::Connect, Some(n)),
            EventKind::Bind(n) if n.verdict == Verdict::Allowed => (On::Bind, Some(n)),
            EventKind::Listen(n) => (On::Listen, Some(n)),
            EventKind::FileAccess(_) => (On::FileAccess, None),
            EventKind::Dns(_) => (On::Dns, None),
            EventKind::Tls(_) => (On::Tls, None),
            EventKind::FileChurn(_) => (On::FileChurn, None),
            EventKind::ModuleLoad(_) => (On::ModuleLoad, None),
            EventKind::PrivilegeJump(_) => (On::PrivilegeJump, None),
            EventKind::MemoryAccess(_) => (On::MemoryAccess, None),
            EventKind::BpfLoad(_) => (On::BpfLoad, None),
            _ => return Vec::new(),
        };
        // DNS servers and TLS peers answer the remote.* fields.
        let peer = match &ev.kind {
            EventKind::Dns(d) => Some((d.server, d.port, vigil_proto::Proto::Udp)),
            EventKind::Tls(t) => Some((t.addr, t.port, vigil_proto::Proto::Tcp)),
            _ => None,
        };
        let peer_net = peer.map(|(addr, port, proto)| NetEvent {
            family: if addr.is_ipv4() { vigil_proto::Family::Inet } else { vigil_proto::Family::Inet6 },
            addr,
            port,
            proto,
            verdict: Verdict::Allowed,
            other_net_ns: false,
            suppressed: 0,
            rate_limited: false,
        });
        let net = net.or(peer_net.as_ref());
        let file = match &ev.kind {
            EventKind::FileAccess(f) => Some(f),
            _ => None,
        };
        if !self.set.rules().iter().any(|r| r.on == on) {
            return Vec::new();
        }
        let dns_data = match &ev.kind {
            EventKind::Dns(d) => self.dns_data.ask(d, ev.boot_ns),
            _ => 0,
        };
        let prior_proc = tree.get(key);
        let sweep = match &ev.kind {
            EventKind::Connect(n) if n.proto == vigil_proto::Proto::Tcp => {
                // Below PID 1 stand programs that have nothing in common.
                let parent = prior_proc.and_then(|p| p.parent).filter(|p| p.pid > 1);
                self.sweep.connect(std::iter::once(key).chain(parent), n.addr, n.port, ev.boot_ns)
            }
            _ => (0, 0),
        };
        let (current, prior, exec_parent, reexec) = match &ev.kind {
            EventKind::Exec(x) => {
                let cur = View { image: Some(&x.image), interpreter: x.interpreter.as_ref(), script: None, argv: &x.argv, argv_truncated: x.argv_truncated, uid: ev.process.uid, fetched: prior_proc.is_some_and(|p| p.fetched), stdio: (x.stdin, x.stdout) };
                let same = |p: &crate::tree::Process| {
                    p.image.as_ref().is_some_and(|i| i.file.same_inode(&x.image.file))
                };
                let parent = prior_proc.and_then(|p| p.parent).or(Some(x.parent)).and_then(|pk| tree.get(pk));
                let reexec = prior_proc.is_some_and(same) || parent.is_some_and(same);
                (Some(cur), prior_proc.map(View::of), Some(x.parent), reexec)
            }
            _ => (prior_proc.map(View::of), None, None, false),
        };
        let image = current.and_then(|v| v.image);
        let mut s = Subject::new(tree, ctx.cgroups, &self.set.shell, ctx.profile, key, exec_parent, ev.process.cgroup_id, current, prior, net, file, reexec);
        if let EventKind::Dns(d) = &ev.kind {
            (s.dns, s.dns_data) = (Some(d), dns_data);
        }
        s.sweep = sweep;
        if let EventKind::Tls(t) = &ev.kind {
            s.tls = Some(t);
        }
        if let EventKind::FileChurn(c) = &ev.kind {
            s.churn = Some(c);
        }
        if let EventKind::ModuleLoad(x) = &ev.kind {
            s.module = Some(x);
        }
        match &ev.kind {
            EventKind::PrivilegeJump(j) => s.jump = Some(j),
            EventKind::MemoryAccess(x) => s.target = Some(x.target),
            EventKind::BpfLoad(b) => s.bpf = Some(b),
            _ => {}
        }
        let mut hits = Vec::new();
        for (i, r) in self.set.rules().iter().enumerate() {
            if r.on != on {
                continue;
            }
            let mut captures = Vec::new();
            if eval(&r.cond, &mut s, &mut captures) {
                hits.push((i, captures));
            }
        }
        drop(s);
        hits.into_iter()
            .map(|(i, c)| {
                let mut f = Self::finding(&self.set.rules()[i], &self.set.shell, ev, image, c, tree, ctx.profile);
                if sweep.0 > 0 {
                    f.evidence.push(("addresses".into(), format!("{} on this port within a minute", sweep.0)));
                }
                if sweep.1 > 0 {
                    f.evidence.push(("ports".into(), format!("{} of this address within a minute", sweep.1)));
                }
                if dns_data > 0 {
                    f.evidence.push(("data in names".into(), format!("about {dns_data} characters under this domain within an hour")));
                }
                f
            })
            .collect()
    }
}
