// SPDX-License-Identifier: Apache-2.0
//! Human output. Everything that can carry attacker-controlled text (argv,
//! paths, evidence, summaries) goes through [`escape_untrusted`], so a
//! process cannot inject terminal escape sequences into an admin's terminal.

use serde_json::Value;
use vigil_proto::ipc::{Action, ActionEntry, CaseSummary, ExceptionEntry, FromCore, Mode, PortEntry, RuleInfo, StatusReport};
use vigil_proto::{Event, EventKind};

/// Unicode format characters that reorder or hide text: bidi embeddings,
/// overrides and isolates, zero-width characters, the BOM.
fn is_invisible_format(c: char) -> bool {
    matches!(c,
        '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
        | '\u{feff}' | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}')
}

/// Control characters (C0, DEL, C1) become `\xNN` per UTF-8 byte; bidi and
/// invisible format characters become `\u{NNNN}`, so a file name cannot
/// display reversed or hide parts of itself.
pub fn escape_untrusted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '\\' {
            out.push_str("\\\\");
        } else if is_invisible_format(c) {
            out.push_str(&format!("\\u{{{:04x}}}", c as u32));
        } else if c.is_control() {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("\\x{b:02x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn mode_name(m: Mode) -> &'static str {
    match m {
        Mode::Shadow => "shadow",
        Mode::Enforce => "enforce",
    }
}

pub fn render_status(s: &StatusReport) -> String {
    let mut out = format!(
        "mode: {}\nprofile: {}\nevents/s: {:.1}\ndrops: {} (critical: {})\nlag: {} ms\nopen cases: {}\n{}",
        mode_name(s.mode),
        escape_untrusted(&s.profile),
        s.events_per_sec,
        s.drops,
        s.drops_critical,
        s.lag_ms,
        s.open_cases,
        if s.held > 0 { format!("held actions: {} (vigil actions, sudo vigil approve <id>)\n", s.held) } else { String::new() }
    );
    out.push_str(&format!("watched files: {}\n", s.watched_files));
    for o in &s.watch_overflow {
        out.push_str(&format!("warning: watch cap reached in {} (decoy files may hide credentials there)\n", escape_untrusted(o)));
    }
    let total: u64 = s.processes.iter().map(|p| p.rss_kb).sum();
    out.push_str(&format!("{:<16} {:>8} {:>10} {:>6}\n", "process", "pid", "rss", "cpu"));
    for p in &s.processes {
        out.push_str(&format!(
            "{:<16} {:>8} {:>10} {:>6}\n",
            escape_untrusted(&p.name),
            p.pid,
            format!("{:.1} MiB", p.rss_kb as f64 / 1024.0),
            format!("{:.1}%", p.cpu_percent)
        ));
    }
    out.push_str(&format!("total rss: {:.1} MiB\n", total as f64 / 1024.0));
    out
}

pub fn render_event(e: &Event) -> String {
    format!("{:>14} pid {:>7} uid {:>5} {}", e.boot_ns / 1_000_000, e.process.pid, e.process.uid, event_text(e))
}

/// What a process did to a watched file.
pub fn file_verb(f: &vigil_proto::FileAccessEvent) -> &'static str {
    use vigil_proto::FileOp;
    match f.op {
        _ if f.denied => "was refused",
        FileOp::Open if f.write => "writes",
        FileOp::Open => "reads",
        FileOp::Rename => "renames a file to",
        FileOp::Link | FileOp::Symlink => "links",
        FileOp::Mkdir => "creates directory",
        FileOp::Rights => "gives rights to",
    }
}

/// What happened, without when and who.
pub fn event_text(e: &Event) -> String {
    match &e.kind {
        EventKind::Exec(x) => format!("exec {} [{}] {}", escape_untrusted(&x.image.path), format!("{:?}", x.verdict).to_lowercase(), escape_untrusted(&x.argv.join(" "))),
        EventKind::Connect(n) => format!("connect {}:{} {:?}", n.addr, n.port, n.proto),
        EventKind::Bind(n) => format!("bind {}:{} {:?} [{}]", n.addr, n.port, n.proto, format!("{:?}", n.verdict).to_lowercase()),
        EventKind::Fork(f) => format!("fork child {}", f.child.pid),
        EventKind::Exit(x) => format!("exit {}", x.exit_code),
        EventKind::Snapshot(s) => format!("running {} {}", escape_untrusted(&s.image.path), escape_untrusted(&s.argv.join(" "))),
        EventKind::FileIdentity(_) => "file identity".into(),
        EventKind::Listen(n) => format!("listen {}:{} {:?}", n.addr, n.port, n.proto),
        EventKind::Listener(n) => format!("listening {}:{} {:?}", n.addr, n.port, n.proto),
        EventKind::RawSocket(r) => format!("raw socket family {} type {} protocol {}", r.socket_family, r.sock_type, r.protocol),
        EventKind::SocketFilter(s) => format!("socket filter attached (option {}) family {}", s.optname, s.socket_family),
        EventKind::FileAccess(f) => format!("{} {} [{}]", crate::render::file_verb(f), escape_untrusted(&f.path), escape_untrusted(&f.class)),
        EventKind::FileChurn(c) => format!("read and destroyed {} files ({})", c.files, escape_untrusted(&c.kinds.join(", "))),
        EventKind::ModuleLoad(m) => match &m.image {
            Some(i) => format!("loads kernel module {}", escape_untrusted(&i.path)),
            None => "loads a kernel module from memory".into(),
        },
        EventKind::PrivilegeJump(j) => format!("became root inside the kernel (was uid {})", j.from_uid),
        EventKind::MemoryAccess(m) => format!("opened the memory of pid {}", m.target.pid),
        EventKind::Cgroup(c) => format!("new cgroup {}", escape_untrusted(&c.path)),
        EventKind::BpfLoad(b) => format!("loads BPF program {} (type {})", escape_untrusted(&b.name), b.prog_type),
        EventKind::Tamper(t) => match t.op {
            vigil_proto::TamperOp::Signal => format!("REFUSED signal {} to Vigil pid {}", t.detail, t.target_pid),
            vigil_proto::TamperOp::Ptrace => format!("REFUSED ptrace mode {} to Vigil pid {}", t.detail, t.target_pid),
            vigil_proto::TamperOp::Bpf => format!("REFUSED access to Vigil BPF object {}", t.detail),
            vigil_proto::TamperOp::Cgroup if t.detail == 0 => "REFUSED write to a control file of Vigil's cgroup".into(),
            vigil_proto::TamperOp::Cgroup => format!("moved Vigil pid {} to another cgroup", t.target_pid),
            vigil_proto::TamperOp::Limit => format!("REFUSED new limits or priority for Vigil pid {}", t.target_pid),
        },
        EventKind::MapDenied(m) => format!("DENIED executable mapping of {} (inode {})", escape_untrusted(&m.name), m.file.ino),
        EventKind::Dns(d) => format!("dns {} type {} via {}", escape_untrusted(&d.name), d.qtype, d.server),
        EventKind::Tls(t) => format!(
            "tls {} {}:{} alpn {} ja4 {}",
            escape_untrusted(t.sni.as_deref().unwrap_or("-")),
            t.addr,
            t.port,
            escape_untrusted(t.alpn.as_deref().unwrap_or("-")),
            t.ja4.as_deref().unwrap_or("-")
        ),
    }
}

pub fn render_ports(ports: &[PortEntry]) -> String {
    if ports.is_empty() {
        return "no listeners\n".into();
    }
    let mut out = format!("{:<5} {:<40} {:<11} {:<8} {:<8} {}\n", "proto", "address", "class", "blocked", "pids", "executable");
    for p in ports {
        let addr = match p.addr {
            std::net::IpAddr::V6(a) => format!("[{a}]:{}", p.port),
            a => format!("{a}:{}", p.port),
        };
        out.push_str(&format!(
            "{:<5} {:<40} {:<11} {:<8} {:<8} {}\n",
            format!("{:?}", p.proto).to_lowercase(),
            addr,
            escape_untrusted(&p.class),
            if p.blocked { "yes" } else { "" },
            p.pids.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","),
            escape_untrusted(p.exe.as_deref().unwrap_or("?"))
        ));
    }
    out
}

/// One action in plain words.
pub fn describe_action(a: &Action, turkish: bool) -> String {
    let pids = |t: &[vigil_proto::ProcessKey]| t.iter().map(|k| k.pid.to_string()).collect::<Vec<_>>().join(",");
    let proto = |p: &vigil_proto::Proto| format!("{p:?}").to_lowercase();
    match (a, turkish) {
        (Action::FreezeProcess { targets, scripts }, false) => format!("freeze pid {}", pids(&[&targets[..], scripts].concat())),
        (Action::FreezeProcess { targets, scripts }, true) => format!("pid {} dondur", pids(&[&targets[..], scripts].concat())),
        (Action::KillProcessTree { targets }, false) => format!("kill pid {} and its children", pids(targets)),
        (Action::KillProcessTree { targets }, true) => format!("pid {} ve alt süreçlerini öldür", pids(targets)),
        (Action::DenyExec { file }, false) => format!("deny running file {}:{}", file.dev, file.ino),
        (Action::DenyExec { file }, true) => format!("{}:{} dosyasının çalışmasını engelle", file.dev, file.ino),
        (Action::DenyBind { proto: p, port }, false) => format!("deny binding {}/{port}", proto(p)),
        (Action::DenyBind { proto: p, port }, true) => format!("{}/{port} bağlamayı engelle", proto(p)),
        (Action::BlockPort { proto: p, port }, false) => format!("block {}/{port}", proto(p)),
        (Action::BlockPort { proto: p, port }, true) => format!("{}/{port} portunu kapat", proto(p)),
        (Action::BlockAddr { addr }, false) => format!("block address {addr}"),
        (Action::BlockAddr { addr }, true) => format!("{addr} adresini engelle"),
        (Action::BlockSource { addr }, false) => format!("block connections from {addr}"),
        (Action::BlockSource { addr }, true) => format!("{addr} adresinden gelen bağlantıları engelle"),
        (Action::DenyNet { path, .. }, false) => format!("keep {} off the network", escape_untrusted(path)),
        (Action::DenyNet { path, .. }, true) => format!("{} programının ağını kes", escape_untrusted(path)),
        (Action::QuarantineFile { path, .. }, false) => format!("quarantine {}", escape_untrusted(path)),
        (Action::QuarantineFile { path, .. }, true) => format!("{} dosyasını karantinaya al", escape_untrusted(path)),
    }
}

pub fn render_actions(actions: &[ActionEntry]) -> String {
    if actions.is_empty() {
        return "no actions
".into();
    }
    let mut out = format!("{:<22} {:<6} {:<13} {}
", "id", "case", "status", "action");
    for a in actions {
        out.push_str(&format!("{:<22} {:<6} {:<13} {}
", escape_untrusted(&a.id), a.case, escape_untrusted(&a.status), describe_action(&a.action, false)));
    }
    out
}

pub fn render_exceptions(list: &[ExceptionEntry]) -> String {
    if list.is_empty() {
        return "no exceptions
".into();
    }
    let mut out = format!("{:<4} {:<28} {:<6} {:<7} {}
", "id", "rule", "hits", "pinned", "program (note)");
    for e in list {
        let note = if e.note.is_empty() { String::new() } else { format!(" ({})", escape_untrusted(&e.note)) };
        out.push_str(&format!(
            "{:<4} {:<28} {:<6} {:<7} {}{}
",
            e.id,
            escape_untrusted(&e.rule),
            e.hits,
            if e.file.is_some() { "pinned" } else { "" },
            escape_untrusted(&e.exe),
            note
        ));
    }
    out
}

/// Programs by last use, with their newest places.
pub fn render_net(programs: &[vigil_proto::ipc::NetProgram], turkish: bool) -> String {
    const PLACES: usize = 8;
    if programs.is_empty() {
        return if turkish { "vigil-core başladığından beri ağ kullanan program yok\n" } else { "no program used the network since vigil-core started\n" }.into();
    }
    let mut out = String::new();
    for p in programs {
        out.push_str(&escape_untrusted(&p.program));
        if p.runs_as != p.program {
            out.push_str(&format!(" ({})", escape_untrusted(&p.runs_as)));
        }
        match (p.blocked, turkish) {
            (true, false) => out.push_str("  [kept off the network]"),
            (true, true) => out.push_str("  [ağı kesik]"),
            _ => {}
        }
        out.push('\n');
        for x in p.places.iter().take(PLACES) {
            let proto = format!("{:?}", x.proto).to_lowercase();
            out.push_str(&format!("  {:>6}  {} {proto}/{}\n", x.count, escape_untrusted(&x.name), x.port));
        }
        if p.places.len() > PLACES {
            let n = p.places.len() - PLACES;
            out.push_str(&if turkish { format!("          ve {n} yer daha\n") } else { format!("          and {n} more\n") });
        }
    }
    out
}

/// One block per service: what it runs, where it connects, and whether
/// something new would be told already.
pub fn render_habits(services: &[vigil_proto::ipc::HabitEntry], turkish: bool) -> String {
    let t = |en: &'static str, tr: &'static str| if turkish { tr } else { en };
    if services.is_empty() {
        return t("nothing learned yet\n", "henüz bir şey öğrenilmedi\n").into();
    }
    let state = |left: Option<u32>| match left {
        None => t("changes all the time, never told", "sürekli değişiyor, bildirilmez").to_string(),
        Some(0) => t("anything new is told", "yeni olan bildirilir").to_string(),
        Some(n) if turkish => format!("öğreniliyor, {n} gün kaldı"),
        Some(n) => format!("learning, {n} days left"),
    };
    let mut out = String::new();
    for s in services {
        out.push_str(&format!("{}\n", escape_untrusted(&s.service)));
        for (name, left, list) in [(t("runs", "çalıştırdığı"), s.programs_days_left, &s.programs), (t("connects to", "bağlandığı"), s.connections_days_left, &s.connections)] {
            out.push_str(&format!("  {name} ({})\n", state(left)));
            for x in list {
                out.push_str(&format!("    {}\n", escape_untrusted(x)));
            }
        }
    }
    out
}

/// One line per rule; a rule changed by a local file names that file.
pub fn render_rules(rules: &[RuleInfo], turkish: bool) -> String {
    let mut out = format!("{:<34} {:<12} {:<9} {:<12} {}\n", "rule", "state", "severity", "on", "title");
    for r in rules {
        let title = if turkish { &r.title_tr } else { &r.title };
        let from = if r.state == "default" { String::new() } else { format!(" [{}]", escape_untrusted(&r.source)) };
        out.push_str(&format!(
            "{:<34} {:<12} {:<9} {:<12} {}{}\n",
            escape_untrusted(&r.id),
            escape_untrusted(&r.state),
            escape_untrusted(&r.severity),
            escape_untrusted(&r.on),
            escape_untrusted(title),
            from
        ));
    }
    out
}

pub fn render_cases(cases: &[CaseSummary]) -> String {
    if cases.is_empty() {
        return "no cases\n".into();
    }
    let mut out = format!("{:>6} {:<9} {:>7}  {:<24} {}\n", "case", "severity", "actions", "updated", "rules");
    for c in cases {
        out.push_str(&format!(
            "{:>6} {:<9} {:>7}  {:<24} {}\n",
            c.id,
            escape_untrusted(&c.severity),
            c.actions,
            escape_untrusted(&c.updated),
            escape_untrusted(&c.rules.join(", "))
        ));
    }
    out
}

fn s(v: &Value) -> String {
    match v {
        Value::String(x) => escape_untrusted(x),
        Value::Null => String::new(),
        other => escape_untrusted(&other.to_string()),
    }
}

pub fn render_case(c: &Value) -> String {
    let mut out = format!("case {} — {} — updated {}\n", s(&c["id"]), s(&c["severity"]), s(&c["updated"]));
    out.push_str("findings:\n");
    for f in c["findings"].as_array().into_iter().flatten() {
        out.push_str(&format!("  {} ({}) pid {}\n", s(&f["rule_id"]), s(&f["severity"]), s(&f["subject"]["pid"])));
        if let Some(ev) = f["evidence"].as_object() {
            for (k, v) in ev {
                out.push_str(&format!("    {}: {}\n", escape_untrusted(k), s(v)));
            }
        }
    }
    out.push_str("actions:\n");
    let actions = c["actions"].as_array().cloned().unwrap_or_default();
    if actions.is_empty() {
        out.push_str("  none\n");
    }
    for a in actions {
        out.push_str(&format!("  {} {} [{}]\n", s(&a["id"]), s(&a["action"]["action"]), s(&a["status"])));
    }
    out
}

pub fn render_decision(d: &Value, turkish: bool) -> String {
    let summary = if turkish { &d["summary"]["tr"] } else { &d["summary"]["en"] };
    let case = if d["case_id"].is_null() { String::new() } else { format!(" case {}", s(&d["case_id"])) };
    format!("#{} {} {}{}: {}", s(&d["seq"]), s(&d["time"]), s(&d["kind"]), case, s(summary))
}

/// Renders every reply; `json` prints each reply as one raw JSON line.
pub fn render_replies(replies: &[FromCore], json: bool) -> String {
    render_replies_lang(replies, json, false)
}

pub fn render_replies_lang(replies: &[FromCore], json: bool, turkish: bool) -> String {
    let mut out = String::new();
    for r in replies {
        if json {
            out.push_str(&serde_json::to_string(r).expect("serialises"));
            out.push('\n');
            continue;
        }
        match r {
            FromCore::Unknown | FromCore::Start { .. } => {}
            FromCore::Status { status } => out.push_str(&render_status(status)),
            FromCore::Event { event } => out.push_str(&(render_event(event) + "\n")),
            FromCore::Cases { cases } => out.push_str(&render_cases(cases)),
            FromCore::Case { case } => out.push_str(&render_case(case)),
            FromCore::Decision { record } => out.push_str(&(render_decision(record, turkish) + "\n")),
            FromCore::Verify { records, first_bad, removed_before, unrecorded_removal } => {
                out.push_str(&match first_bad {
                    None => format!("{records} records, chain intact\n"),
                    Some(b) => format!("{records} records verified; chain broken at record {b}\n"),
                });
                match (removed_before, unrecorded_removal) {
                    (Some(k), false) => {
                        out.push_str(&format!("log segments before {k} were removed (log budget); the chain is checked from segment {k}\n"))
                    }
                    (Some(k), true) => out.push_str(&format!(
                        "WARNING: log segments before {k} were removed without a budget record (deleted by hand or by an attacker)\n"
                    )),
                    (None, _) => {}
                }
            }
            FromCore::Ports { ports } => out.push_str(&render_ports(ports)),
            FromCore::Actions { actions } => out.push_str(&render_actions(actions)),
            FromCore::Exceptions { exceptions } => out.push_str(&render_exceptions(exceptions)),
            FromCore::Rules { rules } => out.push_str(&render_rules(rules, turkish)),
            FromCore::Net { programs } => out.push_str(&render_net(programs, turkish)),
            FromCore::Habits { services } => out.push_str(&render_habits(services, turkish)),
            FromCore::Boot { pending, files } => {
                if *files == 0 {
                    out.push_str("no boot-chain manifest yet (the sensor sends one when it connects)\n");
                } else if pending.is_empty() {
                    out.push_str(&format!("boot chain unchanged since it was accepted ({files} files)\n"));
                } else {
                    out.push_str("boot chain changed since it was accepted:\n");
                    for p in pending {
                        out.push_str(&format!("  {}\n", escape_untrusted(p)));
                    }
                    out.push_str("after a kernel or bootloader update this is expected: sudo vigil boot accept\n");
                }
            }
            FromCore::Ok => out.push_str("ok\n"),
            FromCore::Error { message } => out.push_str(&format!("error: {}\n", escape_untrusted(message))),
        }
    }
    out
}
