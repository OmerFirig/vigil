// SPDX-License-Identifier: Apache-2.0
//! The decision pipeline without I/O loops: event → tree → modules → cases →
//! arbiter → decision log → responder commands. The daemon (`daemon.rs`)
//! only moves messages in and out of this type.

use crate::case::Cases;
use crate::cgroups::CgroupNames;
use crate::config::Config;
use crate::module::{Ctx, Finding, Module, Severity};
use crate::protect::protected;
use crate::recent::RecentEvents;
use crate::ports::table::{Baseline, Class};
use crate::rules::dsl::module::DslModule;
use crate::rules::habits::Habits;
use crate::rules::ports::PortsModule;
use crate::tree::ProcessTree;
use anyhow::{Context, Result};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::time::SystemTime;
use vigil_arbiter::{ActionKind, Arbiter, Level, ModuleGrant, Policy, Proposal, Target};
use vigil_proto::ipc::{KeyboardNews, LoginNews, Action, CaseSummary, FromCore, FromResponder, Mode, ProcStat, RuleInfo, StatusReport, ToCore, ToResponder};
use vigil_proto::{Event, EventKind, ProcessKey};
use vigil_store::decision::{rfc3339_utc, verify, DecisionLog, DecisionRecord, LogLimits, RecordKind};
use vigil_store::record::Recorder;
use vigil_store::summary::{rule_phrase, summary_with, Summary};

const SEC: u64 = 1_000_000_000;
pub const CASE_WINDOW_NS: u64 = 60 * SEC;
pub const EXIT_GRACE_NS: u64 = 60 * SEC;
pub const EXITED_CAP: usize = 10_000;
pub const RECENT_EVENTS: usize = 50_000;
pub const MAX_CASES: usize = 1_000;
pub const MAX_ACTIONS: usize = 10_000;
pub const DECISION_ROTATE_BYTES: u64 = 16 << 20;

/// Matches reported by the file scanner (`vigil scan --watch`).
const SCAN_RULE: &str = "malware_signature";
/// The file itself is on a list (SHA-256), not only something in it.
const HASH_RULE: &str = "known_malware";
/// In shadow mode a listed file that starts all the time is told this often.
const LISTED_START_AGAIN_NS: u64 = 3600 * 1_000_000_000;

/// Replies for the API client and commands for the responder.
#[derive(Debug, Default, PartialEq)]
pub struct ApiOutcome {
    pub replies: Vec<FromCore>,
    pub commands: Vec<ToResponder>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActionStatus {
    /// Over a rate limit: runs when the owner approves it.
    Held,
    Pending,
    Active,
    Irreversible,
    Failed,
    Undone,
}

#[derive(Clone, Debug)]
struct ActionState {
    case: u64,
    action: Action,
    status: ActionStatus,
    /// What the arbiter was asked, while the action is held.
    held: Option<Proposal>,
}

/// The start snapshot is complete after this long without snapshot events.
const SNAPSHOT_QUIET_NS: u64 = 2_000_000_000;
/// Processing lag that raises a `sensor_lag` alarm.
const LAG_ALARM_MS: u64 = 2000;
/// One alarm of a kind per this window.
const ALARM_REPEAT_NS: u64 = 600 * 1_000_000_000;

/// The most decision records one request gets: the log is read on core's
/// loop, and the view socket is open to the desktop user (audit I-2).
pub const MAX_DECISIONS_REPLY: usize = 50_000;

pub fn reply_limit(n: usize) -> usize {
    n.min(MAX_DECISIONS_REPLY)
}

/// An event as `vigil-view` members see it: command lines without secrets
/// (audit M-2). Root on the admin socket sees the raw event.
pub fn view_event(ev: &Event) -> Event {
    let mut ev = ev.clone();
    match &mut ev.kind {
        EventKind::Exec(x) => x.argv = vigil_store::redact::redact_argv(&x.argv),
        EventKind::Snapshot(x) => x.argv = vigil_store::redact::redact_argv(&x.argv),
        _ => {}
    }
    ev
}

/// An action without a case: see `Engine::act_alone`.
struct Alone {
    module: &'static str,
    action: ActionKind,
    target: Target,
    entities: vigil_arbiter::CaseEntities,
    source: vigil_arbiter::Source,
    /// What happened (English, Turkish), and what to add at the end.
    phrase: (String, String),
    note: (String, String),
    record: RecordKind,
    body: serde_json::Value,
    expires_in_secs: Option<u64>,
}

pub struct Engine {
    cfg: Config,
    /// What the owner set at runtime of `ipc::OPTIONS`.
    options: BTreeMap<String, String>,
    /// Rule id → (English, Turkish) title from the rule files.
    titles: HashMap<&'static str, (String, String)>,
    mode: Mode,
    now_ns: u64,
    tree: ProcessTree,
    recent: RecentEvents,
    cgroups: CgroupNames,
    /// Listed files that were about to start: when that was told last.
    listed_starts: HashMap<(u32, u32, u64, u32), u64>,
    modules: Vec<Box<dyn Module>>,
    ports: PortsModule,
    habits: Habits,
    net: crate::netuse::NetUse,
    /// Programs kept off the network: path → (action id, file), one for each
    /// version of the file that came since.
    net_blocked: BTreeMap<String, Vec<(String, vigil_proto::FileKey)>>,
    grants: HashMap<String, ModuleGrant>,
    cases: Cases,
    case_time: HashMap<u64, String>,
    /// Per case: each finding's rule and the subject's image when it fired
    /// (the process may be gone when the owner adds an exception).
    case_subjects: HashMap<u64, Vec<(&'static str, vigil_proto::Image, ProcessKey)>>,
    exceptions: crate::exceptions::Exceptions,
    boot: crate::boot::BootWatch,
    boot_files: usize,
    start_files: crate::boot::StartWatch,
    /// Boot time of the last "suppressed" record per exception.
    last_suppressed_log: HashMap<u64, u64>,
    arbiter: Arbiter,
    log: DecisionLog,
    recorder: Option<Recorder>,
    own_pids: Vec<u32>,
    session_leaders: Vec<u32>,
    proc_stats: Vec<ProcStat>,
    events_per_sec: f32,
    drops: u64,
    watched_files: u64,
    watch_overflow: Vec<String>,
    drops_critical: u64,
    lag_ms: u64,
    /// Critical drops already reported by an alarm.
    critical_alarmed: u64,
    /// Security events that passed while core was gone, as last told.
    away: u64,
    /// While an `As` request runs: how its user made the change.
    actor_via: Option<String>,
    /// Largest event age core saw since the last health report (ns).
    core_lag_ns: u64,
    /// Snapshot processes not yet judged, and those already judged (spec 1G).
    pending_start: Vec<ProcessKey>,
    judged_at_start: std::collections::HashSet<ProcessKey>,
    last_snapshot_ns: Option<u64>,
    arrival_ns: u64,
    /// Boot time of the last alarm of each kind.
    last_alarm: std::collections::HashMap<&'static str, u64>,
    actions: BTreeMap<String, ActionState>,
    sent: HashMap<u64, Vec<Proposal>>,
    logins: crate::logins::Logins,
}

fn state_file(cfg: &Config) -> PathBuf {
    cfg.state_dir.join("state.json")
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn load_mode(cfg: &Config) -> Mode {
    std::fs::read(state_file(cfg))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| serde_json::from_value(v["mode"].clone()).ok())
        .unwrap_or(cfg.mode)
}

/// The ceiling set at runtime, else the configured one.
fn load_ceiling(cfg: &Config) -> Level {
    std::fs::read(state_file(cfg))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| serde_json::from_value(v["ceiling"].clone()).ok())
        .unwrap_or(cfg.ceiling)
}

/// The profile set at runtime (`vigil profile`), else the configured one.
fn load_profile(cfg: &Config) -> crate::module::Profile {
    std::fs::read(state_file(cfg))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| serde_json::from_value(v["profile"].clone()).ok())
        .unwrap_or(cfg.profile)
}

/// Options set at runtime; the others keep following vigil.toml.
fn load_options(cfg: &Config) -> BTreeMap<String, String> {
    std::fs::read(state_file(cfg))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| serde_json::from_value(v["options"].clone()).ok())
        .unwrap_or_default()
}

fn to_ipc(p: &Proposal) -> Option<Action> {
    match (&p.action, &p.target) {
        (ActionKind::FreezeProcess, Target::Processes(t)) => Some(Action::FreezeProcess { targets: t.clone(), scripts: Vec::new() }),
        (ActionKind::KillProcessTree, Target::Processes(t)) => Some(Action::KillProcessTree { targets: t.clone() }),
        (ActionKind::DenyExec, Target::File(f)) => Some(Action::DenyExec { file: f.clone() }),
        (ActionKind::DenyBind, Target::Port(proto, port)) => Some(Action::DenyBind { proto: *proto, port: *port }),
        (ActionKind::BlockPort, Target::Port(proto, port)) => Some(Action::BlockPort { proto: *proto, port: *port }),
        (ActionKind::BlockAddr, Target::Addr(addr)) => Some(Action::BlockAddr { addr: *addr }),
        (ActionKind::BlockSource, Target::Addr(addr)) => Some(Action::BlockSource { addr: *addr }),
        _ => None,
    }
}

/// The same action on the same thing: process lists by their first member,
/// the subject, because the tree below it changes all the time.
fn same_held(a: &Proposal, b: &Proposal) -> bool {
    a.action == b.action
        && match (&a.target, &b.target) {
            (Target::Processes(x), Target::Processes(y)) => x.first() == y.first(),
            (x, y) => x == y,
        }
}

fn severity_name(s: Severity) -> &'static str {
    match s {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

impl Engine {
    pub fn new(cfg: Config) -> Result<Engine> {
        let mut cfg = cfg;
        cfg.profile = load_profile(&cfg);
        cfg.ceiling = load_ceiling(&cfg);
        let mut options = load_options(&cfg);
        // A value this version does not know: vigil.toml's stays.
        options.retain(|k, v| cfg.set_option(k, v).is_ok());
        let mb = |n: u64| n.saturating_mul(1 << 20);
        let limits = LogLimits {
            rotate_bytes: DECISION_ROTATE_BYTES,
            budget_bytes: mb(cfg.decision_log_max_mb),
            reserve_bytes: mb(cfg.decision_log_reserve_mb),
        };
        let log = DecisionLog::open_with(&cfg.state_dir.join("decisions"), limits)?;
        let first_case = log.last_seq() + 1;
        let recorder = match &cfg.record_dir {
            Some(d) => Some(Recorder::open_with_budget(d, mb(cfg.record_max_mb)).with_context(|| format!("opening recording directory {}", d.display()))?),
            None => None,
        };
        let mut titles = cfg.rules.titles();
        titles.insert(crate::rules::selfprot::RULE, (crate::rules::selfprot::TITLE_EN.into(), crate::rules::selfprot::TITLE_TR.into()));
        let (exceptions, exceptions_aside) = crate::exceptions::Exceptions::load_or_set_aside(&cfg.state_dir.join("exceptions.json"));
        let modules: Vec<Box<dyn Module>> =
            vec![Box::new(DslModule::new(cfg.rules.clone())), Box::new(crate::rules::selfprot::SelfProtectModule::default())];
        let ports = PortsModule::new(cfg.ports.clone(), Baseline::load(&cfg.state_dir.join("ports-baseline.json")));
        for (id, en, tr) in crate::rules::habits::TITLES {
            titles.insert(id, (en.into(), tr.into()));
        }
        let habits = Habits::load(cfg.state_dir.join("habits.json"), cfg.service_habits);
        let grants = modules
            .iter()
            .map(|m| m.manifest())
            .chain([ports.manifest(), habits.manifest()])
            .map(|mf| (mf.name.to_string(), ModuleGrant { proposes: mf.proposes.to_vec(), max_level: mf.max_level }))
            .chain(std::iter::once(("scan".to_string(), ModuleGrant { proposes: vec![ActionKind::Notify, ActionKind::FreezeProcess, ActionKind::DenyExec], max_level: vigil_arbiter::Level::Contain })))
            .chain(std::iter::once(("logins".to_string(), ModuleGrant { proposes: vec![ActionKind::BlockSource], max_level: vigil_arbiter::Level::Contain })))
            .collect();
        let mode = load_mode(&cfg);
        let arbiter = Arbiter::new(Policy { mode, ceiling: cfg.ceiling, per_type_per_min: 10, per_source_per_min: 30, per_case: 5 });
        let mut engine = Engine {
            titles,
            logins: Default::default(),
            options,
            mode,
            now_ns: 0,
            tree: ProcessTree::new(EXIT_GRACE_NS, EXITED_CAP),
            recent: RecentEvents::new(RECENT_EVENTS),
            cgroups: CgroupNames::new(cfg.cgroup_root.clone()),
            listed_starts: HashMap::new(),
            modules,
            ports,
            habits,
            net: Default::default(),
            net_blocked: BTreeMap::new(),
            grants,
            cases: Cases::new(CASE_WINDOW_NS, first_case),
            case_time: HashMap::new(),
            case_subjects: HashMap::new(),
            exceptions,
            boot: crate::boot::BootWatch::load(&cfg.state_dir.join("boot-baseline.json")),
            boot_files: 0,
            start_files: crate::boot::StartWatch::load(&cfg.state_dir.join("start-files.json")),
            last_suppressed_log: HashMap::new(),
            arbiter,
            log,
            recorder,
            own_pids: Vec::new(),
            session_leaders: Vec::new(),
            proc_stats: Vec::new(),
            events_per_sec: 0.0,
            drops: 0,
            watched_files: 0,
            watch_overflow: Vec::new(),
            drops_critical: 0,
            lag_ms: 0,
            critical_alarmed: 0,
            away: 0,
            actor_via: None,
            core_lag_ns: 0,
            pending_start: Vec::new(),
            judged_at_start: std::collections::HashSet::new(),
            last_snapshot_ns: None,
            arrival_ns: 0,
            last_alarm: std::collections::HashMap::new(),
            actions: BTreeMap::new(),
            sent: HashMap::new(),
            cfg,
        };
        if let Some(aside) = exceptions_aside {
            engine.alarm("exceptions_corrupt", aside);
        }
        Ok(engine)
    }

    /// Which files the kernel must refuse to whom, by the rules that say
    /// `refuse`: nothing in shadow mode or below the ceiling `contain`.
    pub fn guards(&self) -> Vec<vigil_proto::ipc::Guard> {
        use crate::rules::dsl::check::{Resp, RuleState};
        if self.mode != Mode::Enforce || self.cfg.ceiling < Level::Contain {
            return Vec::new();
        }
        let desktop = self.cfg.profile == crate::module::Profile::Desktop;
        let mut out = Vec::new();
        for r in self.cfg.rules.rules().iter().filter(|r| r.state == RuleState::Default) {
            let Some(g) = &r.refusal else { continue };
            if !r.respond_desktop.as_ref().filter(|_| desktop).unwrap_or(&r.respond).contains(&Resp::Refuse) {
                continue;
            }
            let mut g = vigil_proto::ipc::Guard { class: g.class.clone(), readers: g.readers.clone(), above: g.above.clone(), pinned: Vec::new() };
            for e in self.exceptions.list().iter().filter(|e| e.rule == r.id) {
                match e.file {
                    Some((_, ino, _)) => g.pinned.push((e.exe.clone(), ino)),
                    None => g.readers.push(e.exe.clone()),
                }
            }
            out.push(g);
        }
        out
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Sequence number of the newest decision-log record.
    pub fn last_seq(&self) -> u64 {
        self.log.last_seq()
    }

    /// Decision-log records newer than `seq`.
    pub fn records_after(&self, seq: u64) -> Vec<serde_json::Value> {
        let n = self.log.last_seq().saturating_sub(seq) as usize;
        if n == 0 {
            return Vec::new();
        }
        self.log.tail(n).unwrap_or_default()
    }

    pub fn set_own_pids(&mut self, pids: Vec<u32>) {
        self.own_pids = pids;
    }

    pub fn set_session_leaders(&mut self, pids: Vec<u32>) {
        self.session_leaders = pids;
    }

    pub fn set_proc_stats(&mut self, stats: Vec<ProcStat>, events_per_sec: f32) {
        self.proc_stats = stats;
        self.events_per_sec = events_per_sec;
    }

    pub fn set_watch_status(&mut self, watched: u64, overflow: Vec<String>) {
        if !overflow.is_empty() {
            self.alarm("watch_cap", overflow.join("; "));
        }
        self.watched_files = watched;
        self.watch_overflow = overflow;
    }

    /// The sensor's 5 s health report: lost records per ring buffer
    /// (totals) and processing lag. Lost critical records and lag above
    /// 2 s raise alarms.
    pub fn set_health(&mut self, drops_bulk: u64, drops_critical: u64, lag_ms: u64, now_ns: u64) {
        self.now_ns = self.now_ns.max(now_ns);
        self.drops = drops_bulk + drops_critical;
        // A restarted sensor counts from zero again (review I3).
        if drops_critical < self.critical_alarmed {
            self.critical_alarmed = 0;
        }
        self.drops_critical = drops_critical;
        // The sensor drains promptly; core may still be behind (review I2).
        let lag_ms = lag_ms.max(std::mem::take(&mut self.core_lag_ns) / 1_000_000);
        self.lag_ms = lag_ms;
        let lost = drops_critical.saturating_sub(self.critical_alarmed);
        if lost > 0 && self.alarm("critical_events_lost", lost.to_string()) {
            self.critical_alarmed = drops_critical;
        }
        if lag_ms > LAG_ALARM_MS {
            self.alarm("sensor_lag", format!("{lag_ms} ms"));
        }
    }

    /// Security events that nobody judged, because core was not running.
    pub fn set_away(&mut self, away: u64) {
        if away != self.away && (away == 0 || self.alarm("core_was_away", away.to_string())) {
            self.away = away;
        }
    }

    /// Age of an event when core handles it (boot clock now minus the
    /// event's time); the largest per health window counts as lag.
    pub fn note_lag(&mut self, age_ns: u64) {
        self.core_lag_ns = self.core_lag_ns.max(age_ns);
    }

    /// Writes an alarm record unless one of this kind was written in the
    /// last ALARM_REPEAT_NS. Returns whether it was written.
    pub fn alarm(&mut self, kind: &'static str, detail: String) -> bool {
        if self.last_alarm.get(kind).is_some_and(|&t| self.now_ns.saturating_sub(t) < ALARM_REPEAT_NS) {
            return false;
        }
        self.write_alarm(kind, detail)
    }

    fn write_alarm(&mut self, kind: &'static str, detail: String) -> bool {
        let summary = vigil_store::summary::alarm_phrase(kind, &detail);
        eprintln!("vigil-core: alarm {kind}: {}", summary.en);
        match self.record(RecordKind::Alarm, None, summary, serde_json::json!({ "alarm": kind, "detail": detail })) {
            Ok(_) => {
                self.last_alarm.insert(kind, self.now_ns);
                true
            }
            Err(e) => {
                eprintln!("vigil-core: cannot log alarm {kind}: {e:#}");
                false
            }
        }
    }

    pub fn set_drops(&mut self, total: u64) {
        self.drops = total;
    }

    /// Cases still open; the responder keeps these frozen after a restart.
    pub fn active_case_ids(&self) -> Vec<u64> {
        self.cases.active_ids(self.now_ns)
    }

    /// A listener snapshot requested at `started_ns` is complete.
    pub fn ports_resync_done(&mut self, started_ns: u64) {
        self.ports.finish_resync(started_ns);
    }

    pub fn expire(&mut self, now_ns: u64) {
        self.now_ns = self.now_ns.max(now_ns);
        // An idle machine sends no live event to end the snapshot.
        if self.last_snapshot_ns.is_some_and(|t| now_ns.saturating_sub(t) >= SNAPSHOT_QUIET_NS) {
            // Snapshot findings only notify: no responder commands.
            let _ = self.judge_running(now_ns);
        }
        self.tree.expire(now_ns);
        self.habits.count_days(&self.tree, &mut self.cgroups, unix_now());
        // Nothing is left to approve once every process of a held action
        // ended; the decision log still has it.
        let tree = &self.tree;
        self.actions.retain(|_, a| match &a.held {
            Some(Proposal { target: Target::Processes(v), .. }) => v.iter().any(|k| tree.get(*k).is_some_and(|p| p.exited_at_ns.is_none())),
            _ => true,
        });
    }

    pub fn flush(&mut self) -> Result<()> {
        if let Some(r) = self.recorder.as_mut() {
            r.flush()?;
        }
        Ok(())
    }

    fn record(&mut self, kind: RecordKind, case_id: Option<u64>, summary: Summary, body: serde_json::Value) -> Result<u64> {
        let mut body = body;
        if let (Some(via), Some(o)) = (&self.actor_via, body.as_object_mut()) {
            if o.contains_key("by_uid") {
                o.insert("via".into(), json!(via));
            }
        }
        self.log.append(DecisionRecord {
            kind,
            time: rfc3339_utc(SystemTime::now()),
            boot_ns: self.now_ns,
            host: self.cfg.host.clone(),
            mode: self.mode,
            profile: serde_json::to_value(self.cfg.profile)?.as_str().unwrap_or("").to_string(),
            case_id,
            summary,
            body,
        })
    }

    pub fn on_event(&mut self, mut ev: Event, now_ns: u64) -> Vec<ToResponder> {
        self.now_ns = self.now_ns.max(now_ns);
        // Only a name for what comes: no process did anything here.
        if let EventKind::Cgroup(c) = ev.kind {
            self.cgroups.learn(ev.process.cgroup_id, c.path);
            return Vec::new();
        }
        self.trust_service_sandbox(&mut ev);
        if let Some(r) = self.recorder.as_mut() {
            if let Err(e) = r.write(&ev) {
                eprintln!("vigil-core: recording failed, recording stopped: {e:#}");
                self.recorder = None;
            }
        }
        let refused = match &ev.kind {
            EventKind::FileAccess(f) if f.denied => Some(f.path.clone()),
            _ => None,
        };
        let live = !matches!(ev.kind, EventKind::Snapshot(_) | EventKind::Listener(_));
        if let EventKind::FileAccess(f) = &ev.kind {
            if f.write && matches!(f.class.as_str(), "system_start" | "privileges" | "ssh_access" | "user_start") {
                self.start_files.touched(&f.path);
            }
        }
        let mut commands = Vec::new();
        // Judge a finished snapshot before a live event changes the tree
        // (an exec by a snapshot process would replace its image).
        if live && !self.pending_start.is_empty() {
            commands.extend(self.judge_running(now_ns));
        }
        let mut findings: Vec<Finding> = Vec::new();
        {
            let mut ctx = Ctx { tree: &self.tree, cgroups: &mut self.cgroups, profile: self.cfg.profile, now_ns };
            for m in self.modules.iter_mut() {
                findings.extend(m.on_event(&ev, &mut ctx));
            }
            findings.extend(self.ports.on_event(&ev, &mut ctx));
            let managers = self.cfg.rules.list("package_managers").unwrap_or_default();
            findings.extend(self.habits.on_event(&ev, &mut ctx, managers, unix_now()));
        }
        let key = ev.process.key();
        // The kernel's lists are up to a minute older than the rules.
        if let Some(path) = refused {
            let img = self.tree.get(key).and_then(|p| p.image.clone());
            let refuses = |f: &Finding| self.cfg.rules.rules().iter().any(|r| r.id == f.rule_id && r.refusal.is_some()) && !img.as_ref().is_some_and(|i| self.exceptions.matching(f.rule_id, i).is_some());
            if !findings.iter().any(refuses) {
                self.alarm("refused_by_mistake", format!("{}, {path}", img.map_or("?".into(), |i| i.path)));
            }
        }
        // A process already known with the same image was judged live (or
        // at an earlier start): a re-sent snapshot does not judge it again.
        let seen = match &ev.kind {
            EventKind::Snapshot(sn) => self.tree.get(key).is_some_and(|p| {
                p.argv == sn.argv
                    && p.image.as_ref().is_some_and(|i| {
                        i.file.same_inode(&sn.image.file)
                    })
            }),
            _ => true,
        };
        let is_snapshot = matches!(ev.kind, EventKind::Snapshot(_));
        self.tree.apply(&ev);
        if let Some(p) = self.tree.get(key) {
            self.net.on_event(&ev, p.image.as_ref(), p.interpreter.as_ref(), unix_now());
        }
        if let (EventKind::Exec(e), false) = (&ev.kind, self.net_blocked.is_empty()) {
            let images = [Some(e.image.clone()), e.interpreter.clone()];
            commands.extend(images.into_iter().flatten().filter_map(|i| self.new_version_blocked(&i)));
        }
        self.recent.push(ev);
        if is_snapshot {
            if !seen {
                // A changed image or command line is judged again.
                self.judged_at_start.remove(&key);
                self.pending_start.push(key);
            }
            // Core's own clock: event times are when the iterator ran.
            self.last_snapshot_ns = Some(if self.arrival_ns > 0 { self.arrival_ns } else { now_ns });
        }
        commands.extend(self.process_findings(findings, now_ns));
        commands
    }

    /// A systemd service sandbox (PrivateTmp, ProtectSystem: the kernel's
    /// `sandbox` flag) inside a system-service cgroup is trusted like PID 1's
    /// mount namespace, and so is one in PID 1's own cgroup (generators).
    /// Users cannot move processes into either, so
    /// a setuid sandbox in a session stays foreign (review C1).
    fn trust_service_sandbox(&mut self, ev: &mut Event) {
        let images: Vec<&mut vigil_proto::Image> = match &mut ev.kind {
            EventKind::Exec(x) => std::iter::once(&mut x.image).chain(x.interpreter.as_mut()).collect(),
            EventKind::Snapshot(s) => vec![&mut s.image],
            _ => {
                // The cgroup may not have been known yet at the exec.
                let key = ev.process.key();
                let pending = self.tree.get(key).and_then(|p| p.image.as_ref()).is_some_and(|i| i.flags.other_mnt_ns && i.flags.sandbox);
                if pending && self.cgroups.resolve_fresh(ev.process.cgroup_id).is_some_and(|p| crate::cgroups::CgroupNames::is_init_or_service(&p)) {
                    self.tree.trust_sandbox(key);
                }
                return;
            }
        };
        if !images.iter().any(|i| i.flags.other_mnt_ns && i.flags.sandbox) {
            return;
        }
        if !self.cgroups.resolve_fresh(ev.process.cgroup_id).is_some_and(|p| crate::cgroups::CgroupNames::is_init_or_service(&p)) {
            return;
        }
        for i in images {
            if i.flags.sandbox {
                i.flags.other_mnt_ns = false;
            }
        }
    }

    /// Core's clock when the current sensor message arrived.
    pub fn mark_arrival(&mut self, now_ns: u64) {
        self.arrival_ns = now_ns;
    }

    /// The sensor finished sending its process snapshot.
    pub fn snapshot_done(&mut self, now_ns: u64) {
        if !self.pending_start.is_empty() {
            // Snapshot findings only notify: no responder commands.
            let _ = self.judge_running(now_ns);
        }
    }

    /// Judges the processes of a finished snapshot (spec 1G): ancestry is
    /// complete now, also for children listed before their parents.
    fn judge_running(&mut self, now_ns: u64) -> Vec<ToResponder> {
        let keys = std::mem::take(&mut self.pending_start);
        self.last_snapshot_ns = None;
        let mut findings = Vec::new();
        {
            let mut ctx = Ctx { tree: &self.tree, cgroups: &mut self.cgroups, profile: self.cfg.profile, now_ns };
            for k in keys {
                if !self.judged_at_start.insert(k) {
                    continue;
                }
                for m in self.modules.iter_mut() {
                    findings.extend(m.judge_running(k, &mut ctx));
                }
            }
        }
        // Whatever a module proposes, processes found at start are only reported.
        for f in &mut findings {
            f.proposals.retain(|p| p.action == ActionKind::Notify);
        }
        let tree = &self.tree;
        self.judged_at_start.retain(|k| tree.get(*k).is_some());
        self.process_findings(findings, now_ns)
    }

    fn process_findings(&mut self, findings: Vec<Finding>, now_ns: u64) -> Vec<ToResponder> {
        if findings.is_empty() {
            return Vec::new();
        }
        // The owner's exceptions: a covered finding opens no case.
        let mut hits = Vec::new();
        let prot = self.protections();
        let findings: Vec<Finding> = findings
            .into_iter()
            .map(|mut f| {
                // What is stopped along with the program, a script or an
                // installation above it, must not save it by being protected,
                // nor take something protected with it: the responder stops
                // whole trees.
                f.scripts.retain(|k| !prot.processes.contains(k));
                if let Some(c) = self.tree.get(f.subject).and_then(|p| self.cgroups.resolve(p.cgroup_id)).and_then(|p| crate::cgroups::CgroupNames::container(&p)) {
                    f.evidence.push(("container".into(), c));
                }
                let own = self.tree.descendants(f.subject);
                let safe = |k: &ProcessKey| {
                    *k == f.subject || own.contains(k) || !(prot.processes.contains(k) || self.tree.descendants(*k).iter().any(|d| prot.processes.contains(d)))
                };
                for p in &mut f.proposals {
                    if let Target::Processes(v) = &mut p.target {
                        v.retain(safe);
                    }
                }
                f
            })
            .filter(|f| {
                let img = self.tree.get(f.subject).and_then(|p| p.image.as_ref());
                match img.and_then(|i| self.exceptions.matching(f.rule_id, i)) {
                    Some(id) => {
                        hits.push((id, f.rule_id, f.subject));
                        false
                    }
                    None => true,
                }
            })
            .collect();
        for (id, rule, subject) in hits {
            self.exceptions.hit(id, rfc3339_utc(SystemTime::now()));
            // A trace per exception per window: an abused exception shows in
            // the decision log (review M8).
            if self.last_suppressed_log.get(&id).is_none_or(|&t| now_ns.saturating_sub(t) >= ALARM_REPEAT_NS) {
                self.last_suppressed_log.insert(id, now_ns);
                let exe = self.exceptions.list().iter().find(|e| e.id == id).map(|e| e.exe.clone()).unwrap_or_default();
                let summary = Summary {
                    en: format!("Exception {id} kept rule {rule} from acting on {exe} (pid {}); later hits in the next 10 minutes are only counted.", subject.pid),
                    tr: format!("İstisna {id}, {rule} kuralının {exe} (pid {}) için çalışmasını engelledi; sonraki 10 dakikadaki isabetler yalnızca sayılır.", subject.pid),
                };
                if let Err(e) = self.record(RecordKind::Exception, None, summary, json!({ "op": "suppressed", "exception": id, "rule": rule, "subject": subject })) {
                    eprintln!("vigil-core: writing the decision log failed: {e:#}");
                }
            }
        }
        if findings.is_empty() {
            return Vec::new();
        }
        let mut groups: Vec<(u64, Vec<Finding>)> = Vec::new();
        for f in findings {
            let id = self.cases.ingest(f.clone(), &self.tree, now_ns);
            self.case_time.insert(id, rfc3339_utc(SystemTime::now()));
            if let Some(img) = self.tree.get(f.subject).and_then(|p| p.image.clone()) {
                let subs = self.case_subjects.entry(id).or_default();
                if subs.len() < 32 && !subs.iter().any(|(r, i, _)| *r == f.rule_id && i.path == img.path) {
                    subs.push((f.rule_id, img, f.subject));
                }
            }
            match groups.iter_mut().find(|(c, _)| *c == id) {
                Some((_, v)) => v.push(f),
                None => groups.push((id, vec![f])),
            }
        }
        for id in self.cases.prune(MAX_CASES, now_ns) {
            self.arbiter.forget_case(id);
            self.sent.remove(&id);
            self.case_time.remove(&id);
            self.case_subjects.remove(&id);
        }
        // Keep every action that can still be undone; forget old finished ones.
        if self.actions.len() > MAX_ACTIONS {
            let finished: Vec<String> = self
                .actions
                .iter()
                .filter(|(_, a)| !matches!(a.status, ActionStatus::Active | ActionStatus::Pending))
                .map(|(id, _)| id.clone())
                .take(self.actions.len() - MAX_ACTIONS)
                .collect();
            for id in finished {
                self.actions.remove(&id);
            }
        }
        let mut commands = Vec::new();
        for (case, fs) in groups {
            match self.decide(case, &fs, &prot, now_ns) {
                Ok(c) => commands.extend(c),
                Err(e) => eprintln!("vigil-core: case {case}: decision not recorded, no action taken: {e:#}"),
            }
        }
        commands
    }

    /// What no action may touch, as of now.
    fn protections(&self) -> vigil_arbiter::Protected {
        let mut prot = protected(&self.tree, &self.own_pids, &self.session_leaders, &self.cfg.protected_paths);
        prot.addrs = self.cfg.protected_addrs.clone();
        // Never block remote access, nor ports that protected processes hold.
        for proto in [vigil_proto::Proto::Tcp, vigil_proto::Proto::Udp] {
            prot.ports.insert((proto, self.cfg.ports.management_port));
        }
        // The block is per port (all addresses): never block a port that an
        // expected or local-only listener also uses, or that a protected
        // process holds (review C2).
        for l in self.ports.table().entries() {
            if l.owners.iter().any(|o| prot.processes.contains(o)) || matches!(l.class, Class::Expected | Class::LocalOnly) {
                prot.ports.insert((l.key.proto, l.key.port));
            }
        }
        prot
    }

    /// What the login helper read in the journal. An error means: say it
    /// again later.
    fn login_news(&mut self, what: LoginNews, user: &str, addr: Option<std::net::IpAddr>, failures: u32) -> Result<Option<ToResponder>> {
        // The name is whatever somebody typed.
        let user: String = user.chars().filter(|c| !c.is_control()).take(40).collect();
        let at = addr.map(|a| a.to_canonical().to_string()).unwrap_or_else(|| "this machine".into());
        let kind = match what {
            LoginNews::BruteForce { .. } => "login_brute_force",
            LoginNews::AfterFailures => "login_after_failures",
            LoginNews::NewSource => "login_new_source",
            LoginNews::Local => "local_password_guesses",
        };
        let detail = match what {
            LoginNews::NewSource => format!("{user}, {at}"),
            LoginNews::Local => format!("{user}, {failures}"),
            _ => format!("{at}, {failures}, {user}"),
        };
        let LoginNews::BruteForce { known } = what else {
            anyhow::ensure!(self.alarm(kind, detail), "an alarm like this was written a moment ago");
            return Ok(None);
        };
        let target = addr.and_then(crate::rules::dsl::module::public_host);
        let (Some(a), Some(minutes), false) = (target, self.cfg.login_block_minutes, known) else {
            self.alarm(kind, detail);
            return Ok(None);
        };
        if self.logins.settled(a, self.now_ns) {
            return Ok(None);
        }
        let active = self.actions.values().filter(|x| matches!(x.action, Action::BlockSource { .. })).count();
        anyhow::ensure!(active < crate::logins::MAX_BLOCKS, "too many addresses are kept out already");
        let secs = self.logins.next(a, self.now_ns, minutes * 60);
        let hours = secs.div_ceil(3600);
        let entities = vigil_arbiter::CaseEntities { addrs: [a].into(), ..Default::default() };
        let what = Alone {
            module: "logins",
            action: ActionKind::BlockSource,
            target: Target::Addr(a),
            entities,
            source: vigil_arbiter::Source::new(a.to_string(), kind),
            phrase: (format!("{failures} wrong passwords from {a}"), format!("{a} adresinden {failures} yanlış parola")),
            note: (format!("({hours} h)"), format!("({hours} saat)")),
            record: RecordKind::LoginBlock,
            body: json!({ "addr": a, "failures": failures, "user": user, "seconds": secs }),
            expires_in_secs: Some(secs),
        };
        let r = self.act_alone(what)?;
        if r.is_none() {
            self.alarm(kind, detail);
            return Ok(None);
        }
        self.logins.blocked(a, self.now_ns, secs);
        Ok(r.flatten())
    }

    /// One action that belongs to no program of this machine, and so to no
    /// case. None: not allowed for this target. Some(None): shadow mode. An
    /// error: too many at once.
    fn act_alone(&mut self, x: Alone) -> Result<Option<Option<ToResponder>>> {
        const NO_CASE: u64 = 0;
        let p = Proposal { module: x.module.into(), action: x.action, target: x.target, rule_ceiling: vigil_arbiter::Level::Contain };
        self.arbiter.forget_case(NO_CASE);
        let d = self.arbiter.decide_from(self.now_ns, NO_CASE, Some(x.source), &x.entities, &self.grants, &self.protections(), std::slice::from_ref(&p));
        anyhow::ensure!(d.approval_required.is_empty(), "too many such actions at once");
        let Some(action) = d.approved.first().and_then(|p| self.action_of(NO_CASE, p, &[])) else { return Ok(None) };
        let mut summary = summary_with(&[x.phrase], &[x.action], d.shadow);
        let id = format!("l-{}-0", self.log.last_seq() + 1);
        for (s, note) in [(&mut summary.en, x.note.0), (&mut summary.tr, x.note.1)] {
            s.push(' ');
            s.push_str(&note);
            if !d.shadow {
                s.push_str(&format!(" [vigil undo {id}]"));
            }
        }
        let mut body = x.body;
        body["shadow"] = json!(d.shadow);
        if !d.shadow {
            body["action_id"] = json!(id);
        }
        let seq = self.record(x.record, None, summary, body)?;
        if d.shadow {
            return Ok(Some(None));
        }
        self.actions.insert(id.clone(), ActionState { case: NO_CASE, action: action.clone(), status: ActionStatus::Pending, held: None });
        Ok(Some(Some(ToResponder::Execute { action_id: id, case: NO_CASE, decision_seq: seq, action, expires_in_secs: x.expires_in_secs })))
    }

    /// The owner's command, so it holds in shadow mode and asks no arbiter;
    /// only what remote access and Vigil itself run on is refused.
    fn block_net(&mut self, path: &str, file: Option<vigil_proto::FileKey>, by_uid: u32) -> Result<ToResponder> {
        anyhow::ensure!(path.starts_with('/') && path.len() < 4096 && !path.chars().any(char::is_control), "give the full path of a program");
        let file = file.or_else(|| self.net.file_of(path)).with_context(|| format!("{path}: no such program, and none was seen on the network"))?;
        // The block holds for everything a program starts: with PID 1's, or
        // that of the owner's session, the whole machine would be cut off.
        let prot = self.protections().processes;
        let runs = |k: &ProcessKey| self.tree.get(*k).and_then(|p| p.image.as_ref()).is_some_and(|i| i.path == path || i.file.same_inode(&file));
        anyhow::ensure!(!prot.iter().any(runs) && !crate::rules::config::any_match(&self.cfg.protected_paths, path), "{path} runs protected processes (the init system, Vigil, your session, protected.toml): not kept off the network");
        let known = self.net_blocked.get(path).is_some_and(|v| v.iter().any(|(_, f)| f.same_inode(&file)));
        anyhow::ensure!(!known, "{path} is kept off the network already");
        let summary = Summary { en: format!("{path} is kept off the network."), tr: format!("{path} programının ağı kesildi.") };
        self.start_net_block(path, file, summary, json!({ "net_block": path, "by_uid": by_uid }))
    }

    fn start_net_block(&mut self, path: &str, file: vigil_proto::FileKey, summary: Summary, mut body: serde_json::Value) -> Result<ToResponder> {
        let id = format!("n-{}-0", self.log.last_seq() + 1);
        body["action_id"] = json!(id);
        let decision_seq = self.record(RecordKind::OptionChange, None, summary, body)?;
        let action = Action::DenyNet { file: file.clone(), path: path.into() };
        self.net_blocked.entry(path.into()).or_default().push((id.clone(), file));
        self.actions.insert(id.clone(), ActionState { case: 0, action: action.clone(), status: ActionStatus::Pending, held: None });
        Ok(ToResponder::Execute { action_id: id, case: 0, decision_seq, action, expires_in_secs: None })
    }

    /// An upgrade put another file at the path of a blocked program: it is
    /// kept off the network too, from its first start. The entry of the old
    /// file stays, as the old version may still run.
    fn new_version_blocked(&mut self, i: &vigil_proto::Image) -> Option<ToResponder> {
        const VERSIONS: usize = 20;
        let known = self.net_blocked.get(&i.path)?;
        if i.flags.other_mnt_ns || i.flags.memfd || known.len() >= VERSIONS || known.iter().any(|(_, f)| f.same_inode(&i.file)) {
            return None;
        }
        let path = i.path.clone();
        let summary = Summary { en: format!("{path} is a new file and is kept off the network like the one before."), tr: format!("{path} yeni bir dosya; öncekinin olduğu gibi ağı kesildi.") };
        self.start_net_block(&path, i.file.clone(), summary, json!({ "net_block": path })).inspect_err(|e| eprintln!("vigil-core: {path}: {e:#}")).ok()
    }

    /// The action is over (undone, or it failed).
    fn net_unblocked(&mut self, action_id: &str) {
        self.net_blocked.retain(|_, v| {
            v.retain(|(id, _)| id != action_id);
            !v.is_empty()
        });
    }

    /// A file listed as malware was written: it cannot be started from now
    /// on. The scanner reports it to the owner by itself.
    fn listed_file(&mut self, file: vigil_proto::FileKey, path: &str, sha256: &str, title: &str, starts: bool) -> Result<Option<ToResponder>> {
        if !self.cfg.listed_hash_contains || crate::rules::dsl::module::system_file(path) {
            return Ok(None);
        }
        let denied = |a: &ActionState| matches!(&a.action, Action::DenyExec { file: f } if f.same_inode(&file)) && matches!(a.status, ActionStatus::Active | ActionStatus::Pending);
        if self.actions.values().any(denied) {
            return Ok(None);
        }
        let what = Alone {
            module: "scan",
            action: ActionKind::DenyExec,
            target: Target::File(file.clone()),
            entities: vigil_arbiter::CaseEntities { files: [file].into(), ..Default::default() },
            source: vigil_arbiter::Source::new(path.to_string(), HASH_RULE),
            phrase: match starts {
                true => (format!("A program listed as malware was about to start: {path} ({title})"), format!("Zararlı yazılım listesindeki bir program başlamak üzereydi: {path} ({title})")),
                false => (format!("A file listed as malware arrived: {path} ({title})"), format!("Zararlı yazılım listesindeki bir dosya geldi: {path} ({title})")),
            },
            note: (format!("To accept it for good: vigil signatures allow {path}"), format!("Kalıcı kabul için: vigil signatures allow {path}")),
            record: RecordKind::FileDeny,
            body: json!({ "path": path, "sha256": sha256, "title": title, "starts": starts }),
            expires_in_secs: None,
        };
        Ok(self.act_alone(what)?.flatten())
    }

    /// The responder's form of an approved proposal.
    fn action_of(&self, case: u64, p: &Proposal, scripts: &[ProcessKey]) -> Option<Action> {
        match (&p.action, &p.target) {
            // The path of the image with that file key in this case.
            (ActionKind::QuarantineFile, Target::File(fk)) => self
                .case_subjects
                .get(&case)
                .and_then(|v| v.iter().find(|(_, i, _)| i.file.same_inode(fk) && !i.flags.other_mnt_ns))
                // A trusted service sandbox (PrivateTmp) sees its
                // own /tmp: the responder resolves the path in the
                // process's mount namespace (review I2).
                .map(|(_, i, k)| Action::QuarantineFile { file: fk.clone(), path: i.path.clone(), pid: i.flags.sandbox.then_some(k.pid) }),
            (ActionKind::FreezeProcess, Target::Processes(t)) => {
                let scripts = scripts.iter().filter(|k| !t.contains(k)).copied().collect();
                Some(Action::FreezeProcess { targets: t.clone(), scripts })
            }
            _ => to_ipc(p),
        }
    }

    fn execute(&mut self, case: u64, action_id: String, decision_seq: u64, action: Action, p: Proposal) -> ToResponder {
        self.actions.insert(action_id.clone(), ActionState { case, action: action.clone(), status: ActionStatus::Pending, held: None });
        self.sent.entry(case).or_default().push(p);
        let expires_in_secs = match action {
            Action::BlockAddr { .. } if self.cfg.block_addr_ttl_minutes > 0 => Some(self.cfg.block_addr_ttl_minutes * 60),
            _ => None,
        };
        ToResponder::Execute { action_id, case, decision_seq, action, expires_in_secs }
    }

    /// Carries out held actions the owner approved. All checks but the rate
    /// limits run again on the state of now: processes that ended are left
    /// out, their new children are taken in.
    fn approve(&mut self, action_id: Option<String>, case: Option<u64>, by_uid: u32) -> Result<Vec<ToResponder>> {
        anyhow::ensure!(self.mode == Mode::Enforce, "Vigil is in shadow mode and does not act: sudo vigil mode enforce");
        anyhow::ensure!(action_id.is_some() || case.is_some(), "give an action id or a case");
        let ids: Vec<String> = self
            .actions
            .iter()
            .filter(|(id, a)| a.status == ActionStatus::Held && action_id.as_ref().is_none_or(|x| x == *id) && case.is_none_or(|c| c == a.case))
            .map(|(id, _)| id.clone())
            .collect();
        anyhow::ensure!(!ids.is_empty(), "nothing is held there");
        let prot = self.protections();
        let mut go: Vec<(String, u64, Action, Proposal)> = Vec::new();
        // (id, why, whether it can never run)
        let mut refused: Vec<(String, String, bool)> = Vec::new();
        for id in ids {
            let Some(ActionState { case, held: Some(p), action, .. }) = self.actions.get(&id) else { continue };
            let (case, mut p) = (*case, p.clone());
            let scripts: Vec<ProcessKey> = match action {
                Action::FreezeProcess { scripts, .. } => {
                    scripts.iter().filter(|k| !prot.processes.contains(k) && self.tree.get(**k).is_some_and(|x| x.exited_at_ns.is_none())).copied().collect()
                }
                _ => Vec::new(),
            };
            let mut gone = false;
            if let Target::Processes(v) = &mut p.target {
                v.retain(|k| self.tree.get(*k).is_some_and(|x| x.exited_at_ns.is_none()));
                gone = v.is_empty();
            }
            let checked = match self.cases.get(case) {
                None => Err("the case is closed".to_string()),
                Some(_) if gone => Err("the processes have ended".into()),
                Some(c) => self.arbiter.recheck(&p, &c.entities, &self.grants, &prot).map_err(|c| format!("refused by the check {}", json!(c).as_str().unwrap_or("?"))),
            };
            if let Err(why) = checked {
                let never = gone || self.cases.get(case).is_none();
                refused.push((id, why, never));
                continue;
            }
            // The responder takes whole trees: a protected process below the
            // target (the owner's own session below sshd) stops all of it.
            let mut below = None;
            if let Target::Processes(v) = &mut p.target {
                for k in v.clone() {
                    for d in self.tree.descendants(k) {
                        if v.contains(&d) {
                            continue;
                        }
                        if prot.processes.contains(&d) {
                            below = Some(d);
                        }
                        v.push(d);
                    }
                }
            }
            if let Some(d) = below {
                let exe = self.tree.get(d).and_then(|p| p.image.as_ref()).map_or("?", |i| i.path.as_str());
                refused.push((id, format!("it would also stop {exe} (pid {}), which is protected (a login session?)", d.pid), false));
                continue;
            }
            match self.action_of(case, &p, &scripts) {
                Some(a) => go.push((id, case, a, p)),
                None => refused.push((id, "the file is no longer known".into(), true)),
            }
        }
        let one_case = go.first().map(|g| g.1).or(case).filter(|c| go.iter().all(|g| g.1 == *c));
        let summary = Summary {
            en: format!("The owner approved held actions: {} carried out, {} refused.", go.len(), refused.len()),
            tr: format!("Sahip bekleyen eylemleri onayladı: {} uygulanıyor, {} reddedildi.", go.len(), refused.len()),
        };
        let body = json!({
            "by_uid": by_uid,
            "actions": go.iter().map(|(id, _, a, _)| json!({ "id": id, "action": a })).collect::<Vec<_>>(),
            "refused": refused.iter().map(|(id, why, _)| json!({ "id": id, "why": why })).collect::<Vec<_>>(),
        });
        // Written before anything runs, like every decision.
        let seq = self.record(RecordKind::Approval, one_case, summary, body)?;
        for (id, _, _) in refused.iter().filter(|r| r.2) {
            if let Some(a) = self.actions.get_mut(id) {
                a.status = ActionStatus::Failed;
                a.held = None;
            }
        }
        if go.is_empty() {
            anyhow::bail!("{}", refused.iter().map(|(id, why, _)| format!("{id}: {why}")).collect::<Vec<_>>().join("; "));
        }
        Ok(go.into_iter().map(|(id, case, a, p)| self.execute(case, id, seq, a, p)).collect())
    }

    fn decide(&mut self, case: u64, fs: &[Finding], prot: &vigil_arbiter::Protected, now_ns: u64) -> Result<Vec<ToResponder>> {
        let already = self.sent.get(&case).cloned().unwrap_or_default();
        let mut proposals: Vec<Proposal> = Vec::new();
        for p in fs.iter().flat_map(|f| f.proposals.iter()) {
            if !proposals.contains(p) && !already.contains(p) && !self.never_deny_bind(p) {
                proposals.push(p.clone());
            }
        }
        let entities = self.cases.get(case).context("case vanished")?.entities.clone();
        let source = fs.first().map(|f| vigil_arbiter::Source::new(self.source_of(f.subject, prot), f.rule_id));
        // Conditional protection gives way only to a critical finding about
        // the protected process itself.
        let mut prot = prot.clone();
        prot.conditional.retain(|k| fs.iter().any(|f| f.severity == Severity::Critical && f.subject == *k));
        let d = self.arbiter.decide_from(now_ns, case, source.clone(), &entities, &self.grants, &prot, &proposals);
        let mut scripts: Vec<ProcessKey> = Vec::new();
        for k in fs.iter().flat_map(|f| f.scripts.iter()) {
            if !scripts.contains(k) {
                scripts.push(*k);
            }
        }
        let suspect = d.approval_required.iter().any(|p| matches!(&p.target, Target::Processes(v) if v.iter().any(|k| prot.conditional.contains(k))));
        if !d.shadow && suspect {
            let who = fs.iter().find(|f| prot.conditional.contains(&f.subject)).and_then(|f| self.tree.get(f.subject)).and_then(|p| p.image.as_ref()).map(|i| i.path.clone()).unwrap_or_default();
            self.alarm("protected_suspect", format!("case {case}, {who}"));
        } else if !d.shadow && !d.approval_required.is_empty() {
            let from = source.map(|s| format!("{} ({})", s.origin, s.rule)).unwrap_or_default();
            self.alarm("rate_limit", format!("case {case}, {from}"));
        }
        let severity = self.cases.get(case).map(|c| c.severity).unwrap_or(Severity::Low);
        let mut actions: Vec<(String, Action, Proposal)> = Vec::new();
        if !d.shadow {
            let next_seq = self.log.last_seq() + 1;
            for (n, p) in d.approved.iter().enumerate() {
                let a = self.action_of(case, p, &scripts);
                if let Some(a) = a {
                    actions.push((format!("a-{next_seq}-{n}"), a, p.clone()));
                }
            }
        }
        // Held at a limit: listed until the owner approves it, once per case.
        let mut held: Vec<(String, Action, Proposal)> = Vec::new();
        if !d.shadow {
            let next_seq = self.log.last_seq() + 1;
            for (n, p) in d.approval_required.iter().enumerate() {
                let Some(action) = self.action_of(case, p, &scripts) else { continue };
                // The same action again, perhaps on a tree that grew: one entry.
                match self.actions.values_mut().find(|a| a.case == case && a.held.as_ref().is_some_and(|h| same_held(h, p))) {
                    Some(a) => {
                        a.action = action;
                        a.held = Some(p.clone());
                    }
                    None => held.push((format!("h-{next_seq}-{n}"), action, p.clone())),
                }
            }
        }
        let phrases: Vec<(String, String)> = fs.iter().map(|f| self.titles.get(f.rule_id).cloned().unwrap_or_else(|| rule_phrase(f.rule_id))).collect();
        let approved_kinds: Vec<ActionKind> = d.approved.iter().map(|p| p.action).collect();
        let mut summary = summary_with(&phrases, &approved_kinds, d.shadow);
        if fs.iter().all(|f| f.evidence.iter().any(|(k, v)| k == "seen" && v == "running at start")) {
            summary = vigil_store::summary::at_start(summary);
        }
        if !held.is_empty() {
            summary = vigil_store::summary::with_held(summary, held.len(), case);
        }
        // The file behind each finding: an exception can still be pinned to it
        // after a restart. Left out when the path is not trustworthy.
        let file_of = |f: &Finding| {
            self.case_subjects
                .get(&case)
                .and_then(|v| v.iter().find(|(r, _, k)| *r == f.rule_id && *k == f.subject))
                .map(|(_, i, _)| i)
                .filter(|i| !(i.flags.other_mnt_ns || i.flags.unlinked || i.flags.memfd || i.path_truncated))
                .cloned()
        };
        let body = json!({
            "verdict": { "label": if severity == Severity::Critical { "malicious" } else { "suspicious" }, "severity": severity_name(severity) },
            "signals": fs.iter().map(|f| json!({
                "source": "rule",
                "id": f.rule_id,
                "severity": severity_name(f.severity),
                "subject": f.subject,
                "program": file_of(f),
                "evidence": f.evidence.iter().map(|(k, v)| (k.clone(), vigil_store::redact::redact(v))).collect::<BTreeMap<String, String>>(),
            })).collect::<Vec<_>>(),
            "proposals": proposals,
            "arbiter": {
                "approved": d.approved,
                "rejected": d.rejected.iter().map(|(p, c)| json!({ "action": p.action, "target": p.target, "check": c })).collect::<Vec<_>>(),
                "approval_required": d.approval_required,
                "shadow": d.shadow,
                "checks": ["catalogue", "entity_exists", "not_protected", "profile_ceiling", "rate_limit"],
            },
            "actions": actions.iter().map(|(id, a, _)| json!({ "id": id, "action": a })).collect::<Vec<_>>(),
        });
        let seq = self.record(RecordKind::Decision, Some(case), summary, body)?;
        let mut commands = Vec::new();
        for (action_id, action, p) in actions {
            // The same action, held before the limit had room again.
            self.actions.retain(|_, a| !(a.case == case && a.held.as_ref().is_some_and(|h| same_held(h, &p))));
            commands.push(self.execute(case, action_id, seq, action, p));
        }
        for (id, action, p) in held {
            self.actions.insert(id, ActionState { case, action, status: ActionStatus::Held, held: Some(p) });
        }
        Ok(commands)
    }

    pub fn on_responder(&mut self, msg: FromResponder) {
        let result = match msg {
            FromResponder::Unknown => {
                eprintln!("vigil-core: skipped a responder message of an unknown kind (versions differ?)");
                return;
            }
            FromResponder::Done { action_id, undo, error } => {
                let case = self.actions.get(&action_id).map(|a| a.case);
                if error.is_some() {
                    self.net_unblocked(&action_id);
                }
                if let Some(a) = self.actions.get_mut(&action_id) {
                    a.status = match (&error, &undo) {
                        (Some(_), _) => {
                            if let Action::BlockSource { addr } = a.action {
                                self.logins.failed(addr);
                            }
                            ActionStatus::Failed
                        }
                        (None, Some(_)) => ActionStatus::Active,
                        (None, None) => ActionStatus::Irreversible,
                    };
                }
                let summary = match &error {
                    None => Summary { en: format!("Action {action_id} completed."), tr: format!("{action_id} eylemi tamamlandı.") },
                    Some(e) => Summary { en: format!("Action {action_id} failed: {e}"), tr: format!("{action_id} eylemi başarısız: {e}") },
                };
                self.record(RecordKind::ActionResult, case, summary, json!({ "action_id": action_id, "undo": undo, "error": error }))
            }
            FromResponder::Undone { action_id, error } => {
                let case = self.actions.get(&action_id).map(|a| a.case);
                if error.is_none() {
                    self.net_unblocked(&action_id);
                    if let Some(a) = self.actions.get_mut(&action_id) {
                        a.status = ActionStatus::Undone;
                        // The owner reopened the port: accept it from now on.
                        if let Action::BlockPort { proto, port } = a.action {
                            self.ports.accept(proto, port);
                        }
                        if let Action::BlockSource { addr } = a.action {
                            self.logins.lifted(addr, self.now_ns);
                            // Hundreds a day: the decision log keeps them.
                            self.actions.remove(&action_id);
                        }
                    }
                }
                let summary = match &error {
                    None => Summary { en: format!("Action {action_id} was undone."), tr: format!("{action_id} eylemi geri alındı.") },
                    Some(e) => Summary { en: format!("Undo of {action_id} failed: {e}"), tr: format!("{action_id} geri alınamadı: {e}") },
                };
                self.record(RecordKind::Undo, case, summary, json!({ "action_id": action_id, "error": error }))
            }
            FromResponder::ActiveActions { actions } => {
                for a in actions {
                    if let Action::DenyNet { file, path } = &a.action {
                        let v = self.net_blocked.entry(path.clone()).or_default();
                        if !v.iter().any(|(id, _)| *id == a.action_id) {
                            v.push((a.action_id.clone(), file.clone()));
                        }
                    }
                    self.actions.insert(a.action_id, ActionState { case: a.case, action: a.action, status: ActionStatus::Active, held: None });
                }
                return;
            }
        };
        if let Err(e) = result {
            eprintln!("vigil-core: writing the decision log failed: {e:#}");
        }
    }

    fn persist_mode(&self) -> Result<()> {
        let path = state_file(&self.cfg);
        let tmp = path.with_extension("json.tmp");
        let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(&serde_json::to_vec(&json!({ "mode": self.mode, "profile": self.cfg.profile, "ceiling": self.cfg.ceiling, "options": self.options }))?)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    pub fn set_mode(&mut self, mode: Mode, by_uid: u32) -> Result<()> {
        let from = self.mode;
        self.mode = mode;
        self.arbiter.set_mode(mode);
        self.persist_mode()?;
        let name = |m: Mode| if m == Mode::Shadow { ("shadow", "gölge") } else { ("enforce", "uygulama") };
        let summary = Summary {
            en: format!("Mode changed from {} to {}.", name(from).0, name(mode).0),
            tr: format!("Mod {} modundan {} moduna geçti.", name(from).1, name(mode).1),
        };
        self.record(RecordKind::ModeChange, None, summary, json!({ "from": from, "to": mode, "by_uid": by_uid }))?;
        Ok(())
    }

    pub fn set_profile(&mut self, name: &str, by_uid: u32) -> Result<()> {
        let to: crate::module::Profile = serde_json::from_value(json!(name)).map_err(|_| anyhow::anyhow!("unknown profile {name:?} (desktop or server)"))?;
        let from = self.cfg.profile;
        if from == to {
            return Ok(());
        }
        self.cfg.profile = to;
        if let Err(e) = self.persist_mode() {
            self.cfg.profile = from;
            return Err(e);
        }
        let n = |p: crate::module::Profile| if p == crate::module::Profile::Desktop { ("desktop", "masaüstü") } else { ("server", "sunucu") };
        let summary = Summary {
            en: format!("Profile changed from {} to {}.", n(from).0, n(to).0),
            tr: format!("Profil {} profilinden {} profiline geçti.", n(from).1, n(to).1),
        };
        self.record(RecordKind::ProfileChange, None, summary, json!({ "from": from, "to": to, "by_uid": by_uid }))?;
        Ok(())
    }

    /// Every rule with its state, for the owner's tools.
    pub fn rule_infos(&self) -> Vec<RuleInfo> {
        let name = |v: serde_json::Value| v.as_str().unwrap_or_default().to_string();
        self.cfg
            .rules
            .all_rules()
            .iter()
            .map(|r| {
                let respond = match (&r.respond_desktop, self.cfg.profile) {
                    (Some(d), crate::module::Profile::Desktop) => d,
                    _ => &r.respond,
                };
                RuleInfo {
                    id: r.id.to_string(),
                    title: r.title.0.clone(),
                    title_tr: r.title.1.clone(),
                    severity: severity_name(r.severity).to_string(),
                    on: name(json!(r.on)),
                    respond: respond.iter().map(|x| name(json!(x))).collect(),
                    state: name(json!(r.state)),
                    source: r.source.clone(),
                }
            })
            .collect()
    }

    /// Reads the rule files again. On any error the running rules stay and
    /// the error names the file. Returns the number of active rules.
    pub fn reload_rules(&mut self, by_uid: u32) -> Result<usize> {
        let set = crate::config::load_rules(&self.cfg.etc_dir)?;
        for (id, t) in set.titles() {
            self.titles.insert(id, t);
        }
        let count = |s: crate::rules::dsl::check::RuleState| set.all_rules().iter().filter(|r| r.state == s).count();
        let (off, notify_only) = (count(crate::rules::dsl::check::RuleState::Off), count(crate::rules::dsl::check::RuleState::NotifyOnly));
        let active = set.rules().len();
        let summary = Summary {
            en: format!("Rules reloaded: {active} active, {notify_only} notify only, {off} off."),
            tr: format!("Kurallar yeniden yüklendi: {active} etkin, {notify_only} yalnızca bildiriyor, {off} kapalı."),
        };
        // Recorded first: rules never change without a line in the log.
        self.record(RecordKind::RulesReload, None, summary, json!({ "active": active, "notify_only": notify_only, "off": off, "by_uid": by_uid }))?;
        self.modules[0] = Box::new(DslModule::new(set.clone()));
        self.cfg.rules = set;
        Ok(active)
    }

    /// The sensor's boot-chain manifest: alarms once per new change set.
    pub fn on_boot(&mut self, m: vigil_proto::ipc::BootManifest) {
        self.boot_files = m.files.len();
        // Vigil's own upgrade is no reason for an alarm, but it is logged.
        let list = std::fs::read_to_string(self.cfg.etc_dir.join(".shipped/units.sha256")).unwrap_or_default();
        let own = self.boot.installed(&m, &list);
        if !own.is_empty() {
            let summary = Summary {
                en: format!("Vigil's installer changed {} of Vigil's own start files; they are part of the boot baseline now.", own.len()),
                tr: format!("Vigil'in kurulumu Vigil'in kendi başlangıç dosyalarından {} tanesini değiştirdi; artık açılış temeline dahiller.", own.len()),
            };
            if let Err(e) = self.record(RecordKind::Boot, None, summary, json!({ "installed": own })) {
                eprintln!("vigil-core: boot record: {e:#}");
            }
        }
        if let Some(text) = self.boot.observe(&m) {
            self.alarm("boot_changed", text);
        }
        if let Some(text) = self.start_files.observe(&m.start) {
            self.alarm("changed_while_off", text);
        }
    }

    /// Writes state kept in memory (exception hit counters). Called
    /// periodically and on shutdown.
    /// See [`DecisionLog::sync`]. An action is not held back by a disk that
    /// fails; the log says so itself.
    pub fn sync_log(&self) {
        if let Err(e) = self.log.sync() {
            eprintln!("vigil-core: syncing the decision log failed: {e}");
        }
    }

    pub fn flush_state(&mut self) {
        self.exceptions.flush();
        self.habits.flush();
        self.ports.flush(true);
    }

    pub fn maybe_flush_state(&mut self) {
        self.exceptions.maybe_flush();
        self.habits.maybe_flush();
        self.ports.flush(false);
    }

    /// Where a case comes from, for the arbiter's rate limit (review I3):
    /// the system service it runs in (a double fork never leaves the unit's
    /// cgroup), else the user whose session it runs in, else the topmost
    /// ancestor below PID 1 and protected processes.
    fn source_of(&mut self, subject: ProcessKey, prot: &vigil_arbiter::Protected) -> String {
        let p = self.tree.get(subject).map(|p| (p.cgroup_id, p.uid));
        if let Some((cg, uid)) = p {
            if let Some(path) = self.cgroups.resolve(cg) {
                let unit = crate::rules::dsl::eval::system_unit(&path);
                if !unit.is_empty() {
                    return format!("unit:{unit}");
                }
                if path.starts_with("/user.slice/") {
                    return format!("user:{uid}");
                }
            }
        }
        let mut src = subject;
        for a in self.tree.ancestors(subject, 64) {
            if a.key.pid <= 1 || prot.processes.contains(&a.key) {
                break;
            }
            src = a.key;
        }
        format!("proc:{}:{}", src.pid, src.start_time_ns)
    }

    /// A bind deny is for the whole port: never on a database port or one
    /// the owner allows in `ports.toml`, which a squatter could otherwise
    /// take from the real service (audit I-4). The squatter is still frozen.
    fn never_deny_bind(&self, p: &Proposal) -> bool {
        match (&p.action, &p.target) {
            (ActionKind::DenyBind, vigil_arbiter::Target::Port(proto, port)) => {
                self.cfg.ports.database_ports.contains(port) || self.cfg.ports.allow.iter().any(|a| a.proto == *proto && a.port == *port)
            }
            _ => false,
        }
    }

    fn known_rule(&self, rule: &str) -> bool {
        self.titles.contains_key(rule) || crate::rules::ports::RULES.contains(&rule) || rule == SCAN_RULE || rule == HASH_RULE
    }

    /// The programs `rule` fired for in `case`: from memory, or from the
    /// decision log when the case is older than this run of core.
    fn case_images(&self, case: u64, rule: &str) -> Vec<vigil_proto::Image> {
        if let Some(v) = self.case_subjects.get(&case) {
            return v.iter().filter(|(r, _, _)| *r == rule).map(|(_, i, _)| i.clone()).collect();
        }
        let mut out: Vec<vigil_proto::Image> = Vec::new();
        for r in self.log.of_case(case).unwrap_or_default() {
            for s in r["signals"].as_array().into_iter().flatten().filter(|s| s["id"] == rule) {
                if let Ok(i) = serde_json::from_value::<vigil_proto::Image>(s["program"].clone()) {
                    if !out.iter().any(|o| o.path == i.path) {
                        out.push(i);
                    }
                }
            }
        }
        out
    }

    /// A case that is only in the decision log any more.
    fn closed_case_json(&self, id: u64) -> Option<serde_json::Value> {
        let recs = self.log.of_case(id).ok()?;
        let decisions: Vec<&serde_json::Value> = recs.iter().filter(|r| r["kind"] == "decision").collect();
        let last = decisions.last()?;
        let severity = ["critical", "high", "medium", "low"]
            .into_iter()
            .find(|s| decisions.iter().any(|d| d["verdict"]["severity"] == *s))
            .unwrap_or("low");
        let signals = || decisions.iter().flat_map(|d| d["signals"].as_array().into_iter().flatten());
        Some(json!({
            "id": id,
            "closed": true,
            "severity": severity,
            "updated": last["time"],
            "findings": signals().map(|s| json!({
                "rule_id": s["id"], "severity": s["severity"], "subject": s["subject"], "evidence": s["evidence"],
            })).collect::<Vec<_>>(),
            "processes": signals().map(|s| s["subject"].clone()).fold(Vec::new(), |mut v, k| { if !v.contains(&k) { v.push(k); } v }),
            "files": [],
            "ports": [],
            "actions": decisions.iter().flat_map(|d| d["actions"].as_array().into_iter().flatten()).map(|a| json!({
                "id": a["id"],
                "action": a["action"],
                "status": a["id"].as_str().and_then(|i| self.actions.get(i)).map_or("unknown".to_string(), |s| format!("{:?}", s.status).to_lowercase()),
            })).collect::<Vec<_>>(),
        }))
    }

    fn add_exception(&mut self, case: Option<u64>, rule: &str, exe: Option<&str>, note: &str, by_uid: u32) -> Result<()> {
        if !self.known_rule(rule) {
            anyhow::bail!("no rule {rule}");
        }
        let now = rfc3339_utc(SystemTime::now());
        let e = match (case, exe) {
            (Some(c), _) => {
                let images = self.case_images(c, rule);
                let paths: std::collections::BTreeSet<&str> = images.iter().map(|i| i.path.as_str()).collect();
                if exe.is_none() && paths.len() > 1 {
                    anyhow::bail!("case {c}: {rule} fired for several programs ({}); name one with --exe", paths.into_iter().collect::<Vec<_>>().join(", "));
                }
                let img = images
                    .iter()
                    .find(|i| exe.is_none_or(|x| x == i.path))
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("case {c} has no finding of {rule} with a known program"))?;
                self.exceptions.add_for_image(rule, &img, note, now, by_uid)?
            }
            (None, Some(x)) => self.exceptions.add(rule, x, None, note, now, by_uid)?,
            (None, None) => anyhow::bail!("name a case or a program"),
        };
        let summary = Summary {
            en: format!("Exception {} added: rule {} is not acted on for {}.", e.id, e.rule, e.exe),
            tr: format!("İstisna {} eklendi: {} kuralı {} için uygulanmıyor.", e.id, e.rule, e.exe),
        };
        self.record(RecordKind::Exception, case, summary, json!({ "op": "add", "exception": e, "by_uid": by_uid }))?;
        Ok(())
    }

    fn remove_exception(&mut self, id: u64, by_uid: u32) -> Result<()> {
        let Some(e) = self.exceptions.remove(id)? else { anyhow::bail!("no exception {id}") };
        let summary = Summary {
            en: format!("Exception {} removed: rule {} applies to {} again.", e.id, e.rule, e.exe),
            tr: format!("İstisna {} kaldırıldı: {} kuralı {} için yeniden geçerli.", e.id, e.rule, e.exe),
        };
        self.record(RecordKind::Exception, None, summary, json!({ "op": "remove", "exception": e, "by_uid": by_uid }))?;
        Ok(())
    }

    /// What an undo has to reach. An action under way counts: the responder
    /// takes its orders one after another, so the undo comes right behind it.
    fn active_ids(&self, case: Option<u64>) -> Vec<String> {
        let undoable = |a: &ActionState| match a.status {
            ActionStatus::Active => true,
            ActionStatus::Pending => !matches!(a.action, Action::KillProcessTree { .. }),
            _ => false,
        };
        self.actions
            .iter()
            .filter(|(_, a)| undoable(a) && case.is_none_or(|c| c == a.case))
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Undoes every reversible action and drops to shadow mode.
    pub fn panic_off(&mut self, by_uid: u32) -> Result<Vec<ToResponder>> {
        let cmds = self.active_ids(None).into_iter().rev().map(|action_id| ToResponder::Undo { action_id }).collect();
        self.set_mode(Mode::Shadow, by_uid)?;
        Ok(cmds)
    }

    fn case_json(&self, id: u64) -> Option<serde_json::Value> {
        let c = self.cases.get(id)?;
        Some(json!({
            "id": c.id,
            "severity": severity_name(c.severity),
            "updated": self.case_time.get(&id),
            "findings": c.findings.iter().map(|f| json!({
                "rule_id": f.rule_id,
                "severity": severity_name(f.severity),
                "subject": f.subject,
                "evidence": f.evidence.iter().map(|(k, v)| (k.clone(), vigil_store::redact::redact(v))).collect::<BTreeMap<String, String>>(),
            })).collect::<Vec<_>>(),
            "processes": c.entities.processes.iter().collect::<Vec<_>>(),
            "files": c.entities.files.iter().collect::<Vec<_>>(),
            "ports": c.entities.ports.iter().collect::<Vec<_>>(),
            "actions": self.actions.iter().filter(|(_, a)| a.case == id).map(|(aid, a)| json!({
                "id": aid,
                "action": a.action,
                "status": format!("{:?}", a.status).to_lowercase(),
            })).collect::<Vec<_>>(),
        }))
    }

    /// Requests on the read-only view socket (`vigil notify`, viewers in the
    /// `vigil-view` group). An allow-list: anything new is refused until it
    /// is added here on purpose.
    pub fn handle_view_api(&mut self, req: ToCore, _peer_uid: u32) -> ApiOutcome {
        match req {
            // Reading a closed case scans the whole log on core's loop.
            ToCore::Case { id } if self.cases.get(id).is_none() => {
                let mut out = ApiOutcome::default();
                out.replies.push(FromCore::Error { message: format!("no open case {id}; for an older one: sudo vigil case {id}") });
                out
            }
            ToCore::Hello { .. }
            | ToCore::Status
            | ToCore::Events { .. }
            | ToCore::Cases
            | ToCore::Case { .. }
            | ToCore::Decisions { .. }
            | ToCore::Ports
            | ToCore::Actions
            | ToCore::Exceptions
            | ToCore::Habits
            | ToCore::Net
            | ToCore::Rules
            | ToCore::Boot => {
                let mut out = self.handle_api(req, 0);
                for r in &mut out.replies {
                    if let FromCore::Event { event } = r {
                        *event = view_event(event);
                    }
                }
                out
            }
            // Verify hashes the whole log on core's loop: admin socket only.
            ToCore::Verify
            | ToCore::Undo { .. }
            | ToCore::Approve { .. }
            | ToCore::SetMode { .. }
            | ToCore::SetProfile { .. }
            | ToCore::PanicOff
            | ToCore::AddException { .. }
            | ToCore::RemoveException { .. }
            | ToCore::ReloadRules
            | ToCore::SetCeiling { .. }
            | ToCore::SetOption { .. }
            | ToCore::As { .. }
            | ToCore::ScanHit { .. }
            | ToCore::Login { .. }
            | ToCore::Keyboard { .. }
            | ToCore::ForgetHabits { .. }
            | ToCore::NetBlock { .. }
            | ToCore::NetAllow { .. }
            | ToCore::Sign { .. }
            | ToCore::ScanReport { .. }
            | ToCore::ListedFile { .. }
            | ToCore::ListedStart { .. }
            | ToCore::BootAccept => {
                let mut out = ApiOutcome::default();
                out.replies.push(FromCore::Error { message: "read-only socket: use the admin socket (sudo vigil ...)".into() });
                out
            }
        }
    }

    pub fn set_ceiling(&mut self, name: &str, by_uid: u32) -> Result<()> {
        let to: Level = serde_json::from_value(json!(name)).map_err(|_| anyhow::anyhow!("unknown ceiling {name:?} (observe, notify, contain, remediate or full)"))?;
        let from = self.cfg.ceiling;
        if from == to {
            return Ok(());
        }
        self.cfg.ceiling = to;
        if let Err(e) = self.persist_mode() {
            self.cfg.ceiling = from;
            return Err(e);
        }
        let n = |l: Level| serde_json::to_value(l).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
        let summary = Summary { en: format!("Ceiling changed from {} to {}.", n(from), n(to)), tr: format!("Tavan {} düzeyinden {} düzeyine değişti.", n(from), n(to)) };
        if let Err(e) = self.record(RecordKind::CeilingChange, None, summary, json!({ "from": from, "to": to, "by_uid": by_uid })) {
            self.cfg.ceiling = from;
            self.persist_mode()?;
            return Err(e);
        }
        self.arbiter.set_ceiling(to);
        Ok(())
    }

    fn set_option(&mut self, name: &str, value: &str, by_uid: u32) -> Result<()> {
        let mut cfg = self.cfg.clone();
        cfg.set_option(name, value)?;
        let (from, to) = (self.cfg.options().remove(name).unwrap_or_default(), cfg.options().remove(name).unwrap_or_default());
        if from == to {
            return Ok(());
        }
        let old = (std::mem::replace(&mut self.cfg, cfg), self.options.clone());
        self.options.insert(name.into(), to.clone());
        self.habits.set_on(self.cfg.service_habits);
        let summary = Summary { en: format!("{name} changed from {from} to {to}."), tr: format!("{name} ayarı {from} değerinden {to} değerine değişti.") };
        let done = self.persist_mode().and_then(|()| self.record(RecordKind::OptionChange, None, summary, json!({ "option": name, "from": from, "to": to, "by_uid": by_uid })));
        if let Err(e) = done {
            (self.cfg, self.options) = old;
            self.habits.set_on(self.cfg.service_habits);
            self.persist_mode()?;
            return Err(e);
        }
        Ok(())
    }

    pub fn handle_api(&mut self, req: ToCore, peer_uid: u32) -> ApiOutcome {
        if peer_uid != 0 {
            let mut out = ApiOutcome::default();
            out.replies.push(FromCore::Error { message: "root required".into() });
            return out;
        }
        if let ToCore::As { uid, via, req } = req {
            let mut out = ApiOutcome::default();
            let change = matches!(
                *req,
                ToCore::Undo { .. }
                    | ToCore::Approve { .. }
                    | ToCore::SetMode { .. }
                    | ToCore::SetProfile { .. }
                    | ToCore::SetCeiling { .. }
                    | ToCore::SetOption { .. }
                    | ToCore::PanicOff
                    | ToCore::AddException { .. }
                    | ToCore::RemoveException { .. }
                    | ToCore::BootAccept
                    | ToCore::ReloadRules
                    | ToCore::NetBlock { .. }
                    | ToCore::NetAllow { .. }
            );
            if !matches!(via.as_str(), "pkexec" | "sudo") || !change {
                out.replies.push(FromCore::Error { message: "As wraps one change, made through pkexec or sudo".into() });
                return out;
            }
            self.actor_via = Some(via);
            let out = self.dispatch(*req, uid);
            self.actor_via = None;
            return out;
        }
        self.dispatch(req, 0)
    }

    /// A request from root; `by_uid` is the user recorded for changes.
    fn dispatch(&mut self, req: ToCore, peer_uid: u32) -> ApiOutcome {
        let mut out = ApiOutcome::default();
        let err = |e: anyhow::Error| FromCore::Error { message: format!("{e:#}") };
        match req {
            ToCore::Hello { .. } => out.replies.push(FromCore::Ok),
            ToCore::Status => out.replies.push(FromCore::Status {
                status: StatusReport {
                    mode: self.mode,
                    profile: serde_json::to_value(self.cfg.profile).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default(),
                    ceiling: serde_json::to_value(self.cfg.ceiling).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default(),
                    last_seq: self.log.last_seq(),
                    processes: self.proc_stats.clone(),
                    events_per_sec: self.events_per_sec,
                    drops: self.drops,
                    watched_files: self.watched_files,
                    watch_overflow: self.watch_overflow.clone(),
                    drops_critical: self.drops_critical,
                    lag_ms: self.lag_ms,
                    options: self.cfg.options(),
                    open_cases: self.cases.open(self.now_ns).len(),
                    held: self.actions.values().filter(|a| a.status == ActionStatus::Held).count(),
                },
            }),
            ToCore::Events { limit, .. } => {
                for ev in self.recent.last(limit) {
                    out.replies.push(FromCore::Event { event: ev.clone() });
                }
            }
            ToCore::Cases => {
                let cases = self
                    .cases
                    .all()
                    .map(|c| CaseSummary {
                        id: c.id,
                        severity: severity_name(c.severity).into(),
                        rules: c.findings.iter().map(|f| f.rule_id.to_string()).fold(Vec::new(), |mut v, r| {
                            if !v.contains(&r) {
                                v.push(r);
                            }
                            v
                        }),
                        actions: self.actions.values().filter(|a| a.case == c.id).count(),
                        updated: self.case_time.get(&c.id).cloned().unwrap_or_default(),
                    })
                    .collect();
                out.replies.push(FromCore::Cases { cases });
            }
            ToCore::Case { id } => out.replies.push(match self.case_json(id).or_else(|| self.closed_case_json(id)) {
                Some(case) => FromCore::Case { case },
                None => FromCore::Error { message: format!("no case {id}") },
            }),
            ToCore::Decisions { limit, .. } => match self.log.tail(reply_limit(limit)) {
                Ok(recs) => out.replies.extend(recs.into_iter().map(|record| FromCore::Decision { record })),
                Err(e) => out.replies.push(err(e)),
            },
            ToCore::Verify => match verify(&self.cfg.state_dir.join("decisions")) {
                Ok(r) => out.replies.push(FromCore::Verify { records: r.records, first_bad: r.first_bad, removed_before: r.removed_before, unrecorded_removal: r.unrecorded_removal }),
                Err(e) => out.replies.push(err(e)),
            },
            ToCore::Undo { action_id, case } => {
                let ids = match (action_id, case) {
                    (Some(id), _) => {
                        if self.active_ids(None).contains(&id) {
                            vec![id]
                        } else {
                            out.replies.push(FromCore::Error { message: format!("{id} is not an active reversible action") });
                            return out;
                        }
                    }
                    (None, Some(c)) => self.active_ids(Some(c)).into_iter().rev().collect(),
                    (None, None) => Vec::new(),
                };
                if ids.is_empty() {
                    out.replies.push(FromCore::Error { message: "nothing to undo".into() });
                } else {
                    for id in &ids {
                        if let Some(Action::BlockSource { addr }) = self.actions.get(id).map(|a| &a.action) {
                            self.logins.forgive(*addr);
                        }
                    }
                    out.commands.extend(ids.into_iter().map(|action_id| ToResponder::Undo { action_id }));
                    out.replies.push(FromCore::Ok);
                }
            }
            ToCore::ListedStart { file, path, sha256, title } => {
                // The answer does not depend on how much Vigil did lately:
                // refusing one start is no lasting action.
                let allowed = !(self.cfg.listed_hash_contains
                    && self.mode == Mode::Enforce
                    && self.cfg.ceiling >= vigil_arbiter::Level::Contain
                    && !crate::rules::dsl::module::system_file(&path));
                out.replies.push(FromCore::Start { allowed });
                let id = (file.dev, file.subvol, file.ino, file.generation);
                let now = self.now_ns;
                let lately = self.listed_starts.get(&id).is_some_and(|t| now.saturating_sub(*t) < LISTED_START_AGAIN_NS);
                // Undone since: `listed_file` refuses it again, and says so.
                if allowed && lately {
                    return out;
                }
                if self.listed_starts.len() >= 1000 {
                    self.listed_starts.clear();
                }
                self.listed_starts.insert(id, now);
                match self.listed_file(file, &path, &sha256, &title, true) {
                    Ok(cmd) => out.commands.extend(cmd),
                    Err(e) => eprintln!("vigil-core: {path}: start of a listed file: {e:#}"),
                }
            }
            ToCore::ListedFile { file, path, sha256, title } => match self.listed_file(file, &path, &sha256, &title, false) {
                Ok(cmd) => {
                    out.commands.extend(cmd);
                    out.replies.push(FromCore::Ok);
                }
                Err(e) => out.replies.push(err(e)),
            },
            ToCore::ScanReport { count, files, arrived } => {
                let named: Vec<String> = files.iter().take(10).map(|(p, t)| format!("{p} ({t})")).collect();
                let more = if count > named.len() { format!(" (+{})", count - named.len()) } else { String::new() };
                out.replies.push(match self.alarm(if arrived { "malware_arrived" } else { "malware_files" }, named.join("; ") + &more) {
                    true => FromCore::Ok,
                    false => FromCore::Error { message: "an alarm like this was written a moment ago".into() },
                });
            }
            ToCore::Sign { id, evidence } => {
                let evidence: String = evidence.chars().filter(|c| !c.is_control()).take(1000).collect();
                // The sender tells each only once.
                let done = vigil_store::summary::SIGNS.iter().find(|s| **s == id).is_some_and(|s| self.write_alarm(s, evidence));
                out.replies.push(if done { FromCore::Ok } else { FromCore::Error { message: "not written to the log".into() } });
            }
            ToCore::Keyboard { what, name } => {
                let name: String = name.chars().filter(|c| !c.is_control()).take(200).collect();
                // Each one matters: no pause between two such alarms.
                let done = match what {
                    KeyboardNews::New => self.write_alarm("new_keyboard", name),
                    KeyboardNews::Held => self.write_alarm("keyboard_held", name),
                    KeyboardNews::Allowed => {
                        let summary = Summary { en: format!("The keyboard {name} was allowed."), tr: format!("{name} klavyesine izin verildi.") };
                        self.record(RecordKind::OptionChange, None, summary, json!({ "keyboard": name, "by_uid": peer_uid })).is_ok()
                    }
                };
                out.replies.push(if done { FromCore::Ok } else { FromCore::Error { message: "not written to the log".into() } });
            }
            ToCore::Login { what, user, addr, failures } => match self.login_news(what, &user, addr, failures) {
                Ok(cmd) => {
                    out.commands.extend(cmd);
                    out.replies.push(FromCore::Ok);
                }
                Err(e) => out.replies.push(err(e)),
            },
            ToCore::ScanHit { process, path, sha256, signature, title, severity } => {
                // Found in /proc, where the start time is coarser.
                let process = match process.start_time_ns {
                    0 => self.tree.live_by_pid(process.pid).map(|p| p.key),
                    _ => Some(process),
                };
                let Some(process) = process else {
                    out.replies.push(FromCore::Error { message: "no such process".into() });
                    return out;
                };
                // Exactly a file somebody named as malware. Patterns can be
                // wrong: there the owner decides.
                let listed = signature == "listed_hash";
                let contain = listed && self.cfg.listed_hash_contains;
                let ceiling = if contain { vigil_arbiter::Level::Contain } else { vigil_arbiter::Level::Notify };
                let propose = |action, target| Proposal { module: "scan".into(), action, target, rule_ceiling: ceiling };
                let mut proposals = vec![propose(ActionKind::Notify, Target::None)];
                let mut files = Vec::new();
                if contain {
                    proposals.push(propose(ActionKind::FreezeProcess, Target::Processes(vec![process])));
                    // Only when the program is the file: a listed script or
                    // library must not take python or a browser with it.
                    let image = self.tree.get(process).and_then(|p| p.image.as_ref());
                    if let Some(i) = image.filter(|i| i.path == path && !i.flags.other_mnt_ns && !i.flags.memfd && !crate::rules::dsl::module::system_file(&i.path)) {
                        proposals.push(propose(ActionKind::DenyExec, Target::File(i.file.clone())));
                        files.push(i.file.clone());
                    }
                }
                let severity = match severity.as_str() {
                    _ if listed => Severity::Critical,
                    "high" => Severity::High,
                    _ => Severity::Medium,
                };
                let f = Finding {
                    rule_id: if listed { HASH_RULE } else { SCAN_RULE },
                    severity,
                    subject: process,
                    files,
                    ports: Vec::new(),
                    proposals,
                    evidence: vec![("signature".into(), format!("{title} ({signature})")), ("file".into(), path), ("sha256".into(), sha256)],
                    second_signal: false, scripts: Vec::new(),
                };
                let now = self.now_ns;
                out.commands = self.process_findings(vec![f], now);
                out.replies.push(FromCore::Ok);
            }
            ToCore::Approve { action_id, case } => match self.approve(action_id, case, peer_uid) {
                Ok(cmds) => {
                    out.commands = cmds;
                    out.replies.push(FromCore::Ok);
                }
                Err(e) => out.replies.push(err(e)),
            },
            ToCore::SetProfile { profile } => out.replies.push(match self.set_profile(&profile, peer_uid) {
                Ok(()) => FromCore::Ok,
                Err(e) => err(e),
            }),
            ToCore::SetMode { mode } => out.replies.push(match self.set_mode(mode, peer_uid) {
                Ok(()) => FromCore::Ok,
                Err(e) => err(e),
            }),
            ToCore::Actions => {
                let actions = self
                    .actions
                    .iter()
                    .map(|(id, a)| vigil_proto::ipc::ActionEntry {
                        id: id.clone(),
                        case: a.case,
                        action: a.action.clone(),
                        status: format!("{:?}", a.status).to_lowercase(),
                        reversible: a.status == ActionStatus::Active,
                    })
                    .collect();
                out.replies.push(FromCore::Actions { actions });
            }
            ToCore::Exceptions => out.replies.push(FromCore::Exceptions { exceptions: self.exceptions.list().to_vec() }),
            ToCore::Net => out.replies.push(FromCore::Net { programs: self.net.list(&self.net_blocked.keys().cloned().collect::<Vec<_>>()) }),
            ToCore::NetBlock { path, file } => match self.block_net(&path, file, peer_uid) {
                Ok(cmd) => {
                    out.commands.push(cmd);
                    out.replies.push(FromCore::Ok);
                }
                Err(e) => out.replies.push(err(e)),
            },
            ToCore::NetAllow { path } => match self.net_blocked.get(&path) {
                Some(v) => {
                    out.commands.extend(v.iter().map(|(id, _)| ToResponder::Undo { action_id: id.clone() }));
                    out.replies.push(FromCore::Ok);
                }
                None => out.replies.push(FromCore::Error { message: format!("{path} is not kept off the network") }),
            },
            ToCore::Habits => out.replies.push(FromCore::Habits { services: self.habits.list() }),
            ToCore::ForgetHabits { service } => out.replies.push(if self.habits.forget(&service) { FromCore::Ok } else { err(anyhow::anyhow!("nothing is known about {service}")) }),
            ToCore::Rules => out.replies.push(FromCore::Rules { rules: self.rule_infos() }),
            ToCore::ReloadRules => out.replies.push(match self.reload_rules(peer_uid) {
                Ok(_) => FromCore::Ok,
                Err(e) => err(e),
            }),
            ToCore::SetCeiling { ceiling } => out.replies.push(match self.set_ceiling(&ceiling, peer_uid) {
                Ok(()) => FromCore::Ok,
                Err(e) => err(e),
            }),
            ToCore::SetOption { name, value } => out.replies.push(match self.set_option(&name, &value, peer_uid) {
                Ok(()) => FromCore::Ok,
                Err(e) => err(e),
            }),
            ToCore::As { .. } => out.replies.push(FromCore::Error { message: "As cannot be nested".into() }),
            ToCore::Boot => out.replies.push(FromCore::Boot { pending: self.boot.pending(), files: self.boot_files }),
            ToCore::BootAccept => {
                let pending = self.boot.pending();
                out.replies.push(match self.boot.accept() {
                    Ok(()) => {
                        let summary = Summary {
                            en: format!("The owner accepted the boot chain as the new baseline ({} differences).", pending.len()),
                            tr: format!("Sahip açılış zincirini yeni temel olarak onayladı ({} fark).", pending.len()),
                        };
                        match self.record(RecordKind::Boot, None, summary, json!({ "accepted": pending, "by_uid": peer_uid })) {
                            Ok(_) => FromCore::Ok,
                            Err(e) => err(e),
                        }
                    }
                    Err(e) => err(e),
                });
            }
            ToCore::AddException { case, rule, exe, note } => out.replies.push(match self.add_exception(case, &rule, exe.as_deref(), &note, peer_uid) {
                Ok(()) => FromCore::Ok,
                Err(e) => err(e),
            }),
            ToCore::RemoveException { id } => out.replies.push(match self.remove_exception(id, peer_uid) {
                Ok(()) => FromCore::Ok,
                Err(e) => err(e),
            }),
            ToCore::Ports => {
                let blocked: Vec<(vigil_proto::Proto, u16)> = self
                    .actions
                    .values()
                    .filter(|a| a.status == ActionStatus::Active)
                    .filter_map(|a| if let Action::BlockPort { proto, port } = &a.action { Some((*proto, *port)) } else { None })
                    .collect();
                let ports = self
                    .ports
                    .table()
                    .entries()
                    .into_iter()
                    .map(|l| vigil_proto::ipc::PortEntry {
                        proto: l.key.proto,
                        addr: l.key.addr,
                        port: l.key.port,
                        class: match l.class {
                            Class::LocalOnly => "local-only",
                            Class::Expected => "expected",
                            Class::Unexpected => "unexpected",
                            Class::Forbidden => "forbidden",
                        }
                        .into(),
                        exe: l.exe.clone(),
                        pids: l.owners.iter().map(|o| o.pid).collect(),
                        uid: l.uid,
                        blocked: blocked.contains(&(l.key.proto, l.key.port)),
                    })
                    .collect();
                out.replies.push(FromCore::Ports { ports });
            }
            ToCore::PanicOff => match self.panic_off(peer_uid) {
                Ok(cmds) => {
                    out.commands = cmds;
                    out.replies.push(FromCore::Ok);
                }
                Err(e) => out.replies.push(err(e)),
            },
        }
        out
    }
}
