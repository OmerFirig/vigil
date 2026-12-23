// SPDX-License-Identifier: Apache-2.0
//! What the screens are drawn from: the last snapshot from core, the
//! connection state, and the owner's unsaved edits.

use crate::extra::Checkup;
use crate::i18n::Lang;
use std::collections::BTreeMap;
use vigil_cli::glance::{intervenes, level, Level};
use vigil_cli::keep::Change;
use vigil_cli::settings::{RuleChoice, SettingsChange};
use vigil_proto::ipc::{ActionEntry, CaseSummary, ExceptionEntry, Mode, RuleInfo, StatusReport};

/// Most activity rows kept (newest first).
pub const MAX_ROWS: usize = 500;

/// Everything read from the view socket in one poll.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub status: Option<StatusReport>,
    pub actions: Vec<ActionEntry>,
    /// Decision-log records, oldest first, as core sends them.
    pub decisions: Vec<serde_json::Value>,
    pub cases: Vec<CaseSummary>,
    pub rules: Vec<RuleInfo>,
    pub exceptions: Vec<ExceptionEntry>,
    /// Boot-chain changes the owner has not accepted.
    pub boot_pending: Vec<String>,
    /// Lists of known malware: name, and (hashes, hours old) once downloaded.
    pub lists: Vec<(String, Option<(usize, u64)>)>,
    /// The log did not move since the last poll: keep the decisions held.
    pub decisions_kept: bool,
}

/// Fetch decisions only when the newest record changed (review I3: each
/// fetch makes core read its log tail on its main loop).
pub fn decisions_needed(last_seq: u64, known: Option<u64>) -> bool {
    known != Some(last_seq)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Conn {
    Connecting,
    Ok,
    /// No socket: not installed or not running.
    NoSocket,
    /// Not in the vigil-view group.
    NoAccess,
    /// The socket exists but core does not answer.
    CoreDown,
}

/// One decision: what Vigil did, or in shadow mode would have done.
#[derive(Clone, Debug, PartialEq)]
pub struct ActivityRow {
    pub seq: u64,
    pub time: String,
    pub case: Option<u64>,
    /// (English, Turkish)
    pub summary: (String, String),
    pub shadow: bool,
    /// Vigil acted, or in shadow mode would have; false: it only reported.
    pub approved: bool,
    pub level: Level,
    pub rules: Vec<String>,
    pub signals: Vec<Signal>,
    /// Ids of the actions taken (empty in shadow mode).
    pub actions: Vec<String>,
}

impl ActivityRow {
    /// What a click selects: the case, or an entry without one by itself.
    pub fn key(&self) -> u64 {
        self.case.unwrap_or(u64::MAX - self.seq)
    }
}

/// Why: one rule that fired, for one process.
#[derive(Clone, Debug, PartialEq)]
pub struct Signal {
    pub rule: String,
    pub severity: String,
    pub pid: Option<u64>,
    pub evidence: Vec<(String, String)>,
}

fn signal(v: &serde_json::Value) -> Signal {
    let s = |v: &serde_json::Value| v.as_str().map(String::from).unwrap_or_else(|| if v.is_null() { String::new() } else { v.to_string() });
    Signal {
        rule: s(&v["id"]),
        severity: s(&v["severity"]),
        pid: v["subject"]["pid"].as_u64(),
        evidence: v["evidence"].as_object().into_iter().flatten().map(|(k, v)| (k.clone(), s(v))).collect(),
    }
}

fn row(r: &serde_json::Value) -> Option<ActivityRow> {
    let kind = r["kind"].as_str().unwrap_or_default();
    // Actions that belong to no case: an address kept out, a listed file.
    let alone = matches!(kind, "login_block" | "file_deny");
    if kind != "decision" && !alone {
        return None;
    }
    let s = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
    let list = |v: &serde_json::Value, key: &str| v.as_array().map(|a| a.iter().map(|x| s(&x[key])).filter(|x| !x.is_empty()).collect()).unwrap_or_default();
    let mut actions: Vec<String> = list(&r["actions"], "id");
    actions.extend(r["action_id"].as_str().filter(|_| alone).map(String::from));
    Some(ActivityRow {
        seq: r["seq"].as_u64().unwrap_or(0),
        time: s(&r["time"]),
        case: r["case_id"].as_u64(),
        summary: (s(&r["summary"]["en"]), s(&r["summary"]["tr"])),
        shadow: r["arbiter"]["shadow"].as_bool().or(r["shadow"].as_bool()).unwrap_or(r["mode"] == "shadow"),
        approved: alone || intervenes(r),
        level: level(r),
        rules: list(&r["signals"], "id"),
        signals: r["signals"].as_array().into_iter().flatten().map(signal).collect(),
        actions,
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Edits {
    mode: Option<String>,
    profile: Option<String>,
    ceiling: Option<String>,
    rules: BTreeMap<String, RuleChoice>,
    options: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Tab {
    #[default]
    Overview,
    Activity,
    StartFiles,
    Network,
    Checkup,
    Settings,
}

pub struct State {
    pub lang: Lang,
    pub tab: Tab,
    pub search: String,
    /// A line for the owner after an action (done, cancelled, failed).
    pub message: Option<String>,
    /// Waiting for pkexec: buttons are disabled.
    pub busy: bool,
    /// "Undo everything" asks once more.
    pub confirm_panic: bool,
    /// `ActivityRow::key` of the open entry.
    pub selected: Option<u64>,
    /// None: not looked yet.
    pub checkup: Option<Checkup>,
    /// The check-up saw what only root may see.
    pub full_checkup: bool,
    /// Newest first; None: Vigil keeps no versions here.
    pub changes: Option<Vec<Change>>,
    /// Programs on the network, newest first. None: not asked yet.
    pub net: Option<Vec<vigil_proto::ipc::NetProgram>>,
    /// The program whose places are all shown.
    pub net_open: Option<String>,
    /// What changed in the open one, once root read it.
    pub shown: Option<(u64, String)>,
    conn: Conn,
    snap: Snapshot,
    rows: Vec<ActivityRow>,
    edits: Edits,
}

fn choice_of(state: &str) -> RuleChoice {
    match state {
        "off" => RuleChoice::Off,
        "notify_only" => RuleChoice::NotifyOnly,
        _ => RuleChoice::Default,
    }
}

impl State {
    pub fn new(lang: Lang) -> State {
        State {
            lang,
            tab: Tab::default(),
            search: String::new(),
            message: None,
            busy: false,
            confirm_panic: false,
            selected: None,
            checkup: None,
            full_checkup: false,
            changes: None,
            net: None,
            net_open: None,
            shown: None,
            conn: Conn::Connecting,
            snap: Snapshot::default(),
            rows: Vec::new(),
            edits: Edits::default(),
        }
    }

    /// A poll result. A failure keeps the last data (shown greyed) and
    /// says why; unsaved edits always stay.
    pub fn apply_snapshot(&mut self, r: Result<Snapshot, Conn>) {
        match r {
            Ok(mut s) => {
                if s.decisions_kept {
                    s.decisions = std::mem::take(&mut self.snap.decisions);
                } else {
                    let mut rows: Vec<ActivityRow> = s.decisions.iter().filter_map(row).collect();
                    rows.sort_by_key(|r| std::cmp::Reverse(r.seq));
                    rows.truncate(MAX_ROWS);
                    self.rows = rows;
                }
                self.snap = s;
                self.conn = Conn::Ok;
            }
            Err(c) => self.conn = c,
        }
    }

    /// The newest decision seq the held decisions belong to.
    pub fn known_seq(&self) -> Option<u64> {
        self.snap.status.as_ref().map(|s| s.last_seq)
    }

    pub fn conn(&self) -> &Conn {
        &self.conn
    }

    pub fn snapshot(&self) -> &Snapshot {
        &self.snap
    }

    pub fn activity(&self) -> &[ActivityRow] {
        &self.rows
    }

    /// Rows as the list shows them: equal neighbours (same case and text) are
    /// one entry with a count.
    pub fn folded(&self) -> Vec<(&ActivityRow, usize)> {
        let mut out: Vec<(&ActivityRow, usize)> = Vec::new();
        for r in &self.rows {
            match out.last_mut() {
                Some((l, n)) if l.case == r.case && l.summary == r.summary && l.time.get(..10) == r.time.get(..10) => *n += 1,
                _ => out.push((r, 1)),
            }
        }
        out
    }

    /// Core knows this rule in its list, so its state can be set (port rules
    /// and `vigil_tamper` are not in it).
    pub fn can_set_rule(&self, id: &str) -> bool {
        self.snap.rules.iter().any(|r| r.id == id)
    }

    /// (rules off, rules notify only) as core runs them now.
    pub fn rule_counts(&self) -> (usize, usize) {
        let n = |st: &str| self.snap.rules.iter().filter(|r| r.state == st).count();
        (n("off"), n("notify_only"))
    }

    /// The choice shown for a rule: the unsaved edit, else core's state.
    pub fn rule_choice(&self, id: &str) -> RuleChoice {
        self.edits.rules.get(id).copied().unwrap_or_else(|| self.snap.rules.iter().find(|r| r.id == id).map(|r| choice_of(&r.state)).unwrap_or(RuleChoice::Default))
    }

    pub fn set_rule(&mut self, id: &str, c: RuleChoice) {
        self.edits.rules.insert(id.to_string(), c);
    }

    pub fn set_mode(&mut self, m: &str) {
        self.edits.mode = Some(m.into());
    }

    pub fn set_profile(&mut self, p: &str) {
        self.edits.profile = Some(p.into());
    }

    pub fn set_ceiling(&mut self, c: &str) {
        self.edits.ceiling = Some(c.into());
    }

    /// Shown values: the unsaved edit, else core's.
    pub fn mode(&self) -> String {
        self.edits.mode.clone().unwrap_or_else(|| self.snap.status.as_ref().map(|s| if s.mode == Mode::Enforce { "enforce" } else { "shadow" }.to_string()).unwrap_or_default())
    }

    pub fn profile(&self) -> String {
        self.edits.profile.clone().unwrap_or_else(|| self.snap.status.as_ref().map(|s| s.profile.clone()).unwrap_or_default())
    }

    pub fn ceiling(&self) -> String {
        self.edits.ceiling.clone().unwrap_or_else(|| self.snap.status.as_ref().map(|s| s.ceiling.clone()).unwrap_or_default())
    }

    pub fn set_option(&mut self, name: &str, value: &str) {
        self.edits.options.insert(name.into(), value.into());
    }

    fn core_option(&self, name: &str) -> Option<&String> {
        self.snap.status.as_ref()?.options.get(name)
    }

    /// None: this core does not have the option.
    pub fn option(&self, name: &str) -> Option<&str> {
        let now = self.core_option(name)?;
        Some(self.edits.options.get(name).unwrap_or(now))
    }

    pub fn discard_edits(&mut self) {
        self.edits = Edits::default();
    }

    /// Only what differs from core: `None` when there is nothing to save.
    pub fn settings_change(&self) -> Option<SettingsChange> {
        let status = self.snap.status.as_ref();
        let cur_mode = status.map(|s| if s.mode == Mode::Enforce { "enforce" } else { "shadow" });
        let differs = |edit: &Option<String>, cur: Option<&str>| edit.as_deref().filter(|e| Some(*e) != cur).map(String::from);
        let rules: BTreeMap<String, RuleChoice> = self
            .edits
            .rules
            .iter()
            .filter(|(id, c)| self.snap.rules.iter().find(|r| &r.id == *id).is_none_or(|r| choice_of(&r.state) != **c))
            .map(|(id, c)| (id.clone(), *c))
            .collect();
        let ch = SettingsChange {
            mode: differs(&self.edits.mode, cur_mode),
            profile: differs(&self.edits.profile, status.map(|s| s.profile.as_str())),
            ceiling: differs(&self.edits.ceiling, status.map(|s| s.ceiling.as_str())),
            rules,
            options: self.edits.options.iter().filter(|(k, v)| self.core_option(k) != Some(v)).map(|(k, v)| (k.clone(), v.clone())).collect(),
        };
        (ch != SettingsChange::default()).then_some(ch)
    }
}
