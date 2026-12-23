// SPDX-License-Identifier: Apache-2.0
//! TUI state and key handling, free of terminal I/O so it can be tested.

use crate::render::{render_decision, render_event};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use serde_json::Value;
use std::collections::VecDeque;
use vigil_proto::ipc::{ActionEntry, CaseSummary, ExceptionEntry, FromCore, Mode, NetProgram, PortEntry, StatusReport, ToCore};
use vigil_proto::{Event, EventKind};

pub const EVENT_CAP: usize = 10_000;
pub const DECISION_CAP: usize = 2_000;
/// Event-rate samples kept for the overview sparkline (one per status poll).
pub const RATE_HISTORY: usize = 120;
/// Longest text typed into an input.
pub const INPUT_MAX: usize = 256;
/// Event filter cycle (`f`).
pub const FILTERS: &[Option<&str>] = &[
    None,
    Some("exec"),
    Some("connect"),
    Some("bind"),
    Some("listen"),
    Some("raw_socket"),
    Some("file_access"),
    Some("dns"),
    Some("tls"),
    Some("fork"),
    Some("exit"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Events,
    Cases,
    Decisions,
    Ports,
    Actions,
    Exceptions,
    Control,
    Report,
    /// Files that start programs or let people in: what changed.
    Changes,
    /// `vigil audit`.
    Checkup,
    /// Which program talks to where.
    Network,
}

impl Tab {
    pub const ALL: [Tab; 12] =
        [Tab::Overview, Tab::Events, Tab::Cases, Tab::Decisions, Tab::Ports, Tab::Actions, Tab::Exceptions, Tab::Control, Tab::Report, Tab::Changes, Tab::Checkup, Tab::Network];
    /// The key of each page, in the same order.
    pub const KEYS: [char; 12] = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '-', '='];

    fn index(self) -> usize {
        Tab::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }

    fn next(self) -> Tab {
        Tab::ALL[(self.index() + 1) % Tab::ALL.len()]
    }

    fn prev(self) -> Tab {
        Tab::ALL[(self.index() + Tab::ALL.len() - 1) % Tab::ALL.len()]
    }
}

/// An action waiting for `y`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pending {
    UndoCase(u64),
    UndoAction(String),
    /// Carry out an action held at the limit.
    Approve(String),
    SetMode(Mode),
    SetProfile(String),
    PanicOff,
    AddException { case: Option<u64>, rule: String, exe: Option<String>, note: String },
    RemoveException(u64),
    /// Take a change of a start file back.
    Restore(u64),
    /// Keep a program off the network, or let it back.
    Net { program: String, block: bool },
}

/// What a text input is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputPurpose {
    Search,
    ExceptionRule,
    ExceptionExe { rule: String },
    ExceptionNote { rule: String, exe: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub purpose: InputPurpose,
    pub buf: String,
}

/// A list to choose one item from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Picker {
    pub case: u64,
    /// Rule ids.
    pub items: Vec<String>,
    /// The program each item names (from the case detail), when known.
    pub exes: Vec<Option<String>>,
    pub sel: usize,
}

pub fn event_type(e: &Event) -> &'static str {
    match e.kind {
        EventKind::Exec(_) => "exec",
        EventKind::Connect(_) => "connect",
        EventKind::Bind(_) => "bind",
        EventKind::Fork(_) => "fork",
        EventKind::Exit(_) => "exit",
        EventKind::Snapshot(_) => "snapshot",
        EventKind::FileIdentity(_) => "file_identity",
        EventKind::Listen(_) | EventKind::Listener(_) => "listen",
        EventKind::RawSocket(_) => "raw_socket",
        EventKind::SocketFilter(_) => "socket_filter",
        EventKind::FileAccess(_) => "file_access",
        EventKind::Dns(_) => "dns",
        EventKind::Tls(_) => "tls",
        EventKind::MapDenied(_) => "map_denied",
        EventKind::Tamper(_) => "tamper",
        EventKind::FileChurn(_) => "file_churn",
        EventKind::ModuleLoad(_) => "module_load",
        EventKind::PrivilegeJump(_) => "privilege_jump",
        EventKind::MemoryAccess(_) => "memory_access",
        EventKind::BpfLoad(_) => "bpf_load",
        EventKind::Cgroup(_) => "cgroup",
    }
}

pub struct App {
    pub status: Option<StatusReport>,
    pub events: VecDeque<Event>,
    /// Events that arrived while the view was paused.
    pub held: VecDeque<Event>,
    pub cases: Vec<CaseSummary>,
    pub case_detail: Option<Value>,
    pub decisions: VecDeque<Value>,
    pub ports: Vec<PortEntry>,
    pub actions: Vec<ActionEntry>,
    pub exceptions: Vec<ExceptionEntry>,
    pub rate_history: VecDeque<u64>,
    /// Boot-chain changes not accepted yet.
    pub boot_pending: Vec<String>,
    /// The warm-up report (Report tab), built from the whole decision log.
    pub report: Option<crate::report::Report>,
    /// Newest first; None: not installed, or not readable.
    pub changes: Option<Vec<crate::keep::Change>>,
    pub change_sel: usize,
    /// What the selected change did (its id, the text).
    pub change_text: Option<(u64, String)>,
    pub checkup: Option<String>,
    /// By last use, the newest first; None: not asked yet.
    pub net: Option<Vec<NetProgram>>,
    pub net_sel: usize,
    /// A change to take back: done here, not by core.
    pub take_back: Option<u64>,
    pub tab: Tab,
    /// Selected case (Cases tab).
    pub selected: usize,
    pub action_sel: usize,
    pub exception_sel: usize,
    pub port_sel: usize,
    /// Mode button selected on the Control tab.
    pub mode_choice: Mode,
    /// Lines scrolled up from the newest (Events and Decisions tabs).
    pub scroll: usize,
    pub filter: Option<&'static str>,
    pub search: Option<String>,
    pub paused: bool,
    pub turkish: bool,
    pub theme: super::theme::Theme,
    /// Connected through the read-only view socket: changes are refused here.
    pub read_only: bool,
    pub confirm: Option<Pending>,
    pub input: Option<Input>,
    pub picker: Option<Picker>,
    pub help: bool,
    pub message: Option<String>,
    pub quit: bool,
    pub connected: bool,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

fn matches_search(hay: &str, needle: &Option<String>) -> bool {
    match needle {
        None => true,
        Some(n) => hay.to_lowercase().contains(&n.to_lowercase()),
    }
}

impl App {
    pub fn new() -> App {
        App {
            status: None,
            events: VecDeque::new(),
            held: VecDeque::new(),
            cases: Vec::new(),
            case_detail: None,
            decisions: VecDeque::new(),
            ports: Vec::new(),
            actions: Vec::new(),
            exceptions: Vec::new(),
            rate_history: VecDeque::new(),
            boot_pending: Vec::new(),
            report: None,
            changes: None,
            change_sel: 0,
            change_text: None,
            checkup: None,
            net: None,
            net_sel: 0,
            take_back: None,
            tab: Tab::Overview,
            selected: 0,
            action_sel: 0,
            exception_sel: 0,
            port_sel: 0,
            mode_choice: Mode::Shadow,
            scroll: 0,
            filter: None,
            search: None,
            paused: false,
            turkish: false,
            theme: super::theme::Theme::ANSI,
            read_only: false,
            confirm: None,
            input: None,
            picker: None,
            help: false,
            message: None,
            quit: false,
            connected: false,
        }
    }

    fn t(&self, en: &str, tr: &str) -> String {
        if self.turkish { tr.into() } else { en.into() }
    }

    pub fn set_report(&mut self, r: crate::report::Report) {
        self.report = Some(r);
    }

    pub fn set_changes(&mut self, c: Option<Vec<crate::keep::Change>>) {
        self.change_sel = self.change_sel.min(c.as_ref().map_or(0, |c| c.len().saturating_sub(1)));
        self.changes = c;
    }

    pub fn selected_net(&self) -> Option<&NetProgram> {
        self.net.as_ref()?.get(self.net_sel)
    }

    pub fn selected_change(&self) -> Option<&crate::keep::Change> {
        self.changes.as_ref()?.get(self.change_sel)
    }

    pub fn visible_events(&self) -> Vec<&Event> {
        self.events
            .iter()
            .filter(|e| self.filter.is_none_or(|f| event_type(e) == f))
            .filter(|e| self.search.is_none() || matches_search(&format!("{} {}", render_event(e), e.process.comm), &self.search))
            .collect()
    }

    pub fn visible_decisions(&self) -> Vec<&Value> {
        self.decisions.iter().filter(|d| self.search.is_none() || matches_search(&render_decision(d, self.turkish), &self.search)).collect()
    }

    pub fn selected_case(&self) -> Option<u64> {
        self.cases.get(self.selected).map(|c| c.id)
    }

    pub fn active_actions(&self) -> usize {
        self.actions.iter().filter(|a| a.reversible).count()
    }

    fn push_event(&mut self, event: Event) {
        let q = if self.paused { &mut self.held } else { &mut self.events };
        if q.len() == EVENT_CAP {
            q.pop_front();
        }
        q.push_back(event);
    }

    pub fn apply(&mut self, msg: FromCore) {
        match msg {
            FromCore::Unknown | FromCore::Start { .. } | FromCore::Rules { .. } | FromCore::Habits { .. } => {}
            FromCore::Net { programs } => {
                // The list is in the order of last use: stay on the program.
                let on = self.selected_net().map(|p| p.program.clone());
                self.net_sel = on.and_then(|n| programs.iter().position(|p| p.program == n)).unwrap_or(0);
                self.net = Some(programs);
            }
            FromCore::Status { status } => {
                if self.rate_history.len() == RATE_HISTORY {
                    self.rate_history.pop_front();
                }
                self.rate_history.push_back(status.events_per_sec.max(0.0).round() as u64);
                if self.status.is_none() {
                    self.mode_choice = status.mode;
                }
                self.status = Some(status);
                self.connected = true;
            }
            FromCore::Event { event } => self.push_event(event),
            FromCore::Cases { cases } => {
                self.cases = cases;
                self.selected = self.selected.min(self.cases.len().saturating_sub(1));
            }
            FromCore::Case { case } => self.case_detail = Some(case),
            FromCore::Decision { record } => {
                // A follow stream replays the tail after a reconnect.
                let last = self.decisions.back().and_then(|d| d["seq"].as_u64());
                if let (Some(l), Some(s)) = (last, record["seq"].as_u64()) {
                    if s <= l {
                        return;
                    }
                }
                if self.decisions.len() == DECISION_CAP {
                    self.decisions.pop_front();
                }
                self.decisions.push_back(record);
            }
            FromCore::Ok => self.message = Some(self.t("ok", "tamam")),
            FromCore::Error { message } => self.message = Some(message),
            FromCore::Ports { ports } => {
                self.ports = ports;
                self.port_sel = self.port_sel.min(self.ports.len().saturating_sub(1));
            }
            FromCore::Actions { actions } => {
                self.actions = actions;
                self.action_sel = self.action_sel.min(self.actions.len().saturating_sub(1));
            }
            FromCore::Exceptions { exceptions } => {
                self.exceptions = exceptions;
                self.exception_sel = self.exception_sel.min(self.exceptions.len().saturating_sub(1));
            }
            FromCore::Boot { pending, .. } => self.boot_pending = pending,
            FromCore::Verify { .. } => {}
        }
    }

    fn scroll_len(&self) -> usize {
        match self.tab {
            Tab::Events => self.visible_events().len(),
            Tab::Decisions => self.visible_decisions().len(),
            _ => 0,
        }
    }

    fn case_request(&self) -> Option<ToCore> {
        self.selected_case().map(|id| ToCore::Case { id })
    }

    /// Handles a key with modifiers: Ctrl-C quits; any other Ctrl/Alt
    /// combination does nothing (and cancels a pending confirmation), so
    /// Ctrl-Y can never confirm and Ctrl-P never starts a panic-off.
    pub fn on_key_event(&mut self, ev: KeyEvent) -> Option<ToCore> {
        if ev.modifiers.contains(KeyModifiers::CONTROL) && ev.code == KeyCode::Char('c') {
            self.quit = true;
            return None;
        }
        if ev.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) {
            if self.confirm.take().is_some() {
                self.message = Some(self.t("cancelled", "iptal edildi"));
            }
            return None;
        }
        self.on_key(ev.code)
    }

    /// Refuses a change on the read-only view; true when refused.
    fn refuse_read_only(&mut self) -> bool {
        if self.read_only {
            self.message = Some(self.t("read-only view: run `sudo vigil tui` to change things", "salt okunur görünüm: değiştirmek için `sudo vigil tui`"));
        }
        self.read_only
    }

    fn confirmed(p: Pending) -> ToCore {
        match p {
            Pending::UndoCase(id) => ToCore::Undo { action_id: None, case: Some(id) },
            Pending::Approve(id) => ToCore::Approve { action_id: Some(id), case: None },
            Pending::UndoAction(id) => ToCore::Undo { action_id: Some(id), case: None },
            Pending::SetMode(mode) => ToCore::SetMode { mode },
            Pending::SetProfile(profile) => ToCore::SetProfile { profile },
            Pending::PanicOff => ToCore::PanicOff,
            Pending::AddException { case, rule, exe, note } => ToCore::AddException { case, rule, exe, note },
            Pending::RemoveException(id) => ToCore::RemoveException { id },
            Pending::Net { program, block: true } => ToCore::NetBlock { path: program, file: None },
            Pending::Net { program, block: false } => ToCore::NetAllow { path: program },
            Pending::Restore(_) => unreachable!("not core's"),
        }
    }

    fn on_input_key(&mut self, key: KeyCode) {
        let Some(mut inp) = self.input.take() else { return };
        match key {
            KeyCode::Esc => {
                if inp.purpose == InputPurpose::Search {
                    self.search = None;
                }
                return;
            }
            KeyCode::Backspace => {
                inp.buf.pop();
            }
            KeyCode::Char(c) if !c.is_control() => {
                if inp.buf.chars().count() < INPUT_MAX {
                    inp.buf.push(c);
                }
            }
            KeyCode::Enter => {
                let text = inp.buf.trim().to_string();
                match inp.purpose {
                    InputPurpose::Search => {
                        self.search = (!text.is_empty()).then_some(text);
                        self.scroll = 0;
                    }
                    InputPurpose::ExceptionRule if text.is_empty() => {}
                    InputPurpose::ExceptionRule => self.input = Some(Input { purpose: InputPurpose::ExceptionExe { rule: text }, buf: String::new() }),
                    InputPurpose::ExceptionExe { .. } if text.is_empty() => {}
                    InputPurpose::ExceptionExe { rule } => self.input = Some(Input { purpose: InputPurpose::ExceptionNote { rule, exe: text }, buf: String::new() }),
                    InputPurpose::ExceptionNote { rule, exe } => {
                        self.confirm = Some(Pending::AddException { case: None, rule, exe: Some(exe), note: text });
                    }
                }
                return;
            }
            _ => {}
        }
        self.input = Some(inp);
    }

    /// (rule, program) pairs from the loaded case detail, so the owner sees
    /// which program an exception covers (review I4); the case's rule ids
    /// when the detail is not loaded.
    fn exception_picker(&self, case: u64, rules: &[String]) -> Picker {
        let mut items = Vec::new();
        let mut exes = Vec::new();
        if let Some(d) = self.case_detail.as_ref().filter(|d| d["id"].as_u64() == Some(case)) {
            for f in d["findings"].as_array().into_iter().flatten() {
                let (Some(rule), exe) = (f["rule_id"].as_str(), f["evidence"]["image"].as_str().map(String::from)) else { continue };
                if !items.iter().zip(&exes).any(|(r, e): (&String, &Option<String>)| r == rule && *e == exe) {
                    items.push(rule.to_string());
                    exes.push(exe);
                }
            }
        }
        if items.is_empty() {
            items = rules.to_vec();
            exes = vec![None; items.len()];
        }
        Picker { case, items, exes, sel: 0 }
    }

    fn on_picker_key(&mut self, key: KeyCode) {
        let Some(mut p) = self.picker.take() else { return };
        match key {
            KeyCode::Esc => return,
            KeyCode::Up | KeyCode::Char('k') => p.sel = p.sel.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => p.sel = (p.sel + 1).min(p.items.len().saturating_sub(1)),
            KeyCode::Enter => {
                if let Some(rule) = p.items.get(p.sel) {
                    let exe = p.exes.get(p.sel).cloned().flatten();
                    self.confirm = Some(Pending::AddException { case: Some(p.case), rule: rule.clone(), exe, note: String::new() });
                }
                return;
            }
            _ => {}
        }
        self.picker = Some(p);
    }

    fn move_selection(&mut self, down: bool) -> Option<ToCore> {
        let step = |v: usize, len: usize| if down { (v + 1).min(len.saturating_sub(1)) } else { v.saturating_sub(1) };
        match self.tab {
            Tab::Cases => {
                self.selected = step(self.selected, self.cases.len());
                return self.case_request();
            }
            Tab::Actions => self.action_sel = step(self.action_sel, self.actions.len()),
            Tab::Exceptions => self.exception_sel = step(self.exception_sel, self.exceptions.len()),
            Tab::Ports => self.port_sel = step(self.port_sel, self.ports.len()),
            Tab::Events | Tab::Decisions => {
                self.scroll = if down { self.scroll.saturating_sub(1) } else { (self.scroll + 1).min(self.scroll_len().saturating_sub(1)) };
            }
            Tab::Changes => self.change_sel = step(self.change_sel, self.changes.as_ref().map_or(0, Vec::len)),
            Tab::Network => self.net_sel = step(self.net_sel, self.net.as_ref().map_or(0, Vec::len)),
            // From the top, unlike a log.
            Tab::Checkup => self.scroll = step(self.scroll, self.checkup.as_ref().map_or(0, |t| t.lines().count())),
            Tab::Overview | Tab::Control | Tab::Report => {}
        }
        None
    }

    fn set_tab(&mut self, tab: Tab) -> Option<ToCore> {
        self.tab = tab;
        self.scroll = 0;
        if tab == Tab::Control {
            if let Some(s) = &self.status {
                self.mode_choice = s.mode;
            }
        }
        if tab == Tab::Cases {
            return self.case_request();
        }
        None
    }

    /// Handles one key; returns a request for core when the key asks for one.
    pub fn on_key(&mut self, key: KeyCode) -> Option<ToCore> {
        if self.help {
            self.help = false;
            return None;
        }
        self.message = None;
        if let Some(p) = self.confirm.take() {
            if key != KeyCode::Char('y') {
                self.message = Some(self.t("cancelled", "iptal edildi"));
                return None;
            }
            if let Pending::Restore(id) = p {
                self.take_back = Some(id);
                return None;
            }
            return Some(App::confirmed(p));
        }
        if self.input.is_some() {
            self.on_input_key(key);
            return None;
        }
        if self.picker.is_some() {
            self.on_picker_key(key);
            return None;
        }
        match key {
            KeyCode::Esc if self.search.is_some() => {
                self.search = None;
                self.scroll = 0;
            }
            KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char(c) if Tab::KEYS.contains(&c) => return self.set_tab(Tab::ALL[Tab::KEYS.iter().position(|k| *k == c).unwrap_or(0)]),
            KeyCode::Tab => return self.set_tab(self.tab.next()),
            KeyCode::BackTab => return self.set_tab(self.tab.prev()),
            KeyCode::Up | KeyCode::Char('k') => return self.move_selection(false),
            KeyCode::Down | KeyCode::Char('j') => return self.move_selection(true),
            KeyCode::Home | KeyCode::Char('g') if matches!(self.tab, Tab::Events | Tab::Decisions) => self.scroll = self.scroll_len().saturating_sub(1),
            KeyCode::End | KeyCode::Char('G') if matches!(self.tab, Tab::Events | Tab::Decisions) => self.scroll = 0,
            KeyCode::Left | KeyCode::Right | KeyCode::Char('h') | KeyCode::Char('l') if self.tab == Tab::Control => {
                self.mode_choice = if self.mode_choice == Mode::Shadow { Mode::Enforce } else { Mode::Shadow };
            }
            KeyCode::Enter => match self.tab {
                Tab::Cases => return self.case_request(),
                Tab::Control => {
                    let current = self.status.as_ref().map(|s| s.mode);
                    if current == Some(self.mode_choice) {
                        self.message = Some(self.t("already in this mode", "zaten bu modda"));
                    } else if current.is_some() && !self.refuse_read_only() {
                        self.confirm = Some(Pending::SetMode(self.mode_choice));
                    }
                }
                _ => {}
            },
            KeyCode::Char('/') if matches!(self.tab, Tab::Events | Tab::Decisions) => {
                self.input = Some(Input { purpose: InputPurpose::Search, buf: self.search.clone().unwrap_or_default() });
            }
            KeyCode::Char(' ') if self.tab == Tab::Events => {
                self.paused = !self.paused;
                if !self.paused {
                    while let Some(e) = self.held.pop_front() {
                        self.push_event(e);
                    }
                }
            }
            KeyCode::Char('f') => {
                let i = FILTERS.iter().position(|f| *f == self.filter).unwrap_or(0);
                self.filter = FILTERS[(i + 1) % FILTERS.len()];
                self.scroll = 0;
            }
            KeyCode::Char('t') => self.turkish = !self.turkish,
            KeyCode::Char('u') if self.tab == Tab::Changes => {
                if !self.refuse_read_only() {
                    self.confirm = self.selected_change().map(|c| Pending::Restore(c.id));
                }
            }
            KeyCode::Char('b') if self.tab == Tab::Network => {
                if !self.refuse_read_only() {
                    self.confirm = self.selected_net().map(|p| Pending::Net { program: p.program.clone(), block: !p.blocked });
                }
            }
            KeyCode::Char('u') if matches!(self.tab, Tab::Cases | Tab::Actions) => {
                if self.refuse_read_only() {
                    return None;
                }
                if self.tab == Tab::Cases {
                    self.confirm = self.selected_case().map(Pending::UndoCase);
                } else {
                    match self.actions.get(self.action_sel) {
                        Some(a) if a.reversible => self.confirm = Some(Pending::UndoAction(a.id.clone())),
                        Some(a) => {
                            let why = self.t("cannot be undone (finished, failed or irreversible)", "geri alınamaz (bitmiş, başarısız ya da geri dönüşsüz)");
                            self.message = Some(format!("{}: {why}", a.id));
                        }
                        None => {}
                    }
                }
            }
            KeyCode::Char('a') if self.tab == Tab::Actions => {
                if !self.refuse_read_only() {
                    match self.actions.get(self.action_sel) {
                        Some(a) if a.status == "held" => self.confirm = Some(Pending::Approve(a.id.clone())),
                        Some(_) => self.message = Some(self.t("only a held action can be approved", "yalnızca bekleyen bir eylem onaylanabilir")),
                        None => {}
                    }
                }
            }
            KeyCode::Char('x') if self.tab == Tab::Cases => {
                if !self.refuse_read_only() {
                    if let Some(c) = self.cases.get(self.selected) {
                        self.picker = Some(self.exception_picker(c.id, &c.rules.clone()));
                    }
                }
            }
            KeyCode::Char('d') | KeyCode::Delete if self.tab == Tab::Exceptions => {
                if !self.refuse_read_only() {
                    self.confirm = self.exceptions.get(self.exception_sel).map(|e| Pending::RemoveException(e.id));
                }
            }
            KeyCode::Char('a') if self.tab == Tab::Exceptions => {
                if !self.refuse_read_only() {
                    self.input = Some(Input { purpose: InputPurpose::ExceptionRule, buf: String::new() });
                }
            }
            KeyCode::Char('r') if self.tab == Tab::Control => {
                if !self.refuse_read_only() {
                    self.confirm = self.status.as_ref().map(|s| Pending::SetProfile(if s.profile == "server" { "desktop".into() } else { "server".into() }));
                }
            }
            KeyCode::Char('m') => {
                if !self.refuse_read_only() {
                    self.confirm = self.status.as_ref().map(|s| Pending::SetMode(if s.mode == Mode::Shadow { Mode::Enforce } else { Mode::Shadow }));
                }
            }
            KeyCode::Char('p') => {
                if !self.refuse_read_only() {
                    self.confirm = Some(Pending::PanicOff);
                }
            }
            _ => {}
        }
        None
    }
}
