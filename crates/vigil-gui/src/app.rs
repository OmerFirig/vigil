// SPDX-License-Identifier: Apache-2.0
//! What each button does. `update` changes the state and returns effects
//! (a poll, a pkexec run, saving the language); `main.rs` runs them off
//! the UI thread.

use crate::backend::Outcome;
use crate::i18n::{tr, Key, Lang};
use crate::state::{Conn, Snapshot, State, Tab};
use std::collections::BTreeMap;
use std::path::PathBuf;
use vigil_cli::settings::{RuleChoice, SettingsChange};

#[derive(Clone, Debug)]
pub enum Msg {
    Tick,
    Polled(Box<Result<Snapshot, Conn>>),
    Tab(Tab),
    Lang(Lang),
    Search(String),
    Select(Option<u64>),
    SetRule(String, RuleChoice),
    SetMode(String),
    SetProfile(String),
    SetCeiling(String),
    /// Name and value of one of `vigil_proto::ipc::OPTIONS`.
    SetOption(&'static str, String),
    Save,
    Discard,
    Undo(String),
    /// Carry out an action held at the limit.
    Approve(String),
    Exception { case: u64, rule: String },
    NotifyOnly(String),
    RemoveException(u64),
    /// What a user may see of the check-up.
    Checked(Box<crate::extra::Checkup>),
    /// Everything, as root.
    FullCheckup,
    Changed(Option<Vec<vigil_cli::keep::Change>>),
    ShowChange(u64),
    TakeBack(u64),
    Network(Option<Vec<vigil_proto::ipc::NetProgram>>),
    OpenNet(String),
    /// Keep a program off the network, or let it back.
    NetBlock(String, bool),
    Copy(String),
    /// Download the lists of known malware.
    UpdateLists,
    ToggleMode,
    AskPanic,
    CancelPanic,
    ConfirmPanic,
    Done(Outcome),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Read the view socket; decisions only past this seq.
    Poll,
    /// `pkexec <vigil> <args>`; the password dialog shows this command.
    Pkexec { args: Vec<String> },
    SaveLang(Lang),
    /// The check-up without root.
    Checkup,
    /// Read the list of changed start files.
    Changes,
    /// Ask core who talks to where.
    Network,
    Copy(String),
}

/// What the running pkexec is for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Run {
    #[default]
    Plain,
    /// A settings save: drop the edits when it is done.
    Save,
    Checkup,
    ShowChange(u64),
}

pub struct App {
    pub state: State,
    /// The root-owned `vigil` to run through pkexec (None: changes are off).
    pub vigil: Option<PathBuf>,
    pub config_dir: PathBuf,
    polling: bool,
    running: Run,
}

/// The app never runs as root: a GUI toolkit as root is a large attack
/// surface, and changes go through pkexec anyway.
pub fn main_guard(euid: u32) -> Result<(), String> {
    if euid == 0 {
        return Err("vigil-gui does not run as root: start it as your user; changes ask for the password through polkit".into());
    }
    Ok(())
}

/// The overview shows the last known state, not the current one: drawn
/// muted, daemon states unknown, mode buttons off.
pub fn overview_stale(s: &State) -> bool {
    s.conn() != &Conn::Ok
}

/// "N rules off, M rules only notify" when any rule is lowered.
pub fn lowered_line(s: &State) -> Option<String> {
    let (off, notify) = s.rule_counts();
    let part = |k: Key, n: usize| (n > 0).then(|| tr(s.lang, k).replace("{n}", &n.to_string()));
    let parts: Vec<String> = [part(Key::RulesOff, off), part(Key::RulesNotify, notify)].into_iter().flatten().collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}

fn apply_args(ch: &SettingsChange) -> Vec<String> {
    ["settings".into(), "apply".into()].into_iter().chain(vigil_cli::settings::to_args(ch)).collect()
}

impl App {
    pub fn new(lang: Lang, vigil: Option<PathBuf>, config_dir: PathBuf) -> App {
        App { state: State::new(lang), vigil, config_dir, polling: false, running: Run::Plain }
    }

    fn run<S: AsRef<str>>(&mut self, args: &[S], run: Run) -> Vec<Effect> {
        if self.state.busy {
            return Vec::new();
        }
        if self.vigil.is_none() {
            self.state.message = Some(tr(self.state.lang, Key::NoVigil).into());
            return Vec::new();
        }
        self.state.busy = true;
        self.running = run;
        self.state.message = Some(tr(self.state.lang, Key::Working).into());
        vec![Effect::Pkexec { args: args.iter().map(|s| s.as_ref().to_string()).collect() }]
    }

    pub fn update(&mut self, msg: Msg) -> Vec<Effect> {
        let lang = self.state.lang;
        match msg {
            Msg::Tick => {
                if self.polling {
                    return Vec::new();
                }
                self.polling = true;
                let mut fx = vec![Effect::Poll];
                if self.state.tab == Tab::StartFiles {
                    fx.push(Effect::Changes);
                }
                if self.state.tab == Tab::Network {
                    fx.push(Effect::Network);
                }
                fx
            }
            Msg::Polled(r) => {
                self.polling = false;
                self.state.apply_snapshot(*r);
                Vec::new()
            }
            Msg::Tab(t) => {
                self.state.tab = t;
                match t {
                    Tab::StartFiles => vec![Effect::Changes],
                    Tab::Network => vec![Effect::Network],
                    // Root's look stays until the next one.
                    Tab::Checkup if !self.state.full_checkup => vec![Effect::Checkup],
                    _ => Vec::new(),
                }
            }
            Msg::Lang(l) => {
                self.state.lang = l;
                vec![Effect::SaveLang(l)]
            }
            Msg::Search(s) => {
                self.state.search = s;
                Vec::new()
            }
            Msg::Select(c) => {
                self.state.selected = c;
                Vec::new()
            }
            Msg::SetRule(id, c) => {
                self.state.set_rule(&id, c);
                Vec::new()
            }
            Msg::SetMode(m) => {
                self.state.set_mode(&m);
                Vec::new()
            }
            Msg::SetProfile(p) => {
                self.state.set_profile(&p);
                Vec::new()
            }
            Msg::SetCeiling(c) => {
                self.state.set_ceiling(&c);
                Vec::new()
            }
            Msg::SetOption(k, v) => {
                self.state.set_option(k, &v);
                Vec::new()
            }
            Msg::Save => match self.state.settings_change() {
                Some(ch) => self.run(&apply_args(&ch), Run::Save),
                None => Vec::new(),
            },
            Msg::Discard => {
                self.state.discard_edits();
                Vec::new()
            }
            Msg::Approve(id) => self.run(&["approve", &id], Run::Plain),
            Msg::Undo(id) => self.run(&["undo", &id], Run::Plain),
            Msg::Exception { case, rule } => self.run(&["exceptions", "add", "--case", &case.to_string(), "--rule", &rule], Run::Plain),
            Msg::NotifyOnly(rule) => {
                let ch = SettingsChange { rules: BTreeMap::from([(rule, RuleChoice::NotifyOnly)]), ..Default::default() };
                self.run(&apply_args(&ch), Run::Plain)
            }
            Msg::RemoveException(id) => self.run(&["exceptions", "remove", &id.to_string()], Run::Plain),
            Msg::Checked(c) => {
                if !self.state.full_checkup {
                    self.state.checkup = Some(*c);
                }
                Vec::new()
            }
            Msg::FullCheckup => self.run(&["--json", "audit"], Run::Checkup),
            Msg::Changed(c) => {
                self.state.changes = c;
                Vec::new()
            }
            Msg::Network(n) => {
                self.state.net = n;
                Vec::new()
            }
            Msg::OpenNet(p) => {
                self.state.net_open = (self.state.net_open.as_ref() != Some(&p)).then_some(p);
                Vec::new()
            }
            Msg::NetBlock(p, block) => self.run(&["net", if block { "block" } else { "allow" }, &p], Run::Plain),
            Msg::ShowChange(id) => self.run(&["changes", &id.to_string()], Run::ShowChange(id)),
            Msg::TakeBack(id) => self.run(&["restore", &id.to_string()], Run::Plain),
            Msg::Copy(s) => vec![Effect::Copy(s)],
            Msg::UpdateLists => self.run(&["signatures", "update"], Run::Plain),
            Msg::ToggleMode => {
                // From core's mode, never an unsaved Settings edit (review I1).
                let Some(st) = self.state.snapshot().status.as_ref().filter(|_| !overview_stale(&self.state)) else { return Vec::new() };
                let to = if st.mode == vigil_proto::ipc::Mode::Enforce { "shadow" } else { "enforce" };
                self.run(&["mode", to], Run::Plain)
            }
            Msg::AskPanic => {
                self.state.confirm_panic = !overview_stale(&self.state);
                Vec::new()
            }
            Msg::CancelPanic => {
                self.state.confirm_panic = false;
                Vec::new()
            }
            Msg::ConfirmPanic => {
                self.state.confirm_panic = false;
                self.run(&["panic-off"], Run::Plain)
            }
            Msg::Done(o) => {
                self.state.busy = false;
                let run = std::mem::take(&mut self.running);
                if let (Outcome::Done(out), Run::Checkup | Run::ShowChange(_)) = (&o, run) {
                    self.state.message = None;
                    if let Run::ShowChange(id) = run {
                        // Its first line names the file: the list does too.
                        self.state.shown = Some((id, out.lines().skip(1).collect::<Vec<_>>().join("\n")));
                    } else if let Some(c) = serde_json::from_str(out).ok().and_then(|v| crate::extra::Checkup::parse(&v)) {
                        self.state.checkup = Some(c);
                        self.state.full_checkup = true;
                    }
                    return Vec::new();
                }
                self.state.message = Some(match o {
                    Outcome::Done(out) => {
                        if run == Run::Save {
                            self.state.discard_edits();
                        }
                        // Warnings (a choice another rules.d file overrides) stay visible.
                        let warnings: Vec<String> = out.lines().filter(|l| l.starts_with("warning:") || l.ends_with(" hashes") || l.ends_with(" rules")).map(crate::text::escape).collect();
                        std::iter::once(tr(lang, Key::Saved).to_string()).chain(warnings).collect::<Vec<_>>().join("\n")
                    }
                    Outcome::Cancelled => tr(lang, Key::Cancelled).into(),
                    Outcome::NotAuthorized => tr(lang, Key::NotAuthorized).into(),
                    Outcome::Failed(e) => format!("{}: {}", tr(lang, Key::Failed), crate::text::escape(&e)),
                });
                vec![Effect::Poll, Effect::Changes, Effect::Network]
            }
        }
    }
}
