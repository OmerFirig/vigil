// SPDX-License-Identifier: Apache-2.0
//! TUI 2: actions, exceptions and control tabs, search, pause, pickers.
use ratatui::crossterm::event::KeyCode;
use vigil_cli::tui::app::*;
use vigil_proto::ipc::*;
use vigil_proto::*;

fn ev(pid: u32, kind: EventKind) -> Event {
    Event {
        schema: SCHEMA_VERSION.into(),
        seq: 1,
        boot_ns: 1,
        process: ProcessRef { pid, tid: pid, start_time_ns: 1, uid: 0, gid: 0, cgroup_id: 1, comm: format!("p{pid}") },
        kind,
    }
}

fn fork(pid: u32) -> Event {
    ev(pid, EventKind::Fork(ForkEvent { child: ProcessKey { pid: pid + 1, start_time_ns: 2 }, shares: false }))
}

fn status(mode: Mode, eps: f32) -> FromCore {
    FromCore::Status { status: StatusReport { options: Default::default(), held: 0, ceiling: "remediate".into(), last_seq: 0, mode, profile: "desktop".into(), processes: vec![], events_per_sec: eps, drops: 0, open_cases: 0, watched_files: 0, watch_overflow: vec![], drops_critical: 0, lag_ms: 0 } }
}

fn actions() -> FromCore {
    FromCore::Actions {
        actions: vec![
            ActionEntry { id: "a-1-0".into(), case: 1, action: Action::FreezeProcess { targets: vec![ProcessKey { pid: 5, start_time_ns: 1 }], scripts: vec![] }, status: "active".into(), reversible: true },
            ActionEntry { id: "a-1-1".into(), case: 1, action: Action::KillProcessTree { targets: vec![ProcessKey { pid: 5, start_time_ns: 1 }] }, status: "irreversible".into(), reversible: false },
        ],
    }
}

fn exceptions() -> FromCore {
    FromCore::Exceptions {
        exceptions: vec![ExceptionEntry { subvol: 0, id: 4, rule: "portless_listener".into(), exe: "/usr/sbin/dhcpcd".into(), file: None, ctime: None, note: String::new(), added: "t".into(), by_uid: 0, hits: 2, last_hit: None }],
    }
}

fn typed(a: &mut App, s: &str) {
    for c in s.chars() {
        a.on_key(KeyCode::Char(c));
    }
}

#[test]
fn eight_tabs_by_number_and_back_tab() {
    let mut a = App::new();
    for (k, t) in [('6', Tab::Actions), ('7', Tab::Exceptions), ('8', Tab::Control), ('1', Tab::Overview)] {
        a.on_key(KeyCode::Char(k));
        assert_eq!(a.tab, t);
    }
    a.on_key(KeyCode::BackTab);
    assert_eq!(a.tab, Tab::Network, "wraps to the last tab");
}

#[test]
fn undo_one_action_from_the_actions_tab() {
    let mut a = App::new();
    a.apply(actions());
    a.on_key(KeyCode::Char('6'));
    assert_eq!(a.on_key(KeyCode::Char('u')), None);
    assert_eq!(a.confirm, Some(Pending::UndoAction("a-1-0".into())));
    assert_eq!(a.on_key(KeyCode::Char('y')), Some(ToCore::Undo { action_id: Some("a-1-0".into()), case: None }));
    // A kill cannot be undone: no prompt, a message instead.
    a.on_key(KeyCode::Down);
    a.on_key(KeyCode::Char('u'));
    assert_eq!(a.confirm, None);
    assert!(a.message.is_some());
}

#[test]
fn remove_an_exception_after_confirmation() {
    let mut a = App::new();
    a.apply(exceptions());
    a.on_key(KeyCode::Char('7'));
    a.on_key(KeyCode::Char('d'));
    assert_eq!(a.confirm, Some(Pending::RemoveException(4)));
    assert_eq!(a.on_key(KeyCode::Char('y')), Some(ToCore::RemoveException { id: 4 }));
}

#[test]
fn add_an_exception_from_a_case_through_the_rule_picker() {
    let mut a = App::new();
    a.apply(FromCore::Cases { cases: vec![CaseSummary { id: 9, severity: "high".into(), rules: vec!["rule_a".into(), "rule_b".into()], actions: 0, updated: "t".into() }] });
    a.on_key(KeyCode::Char('3'));
    a.on_key(KeyCode::Char('x'));
    let p = a.picker.as_ref().expect("picker open");
    assert_eq!(p.items, vec!["rule_a".to_string(), "rule_b".to_string()]);
    a.on_key(KeyCode::Down);
    assert_eq!(a.on_key(KeyCode::Enter), None);
    assert!(a.picker.is_none());
    assert_eq!(a.confirm, Some(Pending::AddException { case: Some(9), rule: "rule_b".into(), exe: None, note: String::new() }));
    assert_eq!(a.on_key(KeyCode::Char('y')), Some(ToCore::AddException { case: Some(9), rule: "rule_b".into(), exe: None, note: String::new() }));
}

#[test]
fn add_an_exception_by_hand_through_three_inputs() {
    let mut a = App::new();
    a.on_key(KeyCode::Char('7'));
    a.on_key(KeyCode::Char('a'));
    assert!(a.input.is_some());
    typed(&mut a, "portless_listener");
    a.on_key(KeyCode::Enter);
    typed(&mut a, "/usr/sbin/dhcpcdx");
    a.on_key(KeyCode::Backspace);
    a.on_key(KeyCode::Enter);
    typed(&mut a, "dhcp client");
    a.on_key(KeyCode::Enter);
    assert!(a.input.is_none());
    let want = ToCore::AddException { case: None, rule: "portless_listener".into(), exe: Some("/usr/sbin/dhcpcd".into()), note: "dhcp client".into() };
    assert_eq!(a.on_key(KeyCode::Char('y')), Some(want));
}

#[test]
fn escape_closes_an_input_without_quitting() {
    let mut a = App::new();
    a.on_key(KeyCode::Char('7'));
    a.on_key(KeyCode::Char('a'));
    a.on_key(KeyCode::Char('q'));
    assert!(!a.quit, "q typed into an input must not quit");
    a.on_key(KeyCode::Esc);
    assert!(a.input.is_none());
    assert!(!a.quit);
    assert_eq!(a.confirm, None);
}

#[test]
fn search_filters_events_and_escape_clears_it() {
    let mut a = App::new();
    a.apply(FromCore::Event { event: fork(100) });
    a.apply(FromCore::Event { event: fork(200) });
    a.on_key(KeyCode::Char('2'));
    a.on_key(KeyCode::Char('/'));
    typed(&mut a, "p200");
    a.on_key(KeyCode::Enter);
    assert_eq!(a.search.as_deref(), Some("p200"));
    assert_eq!(a.visible_events().len(), 1);
    a.on_key(KeyCode::Esc);
    assert_eq!(a.search, None);
    assert_eq!(a.visible_events().len(), 2);
    assert!(!a.quit, "Esc with an active search clears it");
}

#[test]
fn space_pauses_the_event_stream_and_resumes_without_losing_events() {
    let mut a = App::new();
    a.on_key(KeyCode::Char('2'));
    a.apply(FromCore::Event { event: fork(1) });
    a.on_key(KeyCode::Char(' '));
    assert!(a.paused);
    a.apply(FromCore::Event { event: fork(2) });
    assert_eq!(a.visible_events().len(), 1, "paused view is frozen");
    a.on_key(KeyCode::Char(' '));
    assert_eq!(a.visible_events().len(), 2);
}

#[test]
fn the_read_only_view_refuses_changes_with_a_hint() {
    let mut a = App::new();
    a.read_only = true;
    a.apply(status(Mode::Shadow, 1.0));
    a.apply(actions());
    a.apply(exceptions());
    for (tab, key) in [('1', 'm'), ('1', 'p'), ('6', 'u'), ('7', 'd'), ('7', 'a'), ('3', 'x')] {
        a.on_key(KeyCode::Char(tab));
        a.on_key(KeyCode::Char(key));
        assert_eq!(a.confirm, None, "{tab}{key}");
        assert!(a.input.is_none() && a.picker.is_none(), "{tab}{key}");
        assert!(a.message.as_deref().unwrap_or("").contains("sudo"), "{tab}{key}: {:?}", a.message);
    }
}

#[test]
fn the_control_tab_picks_a_mode_with_arrows() {
    let mut a = App::new();
    a.apply(status(Mode::Shadow, 1.0));
    a.on_key(KeyCode::Char('8'));
    a.on_key(KeyCode::Enter);
    assert_eq!(a.confirm, None, "the current mode is already selected");
    assert!(a.message.is_some());
    a.on_key(KeyCode::Right);
    a.on_key(KeyCode::Enter);
    assert_eq!(a.confirm, Some(Pending::SetMode(Mode::Enforce)));
    assert_eq!(a.on_key(KeyCode::Char('y')), Some(ToCore::SetMode { mode: Mode::Enforce }));
}

#[test]
fn help_overlay_opens_and_any_key_closes_it() {
    let mut a = App::new();
    a.on_key(KeyCode::Char('?'));
    assert!(a.help);
    a.on_key(KeyCode::Char('q'));
    assert!(!a.help);
    assert!(!a.quit, "the key that closes help does nothing else");
}

#[test]
fn event_rate_history_is_kept_and_bounded() {
    let mut a = App::new();
    for i in 0..(RATE_HISTORY + 10) {
        a.apply(status(Mode::Shadow, i as f32));
    }
    assert_eq!(a.rate_history.len(), RATE_HISTORY);
    assert_eq!(*a.rate_history.back().unwrap(), (RATE_HISTORY + 9) as u64);
}

#[test]
fn lists_on_new_tabs_are_kept() {
    let mut a = App::new();
    a.apply(actions());
    a.apply(exceptions());
    assert_eq!(a.actions.len(), 2);
    assert_eq!(a.exceptions.len(), 1);
}

#[test]
fn the_exception_picker_names_each_program_from_the_case_detail() {
    // Review I4: the owner must see which program an exception covers.
    let mut a = App::new();
    a.apply(FromCore::Cases { cases: vec![CaseSummary { id: 9, severity: "high".into(), rules: vec!["r".into()], actions: 0, updated: "t".into() }] });
    a.apply(FromCore::Case {
        case: serde_json::json!({"id": 9, "findings": [
            {"rule_id": "r", "evidence": {"image": "/usr/sbin/evil"}},
            {"rule_id": "r", "evidence": {"image": "/usr/sbin/legit"}}]}),
    });
    a.on_key(KeyCode::Char('3'));
    a.on_key(KeyCode::Char('x'));
    assert_eq!(a.picker.as_ref().unwrap().exes, vec![Some("/usr/sbin/evil".to_string()), Some("/usr/sbin/legit".to_string())]);
    a.on_key(KeyCode::Down);
    a.on_key(KeyCode::Enter);
    let want = ToCore::AddException { case: Some(9), rule: "r".into(), exe: Some("/usr/sbin/legit".into()), note: String::new() };
    assert_eq!(a.on_key(KeyCode::Char('y')), Some(want));
}

#[test]
fn the_report_tab_is_nine_and_holds_the_built_report() {
    let mut a = App::new();
    a.on_key(KeyCode::Char('9'));
    assert_eq!(a.tab, Tab::Report);
    let now = vigil_cli::report::parse_time("2026-12-10T00:00:00Z").unwrap();
    a.set_report(vigil_cli::report::build(&[], now, 7));
    assert!(a.report.is_some());
}

#[test]
fn r_on_the_control_tab_switches_the_profile_after_confirmation() {
    let mut a = App::new();
    a.apply(status(Mode::Shadow, 1.0)); // profile "desktop"
    a.on_key(KeyCode::Char('8'));
    a.on_key(KeyCode::Char('r'));
    assert_eq!(a.confirm, Some(Pending::SetProfile("server".into())));
    assert_eq!(a.on_key(KeyCode::Char('y')), Some(ToCore::SetProfile { profile: "server".into() }));
    a.read_only = true;
    a.on_key(KeyCode::Char('r'));
    assert_eq!(a.confirm, None);
    assert!(a.message.as_deref().unwrap_or("").contains("sudo"));
}
