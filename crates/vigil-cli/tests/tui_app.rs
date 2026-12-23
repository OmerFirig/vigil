// SPDX-License-Identifier: Apache-2.0
use ratatui::crossterm::event::KeyCode;
use vigil_cli::tui::app::*;
use vigil_proto::ipc::*;
use vigil_proto::*;

fn event(kind: EventKind) -> Event {
    Event {
        schema: SCHEMA_VERSION.into(),
        seq: 1,
        boot_ns: 1,
        process: ProcessRef { pid: 1, tid: 1, start_time_ns: 1, uid: 0, gid: 0, cgroup_id: 1, comm: "x".into() },
        kind,
    }
}

fn fork() -> Event {
    event(EventKind::Fork(ForkEvent { child: ProcessKey { pid: 2, start_time_ns: 2 }, shares: false }))
}

fn exit() -> Event {
    event(EventKind::Exit(ExitEvent { exit_code: 0 }))
}

fn cases(n: u64) -> FromCore {
    FromCore::Cases {
        cases: (1..=n).map(|id| CaseSummary { id, severity: "high".into(), rules: vec!["r".into()], actions: 1, updated: "t".into() }).collect(),
    }
}

fn status(mode: Mode) -> FromCore {
    FromCore::Status { status: StatusReport { options: Default::default(), held: 0, ceiling: "remediate".into(), last_seq: 0, mode, profile: "desktop".into(), processes: vec![], events_per_sec: 0.0, drops: 0, open_cases: 0, watched_files: 0, watch_overflow: vec![], drops_critical: 0, lag_ms: 0 } }
}

#[test]
fn tabs_switch_by_number_and_tab() {
    let mut a = App::new();
    assert_eq!(a.tab, Tab::Overview);
    a.on_key(KeyCode::Char('3'));
    assert_eq!(a.tab, Tab::Cases);
    a.on_key(KeyCode::Tab);
    assert_eq!(a.tab, Tab::Decisions);
    a.on_key(KeyCode::Tab);
    assert_eq!(a.tab, Tab::Ports);
    a.on_key(KeyCode::Tab);
    assert_eq!(a.tab, Tab::Actions);
    a.on_key(KeyCode::Char('='));
    a.on_key(KeyCode::Tab);
    assert_eq!(a.tab, Tab::Overview, "wraps around");
    a.on_key(KeyCode::Char('5'));
    assert_eq!(a.tab, Tab::Ports);
}

#[test]
fn selection_is_clamped_and_loads_the_case() {
    let mut a = App::new();
    a.apply(cases(2));
    a.on_key(KeyCode::Char('3'));
    assert_eq!(a.on_key(KeyCode::Down), Some(ToCore::Case { id: 2 }));
    assert_eq!(a.on_key(KeyCode::Down), Some(ToCore::Case { id: 2 }), "clamped at the last case");
    assert_eq!(a.selected, 1);
    a.on_key(KeyCode::Up);
    a.on_key(KeyCode::Up);
    assert_eq!(a.selected, 0);
    a.apply(cases(0));
    assert_eq!(a.selected, 0);
    assert_eq!(a.on_key(KeyCode::Enter), None, "no case, no request");
}

#[test]
fn undo_needs_confirmation() {
    let mut a = App::new();
    a.apply(cases(1));
    a.on_key(KeyCode::Char('3'));
    assert_eq!(a.on_key(KeyCode::Char('u')), None);
    assert_eq!(a.confirm, Some(Pending::UndoCase(1)));
}

#[test]
fn confirm_with_y_emits_request_and_n_cancels() {
    let mut a = App::new();
    a.apply(cases(1));
    a.on_key(KeyCode::Char('3'));
    a.on_key(KeyCode::Char('u'));
    assert_eq!(a.on_key(KeyCode::Char('n')), None);
    assert_eq!(a.confirm, None);
    a.on_key(KeyCode::Char('u'));
    assert_eq!(a.on_key(KeyCode::Char('y')), Some(ToCore::Undo { action_id: None, case: Some(1) }));
    assert_eq!(a.confirm, None);
    a.on_key(KeyCode::Char('p'));
    assert_eq!(a.on_key(KeyCode::Char('q')), None, "any other key cancels, even q");
    assert!(!a.quit);
    a.on_key(KeyCode::Char('p'));
    assert_eq!(a.on_key(KeyCode::Char('y')), Some(ToCore::PanicOff));
}

#[test]
fn mode_toggle_targets_the_other_mode() {
    let mut a = App::new();
    assert_eq!(a.on_key(KeyCode::Char('m')), None);
    assert_eq!(a.confirm, None, "unknown mode: nothing to toggle");
    a.apply(status(Mode::Shadow));
    a.on_key(KeyCode::Char('m'));
    assert_eq!(a.on_key(KeyCode::Char('y')), Some(ToCore::SetMode { mode: Mode::Enforce }));
    a.apply(status(Mode::Enforce));
    a.on_key(KeyCode::Char('m'));
    assert_eq!(a.on_key(KeyCode::Char('y')), Some(ToCore::SetMode { mode: Mode::Shadow }));
}

#[test]
fn events_buffer_is_bounded() {
    let mut a = App::new();
    for _ in 0..EVENT_CAP + 5 {
        a.apply(FromCore::Event { event: fork() });
    }
    assert_eq!(a.events.len(), EVENT_CAP);
}

#[test]
fn filter_cycles_event_types() {
    let mut a = App::new();
    a.apply(FromCore::Event { event: fork() });
    a.apply(FromCore::Event { event: exit() });
    assert_eq!(a.visible_events().len(), 2);
    let mut seen = Vec::new();
    for _ in 0..FILTERS.len() {
        a.on_key(KeyCode::Char('f'));
        seen.push(a.filter);
    }
    assert!(seen.contains(&Some("fork")) && seen.contains(&None));
    while a.filter != Some("exit") {
        a.on_key(KeyCode::Char('f'));
    }
    assert_eq!(a.visible_events().len(), 1);
}

#[test]
fn t_toggles_turkish() {
    let mut a = App::new();
    a.on_key(KeyCode::Char('t'));
    assert!(a.turkish);
    a.on_key(KeyCode::Char('t'));
    assert!(!a.turkish);
}

#[test]
fn q_quits_and_errors_become_messages() {
    let mut a = App::new();
    a.apply(FromCore::Error { message: "nothing to undo".into() });
    assert_eq!(a.message.as_deref(), Some("nothing to undo"));
    a.on_key(KeyCode::Char('q'));
    assert!(a.quit);
}

#[test]
fn decisions_replayed_after_reconnect_are_not_duplicated() {
    let mut a = App::new();
    for seq in [1, 2, 3, 2, 3, 4] {
        a.apply(FromCore::Decision { record: serde_json::json!({ "seq": seq }) });
    }
    let seqs: Vec<u64> = a.decisions.iter().map(|d| d["seq"].as_u64().unwrap()).collect();
    assert_eq!(seqs, vec![1, 2, 3, 4]);
}

#[test]
fn modified_keys_never_confirm_and_ctrl_c_quits() {
    use ratatui::crossterm::event::{KeyEvent, KeyModifiers};
    let ctrl = |c| KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL);
    let mut a = App::new();
    assert_eq!(a.on_key_event(ctrl('p')), None);
    assert_eq!(a.confirm, None, "Ctrl-P is not p");
    a.on_key(KeyCode::Char('p'));
    assert_eq!(a.on_key_event(ctrl('y')), None, "Ctrl-Y is not y");
    assert_eq!(a.confirm, None, "a modified key cancels");
    a.on_key_event(ctrl('c'));
    assert!(a.quit);
}

#[test]
fn a_key_clears_the_last_message() {
    let mut a = App::new();
    a.apply(FromCore::Error { message: "x".into() });
    a.on_key(KeyCode::Char('2'));
    assert_eq!(a.message, None);
}
