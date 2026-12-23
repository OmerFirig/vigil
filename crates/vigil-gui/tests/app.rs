// SPDX-License-Identifier: Apache-2.0
//! What each button does, without a window.
use std::path::PathBuf;
use vigil_cli::settings::RuleChoice;
use vigil_gui::app::*;
use vigil_gui::i18n::Lang;
use vigil_gui::state::*;
use vigil_proto::ipc::*;

fn rule(id: &str, state: &str) -> RuleInfo {
    RuleInfo { id: id.into(), title: id.into(), title_tr: id.into(), severity: "high".into(), on: "exec".into(), respond: vec![], state: state.into(), source: "rules.toml".into() }
}

fn app() -> App {
    let mut a = App::new(Lang::En, Some(PathBuf::from("/usr/local/bin/vigil")), PathBuf::from("/tmp/cfg"));
    let status = StatusReport { options: Default::default(), held: 0,
        mode: Mode::Shadow,
        profile: "desktop".into(),
        ceiling: "remediate".into(),
        last_seq: 0,
        processes: vec![],
        events_per_sec: 0.0,
        drops: 0,
        open_cases: 0,
        watched_files: 0,
        watch_overflow: vec![],
        drops_critical: 0,
        lag_ms: 0,
    };
    a.update(Msg::Polled(Box::new(Ok(Snapshot { status: Some(status), rules: vec![rule("a", "default"), rule("b", "off"), rule("c", "off"), rule("d", "notify_only")], ..Default::default() }))));
    a
}

fn pkexec(effects: &[Effect]) -> Vec<Vec<String>> {
    effects.iter().filter_map(|e| if let Effect::Pkexec { args } = e { Some(args.clone()) } else { None }).collect()
}

#[test]
fn refuses_to_run_as_root() {
    assert!(main_guard(0).unwrap_err().contains("root"));
    assert!(main_guard(1000).is_ok());
}

#[test]
fn save_sends_one_apply_that_names_every_change() {
    let mut a = app();
    a.update(Msg::SetRule("a".into(), RuleChoice::Off));
    a.update(Msg::SetRule("b".into(), RuleChoice::Default));
    a.update(Msg::SetMode("enforce".into()));
    let fx = a.update(Msg::Save);
    let p = pkexec(&fx);
    assert_eq!(p.len(), 1, "{fx:?}");
    assert_eq!(p[0], ["settings", "apply", "mode=enforce", "rule:a=off", "rule:b=default"]);
    assert!(a.state.busy, "buttons wait for pkexec");
    assert!(pkexec(&a.update(Msg::Save)).is_empty(), "no second dialog while one is open");
}

#[test]
fn save_without_changes_does_nothing() {
    let mut a = app();
    assert!(pkexec(&a.update(Msg::Save)).is_empty());
}

#[test]
fn a_done_save_drops_the_edits_and_polls() {
    let mut a = app();
    a.update(Msg::SetRule("a".into(), RuleChoice::Off));
    a.update(Msg::Save);
    let fx = a.update(Msg::Done(vigil_gui::backend::Outcome::Done(String::new())));
    assert!(fx.contains(&Effect::Poll));
    assert!(!a.state.busy);
    assert_eq!(a.state.settings_change(), None);
}

#[test]
fn a_cancelled_save_keeps_the_edits() {
    let mut a = app();
    a.update(Msg::SetRule("a".into(), RuleChoice::Off));
    a.update(Msg::Save);
    a.update(Msg::Done(vigil_gui::backend::Outcome::Cancelled));
    assert!(a.state.settings_change().is_some());
    assert_eq!(a.state.message.as_deref(), Some("Cancelled: nothing changed."));
}

#[test]
fn row_buttons_run_the_matching_commands() {
    let mut a = app();
    assert_eq!(pkexec(&a.update(Msg::Undo("a-3-0".into())))[0], ["undo", "a-3-0"]);
    a.update(Msg::Done(vigil_gui::backend::Outcome::Done(String::new())));
    assert_eq!(pkexec(&a.update(Msg::Approve("h-3-0".into())))[0], ["approve", "h-3-0"]);
    a.update(Msg::Done(vigil_gui::backend::Outcome::Done(String::new())));
    assert_eq!(pkexec(&a.update(Msg::Exception { case: 3, rule: "a".into() }))[0], ["exceptions", "add", "--case", "3", "--rule", "a"]);
    a.update(Msg::Done(vigil_gui::backend::Outcome::Done(String::new())));
    let p = pkexec(&a.update(Msg::NotifyOnly("a".into())));
    assert_eq!(p[0], ["settings", "apply", "rule:a=notify_only"]);
    a.update(Msg::Done(vigil_gui::backend::Outcome::Done(String::new())));
    assert_eq!(pkexec(&a.update(Msg::RemoveException(7)))[0], ["exceptions", "remove", "7"]);
    a.update(Msg::Done(vigil_gui::backend::Outcome::Done(String::new())));
    assert_eq!(pkexec(&a.update(Msg::ToggleMode))[0], ["mode", "enforce"]);
}

#[test]
fn undo_everything_asks_first() {
    let mut a = app();
    assert!(pkexec(&a.update(Msg::AskPanic)).is_empty());
    assert!(a.state.confirm_panic);
    assert!(pkexec(&a.update(Msg::CancelPanic)).is_empty());
    assert!(!a.state.confirm_panic);
    a.update(Msg::AskPanic);
    assert_eq!(pkexec(&a.update(Msg::ConfirmPanic))[0], ["panic-off"]);
}

#[test]
fn without_a_trusted_vigil_nothing_runs() {
    let mut a = App::new(Lang::En, None, PathBuf::from("/tmp/cfg"));
    assert!(pkexec(&a.update(Msg::Undo("a-1-0".into()))).is_empty());
    assert!(a.state.message.as_deref().unwrap().contains("not found"));
}

#[test]
fn overview_mentions_lowered_rules() {
    let a = app();
    assert_eq!(lowered_line(&a.state).as_deref(), Some("Rules off: 2. Rules that only notify: 1."));
    let mut tr = app();
    tr.update(Msg::Lang(Lang::Tr));
    assert_eq!(lowered_line(&tr.state).as_deref(), Some("Kapalı kural: 2. Yalnızca bildiren kural: 1."));
}

#[test]
fn ticks_do_not_pile_up_polls() {
    let mut a = App::new(Lang::En, None, PathBuf::from("/tmp/cfg"));
    assert_eq!(a.update(Msg::Tick), vec![Effect::Poll]);
    assert!(a.update(Msg::Tick).is_empty(), "one poll at a time");
    a.update(Msg::Polled(Box::new(Err(Conn::CoreDown))));
    assert_eq!(a.update(Msg::Tick), vec![Effect::Poll]);
}

#[test]
fn the_language_choice_is_saved() {
    let mut a = app();
    assert_eq!(a.update(Msg::Lang(Lang::Tr)), vec![Effect::SaveLang(Lang::Tr)]);
    assert_eq!(a.state.lang, Lang::Tr);
}

#[test]
fn the_mode_button_follows_core_not_an_unsaved_edit() {
    // Review I1: an unsaved "Protect" edit in Settings turned the overview's
    // "Turn protection on" into `vigil mode shadow`.
    let mut a = app();
    a.update(Msg::SetMode("enforce".into()));
    assert_eq!(pkexec(&a.update(Msg::ToggleMode))[0], ["mode", "enforce"]);
}

#[test]
fn without_core_the_overview_is_marked_stale_and_buttons_are_off() {
    // Review I2: with core down the last state was shown as current.
    let mut a = app();
    assert!(!overview_stale(&a.state));
    a.update(Msg::Polled(Box::new(Err(Conn::CoreDown))));
    assert!(overview_stale(&a.state));
    assert!(pkexec(&a.update(Msg::ToggleMode)).is_empty(), "no mode switch on stale data");
    a.update(Msg::AskPanic);
    assert!(!a.state.confirm_panic, "no undo-everything on stale data");
}

#[test]
fn warnings_from_the_apply_reach_the_owner() {
    let mut a = app();
    a.update(Msg::SetRule("a".into(), RuleChoice::Off));
    a.update(Msg::Save);
    a.update(Msg::Done(vigil_gui::backend::Outcome::Done("rules: 1 changed, core reloaded\nwarning: rule a is notify_only, not off: 95-mine.toml sets it".into())));
    let m = a.state.message.clone().unwrap();
    assert!(m.starts_with("Done.") && m.contains("95-mine.toml") && !m.contains("core reloaded"), "{m}");
}

#[test]
fn start_files_are_read_again_and_taken_back() {
    let mut a = app();
    assert_eq!(a.update(Msg::Tab(Tab::StartFiles)), vec![Effect::Changes]);
    assert_eq!(a.update(Msg::Tick), vec![Effect::Poll, Effect::Changes]);
    assert_eq!(pkexec(&a.update(Msg::ShowChange(4)))[0], ["changes", "4"]);
    a.update(Msg::Done(vigil_gui::backend::Outcome::Done("/etc/x (changed, …)\n+ new\n- old\n".into())));
    assert_eq!(a.state.shown, Some((4, "+ new\n- old".into())));
    assert_eq!(a.state.message, None, "looking is no change");
    assert_eq!(pkexec(&a.update(Msg::TakeBack(4)))[0], ["restore", "4"]);
    let fx = a.update(Msg::Done(vigil_gui::backend::Outcome::Done(String::new())));
    assert!(fx.contains(&Effect::Changes), "{fx:?}");
}

#[test]
fn the_full_check_up_stays_until_the_next_one() {
    let mut a = app();
    assert_eq!(a.update(Msg::Tab(Tab::Checkup)), vec![Effect::Checkup]);
    assert_eq!(pkexec(&a.update(Msg::FullCheckup))[0], ["--json", "audit"]);
    a.update(Msg::Done(vigil_gui::backend::Outcome::Done(r#"{"score": 70, "checks": []}"#.into())));
    assert_eq!(a.state.checkup.as_ref().map(|c| c.score), Some(70));
    assert!(a.update(Msg::Tab(Tab::Checkup)).is_empty());
    a.update(Msg::Checked(Box::default()));
    assert_eq!(a.state.checkup.as_ref().map(|c| c.score), Some(70), "a late look without root changes nothing");
}
