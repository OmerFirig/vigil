// SPDX-License-Identifier: Apache-2.0
//! The desktop app without a window: translations, text escaping, the
//! pkexec backend and the state the screens are drawn from.
use serde_json::json;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use vigil_cli::settings::RuleChoice;
use vigil_gui::backend::*;
use vigil_gui::i18n::*;
use vigil_gui::state::*;
use vigil_gui::text::escape;
use vigil_proto::ipc::*;

fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
    move |k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
}

#[test]
fn escape_shows_control_and_bidi_characters() {
    let s = escape("a\u{202E}b\x1b[31m\u{2066}c\u{200F}");
    for bad in ['\u{202E}', '\x1b', '\u{2066}', '\u{200F}'] {
        assert!(!s.contains(bad), "{s:?}");
    }
    assert!(s.contains('a') && s.contains('b') && s.contains('c'));
}

#[test]
fn lang_defaults_from_lang() {
    assert_eq!(lang_from_env(env(&[("LANG", "tr_TR.UTF-8")])), Lang::Tr);
    assert_eq!(lang_from_env(env(&[("LANG", "en_US.UTF-8")])), Lang::En);
    assert_eq!(lang_from_env(env(&[])), Lang::En);
    assert_eq!(lang_from_env(env(&[("LANG", "en_US.UTF-8"), ("LC_ALL", "tr_TR.UTF-8")])), Lang::Tr, "LC_ALL wins");
    assert_eq!(lang_from_env(env(&[("LANG", "tr_TR.UTF-8"), ("LC_MESSAGES", "de_DE.UTF-8")])), Lang::En, "LC_MESSAGES before LANG");
}

#[test]
fn every_key_has_both_languages() {
    for k in Key::ALL {
        assert!(!tr(Lang::En, *k).is_empty() && !tr(Lang::Tr, *k).is_empty(), "{k:?}");
    }
    assert_ne!(tr(Lang::En, Key::Save), tr(Lang::Tr, Key::Save));
}

#[test]
fn language_choice_round_trips_in_the_config_dir() {
    let d = std::env::temp_dir().join(format!("vigil-gui-lang-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    assert_eq!(load_lang(&d), None);
    save_lang(&d, Lang::Tr).unwrap();
    assert_eq!(load_lang(&d), Some(Lang::Tr));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(d.join("gui.toml")).unwrap().permissions().mode() & 0o777, 0o600);
    std::fs::write(d.join("gui.toml"), "lang = \"xx\"\n").unwrap();
    assert_eq!(load_lang(&d), None, "an unknown value is ignored");
    let _ = std::fs::remove_dir_all(&d);
}

fn rule(id: &str, state: &str) -> RuleInfo {
    RuleInfo {
        id: id.into(),
        title: format!("{id} en"),
        title_tr: format!("{id} tr"),
        severity: "high".into(),
        on: "exec".into(),
        respond: vec!["freeze".into()],
        state: state.into(),
        source: "/etc/vigil/rules.toml".into(),
    }
}

fn status(mode: Mode) -> StatusReport {
    StatusReport { options: Default::default(), held: 0,
        mode,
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
    }
}

fn decision(seq: u64, mode: &str) -> serde_json::Value {
    json!({
        "kind": "decision", "seq": seq, "time": "2026-12-17T10:00:00.000Z", "case_id": seq, "mode": mode,
        "summary": {"en": format!("case {seq}"), "tr": format!("olay {seq}")},
        "signals": [{"id": "a", "source": "rule"}],
        "arbiter": {"shadow": mode == "shadow", "approved": [{"action": "freeze_process"}]},
        "actions": if mode == "shadow" { json!([]) } else { json!([{"id": format!("a-{seq}-0"), "action": {"action": "freeze_process", "targets": []}}]) },
    })
}

fn snapshot() -> Snapshot {
    Snapshot {
        status: Some(status(Mode::Shadow)),
        rules: vec![rule("a", "default"), rule("b", "notify_only"), rule("c", "off"), rule("d", "off")],
        decisions: vec![decision(1, "shadow"), decision(2, "enforce")],
        ..Default::default()
    }
}

#[test]
fn rule_counts_off_and_notify_only() {
    let mut s = State::new(Lang::En);
    s.apply_snapshot(Ok(snapshot()));
    assert_eq!(s.rule_counts(), (2, 1));
}

#[test]
fn activity_rows_come_from_decisions_newest_first() {
    let mut s = State::new(Lang::En);
    s.apply_snapshot(Ok(snapshot()));
    let rows = s.activity();
    assert_eq!(rows.len(), 2);
    assert_eq!((rows[0].case, rows[0].shadow, rows[0].actions.clone()), (Some(2), false, vec!["a-2-0".to_string()]));
    assert_eq!((rows[1].case, rows[1].shadow), (Some(1), true), "shadow: would have acted");
    assert_eq!(rows[1].rules, ["a"]);
}

#[test]
fn a_shadow_decision_is_read_from_the_arbiter_field() {
    // Core writes `arbiter.shadow` as a bool; an array was expected here.
    let mut s = State::new(Lang::En);
    let mut d = decision(1, "shadow");
    d.as_object_mut().unwrap().remove("mode");
    s.apply_snapshot(Ok(Snapshot { decisions: vec![d], ..snapshot() }));
    assert!(s.activity()[0].shadow);
}

#[test]
fn a_row_says_whether_vigil_acted_and_why() {
    let mut s = State::new(Lang::En);
    let mut d = decision(1, "enforce");
    d["arbiter"]["approved"] = json!([]);
    d["actions"] = json!([]);
    d["signals"] = json!([{"id": "npm_reads_token", "severity": "medium", "subject": {"pid": 7}, "evidence": {"image": "/usr/bin/npm", "n": 3}}]);
    s.apply_snapshot(Ok(Snapshot { decisions: vec![d], ..snapshot() }));
    let r = &s.activity()[0];
    assert!(!r.approved, "a notify-only decision was tagged as acted");
    assert_eq!(r.signals[0].pid, Some(7));
    assert_eq!(r.signals[0].evidence, [("image".to_string(), "/usr/bin/npm".to_string()), ("n".into(), "3".into())]);
}

#[test]
fn equal_neighbours_are_one_entry() {
    let mut s = State::new(Lang::En);
    let same = |seq| {
        let mut d = decision(seq, "shadow");
        d["case_id"] = json!(1);
        d["summary"] = json!({"en": "x", "tr": "y"});
        d
    };
    s.apply_snapshot(Ok(Snapshot { decisions: vec![decision(9, "shadow"), same(10), same(11), same(12)], ..snapshot() }));
    let f = s.folded();
    assert_eq!(f.iter().map(|(r, n)| (r.seq, *n)).collect::<Vec<_>>(), [(12, 3), (9, 1)]);
}

#[test]
fn only_listed_rules_can_be_set() {
    let mut s = State::new(Lang::En);
    s.apply_snapshot(Ok(snapshot()));
    assert!(s.can_set_rule("a") && !s.can_set_rule("vigil_tamper"));
}

#[test]
fn activity_keeps_at_most_500_rows() {
    let mut s = State::new(Lang::En);
    let mut snap = snapshot();
    snap.decisions = (1..=600).map(|i| decision(i, "enforce")).collect();
    s.apply_snapshot(Ok(snap));
    assert_eq!(s.activity().len(), MAX_ROWS);
    assert_eq!(MAX_ROWS, 500);
    assert_eq!(s.activity()[0].case, Some(600), "the newest are kept");
}

#[test]
fn a_failed_poll_keeps_old_data_and_marks_disconnected() {
    let mut s = State::new(Lang::En);
    s.apply_snapshot(Ok(snapshot()));
    s.apply_snapshot(Err(Conn::CoreDown));
    assert_eq!(s.conn(), &Conn::CoreDown);
    assert_eq!(s.activity().len(), 2, "the last data stays (greyed)");
    s.apply_snapshot(Ok(snapshot()));
    assert_eq!(s.conn(), &Conn::Ok);
}

#[test]
fn settings_change_holds_only_changed_rules() {
    let mut s = State::new(Lang::En);
    s.apply_snapshot(Ok(snapshot()));
    assert_eq!(s.settings_change(), None, "no change means no apply");
    s.set_rule("a", RuleChoice::Off);
    s.set_rule("b", RuleChoice::NotifyOnly); // already notify only
    s.set_rule("c", RuleChoice::Default);
    s.set_ceiling("contain");
    let ch = s.settings_change().unwrap();
    assert_eq!(ch.rules.len(), 2, "{ch:?}");
    assert_eq!((ch.rules["a"], ch.rules["c"]), (RuleChoice::Off, RuleChoice::Default));
    assert_eq!((ch.ceiling.as_deref(), ch.mode.as_deref(), ch.profile.as_deref()), (Some("contain"), None, None));
    s.set_ceiling("remediate");
    s.set_rule("a", RuleChoice::Default);
    s.set_rule("c", RuleChoice::Off);
    assert_eq!(s.settings_change(), None, "back to what core has");
}

#[test]
fn a_new_snapshot_keeps_unsaved_edits() {
    let mut s = State::new(Lang::En);
    s.apply_snapshot(Ok(snapshot()));
    s.set_rule("a", RuleChoice::Off);
    s.apply_snapshot(Ok(snapshot()));
    assert!(s.settings_change().is_some());
    s.discard_edits();
    assert_eq!(s.settings_change(), None);
}

#[test]
fn pkexec_exit_codes() {
    assert_eq!(outcome(Some(0), "ok\n", ""), Outcome::Done("ok".into()));
    assert_eq!(outcome(Some(126), "", ""), Outcome::Cancelled);
    assert_eq!(outcome(Some(127), "", ""), Outcome::NotAuthorized);
    assert_eq!(outcome(Some(1), "", "vigil: unknown rule"), Outcome::Failed("vigil: unknown rule".into()));
    assert_eq!(outcome(None, "", ""), Outcome::Failed("killed".into()));
    // Review M2: `vigil` prints core's errors on stdout.
    assert_eq!(outcome(Some(1), "error: name one with --exe\n", ""), Outcome::Failed("error: name one with --exe".into()));
}

#[test]
fn pkexec_argv_is_absolute_and_has_no_shell() {
    let argv = pkexec_argv(Path::new("/usr/local/bin/vigil"), &["undo", "a-1-0"]);
    assert_eq!(argv, ["/usr/local/bin/vigil", "undo", "a-1-0"].map(OsString::from).to_vec());
    assert_eq!(PKEXEC, "/usr/bin/pkexec");
}

#[test]
fn find_vigil_skips_a_user_writable_candidate() {
    let d = std::env::temp_dir().join(format!("vigil-gui-find-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let mine = d.join("vigil");
    std::fs::write(&mine, b"#!/bin/sh\n").unwrap();
    // Owned by the test user, not root: never trusted.
    assert_eq!(find_vigil(&[mine.as_path()]), None);
    let missing = PathBuf::from("/nonexistent/vigil");
    assert_eq!(find_vigil(&[missing.as_path()]), None);
    // /usr/bin/env is root-owned in root-owned directories on any test host.
    assert_eq!(find_vigil(&[mine.as_path(), Path::new("/usr/bin/env")]), Some(PathBuf::from("/usr/bin/env")));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn connection_errors_map_to_reasons() {
    assert_eq!(conn_of("connecting to /run/vigil/view.sock (is vigil-core running?): No such file or directory (os error 2)"), Conn::NoSocket);
    assert_eq!(conn_of("no access to /run/vigil/view.sock: use sudo, or ask root to add you to the vigil-view group"), Conn::NoAccess);
    assert_eq!(conn_of("connecting to /run/vigil/view.sock (is vigil-core running?): Connection refused (os error 111)"), Conn::CoreDown);
    assert_eq!(conn_of("timed out"), Conn::CoreDown);
}

#[test]
fn a_poll_without_new_decisions_keeps_the_rows() {
    // Review I3: every poll made core parse its log tail on its main loop.
    let mut s = State::new(Lang::En);
    s.apply_snapshot(Ok(snapshot()));
    s.apply_snapshot(Ok(Snapshot { status: Some(status(Mode::Shadow)), decisions_kept: true, ..Default::default() }));
    assert_eq!(s.activity().len(), 2);
    assert_eq!(s.known_seq(), Some(0), "the seq core reported");
    assert!(decisions_needed(5, None));
    assert!(decisions_needed(6, Some(5)));
    assert!(!decisions_needed(5, Some(5)));
}

fn alone(seq: u64, kind: &str, shadow: bool, id: Option<&str>) -> serde_json::Value {
    json!({"kind": kind, "seq": seq, "time": "2026-12-22T10:00:00Z", "case_id": null, "shadow": shadow, "action_id": id,
        "summary": {"en": format!("entry {seq}"), "tr": format!("kayıt {seq}")}})
}

#[test]
fn actions_without_a_case_are_entries_too() {
    let mut s = State::new(Lang::En);
    let decisions = vec![alone(1, "login_block", false, Some("l-1-0")), alone(2, "file_deny", true, None), alone(3, "undo", false, None)];
    s.apply_snapshot(Ok(Snapshot { decisions, ..Default::default() }));
    let a = s.activity();
    assert_eq!(a.iter().map(|r| r.seq).collect::<Vec<_>>(), [2, 1], "an undo is no entry");
    assert_eq!(a[1].actions, ["l-1-0"]);
    assert!(a[1].approved && !a[1].shadow);
    assert!(a[0].approved && a[0].shadow && a[0].actions.is_empty());
    assert_ne!(a[0].key(), a[1].key(), "each opens by itself");
}

#[test]
fn the_check_up_is_read_as_vigil_audit_writes_it() {
    let v = json!({"score": 83, "checks": [
        {"id": "x", "state": "weak", "weight": "high", "title": ["No firewall", "Güvenlik duvarı yok"], "why": ["w", "n"], "fix": ["f", "d"], "found": "none"}]});
    let c = vigil_gui::extra::Checkup::parse(&v).unwrap();
    assert_eq!((c.score, c.of("weak").count(), c.of("good").count()), (83, 1, 0));
    assert_eq!(c.items[0].title.1, "Güvenlik duvarı yok");
    assert_eq!(vigil_gui::extra::Checkup::parse(&json!({"score": 1})), None);
    // The real one, read from this machine without root.
    let here = vigil_gui::extra::checkup(Path::new("/nonexistent/view.sock"));
    assert!(here.items.len() > 5, "{here:?}");
    assert!(here.items.iter().all(|i| ["good", "weak", "unknown"].contains(&i.state.as_str()) && !i.title.0.is_empty() && !i.title.1.is_empty()), "{here:?}");
    assert!(here.of("weak").all(|i| ["high", "medium", "low"].contains(&i.weight.as_str()) && !i.fix.1.is_empty()), "{here:?}");
}

#[test]
fn a_notification_is_no_intervention() {
    let mut s = State::new(Lang::En);
    let d = json!({"kind": "decision", "seq": 1, "time": "2026-12-22T10:00:00Z", "case_id": 1, "signals": [{"id": "x", "severity": "medium"}],
        "arbiter": {"shadow": true, "approved": [{"action": "notify"}]}, "summary": {"en": "e", "tr": "t"}});
    s.apply_snapshot(Ok(Snapshot { decisions: vec![d], ..Default::default() }));
    assert!(!s.activity()[0].approved);
    assert_eq!(s.activity()[0].level, vigil_cli::glance::Level::Noted);
}
