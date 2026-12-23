// SPDX-License-Identifier: Apache-2.0
//! `vigil report`: the warm-up (shadow week) report from decision records.
use serde_json::{json, Value};
use vigil_cli::report::{build, parse_time, render};

fn decision(seq: u64, time: &str, case: u64, rule: &str, sev: &str, image: &str, would: bool) -> Value {
    json!({
        "seq": seq, "time": time, "kind": "decision", "case_id": case,
        "summary": {"en": "x", "tr": "x"},
        "signals": [{"id": rule, "severity": sev, "evidence": {"image": image}}],
        "arbiter": {"approved": if would { json!([{"action": "freeze_process"}]) } else { json!([]) }, "shadow": true},
    })
}

#[test]
fn times_parse_as_unix_seconds() {
    assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0.0));
    assert_eq!(parse_time("2026-12-09T20:00:00.500Z"), Some(1_796_846_400.5));
    assert_eq!(parse_time("garbage"), None);
}

#[test]
fn counts_rules_programs_and_what_would_have_acted() {
    let recs = vec![
        decision(1, "2026-12-03T10:00:00Z", 1, "npm_reads_token", "medium", "/usr/bin/node", false),
        decision(2, "2026-12-04T10:00:00Z", 2, "npm_reads_token", "medium", "/usr/bin/node", false),
        decision(3, "2026-12-05T10:00:00Z", 3, "npm_reads_token", "medium", "/usr/bin/node", false),
        decision(4, "2026-12-06T10:00:00Z", 4, "reverse_shell_args", "critical", "/usr/bin/bash", true),
        json!({"seq": 5, "time": "2026-12-06T11:00:00Z", "kind": "alarm", "alarm": "lost_events", "summary": {"en": "x", "tr": "x"}}),
        decision(6, "2026-11-01T10:00:00Z", 5, "old_rule", "low", "/x", false),
    ];
    let now = parse_time("2026-12-10T00:00:00Z").unwrap();
    let r = build(&recs, now, 7);
    assert_eq!(r.decisions, 4, "the old record is outside the window");
    assert_eq!(r.would_act, 1);
    assert_eq!(r.critical, 1);
    assert_eq!(r.alarms.get("lost_events"), Some(&1));
    let npm = r.rules.iter().find(|l| l.rule == "npm_reads_token").unwrap();
    assert_eq!((npm.count, npm.programs[0].0.as_str(), npm.programs[0].1), (3, "/usr/bin/node", 3));
    // A repeated, non-critical finding for one program: an exception is suggested, from its latest case.
    assert_eq!(r.suggestions.len(), 1);
    assert_eq!((r.suggestions[0].rule.as_str(), r.suggestions[0].case), ("npm_reads_token", 3));
    assert!(!r.ready, "a critical case and an open suggestion: not ready");
}

#[test]
fn a_quiet_week_is_ready_and_a_short_one_is_not() {
    let now = parse_time("2026-12-10T00:00:00Z").unwrap();
    let quiet = vec![json!({"seq": 1, "time": "2026-12-02T00:00:00Z", "kind": "mode_change", "summary": {"en": "x", "tr": "x"}})];
    assert!(build(&quiet, now, 7).ready);
    let short = vec![json!({"seq": 1, "time": "2026-12-09T00:00:00Z", "kind": "mode_change", "summary": {"en": "x", "tr": "x"}})];
    let r = build(&short, now, 7);
    assert!(!r.ready, "less than 3 days of data");
    let en = render(&r, false);
    let tr = render(&r, true);
    assert!(en.contains("3 days") && tr.contains("3 gün"), "{en}\n{tr}");
}

#[test]
fn the_report_escapes_program_names_and_prints_the_exception_command() {
    let now = parse_time("2026-12-10T00:00:00Z").unwrap();
    let recs: Vec<Value> = (1..=3).map(|i| decision(i, "2026-12-08T10:00:00Z", 10 + i, "r", "low", "/opt/a\x1b[2Jb", false)).collect();
    let out = render(&build(&recs, now, 7), false);
    assert!(out.contains("\\x1b[2J") && !out.contains('\x1b'), "{out}");
    assert!(out.contains("sudo vigil exceptions add --case 13 --rule r"), "{out}");
}

#[test]
fn news_about_the_machine_is_no_fault_of_vigil() {
    let now = parse_time("2026-12-10T00:00:00Z").unwrap();
    let rec = |kind: &str, alarm: &str| json!({"seq": 1, "time": "2026-12-05T00:00:00Z", "kind": kind, "alarm": alarm, "summary": {"en": "x", "tr": "x"}});
    let mut recs = vec![
        json!({"seq": 1, "time": "2026-12-01T00:00:00Z", "kind": "mode_change", "summary": {"en": "x", "tr": "x"}}),
        rec("alarm", "new_keyboard"),
        rec("alarm", "login_new_source"),
        rec("alarm", "login_new_source"),
        rec("login_block", ""),
        rec("file_deny", ""),
    ];
    let r = build(&recs, now, 7);
    assert!(r.ready && r.alarms.is_empty(), "a new keyboard says nothing against enforce: {r:?}");
    assert_eq!((r.news.get("login_new_source"), r.logins_blocked, r.files_denied), (Some(&2), 1, 1));
    let en = render(&r, false);
    assert!(en.contains("login_new_source") && en.contains("login addresses kept out: 1") && en.contains("listed files refused: 1"), "{en}");
    assert!(render(&r, true).contains("Bu makineyle ilgili"));
    // Vigil's own trouble, and names this version does not know, still count.
    for a in ["sensor_lag", "something_later"] {
        recs.push(rec("alarm", a));
        assert!(!build(&recs, now, 7).ready, "{a}");
        recs.pop();
    }
}
