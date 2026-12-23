// SPDX-License-Identifier: Apache-2.0
use serde_json::json;
use vigil_cli::notify::{notification, Urgency};

fn decision(sev: &str, en: &str, tr: &str) -> serde_json::Value {
    json!({"seq": 7, "time": "t", "kind": "decision", "case_id": 3,
           "verdict": {"label": "malicious", "severity": sev},
           "summary": {"en": en, "tr": tr}})
}

#[test]
fn a_decision_becomes_a_notification_with_undo_hint() {
    let n = notification(&decision("critical", "A server process started a shell. Vigil froze the process tree.", "Bir sunucu süreci kabuk başlattı. Vigil süreç ağacını dondurdu."), false).unwrap();
    assert_eq!(n.urgency, Urgency::Critical);
    assert_eq!(n.title, "Vigil: critical (case 3)");
    assert_eq!(n.body, "A server process started a shell. Vigil froze the process tree.\nDetails: vigil case 3 · Undo: sudo vigil undo --case 3");
    let n = notification(&decision("high", "x", "Bir şey oldu."), true).unwrap();
    assert_eq!(n.urgency, Urgency::Normal);
    assert_eq!(n.title, "Vigil: yüksek (vaka 3)");
    assert_eq!(n.body, "Bir şey oldu.\nAyrıntı: vigil case 3 · Geri al: sudo vigil undo --case 3");
}

#[test]
fn only_decisions_notify() {
    let mut d = decision("high", "x", "y");
    d["kind"] = json!("action_result");
    assert!(notification(&d, false).is_none());
    d["kind"] = json!("mode_change");
    assert!(notification(&d, false).is_none());
}

#[test]
fn untrusted_text_cannot_inject_markup_or_controls() {
    let n = notification(&decision("medium", "<a href=\"x\">click</a> & \u{1b}[31m\u{202e}", "y"), false).unwrap();
    assert!(!n.body.contains('<') && !n.body.contains('\u{1b}') && !n.body.contains('\u{202e}'), "{}", n.body);
    assert!(n.body.starts_with("&lt;a href=\"x\"&gt;click&lt;/a&gt; &amp; "), "{}", n.body);
    assert_eq!(n.urgency, Urgency::Low);
}

#[test]
fn alarms_notify_without_an_undo_hint() {
    let a = json!({"seq": 9, "time": "t", "kind": "alarm", "alarm": "critical_events_lost", "detail": "3",
                   "summary": {"en": "Vigil lost 3 security events", "tr": "Vigil 3 güvenlik olayını kaybetti"}});
    let n = notification(&a, false).unwrap();
    assert_eq!(n.urgency, Urgency::Critical);
    assert_eq!(n.title, "Vigil: alarm");
    assert!(n.body.contains("lost 3") && !n.body.contains("undo"), "{}", n.body);
    let n = notification(&a, true).unwrap();
    assert_eq!(n.title, "Vigil: alarm");
    assert!(n.body.contains("kaybetti"), "{}", n.body);
}

#[test]
fn a_watch_cap_alarm_is_not_urgent() {
    let a = json!({"seq": 9, "time": "t", "kind": "alarm", "alarm": "watch_cap", "detail": "x",
                   "summary": {"en": "Too many files", "tr": "Çok fazla dosya"}});
    assert_eq!(notification(&a, false).unwrap().urgency, Urgency::Normal);
}

#[test]
fn repeats_of_the_same_rules_are_held_and_summarised() {
    use vigil_cli::notify::{key_of, repeat_note, Coalescer};
    let d = |rule: &str, sev: &str| {
        let mut r = decision(sev, "x", "y");
        r["signals"] = json!([{"id": rule}]);
        r
    };
    assert_eq!(key_of(&d("ssh_key_read", "high")), "ssh_key_read");
    let mut c = Coalescer::new(60);
    assert!(c.admit("ssh_key_read", false, 0), "the first shows");
    assert!(!c.admit("ssh_key_read", false, 10), "repeats wait");
    assert!(!c.admit("ssh_key_read", false, 20));
    assert!(c.admit("cloud_token_read", false, 20), "another rule shows");
    assert!(c.admit("ssh_key_read", true, 30), "critical decisions always show");
    assert!(c.expired(59).is_empty());
    assert_eq!(c.expired(61), vec![("ssh_key_read".to_string(), 2)]);
    assert!(c.admit("ssh_key_read", false, 62), "a new window");
    let n = repeat_note("ssh_key_read", 2, false);
    assert!(n.body.contains("2 more") && n.body.contains("ssh_key_read"), "{}", n.body);
    assert!(repeat_note("ssh_key_read", 2, true).body.contains("2 karar daha"));
}

#[test]
fn decisions_that_acted_are_never_held() {
    // Review 2A M4: a second freeze under the same rule must still show.
    use vigil_cli::notify::acted;
    let mut d = decision("high", "x", "y");
    assert!(!acted(&d));
    d["actions"] = json!([{"id": "a-1", "action": "freeze_process"}]);
    assert!(acted(&d));
}

#[test]
fn a_refused_start_is_told_and_an_arrival_is_left_to_its_alarm() {
    let r = |starts: bool| json!({"seq": 9, "time": "t", "kind": "file_deny", "starts": starts, "sha256": "ab", "path": "/tmp/<x>",
        "summary": {"en": "A program listed as malware was about to start: /tmp/<x>", "tr": "başlamak üzereydi: /tmp/<x>"}});
    let n = notification(&r(true), true).unwrap();
    assert!(n.urgency == Urgency::Critical && n.body.contains("/tmp/&lt;x&gt;") && n.title.contains("zararlı"), "{n:?}");
    assert!(notification(&r(false), true).is_none());
}
