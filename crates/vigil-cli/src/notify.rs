// SPDX-License-Identifier: Apache-2.0
//! `vigil notify`: a per-user agent that turns new decisions into desktop
//! notifications (spec 1F §4.4). It reads the read-only view socket.

use crate::client::Client;
use crate::elevate::{find_vigil, run_pkexec, Outcome, VIGIL_CANDIDATES};
use crate::feeds;
use crate::render::escape_untrusted;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use vigil_proto::ipc::{FromCore, ToCore};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Urgency {
    Low,
    Normal,
    Critical,
}

impl Urgency {
    fn as_str(self) -> &'static str {
        match self {
            Urgency::Low => "low",
            Urgency::Normal => "normal",
            Urgency::Critical => "critical",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notification {
    pub urgency: Urgency,
    pub title: String,
    pub body: String,
}

/// Escapes control/invisible characters and the markup notification
/// servers interpret (`<`, `>`, `&`).
fn plain(s: &str) -> String {
    escape_untrusted(s).replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// The notification for one decision-log record, or `None` when the record
/// is not a decision.
pub fn notification(record: &Value, turkish: bool) -> Option<Notification> {
    if record["kind"] == "alarm" {
        // Vigil's own health: nothing to undo.
        let summary = plain(&text(&record["summary"][if turkish { "tr" } else { "en" }]));
        // Decoy files are worth a look, not an alarm bell.
        let urgency = if record["alarm"] == "watch_cap" { Urgency::Normal } else { Urgency::Critical };
        return Some(Notification { urgency, title: "Vigil: alarm".into(), body: summary });
    }
    if refused_start(record) {
        // The person who started it only sees "Permission denied".
        let body = plain(&text(&record["summary"][if turkish { "tr" } else { "en" }]));
        let title = if turkish { "Vigil: zararlı program" } else { "Vigil: malware" };
        return Some(Notification { urgency: Urgency::Critical, title: title.into(), body });
    }
    if record["kind"] != "decision" {
        return None;
    }
    let sev = text(&record["verdict"]["severity"]);
    let urgency = match sev.as_str() {
        "critical" => Urgency::Critical,
        "high" => Urgency::Normal,
        _ => Urgency::Low,
    };
    let case = text(&record["case_id"]);
    let summary = plain(&text(&record["summary"][if turkish { "tr" } else { "en" }]));
    let (title, body) = if turkish {
        let sev_tr = match sev.as_str() {
            "critical" => "kritik",
            "high" => "yüksek",
            "medium" => "orta",
            "low" => "düşük",
            other => other,
        };
        (
            format!("Vigil: {} (vaka {})", plain(sev_tr), plain(&case)),
            format!("{summary}\nAyrıntı: vigil case {c} · Geri al: sudo vigil undo --case {c}", c = plain(&case)),
        )
    } else {
        (
            format!("Vigil: {} (case {})", plain(&sev), plain(&case)),
            format!("{summary}\nDetails: vigil case {c} · Undo: sudo vigil undo --case {c}", c = plain(&case)),
        )
    };
    Some(Notification { urgency, title, body })
}

/// A program on a malware list was about to start (vigil-execgate). A file
/// that only arrived is told by the alarm that follows it.
pub fn refused_start(record: &Value) -> bool {
    record["kind"] == "file_deny" && record["starts"] == true
}

/// What makes two records "the same" for coalescing: the alarm kind, or
/// the decision's rule ids.
pub fn key_of(record: &Value) -> String {
    if record["kind"] == "alarm" {
        return format!("alarm:{}", text(&record["alarm"]));
    }
    if refused_start(record) {
        return format!("start:{}", text(&record["sha256"]));
    }
    let mut ids: Vec<String> = record["signals"].as_array().map(|a| a.iter().map(|s| text(&s["id"])).collect()).unwrap_or_default();
    ids.sort();
    ids.dedup();
    ids.join(",")
}

/// The decision carried out (or tried) actions: always worth a popup.
pub fn acted(record: &Value) -> bool {
    record["actions"].as_array().is_some_and(|a| !a.is_empty())
}

/// Holds repeats of the same key for a window so a noisy rule cannot bury
/// the desktop in popups; critical notifications always show.
pub struct Coalescer {
    window_s: u64,
    open: std::collections::HashMap<String, (u64, u32)>,
}

impl Coalescer {
    pub fn new(window_s: u64) -> Self {
        Coalescer { window_s, open: std::collections::HashMap::new() }
    }

    /// Whether to show a notification with this key now.
    pub fn admit(&mut self, key: &str, critical: bool, now_s: u64) -> bool {
        if critical {
            return true;
        }
        match self.open.get_mut(key) {
            Some((start, held)) if now_s.saturating_sub(*start) < self.window_s => {
                *held += 1;
                false
            }
            _ => {
                self.open.insert(key.to_string(), (now_s, 0));
                true
            }
        }
    }

    /// Windows that ended, with how many notifications they held.
    pub fn expired(&mut self, now_s: u64) -> Vec<(String, u32)> {
        let done: Vec<String> = self.open.iter().filter(|(_, (start, _))| now_s.saturating_sub(*start) >= self.window_s).map(|(k, _)| k.clone()).collect();
        let mut out = Vec::new();
        for k in done {
            if let Some((_, held)) = self.open.remove(&k) {
                if held > 0 {
                    out.push((k, held));
                }
            }
        }
        out.sort();
        out
    }
}

/// The summary shown when a window held notifications.
pub fn repeat_note(key: &str, n: u32, turkish: bool) -> Notification {
    let key = plain(key);
    let body = if turkish {
        format!("Aynı türden {n} karar daha ({key}): vigil decisions --tr")
    } else {
        format!("{n} more decisions like this ({key}): vigil decisions")
    };
    Notification { urgency: Urgency::Low, title: "Vigil".into(), body }
}

/// Shows `n` with `notify-send` (no shell involved); prints it to stderr
/// when that fails (no desktop, no libnotify).
pub fn show(n: &Notification) {
    let ok = Command::new("notify-send")
        .args(["--app-name=Vigil", "--icon=security-high", &format!("--urgency={}", n.urgency.as_str()), "--", &n.title, &n.body])
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        eprintln!("{}: {}", n.title, n.body.replace('\n', " | "));
    }
}

/// The user's language, as gettext picks it.
pub fn turkish_locale(env: impl Fn(&str) -> Option<String>) -> bool {
    ["LC_ALL", "LC_MESSAGES", "LANG"].iter().filter_map(|k| env(k)).find(|v| !v.is_empty()).is_some_and(|v| v.starts_with("tr"))
}

/// When the user was last asked about the lists, kept across logins.
fn asked_file() -> Option<PathBuf> {
    let state = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from).filter(|p| p.is_absolute());
    Some(state.or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?.join("vigil/signatures-asked"))
}

/// `plain`, with the line breaks of our own command kept.
fn lines(s: &str) -> String {
    s.lines().map(plain).collect::<Vec<_>>().join("\n")
}

/// Asks whether to download the malware lists. "Yes" alone changes nothing:
/// polkit then asks for an administrator password.
fn ask_signatures(turkish: bool) {
    let t = |en: &'static str, tr: &'static str| if turkish { tr } else { en };
    let say = |urgency, body: String| show(&Notification { urgency, title: t("Vigil: malware lists", "Vigil: zararlı yazılım listeleri").into(), body });
    let Some(vigil) = find_vigil(&VIGIL_CANDIDATES.map(Path::new)) else { return };
    let answer = Command::new("notify-send")
        .args(["--app-name=Vigil", "--icon=security-high", "--urgency=normal", "--expire-time=0", "--wait"])
        .arg(format!("--action=yes={}", t("Yes", "Evet")))
        .arg(format!("--action=no={}", t("No", "Hayır")))
        .args([
            "--",
            t("Vigil: update the malware lists?", "Vigil: zararlı yazılım listeleri güncellensin mi?"),
            t(
                "Downloads lists and rules for known malware from github.com (ESET, Florian Roth, Elastic). Nothing from this computer is sent. Needs your password.",
                "Bilinen zararlı yazılımların listeleri ve kuralları github.com'dan indirilir (ESET, Florian Roth, Elastic). Bu bilgisayardan hiçbir şey gönderilmez. Parolan sorulacak.",
            ),
        ])
        .output();
    if !answer.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "yes") {
        return;
    }
    match run_pkexec(&vigil, &["signatures", "update"]) {
        Outcome::Done(s) => say(Urgency::Low, format!("{}\n{}", t("Updated.", "Güncellendi."), lines(&s))),
        Outcome::Cancelled => {}
        Outcome::NotAuthorized => say(Urgency::Normal, t("Not updated: no authorisation.", "Güncellenmedi: yetki verilmedi.").into()),
        Outcome::Failed(e) => say(Urgency::Normal, format!("{} {}", t("Not updated:", "Güncellenmedi:"), lines(&e))),
    }
}

/// Once a day, when a list is missing or a day old.
fn signatures_loop(turkish: bool) {
    // Not in the middle of the login.
    std::thread::sleep(Duration::from_secs(60));
    loop {
        if let (Ok(f), Some(file)) = (feeds::load(Path::new(crate::scan::ETC)), asked_file()) {
            let ages: Vec<_> = f.feed.iter().map(|x| feeds::state(Path::new(feeds::DATA), &x.name).map(|s| s.1)).collect();
            let asked = std::fs::metadata(&file).and_then(|m| m.modified()).ok().map(|t| std::time::SystemTime::now().duration_since(t).unwrap_or_default());
            if f.ask && feeds::due(&ages, asked) {
                // First the note: if it cannot be kept, asking would repeat.
                let noted = file.parent().is_some_and(|d| std::fs::create_dir_all(d).is_ok()) && std::fs::write(&file, "").is_ok();
                if noted {
                    ask_signatures(turkish);
                }
            }
        }
        std::thread::sleep(Duration::from_secs(600));
    }
}

/// Follows new decisions forever (reconnecting when core restarts).
pub fn run(client: &Client, turkish: bool) -> ! {
    std::thread::spawn(move || signatures_loop(turkish));
    let rx = client.follow(ToCore::Decisions { limit: 0, follow: true });
    let started = std::time::Instant::now();
    let mut coalesce = Coalescer::new(60);
    loop {
        let msg = rx.recv_timeout(Duration::from_secs(5));
        let now = started.elapsed().as_secs();
        for (key, n) in coalesce.expired(now) {
            show(&repeat_note(&key, n, turkish));
        }
        match msg {
            Ok(FromCore::Decision { record }) => {
                if let Some(n) = notification(&record, turkish) {
                    if coalesce.admit(&key_of(&record), n.urgency == Urgency::Critical || acted(&record), now) {
                        show(&n);
                    }
                }
            }
            Ok(FromCore::Error { message }) => {
                eprintln!("vigil notify: {}", escape_untrusted(&message));
                std::thread::sleep(Duration::from_secs(10));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_keeps_its_lines_and_loses_markup() {
        assert_eq!(lines("eset: 1\n<b>x</b>"), "eset: 1\n&lt;b&gt;x&lt;/b&gt;");
        let env = |v: &'static str| move |k: &str| (k == "LANG").then(|| v.to_string());
        assert!(turkish_locale(env("tr_TR.UTF-8")) && !turkish_locale(env("en_US.UTF-8")));
    }
}
