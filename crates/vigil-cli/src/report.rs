// SPDX-License-Identifier: Apache-2.0
//! The warm-up report (DESIGN §12.6, `vigil report`): what Vigil decided in
//! the last days, which findings repeat for one program (likely false
//! positives, each with the exception command), and whether the machine
//! looks ready for enforce mode.

use crate::render::escape_untrusted;
use serde_json::Value;
use std::collections::BTreeMap;

/// Days of records needed before enforce is suggested (DESIGN §12.6).
pub const MIN_DAYS: f64 = 3.0;
/// Repeats of one rule for one program that suggest an exception.
pub const REPEATS: usize = 3;
/// Alarms that tell something about the machine. All others are about Vigil
/// itself and speak against enforce mode, unknown names too.
const NEWS: [&str; 11] = [
    "boot_changed",
    "changed_while_off",
    "malware_files",
    "malware_arrived",
    "login_brute_force",
    "login_after_failures",
    "login_new_source",
    "local_password_guesses",
    "new_keyboard",
    "keyboard_held",
    "log_segments_removed",
];

#[derive(Debug, Default)]
pub struct RuleLine {
    pub rule: String,
    pub count: usize,
    /// (program, count), most frequent first.
    pub programs: Vec<(String, usize)>,
}

#[derive(Debug)]
pub struct Suggestion {
    pub rule: String,
    pub program: String,
    pub count: usize,
    /// The latest case with this pair: `vigil exceptions add --case`.
    pub case: u64,
}

#[derive(Debug, Default)]
pub struct Report {
    pub days: u32,
    /// Days between the oldest record in the window and now.
    pub covered_days: f64,
    pub decisions: usize,
    pub would_act: usize,
    pub acted: usize,
    pub critical: usize,
    /// Vigil's own trouble.
    pub alarms: BTreeMap<String, usize>,
    /// Alarms about the machine.
    pub news: BTreeMap<String, usize>,
    pub logins_blocked: usize,
    pub files_denied: usize,
    pub rules: Vec<RuleLine>,
    pub suggestions: Vec<Suggestion>,
    pub ready: bool,
}

/// RFC 3339 UTC (`2026-12-09T20:00:00.123Z`) to Unix seconds.
pub fn parse_time(s: &str) -> Option<f64> {
    let s = s.strip_suffix('Z')?;
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-').map(|x| x.parse::<i64>().ok());
    let (y, m, day) = (d.next()??, d.next()??, d.next()??);
    let mut t = time.split(':');
    let (h, mi) = (t.next()?.parse::<i64>().ok()?, t.next()?.parse::<i64>().ok()?);
    let sec: f64 = t.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&day) {
        return None;
    }
    // Days from 1970-01-01 (Howard Hinnant's days_from_civil).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some((days * 86_400 + h * 3600 + mi * 60) as f64 + sec)
}

/// Builds the report from decision-log records (newest anywhere), keeping
/// those of the last `days` days before `now` (Unix seconds).
pub fn build(records: &[Value], now: f64, days: u32) -> Report {
    let since = now - f64::from(days) * 86_400.0;
    let mut r = Report { days, ..Report::default() };
    let mut rules: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let mut pairs: BTreeMap<(String, String), (usize, u64, bool)> = BTreeMap::new();
    let mut oldest = now;
    for rec in records {
        let Some(t) = rec["time"].as_str().and_then(parse_time) else { continue };
        // Coverage counts from the oldest record of any age (the install).
        oldest = oldest.min(t);
        if t < since {
            continue;
        }
        match rec["kind"].as_str().unwrap_or("") {
            "alarm" => {
                let a = rec["alarm"].as_str().unwrap_or("?");
                let news = NEWS.contains(&a) || vigil_store::summary::SIGNS.contains(&a);
                *if news { &mut r.news } else { &mut r.alarms }.entry(a.to_string()).or_default() += 1;
            }
            "login_block" => r.logins_blocked += 1,
            "file_deny" => r.files_denied += 1,
            "decision" => {
                r.decisions += 1;
                let approved = crate::glance::intervenes(&rec);
                if approved {
                    if rec["arbiter"]["shadow"].as_bool().unwrap_or(false) {
                        r.would_act += 1;
                    } else {
                        r.acted += 1;
                    }
                }
                let case = rec["case_id"].as_u64().unwrap_or(0);
                let signals = rec["signals"].as_array().cloned().unwrap_or_default();
                if signals.iter().any(|s| s["severity"] == "critical") {
                    r.critical += 1;
                }
                for s in &signals {
                    let rule = s["id"].as_str().unwrap_or("?").to_string();
                    let prog = s["evidence"]["image"].as_str().unwrap_or("?").to_string();
                    *rules.entry(rule.clone()).or_default().entry(prog.clone()).or_default() += 1;
                    let e = pairs.entry((rule, prog)).or_insert((0, 0, false));
                    e.0 += 1;
                    e.1 = e.1.max(case);
                    e.2 |= s["severity"] == "critical";
                }
            }
            _ => {}
        }
    }
    r.covered_days = ((now - oldest).max(0.0) / 86_400.0).min(f64::from(days));
    r.rules = rules
        .into_iter()
        .map(|(rule, progs)| {
            let mut programs: Vec<(String, usize)> = progs.into_iter().collect();
            programs.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            RuleLine { rule, count: programs.iter().map(|p| p.1).sum(), programs }
        })
        .collect();
    r.rules.sort_by(|a, b| b.count.cmp(&a.count).then(a.rule.cmp(&b.rule)));
    r.suggestions = pairs
        .into_iter()
        .filter(|((_, prog), (n, case, critical))| *n >= REPEATS && !critical && *case > 0 && prog != "?")
        .map(|((rule, program), (count, case, _))| Suggestion { rule, program, count, case })
        .collect();
    r.ready = r.covered_days >= MIN_DAYS && r.critical == 0 && r.suggestions.is_empty() && r.alarms.is_empty();
    r
}

pub fn render(r: &Report, tr: bool) -> String {
    let t = |en: &str, trk: &str| if tr { trk.to_string() } else { en.to_string() };
    let mut out = String::new();
    out.push_str(&format!(
        "{} {} {} ({} {:.1} {})\n",
        t("Warm-up report, last", "Isınma raporu, son"),
        r.days,
        t("days", "gün"),
        t("records cover", "kayıtlar"),
        r.covered_days,
        t("days", "günü kapsıyor"),
    ));
    out.push_str(&format!(
        "  {}: {}   {}: {}   {}: {}   {}: {}\n",
        t("decisions", "kararlar"),
        r.decisions,
        t("would have acted", "müdahale ederdi"),
        r.would_act,
        t("acted", "müdahale etti"),
        r.acted,
        t("critical", "kritik"),
        r.critical
    ));
    if !r.alarms.is_empty() {
        out.push_str(&t("Alarms (Vigil's own health):\n", "Alarmlar (Vigil'in kendi sağlığı):\n"));
        for (a, n) in &r.alarms {
            out.push_str(&format!("  {n:5}  {}\n", escape_untrusted(a)));
        }
    }
    if !r.news.is_empty() {
        out.push_str(&t("About this machine (vigil decisions shows each):\n", "Bu makineyle ilgili (her biri için: vigil decisions):\n"));
        for (a, n) in &r.news {
            out.push_str(&format!("  {n:5}  {}\n", escape_untrusted(a)));
        }
    }
    for (n, en, trk) in [(r.logins_blocked, "login addresses kept out", "girişi engellenen adresler"), (r.files_denied, "listed files refused", "engellenen, listedeki dosyalar")] {
        if n > 0 {
            out.push_str(&format!("  {}: {n}\n", t(en, trk)));
        }
    }
    if !r.rules.is_empty() {
        out.push_str(&t("By rule (programs):\n", "Kurala göre (programlar):\n"));
        for l in &r.rules {
            let progs: Vec<String> = l.programs.iter().take(3).map(|(p, n)| format!("{} ×{n}", escape_untrusted(p))).collect();
            out.push_str(&format!("  {:5}  {}  [{}]\n", l.count, escape_untrusted(&l.rule), progs.join(", ")));
        }
    }
    if !r.suggestions.is_empty() {
        out.push_str(&t(
            "Likely false positives (one program, repeated, not critical). If they are normal here:\n",
            "Olası yanlış alarmlar (tek program, tekrarlıyor, kritik değil). Bu makinede normalse:\n",
        ));
        for s in &r.suggestions {
            out.push_str(&format!(
                "  {} ×{} {}\n    sudo vigil exceptions add --case {} --rule {}\n",
                escape_untrusted(&s.rule),
                s.count,
                escape_untrusted(&s.program),
                s.case,
                escape_untrusted(&s.rule)
            ));
        }
    }
    let verdict = if r.covered_days < MIN_DAYS {
        t(
            &format!("Keep shadow mode: at least {} days of records are needed.", MIN_DAYS as u32),
            &format!("Gölge modda kalın: en az {} günlük kayıt gerekiyor.", MIN_DAYS as u32),
        )
    } else if r.ready {
        t("Looks ready for enforce mode: sudo vigil mode enforce", "Uygulama moduna hazır görünüyor: sudo vigil mode enforce")
    } else {
        t(
            "Not ready yet: look at the critical cases, alarms and likely false positives above first.",
            "Henüz hazır değil: önce yukarıdaki kritik vakalara, alarmlara ve olası yanlış alarmlara bakın.",
        )
    };
    out.push_str(&verdict);
    out.push('\n');
    out
}
