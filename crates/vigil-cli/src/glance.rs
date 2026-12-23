// SPDX-License-Identifier: Apache-2.0
//! What the owner sees first, shared by the TUI and the desktop app: one
//! sentence that says whether anything needs them, and the last 24 hours of
//! the watch as a band of half-hours.

use crate::report::parse_time;
use serde_json::Value;
use vigil_proto::ipc::{Mode, StatusReport};

/// Half-hours in the band.
pub const CELLS: usize = 48;
const CELL_SECS: f64 = 1800.0;
/// The alarm threshold core uses for `sensor_lag`.
const LAG_MS: u64 = 2000;

/// How much one record asks for attention.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    #[default]
    Quiet,
    /// Reported only.
    Noted,
    /// Vigil acted, or in shadow mode would have; or an alarm about itself.
    Attention,
    Critical,
}

/// Vigil did something to a program, file or port (in shadow mode: would
/// have). A notification alone is not that.
pub fn intervenes(r: &Value) -> bool {
    r["arbiter"]["approved"].as_array().is_some_and(|a| a.iter().any(|p| p["action"] != "notify"))
}

pub fn level(r: &Value) -> Level {
    match r["kind"].as_str().unwrap_or("") {
        "alarm" | "login_block" | "file_deny" => Level::Attention,
        "decision" => {
            if r["verdict"]["severity"] == "critical" || r["signals"].as_array().is_some_and(|a| a.iter().any(|s| s["severity"] == "critical")) {
                Level::Critical
            } else if intervenes(r) {
                Level::Attention
            } else {
                Level::Noted
            }
        }
        _ => Level::Quiet,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cell {
    pub level: Level,
    pub count: u32,
}

/// The last 24 hours, oldest first; the last cell is the current half-hour.
#[derive(Clone, Debug, PartialEq)]
pub struct Band {
    pub start: f64,
    pub cells: Vec<Cell>,
}

impl Band {
    pub fn new<'a>(records: impl IntoIterator<Item = &'a Value>, now: f64) -> Band {
        let end = (now / CELL_SECS).floor() * CELL_SECS + CELL_SECS;
        let start = end - CELLS as f64 * CELL_SECS;
        let mut cells = vec![Cell::default(); CELLS];
        for r in records {
            let l = level(r);
            let Some(t) = r["time"].as_str().and_then(parse_time) else { continue };
            if l == Level::Quiet || t < start || t >= end {
                continue;
            }
            let c = &mut cells[((t - start) / CELL_SECS) as usize];
            c.level = c.level.max(l);
            c.count += 1;
        }
        Band { start, cells }
    }

    /// (cell, "14") for every fourth full hour of local time.
    pub fn hours(&self) -> Vec<(usize, String)> {
        (0..self.cells.len())
            .filter_map(|i| {
                let s = local(self.start + i as f64 * CELL_SECS);
                (s.minute == 0 && s.hour % 4 == 0).then(|| (i, format!("{:02}", s.hour)))
            })
            .collect()
    }

    /// 0 to `steps`: the height of a cell, growing slowly with its count.
    pub fn height(&self, cell: usize, steps: u32) -> u32 {
        match self.cells[cell].count {
            0 => 0,
            n => ((f64::from(n) + 1.0).log2() * f64::from(steps) / 5.0).ceil().clamp(1.0, f64::from(steps)) as u32,
        }
    }
}

/// Local wall-clock time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

pub fn local(unix: f64) -> Stamp {
    let t = unix as libc::time_t;
    // SAFETY: an all-zero tm is valid; localtime_r only writes to it.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: valid pointers for the duration of the call.
    unsafe { libc::localtime_r(&t, &mut tm) };
    Stamp { year: tm.tm_year + 1900, month: tm.tm_mon as u32 + 1, day: tm.tm_mday as u32, hour: tm.tm_hour as u32, minute: tm.tm_min as u32, second: tm.tm_sec as u32 }
}

impl Stamp {
    pub fn hm(&self) -> String {
        format!("{:02}:{:02}", self.hour, self.minute)
    }

    pub fn hms(&self) -> String {
        format!("{:02}:{:02}:{:02}", self.hour, self.minute, self.second)
    }

    /// "Today", "Yesterday" or "18 Dec".
    pub fn day_name(&self, now: f64, turkish: bool) -> String {
        let same = |t: f64| {
            let s = local(t);
            (s.year, s.month, s.day) == (self.year, self.month, self.day)
        };
        const EN: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        const TR: [&str; 12] = ["Oca", "Şub", "Mar", "Nis", "May", "Haz", "Tem", "Ağu", "Eyl", "Eki", "Kas", "Ara"];
        if same(now) {
            if turkish { "Bugün" } else { "Today" }.into()
        } else if same(now - 86_400.0) {
            if turkish { "Dün" } else { "Yesterday" }.into()
        } else {
            let m = (self.month as usize).clamp(1, 12) - 1;
            format!("{} {}", self.day, if turkish { TR[m] } else { EN[m] })
        }
    }
}

pub fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Calm,
    Attention,
    Alarm,
    /// No answer: nothing is known.
    Off,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Headline {
    pub tone: Tone,
    pub title: String,
    pub detail: String,
}

/// Everything the headline depends on.
pub struct Facts<'a> {
    pub connected: bool,
    pub status: Option<&'a StatusReport>,
    pub boot_changes: usize,
    /// Actions in force that can be undone.
    pub active: usize,
}

/// The most urgent thing, in one sentence.
pub fn headline<'a>(f: &Facts, records: impl IntoIterator<Item = &'a Value>, now: f64, turkish: bool) -> Headline {
    let t = |en: &str, tr: &str| if turkish { tr.to_string() } else { en.to_string() };
    let say = |tone, title: String, detail: String| Headline { tone, title, detail };
    let Some(s) = f.status.filter(|_| f.connected) else {
        return say(
            Tone::Off,
            t("Vigil is not answering.", "Vigil yanıt vermiyor."),
            t("Check it with: systemctl status vigil-core", "Şununla bakın: systemctl status vigil-core"),
        );
    };
    let enforce = s.mode == Mode::Enforce;
    let running = |n: &str| s.processes.iter().any(|p| p.name == n);
    if !running("vigil-sensor") {
        return say(
            Tone::Alarm,
            t("The sensor is not running: Vigil sees nothing.", "Sensör çalışmıyor: Vigil hiçbir şey görmüyor."),
            t("Check it with: systemctl status vigil-sensor", "Şununla bakın: systemctl status vigil-sensor"),
        );
    }
    if enforce && !running("vigil-responder") {
        return say(
            Tone::Alarm,
            t("The responder is not running: Vigil cannot act.", "Müdahale servisi çalışmıyor: Vigil müdahale edemez."),
            t("Check it with: systemctl status vigil-responder", "Şununla bakın: systemctl status vigil-responder"),
        );
    }
    if f.boot_changes > 0 {
        return say(
            Tone::Alarm,
            t("The boot chain changed.", "Açılış zinciri değişti."),
            t("If you did not update the system, look now: sudo vigil boot", "Sistemi siz güncellemediyseniz hemen bakın: sudo vigil boot"),
        );
    }
    if enforce && s.held > 0 {
        let n = s.held;
        return say(
            Tone::Alarm,
            if n == 1 { t("One action is waiting for you.", "Bir eylem onayınızı bekliyor.") } else { t(&format!("{n} actions are waiting for you."), &format!("{n} eylem onayınızı bekliyor.")) },
            t("Vigil did not act on its own here: too many detections at once, or a program you protect. Look at the case, then approve.", "Vigil burada kendiliğinden müdahale etmedi: aynı anda çok fazla tespit var ya da korunan bir program söz konusu. Vakaya bakın, sonra onaylayın."),
        );
    }
    let since = now - 86_400.0;
    let (mut critical, mut would) = (std::collections::BTreeSet::new(), 0usize);
    for r in records.into_iter().filter(|r| r["kind"] == "decision") {
        if r["time"].as_str().and_then(parse_time).is_none_or(|x| x < since) {
            continue;
        }
        match level(r) {
            Level::Critical => {
                critical.insert(r["case_id"].as_u64());
            }
            Level::Attention if r["arbiter"]["shadow"] == true => would += 1,
            _ => {}
        }
    }
    let mode = if enforce {
        t("Vigil acts on threats. Everything except a kill can be undone.", "Vigil tehditlere müdahale ediyor. Sonlandırma dışında her şey geri alınabilir.")
    } else {
        t("Shadow mode: Vigil decides and records, but does not act.", "Gölge modu: Vigil karar verir ve kaydeder, müdahale etmez.")
    };
    if !critical.is_empty() {
        let n = critical.len();
        return say(
            Tone::Alarm,
            if n == 1 { t("One critical case in the last 24 hours.", "Son 24 saatte bir kritik vaka var.") } else { t(&format!("{n} critical cases in the last 24 hours."), &format!("Son 24 saatte {n} kritik vaka var.")) },
            mode,
        );
    }
    if s.lag_ms >= LAG_MS || s.drops_critical > 0 {
        return say(
            Tone::Attention,
            t("Vigil is falling behind and may miss events.", "Vigil geride kalıyor, olay kaçırabilir."),
            t(&format!("Lag {} ms, {} important events lost.", s.lag_ms, s.drops_critical), &format!("Gecikme {} ms, {} önemli olay kayıp.", s.lag_ms, s.drops_critical)),
        );
    }
    if f.active > 0 {
        let n = f.active;
        return say(
            Tone::Attention,
            if n == 1 { t("One of Vigil's actions is in force.", "Vigil'in bir müdahalesi yürürlükte.") } else { t(&format!("{n} of Vigil's actions are in force."), &format!("Vigil'in {n} müdahalesi yürürlükte.")) },
            mode,
        );
    }
    if would > 0 {
        return say(
            Tone::Attention,
            if would == 1 { t("Vigil would have acted once in the last 24 hours.", "Vigil son 24 saatte bir kez müdahale ederdi.") } else { t(&format!("Vigil would have acted {would} times in the last 24 hours."), &format!("Vigil son 24 saatte {would} kez müdahale ederdi.")) },
            mode,
        );
    }
    say(Tone::Calm, t("Nothing needs you.", "Yapmanız gereken bir şey yok."), mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use vigil_proto::ipc::ProcStat;

    const NOW: &str = "2026-12-22T10:10:00Z";

    fn now() -> f64 {
        parse_time(NOW).unwrap()
    }

    fn rec(time: &str, sev: &str, approved: bool, shadow: bool, case: u64) -> Value {
        json!({"kind": "decision", "time": time, "case_id": case, "verdict": {"severity": sev},
               "arbiter": {"approved": if approved { json!([{"action": "x"}]) } else { json!([]) }, "shadow": shadow}})
    }

    fn status(mode: Mode, daemons: &[&str]) -> StatusReport {
        StatusReport { options: Default::default(), held: 0,
            mode,
            ceiling: "remediate".into(),
            last_seq: 0,
            profile: "desktop".into(),
            processes: daemons.iter().map(|n| ProcStat { name: n.to_string(), pid: 1, rss_kb: 1, cpu_percent: 0.0 }).collect(),
            events_per_sec: 0.0,
            drops: 0,
            open_cases: 0,
            watched_files: 0,
            watch_overflow: vec![],
            drops_critical: 0,
            lag_ms: 0,
        }
    }

    const ALL: [&str; 3] = ["vigil-core", "vigil-sensor", "vigil-responder"];

    #[test]
    fn the_band_covers_24_hours_and_keeps_the_worst_level() {
        let recs = [
            rec("2026-12-22T10:05:00Z", "high", true, true, 1),
            rec("2026-12-22T10:06:00Z", "critical", true, true, 2),
            rec("2026-12-22T09:59:00Z", "medium", false, true, 3),
            rec("2026-12-21T09:00:00Z", "critical", true, true, 4),
            json!({"kind": "mode_change", "time": NOW}),
        ];
        let b = Band::new(&recs, now());
        assert_eq!(b.cells.len(), CELLS);
        assert_eq!(b.cells[CELLS - 1], Cell { level: Level::Critical, count: 2 });
        assert_eq!(b.cells[CELLS - 2], Cell { level: Level::Noted, count: 1 });
        assert_eq!(b.cells.iter().map(|c| c.count).sum::<u32>(), 3, "older records and mode changes are left out");
        assert!(b.height(CELLS - 1, 8) >= b.height(CELLS - 2, 8) && b.height(0, 8) == 0);
    }

    #[test]
    fn the_headline_names_the_most_urgent_thing() {
        let none: [Value; 0] = [];
        let h = |connected, st: &StatusReport, boot, active, recs: &[Value]| {
            headline(&Facts { connected, status: Some(st), boot_changes: boot, active }, recs, now(), false)
        };
        let shadow = status(Mode::Shadow, &ALL);
        assert_eq!(h(true, &shadow, 0, 0, &none).tone, Tone::Calm);
        assert_eq!(h(false, &shadow, 0, 0, &none).tone, Tone::Off);
        assert!(h(true, &status(Mode::Shadow, &["vigil-core"]), 0, 0, &none).title.contains("sees nothing"));
        assert!(h(true, &status(Mode::Enforce, &ALL[..2]), 0, 0, &none).title.contains("cannot act"));
        assert_eq!(h(true, &status(Mode::Shadow, &ALL[..2]), 0, 0, &none).tone, Tone::Calm, "shadow mode needs no responder");
        assert!(h(true, &shadow, 2, 0, &none).title.contains("boot chain"));
        let recs = [rec(NOW, "high", true, true, 1), rec(NOW, "critical", true, true, 2), rec(NOW, "critical", true, true, 2)];
        assert!(h(true, &shadow, 0, 0, &recs).title.starts_with("One critical case"), "one case, two records");
        assert!(h(true, &shadow, 0, 0, &recs[..1]).title.contains("would have acted once"));
        assert!(h(true, &shadow, 0, 3, &none).title.starts_with("3 of"));
        let mut late = status(Mode::Shadow, &ALL);
        late.lag_ms = 5000;
        assert!(h(true, &late, 0, 0, &none).title.contains("falling behind"));
    }

    #[test]
    fn days_have_names() {
        let n = now();
        assert_eq!(local(n).day_name(n, false), "Today");
        assert_eq!(local(n - 86_400.0).day_name(n, true), "Dün");
        assert!(local(n - 5.0 * 86_400.0).day_name(n, true).ends_with("Ara"));
    }
}
