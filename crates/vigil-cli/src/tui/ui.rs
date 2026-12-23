// SPDX-License-Identifier: Apache-2.0
//! Drawing. The TUI reads like a watch log: a rail with the pages, one
//! sentence that says whether anything needs the owner, the last 24 hours as
//! a band, and entries with their time in the margin. Space and weight
//! separate things, not boxes.
//!
//! Every dynamic string is escaped before it reaches the terminal.

use super::app::{event_type, App, InputPurpose, Pending, Tab};
use crate::glance::{self, headline, level, local, Band, Facts, Level};
use crate::render::{describe_action, escape_untrusted, event_text};
use crate::report::parse_time;
use ratatui::backend::TestBackend;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Clear, Padding, Paragraph, Row, Sparkline, Table, TableState, Wrap};
use ratatui::{Frame, Terminal};
use serde_json::Value;
use vigil_proto::ipc::{Action, Mode};
use vigil_proto::Event;

/// Longest evidence value shown in the case detail.
pub const EVIDENCE_MAX: usize = 200;
/// From this width the pages are listed in a rail, below it in the top line.
const RAIL_FROM: u16 = 100;
const RAIL: u16 = 22;

fn tr<'a>(app: &App, en: &'a str, tr: &'a str) -> &'a str {
    if app.turkish { tr } else { en }
}

fn mode_name(app: &App, m: Mode) -> (&'static str, Color) {
    match (m, app.turkish) {
        (Mode::Shadow, false) => ("SHADOW", app.theme.moon),
        (Mode::Shadow, true) => ("GÖLGE", app.theme.moon),
        (Mode::Enforce, false) => ("ENFORCE", app.theme.amber),
        (Mode::Enforce, true) => ("UYGULAMA", app.theme.amber),
    }
}

fn profile_name(app: &App, p: &str) -> String {
    match (p, app.turkish) {
        ("desktop", true) => "masaüstü".into(),
        ("server", true) => "sunucu".into(),
        _ => escape_untrusted(p),
    }
}

fn tab_name(app: &App, t: Tab) -> &'static str {
    match (t, app.turkish) {
        (Tab::Overview, false) => "Overview",
        (Tab::Overview, true) => "Genel bakış",
        (Tab::Events, false) => "Events",
        (Tab::Events, true) => "Olaylar",
        (Tab::Cases, false) => "Cases",
        (Tab::Cases, true) => "Vakalar",
        (Tab::Decisions, false) => "Decisions",
        (Tab::Decisions, true) => "Kararlar",
        (Tab::Ports, false) => "Ports",
        (Tab::Ports, true) => "Portlar",
        (Tab::Actions, false) => "Actions",
        (Tab::Actions, true) => "Eylemler",
        (Tab::Exceptions, false) => "Exceptions",
        (Tab::Exceptions, true) => "İstisnalar",
        (Tab::Control, false) => "Control",
        (Tab::Control, true) => "Kontrol",
        (Tab::Report, false) => "Report",
        (Tab::Report, true) => "Rapor",
        (Tab::Changes, false) => "Changes",
        (Tab::Changes, true) => "Değişiklikler",
        (Tab::Checkup, false) => "Check-up",
        (Tab::Checkup, true) => "Denetim",
        (Tab::Network, false) => "Network",
        (Tab::Network, true) => "Ağ",
    }
}

/// The number beside a page: how much waits there, and its colour.
fn tab_count(app: &App, t: Tab) -> Option<(usize, Color)> {
    let th = &app.theme;
    let (n, c) = match t {
        Tab::Cases => (app.cases.len(), if app.cases.iter().any(|c| c.severity == "critical") { th.crimson } else { th.amber }),
        Tab::Actions => (app.active_actions(), th.amber),
        Tab::Exceptions => (app.exceptions.len(), th.muted),
        Tab::Ports => (app.ports.iter().filter(|p| p.class == "forbidden" || p.class == "unexpected").count(), th.amber),
        _ => return None,
    };
    (n > 0).then_some((n, c))
}

fn width_of(s: &str) -> usize {
    Span::raw(s).width()
}

fn state_lines(app: &App) -> Vec<Line<'static>> {
    let th = &app.theme;
    let Some(s) = &app.status else {
        return vec![Line::from(Span::styled(tr(app, "no connection", "bağlantı yok").to_string(), th.fg(th.crimson)))];
    };
    let (m, c) = mode_name(app, s.mode);
    let mut v = vec![Line::from(Span::styled(format!(" {m} "), th.fill(c))), Line::from(Span::styled(profile_name(app, &s.profile), th.muted()))];
    if app.read_only {
        v.push(Line::from(Span::styled(tr(app, "read-only", "salt okunur").to_string(), th.muted())));
    }
    if !app.connected {
        v.push(Line::from(Span::styled(tr(app, "last known state", "bilinen son durum").to_string(), th.fg(th.crimson))));
    }
    v
}

fn rail(f: &mut Frame, app: &App, area: Rect) {
    let th = &app.theme;
    let block = Block::default().borders(Borders::RIGHT).border_style(th.fg(th.line)).padding(Padding::new(2, 1, 1, 1));
    let inner = block.inner(area);
    f.render_widget(block, area);
    let mut lines = vec![Line::from(Span::styled("Vigil", th.bold().fg(th.amber))), Line::from("")];
    for (i, t) in Tab::ALL.iter().enumerate() {
        let on = *t == app.tab;
        let name = tab_name(app, *t);
        let count = tab_count(app, *t);
        let n = count.map(|(n, _)| n.to_string()).unwrap_or_default();
        let pad = (inner.width as usize).saturating_sub(3 + width_of(name) + n.len() + 1);
        let base = if on { th.selected().fg(th.text) } else { Style::default().fg(th.text) };
        lines.push(Line::from(vec![
            Span::styled(format!("{} ", Tab::KEYS[i]), if on { base.fg(th.amber) } else { th.muted() }),
            Span::styled(name, base),
            Span::styled(" ".repeat(pad + 1), if on { base } else { Style::default() }),
            Span::styled(format!("{n} "), count.map_or(base, |(_, c)| base.fg(c))),
        ]));
    }
    f.render_widget(Paragraph::new(lines), inner);
    let state = state_lines(app);
    let h = state.len() as u16;
    if inner.height > Tab::ALL.len() as u16 + 3 + h {
        f.render_widget(Paragraph::new(state), Rect { y: inner.y + inner.height - h, height: h, ..inner });
    }
}

/// Narrow terminals: the state, the page numbers and the current page's name.
fn top_line(f: &mut Frame, app: &App, area: Rect) {
    let th = &app.theme;
    let mut spans = vec![Span::styled(" Vigil ", th.bold().fg(th.amber))];
    match &app.status {
        Some(s) => {
            let (m, c) = mode_name(app, s.mode);
            spans.push(Span::styled(format!(" {m} "), th.fill(c)));
            if !app.connected {
                spans.push(Span::styled(tr(app, " last known", " son bilinen"), th.fg(th.crimson)));
            }
        }
        None => spans.push(Span::styled(tr(app, " no connection ", " bağlantı yok "), th.fg(th.crimson))),
    }
    spans.push(Span::raw("  "));
    for (i, t) in Tab::ALL.iter().enumerate() {
        if *t == app.tab {
            spans.push(Span::styled(format!(" {} {} ", Tab::KEYS[i], tab_name(app, *t)), th.selected().fg(th.amber)));
        } else {
            let c = tab_count(app, *t).map_or(th.muted, |(_, c)| c);
            spans.push(Span::styled(format!(" {} ", Tab::KEYS[i]), th.fg(c)));
        }
    }
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// Splits a page into its heading and the space below it.
fn page(f: &mut Frame, app: &App, area: Rect, title: &str, note: String) -> Rect {
    let th = &app.theme;
    if area.height < 4 {
        return area;
    }
    let mut spans = vec![Span::styled(title.to_string(), th.bold())];
    if !note.is_empty() {
        spans.push(Span::raw("   "));
        spans.push(Span::styled(note, th.muted()));
    }
    f.render_widget(Paragraph::new(Line::from(spans)), Rect { height: 1, ..area });
    Rect { y: area.y + 2, height: area.height - 2, ..area }
}

fn heading(app: &App, s: impl Into<String>) -> Line<'static> {
    Line::from(Span::styled(s.into(), app.theme.bold()))
}

/// Breaks text at spaces into lines of at most `width` columns; a longer
/// word is cut.
fn wrap(s: &str, width: usize) -> Vec<String> {
    let width = width.max(8);
    let mut out = vec![String::new()];
    let mut used = 0;
    for word in s.split_inclusive(' ') {
        let w = width_of(word.trim_end());
        if used > 0 && used + w > width {
            out.push(String::new());
            used = 0;
        }
        if w > width {
            for c in word.chars() {
                let cw = width_of(c.encode_utf8(&mut [0; 4]));
                if used + cw > width {
                    out.push(String::new());
                    used = 0;
                }
                out.last_mut().expect("one line").push(c);
                used += cw;
            }
        } else {
            out.last_mut().expect("one line").push_str(word);
            used += width_of(word);
        }
    }
    out
}

/// Decision-log entries, oldest first, each with its time in the margin and
/// a day line where the day changes. Fills at most `height` lines, ending
/// `scroll` entries above the newest.
/// Entries equal to the one before them are left out when `fold` is set and
/// counted on the newest.
fn log_lines(app: &App, items: &[&Value], width: usize, height: usize, scroll: usize, fold: bool) -> Vec<Line<'static>> {
    let th = &app.theme;
    let now = glance::now();
    let mut blocks: Vec<Vec<Line>> = Vec::new();
    let mut total = 0;
    let end = items.len().saturating_sub(scroll);
    let stamp = |d: &Value| d["time"].as_str().and_then(parse_time).map(local);
    let day = |d: &Value| stamp(d).map(|s| s.day_name(now, app.turkish)).unwrap_or_default();
    let mut next = end;
    while next > 0 {
        let d = items[next - 1];
        let mut i = next - 1;
        while fold && i > 0 && items[i - 1]["summary"] == d["summary"] && items[i - 1]["case_id"] == d["case_id"] && day(items[i - 1]) == day(d) {
            i -= 1;
        }
        let times = next - i;
        next = i;
        let l = level(d);
        let kind = d["kind"].as_str().unwrap_or("");
        let summary = escape_untrusted(d["summary"][if app.turkish { "tr" } else { "en" }].as_str().unwrap_or(kind));
        let mut tail = d["case_id"].as_u64().map(|c| format!("  {} {c}", tr(app, "case", "vaka"))).unwrap_or_default();
        if times > 1 {
            tail.push_str(&format!("  ×{times}"));
        }
        let text_w = width.saturating_sub(8);
        let mut parts = wrap(&summary, text_w);
        let style = if l == Level::Quiet { th.muted() } else { Style::default().fg(th.text) };
        let mut lines: Vec<Line> = Vec::new();
        if i == 0 || day(items[i - 1]) != day(d) {
            lines.push(Line::from(Span::styled(day(d), th.fg(th.muted).add_modifier(ratatui::style::Modifier::ITALIC))));
        }
        let last = parts.pop().unwrap_or_default();
        for (n, p) in parts.iter().chain([&last]).enumerate() {
            let time = if n == 0 { stamp(d).map(|s| s.hm()).unwrap_or_default() } else { String::new() };
            let mut spans = vec![
                Span::styled(format!("{time:<5} "), th.muted()),
                Span::styled(if l == Level::Quiet { "  " } else { "▌ " }, th.fg(th.level(l))),
                Span::styled(p.clone(), style),
            ];
            if n == parts.len() && width_of(p) + width_of(&tail) <= text_w {
                spans.push(Span::styled(tail.clone(), th.muted()));
            }
            lines.push(Line::from(spans));
        }
        total += lines.len();
        blocks.push(lines);
        if total >= height {
            break;
        }
    }
    let mut lines: Vec<Line> = blocks.into_iter().rev().flatten().collect();
    if lines.len() > height {
        lines.drain(..lines.len() - height);
    }
    lines
}

fn band(f: &mut Frame, app: &App, b: &Band, area: Rect) {
    let th = &app.theme;
    let per = (area.width as usize / glance::CELLS).max(1);
    let bars = area.height.saturating_sub(1);
    const EIGHTHS: [&str; 9] = [" ", "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"];
    let fill = per.saturating_sub(1).max(1);
    for (i, c) in b.cells.iter().enumerate() {
        let x = area.x + (i * per) as u16;
        if x >= area.right() {
            break;
        }
        let h = b.height(i, u32::from(bars) * 8);
        for row in 0..bars {
            let y = area.y + bars - 1 - row;
            let part = h.saturating_sub(u32::from(row) * 8).min(8) as usize;
            let (sym, color) = if h == 0 && row == 0 { ("·", th.line) } else { (EIGHTHS[part], th.level(c.level)) };
            for dx in 0..(if h == 0 { 1 } else { fill }) as u16 {
                if x + dx < area.right() {
                    f.buffer_mut()[(x + dx, y)].set_symbol(sym).set_style(th.fg(color));
                }
            }
        }
    }
    for (i, label) in b.hours() {
        let x = area.x + (i * per) as u16;
        if x + 2 <= area.right() {
            f.buffer_mut().set_string(x, area.y + bars, label, th.muted());
        }
    }
}

fn fact(app: &App, k: &str, v: String, c: Color) -> Line<'static> {
    Line::from(vec![Span::styled(format!("{k:<18}"), app.theme.muted()), Span::styled(v, app.theme.fg(c))])
}

fn overview(f: &mut Frame, app: &App, area: Rect) {
    let th = &app.theme;
    let now = glance::now();
    let facts = Facts { connected: app.connected, status: app.status.as_ref(), boot_changes: app.boot_pending.len(), active: app.active_actions() };
    let h = headline(&facts, &app.decisions, now, app.turkish);
    let tall = area.height >= 18;
    let rows = Layout::vertical([Constraint::Length(3), Constraint::Length(if tall { 7 } else { 0 }), Constraint::Min(0)]).split(area);
    f.render_widget(
        Paragraph::new(vec![Line::from(Span::styled(h.title, th.fg(th.tone(h.tone)).add_modifier(ratatui::style::Modifier::BOLD))), Line::from(Span::styled(h.detail, th.muted()))]),
        rows[0],
    );
    if tall {
        let r = rows[1];
        let legend = |l: Level, s: &'static str| [Span::styled("▌", th.fg(th.level(l))), Span::styled(s, th.muted())];
        let mut spans = vec![Span::styled(tr(app, "Last 24 hours", "Son 24 saat"), th.bold()), Span::raw("   ")];
        spans.extend(legend(Level::Noted, tr(app, "noted  ", "not edildi  ")));
        spans.extend(legend(Level::Attention, tr(app, "acted, or would have  ", "müdahale etti ya da ederdi  ")));
        spans.extend(legend(Level::Critical, tr(app, "critical", "kritik")));
        f.render_widget(Paragraph::new(Line::from(spans)), Rect { height: 1, ..r });
        band(f, app, &Band::new(&app.decisions, now), Rect { y: r.y + 1, height: 5, ..r });
    }
    let wide = area.width >= 90;
    let cols = Layout::horizontal(if wide { [Constraint::Min(40), Constraint::Length(42)] } else { [Constraint::Min(20), Constraint::Length(0)] }).spacing(if wide { 3 } else { 0 }).split(rows[2]);
    if cols[0].height > 1 {
        f.render_widget(Paragraph::new(heading(app, tr(app, "Latest", "Son kayıtlar"))), Rect { height: 1, ..cols[0] });
        let items: Vec<&Value> = app.visible_decisions();
        let body = Rect { y: cols[0].y + 1, height: cols[0].height - 1, ..cols[0] };
        let mut lines = log_lines(app, &items, body.width as usize, body.height as usize, 0, true);
        if lines.is_empty() {
            lines.push(Line::from(Span::styled(tr(app, "No entries yet.", "Henüz kayıt yok."), th.muted())));
        }
        f.render_widget(Paragraph::new(lines), body);
    }
    if wide {
        watch_state(f, app, cols[1]);
    }
}

/// The right column: the daemons and how well the watch keeps up.
fn watch_state(f: &mut Frame, app: &App, area: Rect) {
    let th = &app.theme;
    let Some(s) = &app.status else { return };
    let mut lines = vec![heading(app, tr(app, "The watch", "Nöbet"))];
    for name in ["vigil-sensor", "vigil-core", "vigil-responder"] {
        lines.push(match s.processes.iter().find(|p| p.name == name) {
            Some(p) => fact(app, name, format!("{:.1} MiB  {:.1}%", p.rss_kb as f64 / 1024.0, p.cpu_percent), th.text),
            None => fact(app, name, tr(app, "not running", "çalışmıyor").into(), th.crimson),
        });
    }
    let lost = if s.drops_critical > 0 { th.crimson } else { th.text };
    lines.push(fact(app, tr(app, "events lost", "kayıp olay"), format!("{} ({} {})", s.drops, s.drops_critical, tr(app, "critical", "kritik")), lost));
    lines.push(fact(app, tr(app, "lag", "gecikme"), format!("{} ms", s.lag_ms), if s.lag_ms >= 2000 { th.crimson } else { th.text }));
    let over = !s.watch_overflow.is_empty();
    lines.push(fact(app, tr(app, "watched files", "izlenen dosya"), format!("{}{}", s.watched_files, if over { tr(app, " (limit reached)", " (sınıra ulaşıldı)") } else { "" }), if over { th.crimson } else { th.text }));
    lines.push(fact(app, tr(app, "active actions", "etkin eylem"), app.active_actions().to_string(), if app.active_actions() > 0 { th.amber } else { th.text }));
    lines.push(fact(app, tr(app, "exceptions", "istisna"), app.exceptions.len().to_string(), th.text));
    lines.push(fact(app, tr(app, "events per second", "saniyede olay"), format!("{:.1}", s.events_per_sec), th.text));
    let n = lines.len() as u16;
    f.render_widget(Paragraph::new(lines), area);
    if area.height > n + 1 {
        let data: Vec<u64> = app.rate_history.iter().rev().take(area.width as usize).rev().copied().collect();
        let r = Rect { y: area.y + n, height: (area.height - n).min(2), ..area };
        f.render_widget(Sparkline::default().data(data).style(th.fg(th.line)), r);
    }
}

fn event_color(app: &App, t: &str) -> Color {
    let th = &app.theme;
    match t {
        "connect" | "bind" | "listen" | "dns" | "tls" => th.moon,
        "file_access" | "raw_socket" | "socket_filter" | "module_load" | "memory_access" | "bpf_load" => th.amber,
        "map_denied" | "tamper" | "file_churn" | "privilege_jump" => th.crimson,
        "fork" | "exit" => th.muted,
        _ => th.text,
    }
}

/// Seconds to add to an event's boot time to get wall-clock time.
fn boot_offset() -> f64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: valid pointer to a timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    glance::now() - (ts.tv_sec as f64 + ts.tv_nsec as f64 / 1e9)
}

fn event_line(app: &App, e: &Event, offset: f64) -> Line<'static> {
    let th = &app.theme;
    let who: String = escape_untrusted(&e.process.comm).chars().take(15).collect();
    Line::from(vec![
        Span::styled(format!("{}  ", local(e.boot_ns as f64 / 1e9 + offset).hms()), th.muted()),
        Span::styled(format!("{who:<16}"), Style::default().fg(th.text)),
        Span::styled(format!("{:>7}  ", e.process.pid), th.muted()),
        Span::styled(event_text(e), th.fg(event_color(app, event_type(e)))),
    ])
}

fn search_note(app: &App) -> String {
    app.search.as_ref().map(|s| format!("{}: {}", tr(app, "search", "arama"), escape_untrusted(s))).unwrap_or_default()
}

fn events(f: &mut Frame, app: &App, area: Rect) {
    let mut note = format!("{}: {}", tr(app, "filter", "filtre"), app.filter.unwrap_or(tr(app, "all", "hepsi")));
    if app.search.is_some() {
        note = format!("{note}   {}", search_note(app));
    }
    if app.paused {
        note = format!("{note}   {} ({} {})", tr(app, "PAUSED", "DURAKLATILDI"), app.held.len(), tr(app, "waiting", "bekliyor"));
    }
    let body = page(f, app, area, tr(app, "Events", "Olaylar"), note);
    let evs = app.visible_events();
    let end = evs.len().saturating_sub(app.scroll);
    let start = end.saturating_sub(body.height as usize);
    let offset = boot_offset();
    let lines: Vec<Line> = evs[start..end].iter().map(|e| event_line(app, e, offset)).collect();
    f.render_widget(Paragraph::new(lines), body);
}

fn table<'a>(app: &App, rows: Vec<Row<'a>>, widths: Vec<Constraint>, header: Vec<&'a str>) -> Table<'a> {
    Table::new(rows, widths).header(Row::new(header).style(app.theme.muted())).row_highlight_style(app.theme.selected()).column_spacing(2)
}

fn empty(f: &mut Frame, app: &App, area: Rect, lines: &[&str]) {
    let th = &app.theme;
    let mut v = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        if i > 0 {
            v.push(Line::from(""));
        }
        v.push(Line::from(Span::styled(l.to_string(), if i == 0 { Style::default().fg(th.text) } else { th.muted() })));
    }
    f.render_widget(Paragraph::new(v).wrap(Wrap { trim: true }), Rect { width: area.width.min(84), ..area });
}

fn cases(f: &mut Frame, app: &App, area: Rect) {
    let th = &app.theme;
    let body = page(f, app, area, tr(app, "Cases", "Vakalar"), String::new());
    if app.cases.is_empty() {
        empty(f, app, body, &[tr(app, "No open cases.", "Açık vaka yok."), tr(app, "A case collects findings about the same processes. Older ones are under Decisions.", "Bir vaka, aynı süreçlerle ilgili bulguları toplar. Eskileri Kararlar sayfasında.")]);
        return;
    }
    let parts = Layout::horizontal([Constraint::Percentage(42), Constraint::Percentage(58)]).spacing(3).split(body);
    let rows: Vec<Row> = app
        .cases
        .iter()
        .map(|c| {
            Row::new(vec![
                Cell::from(Span::styled("▌", th.fg(th.severity(&c.severity)))),
                Cell::from(c.id.to_string()),
                Cell::from(Span::styled(escape_untrusted(&c.severity), th.fg(th.severity(&c.severity)))),
                // The rest is in the detail beside it.
                Cell::from(escape_untrusted(&match c.rules.as_slice() {
                    [] => String::new(),
                    [one] => one.clone(),
                    [first, more @ ..] => format!("{first} +{}", more.len()),
                })),
            ])
        })
        .collect();
    let w = vec![Constraint::Length(1), Constraint::Length(6), Constraint::Length(8), Constraint::Min(8)];
    let t = table(app, rows, w, vec!["", tr(app, "case", "vaka"), tr(app, "severity", "önem"), tr(app, "rules", "kurallar")]).column_spacing(1);
    // A stateful table scrolls so the selected row is always visible.
    let mut state = TableState::default();
    state.select(app.selected_case().map(|_| app.selected));
    f.render_stateful_widget(t, parts[0], &mut state);
    let detail = match (&app.case_detail, app.selected_case()) {
        (Some(c), Some(id)) if c["id"].as_u64() == Some(id) => case_lines(app, c, parts[1].width as usize),
        _ => vec![Line::from(Span::styled(tr(app, "loading…", "yükleniyor…"), th.muted()))],
    };
    f.render_widget(Paragraph::new(detail), parts[1]);
}

fn clip(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).collect();
    if s.chars().count() > max {
        out.push('…');
    }
    out
}

fn text_of(v: &Value) -> String {
    match v {
        Value::String(x) => x.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn when(s: &str, now: f64, turkish: bool) -> String {
    parse_time(s).map(local).map(|t| format!("{} {}", t.day_name(now, turkish), t.hm())).unwrap_or_else(|| "-".into())
}

/// Case detail: actions first (what `u` undoes must stay on screen), then
/// findings with each evidence value clipped and escaped.
fn case_lines(app: &App, c: &Value, width: usize) -> Vec<Line<'static>> {
    let th = &app.theme;
    let e = |v: &Value| escape_untrusted(&text_of(v));
    let sev = text_of(&c["severity"]);
    let mut out = vec![Line::from(vec![
        Span::styled(format!("{} {}", tr(app, "Case", "Vaka"), e(&c["id"])), th.bold()),
        Span::raw("  "),
        Span::styled(escape_untrusted(&sev), th.fg(th.severity(&sev))),
        Span::styled(format!("  {}", when(&text_of(&c["updated"]), glance::now(), app.turkish)), th.muted()),
    ])];
    let actions = c["actions"].as_array().cloned().unwrap_or_default();
    out.push(Line::from(""));
    out.push(heading(app, tr(app, "What Vigil did", "Vigil ne yaptı")));
    if actions.is_empty() {
        out.push(Line::from(Span::styled(tr(app, "Nothing: it only recorded this.", "Hiçbir şey: yalnızca kaydetti."), th.muted())));
    }
    for a in actions {
        let what = serde_json::from_value::<Action>(a["action"].clone()).map(|x| describe_action(&x, app.turkish)).unwrap_or_else(|_| e(&a["action"]["action"]));
        let status = text_of(&a["status"]);
        out.push(Line::from(vec![
            Span::styled(format!("{}  ", e(&a["id"])), th.muted()),
            Span::styled(format!("{}  ", escape_untrusted(&status)), th.fg(status_color(app, &status))),
            Span::styled(what, Style::default().fg(th.text)),
        ]));
    }
    out.push(Line::from(""));
    out.push(heading(app, tr(app, "Why", "Neden")));
    for (n, f) in c["findings"].as_array().into_iter().flatten().enumerate() {
        if n > 0 {
            out.push(Line::from(""));
        }
        let sev = text_of(&f["severity"]);
        out.push(Line::from(vec![
            Span::styled("▌ ", th.fg(th.severity(&sev))),
            Span::styled(e(&f["rule_id"]), Style::default().fg(th.text)),
            Span::styled(format!("  pid {}", e(&f["subject"]["pid"])), th.muted()),
        ]));
        for (k, v) in f["evidence"].as_object().into_iter().flatten() {
            let value = escape_untrusted(&clip(&text_of(v), EVIDENCE_MAX));
            for (n, part) in wrap(&value, width.saturating_sub(17)).into_iter().enumerate() {
                let label = if n == 0 { escape_untrusted(&clip(k, 13)) } else { String::new() };
                out.push(Line::from(vec![Span::styled(format!("  {label:<14} "), th.muted()), Span::styled(part, Style::default().fg(th.text))]));
            }
        }
    }
    out
}

fn decisions(f: &mut Frame, app: &App, area: Rect) {
    let body = page(f, app, area, tr(app, "Decision log", "Karar kaydı"), search_note(app));
    let items = app.visible_decisions();
    if items.is_empty() {
        empty(f, app, body, &[tr(app, "No entries.", "Kayıt yok.")]);
        return;
    }
    let lines = log_lines(app, &items, body.width as usize, body.height as usize, app.scroll, false);
    f.render_widget(Paragraph::new(lines), body);
}

/// Programs by last use, and the places of the selected one.
fn network(f: &mut Frame, app: &App, area: Rect) {
    let th = &app.theme;
    let body = page(f, app, area, tr(app, "Network", "Ağ"), tr(app, "since Vigil started; kept in memory only", "Vigil başladığından beri; yalnızca bellekte tutulur").into());
    let Some(all) = app.net.as_ref().filter(|n| !n.is_empty()) else {
        let text = if app.net.is_none() { tr(app, "loading", "yükleniyor") } else { tr(app, "No program has used the network yet.", "Henüz ağ kullanan program yok.") };
        return empty(f, app, body, &[text]);
    };
    let below = if body.height >= 14 { body.height / 2 } else { 0 };
    let top = Rect { height: body.height - below, ..body };
    let rows: Vec<Row> = all
        .iter()
        .map(|p| {
            let mut name = escape_untrusted(&p.program);
            if p.runs_as != p.program {
                name.push_str(&format!(" ({})", escape_untrusted(&p.runs_as)));
            }
            Row::new(vec![
                Cell::from(Line::from(p.connections.to_string()).right_aligned()),
                Cell::from(Span::styled(if p.blocked { tr(app, "off", "kesik") } else { "" }, th.fg(th.crimson))),
                Cell::from(name),
            ])
        })
        .collect();
    let w = vec![Constraint::Length(8), Constraint::Length(5), Constraint::Min(20)];
    let t = table(app, rows, w, vec![tr(app, "times", "kez"), "", tr(app, "program", "program")]);
    let mut state = TableState::default();
    state.select(Some(app.net_sel));
    f.render_stateful_widget(t, top, &mut state);
    let (Some(p), true) = (app.selected_net(), below > 0) else { return };
    let under = Rect { y: body.y + top.height + 1, height: below - 1, ..body };
    let room = under.height as usize;
    let shown = if p.places.len() > room { room.saturating_sub(1) } else { room };
    let mut lines: Vec<Line> = p
        .places
        .iter()
        .take(shown)
        .map(|x| {
            Line::from(vec![
                Span::styled(format!("{:>8}  ", x.count), th.muted()),
                Span::raw(escape_untrusted(&x.name)),
                Span::styled(format!("  {}/{}", format!("{:?}", x.proto).to_lowercase(), x.port), th.muted()),
            ])
        })
        .collect();
    if p.places.len() > shown {
        let n = p.places.len() - shown;
        lines.push(Line::from(Span::styled(if app.turkish { format!("          ve {n} yer daha") } else { format!("          and {n} more") }, th.muted())));
    }
    f.render_widget(Paragraph::new(lines), under);
}

fn ports(f: &mut Frame, app: &App, area: Rect) {
    let th = &app.theme;
    let body = page(f, app, area, tr(app, "Listening ports", "Dinleyen portlar"), String::new());
    if app.ports.is_empty() {
        empty(f, app, body, &[tr(app, "No program is listening.", "Dinleyen program yok.")]);
        return;
    }
    let address = |p: &vigil_proto::ipc::PortEntry| match p.addr {
        std::net::IpAddr::V6(a) => format!("[{a}]:{}", p.port),
        a => format!("{a}:{}", p.port),
    };
    let widest = app.ports.iter().map(|p| address(p).len()).max().unwrap_or(0).clamp(14, 44) as u16;
    let blocked = if app.ports.iter().any(|p| p.blocked) { 7 } else { 0 };
    let rows: Vec<Row> = app
        .ports
        .iter()
        .map(|p| {
            let addr = address(p);
            let c = match p.class.as_str() {
                "forbidden" => th.crimson,
                "unexpected" => th.amber,
                "local-only" => th.muted,
                _ => th.text,
            };
            Row::new(vec![
                Cell::from(Span::styled(format!("{:?}", p.proto).to_lowercase(), th.muted())),
                Cell::from(addr),
                Cell::from(Span::styled(escape_untrusted(&p.class), th.fg(c))),
                Cell::from(Span::styled(if p.blocked { tr(app, "blocked", "kapalı") } else { "" }, th.fg(th.amber))),
                Cell::from(Span::styled(p.pids.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","), th.muted())),
                Cell::from(escape_untrusted(p.exe.as_deref().unwrap_or("?"))),
            ])
        })
        .collect();
    let w = vec![Constraint::Length(3), Constraint::Length(widest), Constraint::Length(10), Constraint::Length(blocked), Constraint::Length(7), Constraint::Min(10)];
    let t = table(app, rows, w, vec!["", tr(app, "address", "adres"), tr(app, "class", "sınıf"), "", "pid", tr(app, "program", "program")]);
    let mut state = TableState::default();
    state.select(Some(app.port_sel));
    f.render_stateful_widget(t, body, &mut state);
}

fn status_color(app: &App, s: &str) -> Color {
    let th = &app.theme;
    match s {
        "active" => th.amber,
        "pending" => th.moon,
        "held" => th.crimson,
        "failed" => th.crimson,
        "undone" => th.sage,
        _ => th.muted,
    }
}

fn actions(f: &mut Frame, app: &App, area: Rect) {
    let th = &app.theme;
    let body = page(f, app, area, tr(app, "Actions", "Eylemler"), String::new());
    if app.actions.is_empty() {
        empty(
            f,
            app,
            body,
            &[
                tr(app, "Vigil has not acted.", "Vigil müdahale etmedi."),
                tr(app, "In enforce mode, what it freezes, kills, denies or closes is listed here, and u takes the selected one back.", "Uygulama modunda dondurduğu, sonlandırdığı, engellediği ya da kapattığı her şey burada listelenir; u seçileni geri alır."),
            ],
        );
        return;
    }
    let rows: Vec<Row> = app
        .actions
        .iter()
        .map(|a| {
            Row::new(vec![
                Cell::from(Span::styled(escape_untrusted(&a.id), th.muted())),
                Cell::from(Span::styled(a.case.to_string(), th.muted())),
                Cell::from(Span::styled(escape_untrusted(&a.status), th.fg(status_color(app, &a.status)))),
                Cell::from(describe_action(&a.action, app.turkish)),
            ])
        })
        .collect();
    let w = vec![Constraint::Length(12), Constraint::Length(5), Constraint::Length(12), Constraint::Min(10)];
    let t = table(app, rows, w, vec!["id", tr(app, "case", "vaka"), tr(app, "status", "durum"), tr(app, "action", "eylem")]);
    let mut state = TableState::default();
    state.select(Some(app.action_sel));
    f.render_stateful_widget(t, body, &mut state);
}

fn exceptions(f: &mut Frame, app: &App, area: Rect) {
    let th = &app.theme;
    let body = page(f, app, area, tr(app, "Exceptions", "İstisnalar"), String::new());
    if app.exceptions.is_empty() {
        empty(
            f,
            app,
            body,
            &[
                tr(app, "No exceptions.", "İstisna yok."),
                tr(
                    app,
                    "An exception stops one rule from acting on one program. The safest way is x on a case: the program is pinned to its file. Here, a asks for the rule and the program path.",
                    "Bir istisna, tek bir kuralın tek bir programa uygulanmasını durdurur. En güvenlisi bir vakada x: program dosyasına sabitlenir. Burada a, kuralı ve program yolunu sorar.",
                ),
                tr(
                    app,
                    "Shells, interpreters and launchers cannot be excepted: write a rule in /etc/vigil/rules.d instead.",
                    "Kabuklar, yorumlayıcılar ve başlatıcılar için istisna verilemez: /etc/vigil/rules.d altına kural yazın.",
                ),
            ],
        );
        return;
    }
    let now = glance::now();
    let rows: Vec<Row> = app
        .exceptions
        .iter()
        .map(|e| {
            Row::new(vec![
                Cell::from(Span::styled(e.id.to_string(), th.muted())),
                Cell::from(escape_untrusted(&e.rule)),
                Cell::from(escape_untrusted(&e.exe)),
                Cell::from(Span::styled(if e.file.is_some() { tr(app, "pinned", "sabit") } else { "" }, th.fg(th.sage))),
                Cell::from(e.hits.to_string()),
                Cell::from(Span::styled(e.last_hit.as_deref().map(|t| when(t, now, app.turkish)).unwrap_or_else(|| "-".into()), th.muted())),
                Cell::from(Span::styled(escape_untrusted(&e.note), th.muted())),
            ])
        })
        .collect();
    let w = vec![Constraint::Length(3), Constraint::Length(22), Constraint::Min(18), Constraint::Length(6), Constraint::Length(5), Constraint::Length(15), Constraint::Length(12)];
    let t = table(
        app,
        rows,
        w,
        vec!["id", tr(app, "rule", "kural"), tr(app, "program", "program"), "", tr(app, "hits", "isabet"), tr(app, "last hit", "son isabet"), tr(app, "note", "not")],
    )
    .column_spacing(1);
    let mut state = TableState::default();
    state.select(Some(app.exception_sel));
    f.render_stateful_widget(t, body, &mut state);
}

fn control(f: &mut Frame, app: &App, area: Rect) {
    let th = &app.theme;
    let body = page(f, app, area, tr(app, "Control", "Kontrol"), String::new());
    let current = app.status.as_ref().map(|s| s.mode);
    let mut lines = Vec::new();
    for (m, what) in [
        (Mode::Shadow, tr(app, "Vigil watches, decides and records. It touches nothing.", "Vigil izler, karar verir ve kaydeder. Hiçbir şeye dokunmaz.")),
        (Mode::Enforce, tr(app, "Vigil also acts: it freezes, kills, denies and closes. All but a kill can be undone.", "Vigil müdahale de eder: dondurur, sonlandırır, engeller, kapatır. Sonlandırma dışında hepsi geri alınır.")),
    ] {
        let (name, c) = mode_name(app, m);
        let on = app.mode_choice == m;
        let mut spans = vec![Span::styled(if on { "▌ " } else { "  " }, th.fg(c)), Span::styled(name, if on { th.fill(c) } else { th.fg(c) })];
        if current == Some(m) {
            spans.push(Span::styled(tr(app, "  now", "  şu an"), th.fg(th.sage)));
        }
        lines.push(Line::from(spans));
        lines.push(Line::from(vec![Span::styled(if on { "▌ " } else { "  " }, th.fg(c)), Span::styled(what, th.muted())]));
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled("panic-off", th.bold().fg(th.crimson))));
    lines.push(Line::from(Span::styled(
        format!("{} {}: {}.", tr(app, "p undoes every action that can be undone and switches to shadow mode.", "p, geri alınabilen her eylemi geri alır ve gölge moda geçer."), tr(app, "In force now", "Şu an yürürlükte"), app.active_actions()),
        th.muted(),
    )));
    lines.push(Line::from(""));
    lines.push(heading(app, tr(app, "This system", "Bu sistem")));
    let access = if app.read_only {
        tr(app, "read-only: run `sudo vigil tui` to change anything", "salt okunur: değişiklik için `sudo vigil tui`")
    } else {
        tr(app, "admin: every change is written to the decision log", "yönetici (admin): her değişiklik karar kaydına yazılır")
    };
    lines.push(fact(app, tr(app, "access", "erişim"), access.into(), th.text));
    let profile = app.status.as_ref().map(|s| profile_name(app, &s.profile)).unwrap_or_else(|| "?".into());
    lines.push(fact(app, tr(app, "profile", "profil"), profile, th.text));
    if let Some(s) = &app.status {
        lines.push(fact(app, tr(app, "ceiling", "tavan"), escape_untrusted(&s.ceiling), th.text));
    }
    lines.push(fact(app, tr(app, "settings", "ayarlar"), "/etc/vigil".into(), th.text));
    lines.push(fact(app, tr(app, "checks", "denetim"), "vigil doctor, sudo vigil decisions verify".into(), th.text));
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), body);
}

fn report(f: &mut Frame, app: &App, area: Rect) {
    let th = &app.theme;
    let body = page(f, app, area, tr(app, "Report", "Rapor"), tr(app, "the last 7 days", "son 7 gün").into());
    let text = match &app.report {
        Some(r) => crate::report::render(r, app.turkish),
        None => tr(app, "loading the decision log…", "karar kaydı yükleniyor…").to_string(),
    };
    let lines: Vec<Line> = text
        .lines()
        .map(|l| {
            let style = if l.trim_start().starts_with("sudo ") {
                th.fg(th.amber)
            } else if l.starts_with(' ') {
                Style::default().fg(th.text)
            } else {
                th.bold()
            };
            Line::from(Span::styled(l.to_string(), style))
        })
        .collect();
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), body);
}

fn changes(f: &mut Frame, app: &App, area: Rect) {
    let th = &app.theme;
    let body = page(f, app, area, tr(app, "Changes", "Değişiklikler"), tr(app, "files that start programs or let people in", "program başlatan ya da giriş veren dosyalar").into());
    let lines: &[&str] = match &app.changes {
        None => &[tr(app, "Nothing is kept yet: vigil-keep.timer looks every few minutes.", "Henüz bir şey saklanmadı: vigil-keep.timer birkaç dakikada bir bakar.")],
        Some(c) if c.is_empty() => &[tr(app, "Nothing has changed since Vigil began to keep these files.", "Vigil bu dosyaları saklamaya başladığından beri bir şey değişmedi.")],
        Some(_) => &[],
    };
    if !lines.is_empty() {
        return empty(f, app, body, lines);
    }
    let all = app.changes.as_deref().unwrap_or_default();
    let below = if body.height >= 14 { body.height / 2 } else { 0 };
    let top = Rect { height: body.height - below, ..body };
    let now = glance::now();
    let rows: Vec<Row> = all
        .iter()
        .map(|c| {
            let (what, color) = match c.what() {
                "added" => (tr(app, "added", "eklendi"), th.amber),
                "removed" => (tr(app, "removed", "silindi"), th.crimson),
                _ => (tr(app, "changed", "değişti"), th.moon),
            };
            Row::new(vec![
                Cell::from(Span::styled(c.id.to_string(), th.muted())),
                Cell::from(Span::styled({
                    let t = local(c.at as f64);
                    format!("{} {}", t.day_name(now, app.turkish), t.hm())
                }, th.muted())),
                Cell::from(Span::styled(what, th.fg(color))),
                Cell::from(escape_untrusted(&c.path)),
            ])
        })
        .collect();
    let w = vec![Constraint::Length(5), Constraint::Length(15), Constraint::Length(9), Constraint::Min(20)];
    let t = table(app, rows, w, vec!["id", tr(app, "when", "zaman"), "", tr(app, "file", "dosya")]).column_spacing(1);
    let mut state = TableState::default();
    state.select(Some(app.change_sel));
    f.render_stateful_widget(t, top, &mut state);
    if below == 0 {
        return;
    }
    let under = Rect { y: body.y + top.height + 1, height: below - 1, ..body };
    let text = match &app.change_text {
        Some((_, t)) if t.trim().is_empty() => tr(app, "Its text did not change (mode or owner did).", "Metni değişmedi (izni ya da sahibi değişti).").to_string(),
        Some((_, t)) => t.clone(),
        None => tr(app, "What changed is only shown to root: sudo vigil tui", "Neyin değiştiği yalnızca root'a gösterilir: sudo vigil tui").to_string(),
    };
    let lines: Vec<Line> = text
        .lines()
        .take(under.height as usize)
        .map(|l| {
            let style = match l.as_bytes().first() {
                Some(b'+') => th.fg(th.sage),
                Some(b'-') => th.fg(th.crimson),
                _ => th.muted(),
            };
            Line::from(Span::styled(escape_untrusted(l), style))
        })
        .collect();
    f.render_widget(Paragraph::new(lines), under);
}

fn checkup(f: &mut Frame, app: &App, area: Rect) {
    let th = &app.theme;
    let body = page(f, app, area, tr(app, "Check-up", "Denetim"), tr(app, "weak settings of this machine", "bu makinenin zayıf ayarları").into());
    let text = app.checkup.as_deref().unwrap_or(tr(app, "looking…", "bakılıyor…"));
    let lines: Vec<Line> = text
        .lines()
        .skip(app.scroll)
        .map(|l| {
            let style = match l.trim_start().as_bytes().first() {
                Some(b'[') => th.bold(),
                Some(b'>') => th.fg(th.amber),
                _ if l.starts_with(' ') => th.muted(),
                _ => Style::default().fg(th.text),
            };
            // Escaped where it was made.
            Line::from(Span::styled(l.to_string(), style))
        })
        .collect();
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), body);
}

type Hint = (&'static str, &'static str, &'static str);

fn hints(app: &App) -> Vec<Hint> {
    let mut v: Vec<Hint> = match app.tab {
        Tab::Overview => vec![("1-9 0 - =", "pages", "sayfalar"), ("m", "mode", "mod"), ("p", "panic-off", "panic-off")],
        Tab::Events => vec![("↑↓", "scroll", "kaydır"), ("f", "filter", "filtre"), ("/", "search", "ara"), ("space", "pause", "duraklat"), ("g G", "top, end", "baş, son")],
        Tab::Cases => vec![("↑↓", "select", "seç"), ("u", "undo case", "vakayı geri al"), ("x", "add exception", "istisna ekle"), ("m", "mode", "mod")],
        Tab::Decisions => vec![("↑↓", "scroll", "kaydır"), ("/", "search", "ara")],
        Tab::Ports => vec![("↑↓", "select", "seç")],
        Tab::Actions => vec![("↑↓", "select", "seç"), ("a", "approve held", "bekleyeni onayla"), ("u", "undo", "geri al"), ("p", "panic-off", "panic-off")],
        Tab::Exceptions => vec![("↑↓", "select", "seç"), ("a", "add", "ekle"), ("d", "remove", "sil")],
        Tab::Control => vec![("←→", "choose mode", "mod seç"), ("Enter", "apply", "uygula"), ("r", "profile", "profil"), ("p", "panic-off", "panic-off")],
        Tab::Report => vec![("1-9 0 - =", "pages", "sayfalar")],
        Tab::Changes => vec![("↑↓", "select", "seç"), ("u", "take it back", "geri al")],
        Tab::Checkup => vec![("↑↓", "scroll", "kaydır")],
        Tab::Network => vec![("↑↓", "select", "seç"), ("b", "keep off the network, or let back", "ağını kes ya da geri ver")],
    };
    v.extend([("t", "Türkçe", "English"), ("?", "help", "yardım"), ("q", "quit", "çık")]);
    v
}

fn footer(f: &mut Frame, app: &App, area: Rect) {
    let th = &app.theme;
    let line = if let Some(inp) = &app.input {
        let label = match &inp.purpose {
            InputPurpose::Search => tr(app, "Search", "Ara").to_string(),
            InputPurpose::ExceptionRule => tr(app, "Exception 1/3, rule id", "İstisna 1/3, kural kimliği").to_string(),
            InputPurpose::ExceptionExe { rule } => format!("{} ({}), {}", tr(app, "Exception 2/3", "İstisna 2/3"), escape_untrusted(rule), tr(app, "program path", "program yolu")),
            InputPurpose::ExceptionNote { .. } => tr(app, "Exception 3/3, note (optional)", "İstisna 3/3, not (isteğe bağlı)").to_string(),
        };
        Line::from(vec![
            Span::styled(format!(" {label} "), th.fill(th.moon)),
            Span::styled(format!(" {}█", escape_untrusted(&inp.buf)), th.bold()),
            Span::styled("   Enter, Esc", th.muted()),
        ])
    } else if let Some(p) = &app.confirm {
        let what = match p {
            Pending::UndoCase(id) => format!("{} {id}", tr(app, "Undo every reversible action of case", "Şu vakanın geri alınabilir tüm eylemlerini geri al:")),
            Pending::Approve(id) => format!("{} {}", tr(app, "Carry out the held action", "Bekleyen eylemi uygula:"), escape_untrusted(id)),
            Pending::UndoAction(id) => format!("{} {}", tr(app, "Undo action", "Eylemi geri al:"), escape_untrusted(id)),
            Pending::SetMode(Mode::Enforce) => tr(app, "Switch to ENFORCE mode (Vigil will act)", "UYGULAMA moduna geç (Vigil müdahale eder)").into(),
            Pending::SetMode(Mode::Shadow) => tr(app, "Switch to SHADOW mode (record only)", "GÖLGE moduna geç (yalnızca kayıt)").into(),
            Pending::PanicOff => tr(app, "panic-off: undo every action and switch to shadow", "panic-off: her şeyi geri al ve gölge moda geç").into(),
            Pending::SetProfile(p) => format!("{} {}", tr(app, "Switch the profile to", "Profili şuna geçir:"), escape_untrusted(p)),
            Pending::AddException { case, rule, exe, .. } => {
                let target = match (case, exe) {
                    (Some(c), Some(x)) => format!("{} ({} {c})", escape_untrusted(x), tr(app, "case", "vaka")),
                    (Some(c), None) => format!("{} {c}", tr(app, "the program of case", "şu vakanın programı:")),
                    (None, Some(x)) => escape_untrusted(x),
                    (None, None) => "?".into(),
                };
                format!("{} {}, {}", tr(app, "Add exception: rule", "İstisna ekle: kural"), escape_untrusted(rule), target)
            }
            Pending::Restore(id) => format!("{} {id}", tr(app, "Put the earlier version back: change", "Önceki sürümü geri koy: değişiklik")),
            Pending::Net { program, block } => {
                let p = escape_untrusted(program);
                match (app.turkish, block) {
                    (false, true) => format!("Keep {p} and all it starts off the network"),
                    (false, false) => format!("Let {p} back on the network"),
                    (true, true) => format!("{p} ve başlattığı her şeyin ağı kesilsin mi"),
                    (true, false) => format!("{p} ağa yeniden bağlanabilsin mi"),
                }
            }
            Pending::RemoveException(id) => format!("{} {id}", tr(app, "Remove exception", "İstisnayı sil:")),
        };
        // The answer comes first: a long question must not push it off the line.
        Line::from(vec![
            Span::styled(tr(app, " [y] yes, any other key: no ", " [y] evet, başka tuş: hayır "), th.fill(th.amber)),
            Span::styled(format!(" {what}?"), th.bold()),
        ])
    } else if let Some(m) = app.message.as_deref() {
        // A result message replaces the key help until the next key, so it
        // is visible on an 80-column terminal.
        Line::from(Span::styled(format!(" {}", escape_untrusted(m)), th.bold()))
    } else {
        let mut spans = vec![Span::raw(" ")];
        for (k, en, trk) in hints(app) {
            spans.push(Span::styled(k, th.fg(th.amber)));
            spans.push(Span::styled(format!(" {}   ", if app.turkish { trk } else { en }), th.muted()));
        }
        Line::from(spans)
    };
    f.render_widget(Paragraph::new(line), area);
}

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width);
    let h = h.min(area.height);
    Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h }
}

/// A window over the page: the only thing drawn with a frame.
fn dialog(f: &mut Frame, app: &App, area: Rect, title: String, lines: Vec<Line>, width: u16) {
    let th = &app.theme;
    let r = centered(area, width, lines.len() as u16 + 4);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(th.fg(th.amber))
        .style(th.base())
        .title(Span::styled(format!(" {title} "), th.bold()))
        .padding(Padding::uniform(1));
    f.render_widget(Clear, r);
    f.render_widget(Paragraph::new(lines).block(block), r);
}

fn help(f: &mut Frame, app: &App, area: Rect) {
    let th = &app.theme;
    let rows: &[Hint] = &[
        ("1-9 0 - =, Tab", "switch page", "sayfa değiştir"),
        ("↑↓, j k", "move or scroll", "gez ya da kaydır"),
        ("/", "search Events or Decisions; Esc clears", "Olaylar ya da Kararlar'da ara; Esc temizler"),
        ("f", "next event filter", "sonraki olay filtresi"),
        ("space", "pause or resume the events", "olayları duraklat ya da sürdür"),
        ("u", "undo the selected case, action or change", "seçili vakayı, eylemi ya da değişikliği geri al"),
        ("a", "actions: carry out the selected held action", "eylemler: seçili bekleyen eylemi uygula"),
        ("x", "add an exception from the selected case", "seçili vakadan istisna ekle"),
        ("a, d", "add or remove an exception", "istisna ekle ya da sil"),
        ("m", "switch between shadow and enforce", "gölge ile uygulama arasında geç"),
        ("p", "panic-off: undo everything, shadow mode", "panic-off: her şeyi geri al, gölge mod"),
        ("t", "Türkçe", "English"),
        ("q, Ctrl-C", "quit", "çık"),
    ];
    let mut lines: Vec<Line> = rows
        .iter()
        .map(|(k, en, trk)| Line::from(vec![Span::styled(format!("{k:<14}"), th.fg(th.amber)), Span::styled(if app.turkish { *trk } else { *en }, Style::default().fg(th.text))]))
        .collect();
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(tr(app, "Every change asks for y and is written to the decision log.", "Her değişiklik y ile onay ister ve karar kaydına yazılır."), th.muted())));
    dialog(f, app, area, tr(app, "Keys", "Tuşlar").into(), lines, 68);
}

fn picker(f: &mut Frame, app: &App, area: Rect) {
    let Some(p) = &app.picker else { return };
    let th = &app.theme;
    let mut lines = vec![
        Line::from(Span::styled(tr(app, "Which rule should no longer act on this program?", "Hangi kural bu programa artık uygulanmasın?"), Style::default().fg(th.text))),
        Line::from(""),
    ];
    for (i, item) in p.items.iter().enumerate() {
        let exe = p.exes.get(i).cloned().flatten().map(|e| format!("  {}", escape_untrusted(&e))).unwrap_or_default();
        let on = i == p.sel;
        let base = if on { th.selected() } else { Style::default() };
        lines.push(Line::from(vec![
            Span::styled(if on { "▌ " } else { "  " }, th.fg(th.amber)),
            Span::styled(escape_untrusted(item), base.fg(th.text)),
            Span::styled(exe, base.fg(th.muted)),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(vec![Span::styled("Enter", th.fg(th.amber)), Span::styled(tr(app, " choose   ", " seç   "), th.muted()), Span::styled("Esc", th.fg(th.amber)), Span::styled(tr(app, " cancel", " vazgeç"), th.muted())]));
    dialog(f, app, area, format!("{}, {} {}", tr(app, "Exception", "İstisna"), tr(app, "case", "vaka"), p.case), lines, 72);
}

pub fn draw(f: &mut Frame, app: &App) {
    let all = f.area();
    f.render_widget(Block::default().style(app.theme.base()), all);
    let rows = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).split(all);
    let body = if all.width >= RAIL_FROM {
        let cols = Layout::horizontal([Constraint::Length(RAIL), Constraint::Min(20)]).split(rows[0]);
        rail(f, app, cols[0]);
        Rect { x: cols[1].x + 2, y: cols[1].y + 1, width: cols[1].width.saturating_sub(4), height: cols[1].height.saturating_sub(2) }
    } else {
        top_line(f, app, Rect { height: 1.min(rows[0].height), ..rows[0] });
        Rect { x: rows[0].x + 1, y: rows[0].y + 2, width: rows[0].width.saturating_sub(2), height: rows[0].height.saturating_sub(2) }.intersection(rows[0])
    };
    match app.tab {
        Tab::Overview => overview(f, app, body),
        Tab::Events => events(f, app, body),
        Tab::Cases => cases(f, app, body),
        Tab::Decisions => decisions(f, app, body),
        Tab::Ports => ports(f, app, body),
        Tab::Actions => actions(f, app, body),
        Tab::Exceptions => exceptions(f, app, body),
        Tab::Control => control(f, app, body),
        Tab::Report => report(f, app, body),
        Tab::Changes => changes(f, app, body),
        Tab::Checkup => checkup(f, app, body),
        Tab::Network => network(f, app, body),
    }
    footer(f, app, rows[1]);
    if app.picker.is_some() {
        picker(f, app, body);
    }
    if app.help {
        help(f, app, body);
    }
}

fn frame(app: &App, width: u16, height: u16) -> ratatui::buffer::Buffer {
    let mut term = Terminal::new(TestBackend::new(width, height)).expect("test backend");
    term.draw(|f| draw(f, app)).expect("draw");
    term.backend().buffer().clone()
}

/// Renders one frame as plain text (tests and `vigil tui --dump`).
pub fn dump(app: &App, width: u16, height: u16) -> String {
    let buf = frame(app, width, height);
    let mut out = String::new();
    for y in 0..height {
        let mut line = String::new();
        for x in 0..width {
            line.push_str(buf[(x, y)].symbol());
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// One frame with 24-bit colour escapes, to look at the design
/// (`examples/tui_shot`).
pub fn dump_ansi(app: &App, width: u16, height: u16) -> String {
    let buf = frame(app, width, height);
    let rgb = |c: Color, k: u8| match c {
        Color::Rgb(r, g, b) => format!("\x1b[{k};2;{r};{g};{b}m"),
        _ => String::new(),
    };
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            let c = &buf[(x, y)];
            out.push_str("\x1b[0m");
            if c.modifier.contains(ratatui::style::Modifier::BOLD) {
                out.push_str("\x1b[1m");
            }
            out.push_str(&rgb(c.fg, 38));
            out.push_str(&rgb(c.bg, 48));
            out.push_str(c.symbol());
        }
        out.push_str("\x1b[0m\n");
    }
    out
}
