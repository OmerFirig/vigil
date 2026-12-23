// SPDX-License-Identifier: Apache-2.0
//! The window, drawn as a watch log like `vigil tui`: one sentence that says
//! whether anything needs the owner, the last 24 hours as a band, entries
//! with their time in the margin. Night colours: ink blue, lamp-lit text,
//! amber for the lamp, moonlight for shadow mode and notes, crimson for
//! what is critical.

use crate::app::{lowered_line, overview_stale, App, Msg};
use crate::i18n::{tr, Key, Lang};
use crate::state::{ActivityRow, Conn, Signal, Tab};
use crate::text::escape;
use iced::widget::{button, column, container, mouse_area, row, scrollable, space, text, text_input, tooltip, Column, Row};
use iced::{border, font, Background, Border, Center, Color, Element, Fill, FillPortion, Font, Length, Padding, Theme};
use vigil_cli::glance::{self, headline, local, Band, Facts, Level, Tone};
use vigil_cli::render::describe_action;
use vigil_cli::report::parse_time;
use vigil_cli::settings::RuleChoice;
use vigil_proto::ipc::Mode;

pub const GROUND: Color = Color::from_rgb8(0x1B, 0x25, 0x30);
pub const RAIL: Color = Color::from_rgb8(0x16, 0x1E, 0x27);
pub const RAISED: Color = Color::from_rgb8(0x24, 0x31, 0x3F);
pub const HOVER: Color = Color::from_rgb8(0x2C, 0x3B, 0x4B);
pub const LINE: Color = Color::from_rgb8(0x3A, 0x4D, 0x61);
pub const PAPER: Color = Color::from_rgb8(0xE9, 0xE4, 0xD6);
pub const MUTED: Color = Color::from_rgb8(0x9A, 0xA9, 0xB8);
pub const AMBER: Color = Color::from_rgb8(0xE8, 0xB0, 0x4B);
pub const MOON: Color = Color::from_rgb8(0x8F, 0xB8, 0xD6);
pub const CRIMSON: Color = Color::from_rgb8(0xEC, 0x6A, 0x5E);
pub const SAGE: Color = Color::from_rgb8(0x8C, 0xC0, 0x94);

/// Geologica (SIL OFL 1.1, `fonts/OFL.txt`), carried in the binary so the
/// app looks the same on every distribution.
pub const FONTS: [&[u8]; 3] =
    [include_bytes!("../fonts/Geologica-Regular.ttf"), include_bytes!("../fonts/Geologica-Medium.ttf"), include_bytes!("../fonts/Geologica-Bold.ttf")];
pub const FONT_LICENSE: &str = include_str!("../fonts/OFL.txt");
pub const FONT: Font = Font::with_name("Geologica");
const BOLD: Font = Font { weight: font::Weight::Bold, ..FONT };

/// Height of the band's bars.
const BAND: f32 = 72.0;

pub fn theme() -> Theme {
    Theme::custom("Vigil", iced::theme::Palette { background: GROUND, text: PAPER, primary: AMBER, success: SAGE, warning: AMBER, danger: CRIMSON })
}

fn t(app: &App, k: Key) -> &'static str {
    tr(app.state.lang, k)
}

fn turkish(app: &App) -> bool {
    app.state.lang == Lang::Tr
}

fn heading<'a>(s: impl text::IntoFragment<'a>) -> iced::widget::Text<'a> {
    text(s).size(17).font(BOLD)
}

fn body<'a>(s: impl text::IntoFragment<'a>) -> iced::widget::Text<'a> {
    text(s).size(14)
}

fn muted<'a>(s: impl text::IntoFragment<'a>) -> iced::widget::Text<'a> {
    text(s).size(13).color(MUTED)
}

fn fill_style(c: Color, radius: f32) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style { background: Some(Background::Color(c)), border: border::rounded(radius), ..Default::default() }
}

fn level_color(l: Level) -> Color {
    match l {
        Level::Quiet => LINE,
        Level::Noted => MOON,
        Level::Attention => AMBER,
        Level::Critical => CRIMSON,
    }
}

fn severity_color(s: &str) -> Color {
    match s {
        "critical" => CRIMSON,
        "high" => AMBER,
        _ => MOON,
    }
}

/// A coloured mark in the margin, as tall as what it stands beside.
fn mark<'a>(c: Color, height: impl Into<Length>) -> container::Container<'a, Msg> {
    container(space()).width(4).height(height).style(fill_style(c, 2.0))
}

enum Weight {
    /// The one thing to do here.
    Filled(Color),
    /// Everything else.
    Outline(Color),
}

fn action<'a>(label: &'a str, w: Weight, msg: Option<Msg>) -> iced::widget::Button<'a, Msg> {
    button(text(label).size(14)).padding([7, 14]).on_press_maybe(msg).style(move |_: &Theme, status| {
        let disabled = matches!(status, button::Status::Disabled);
        let hover = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let (bg, fg, line) = match w {
            Weight::Filled(c) => (Some(if hover { Color { a: 0.85, ..c } } else { c }), RAIL, c),
            Weight::Outline(c) => (hover.then_some(HOVER), c, LINE),
        };
        button::Style {
            background: if disabled { None } else { bg.map(Background::Color) },
            text_color: if disabled { Color { a: 0.5, ..MUTED } } else { fg },
            border: Border { color: if disabled { Color { a: 0.5, ..LINE } } else { line }, width: 1.0, radius: 6.0.into() },
            ..Default::default()
        }
    })
}

/// One choice out of a few, side by side in one track.
fn segments<'a, V: PartialEq + Copy + 'a>(options: Vec<(V, &'a str, Color)>, current: V, on: impl Fn(V) -> Option<Msg> + 'a) -> Element<'a, Msg> {
    let mut r = Row::new().spacing(2);
    for (v, label, accent) in options {
        let sel = v == current;
        r = r.push(button(text(label).size(13)).padding([5, 12]).on_press_maybe(on(v)).style(move |_: &Theme, status| {
            let hover = matches!(status, button::Status::Hovered);
            let disabled = matches!(status, button::Status::Disabled);
            button::Style {
                background: if sel { Some(Background::Color(accent)) } else { hover.then_some(Background::Color(HOVER)) },
                // The quiet choice (`LINE`) keeps light text.
                text_color: if sel && accent != LINE { RAIL } else if sel { PAPER } else if disabled { MUTED } else { PAPER },
                border: border::rounded(5),
                ..Default::default()
            }
        }));
    }
    container(r).padding(3).style(fill_style(RAIL, 7.0)).into()
}

fn scroll<'a>(content: impl Into<Element<'a, Msg>>) -> scrollable::Scrollable<'a, Msg> {
    let bar = scrollable::Scrollbar::new().width(6).scroller_width(6);
    scrollable(container(content).padding(Padding { right: 18.0, ..Padding::ZERO })).direction(scrollable::Direction::Vertical(bar)).height(Fill).width(Fill).style(|theme, status| {
        let mut s = scrollable::default(theme, status);
        let lit = matches!(status, scrollable::Status::Dragged { .. } | scrollable::Status::Hovered { is_vertical_scrollbar_hovered: true, .. });
        s.vertical_rail.background = None;
        s.vertical_rail.scroller.background = Background::Color(if lit { MUTED } else { LINE });
        s.vertical_rail.scroller.border = border::rounded(3);
        s
    })
}

pub fn view(app: &App) -> Element<'_, Msg> {
    let page: Element<Msg> = match app.state.tab {
        Tab::Overview => overview(app),
        Tab::Activity => activity(app),
        Tab::StartFiles => start_files(app),
        Tab::Network => network(app),
        Tab::Checkup => checkup(app),
        Tab::Settings => settings(app),
    };
    let mut main = column![].spacing(18).padding(Padding { top: 30.0, right: 16.0, bottom: 20.0, left: 34.0 }).width(Fill).height(Fill);
    if let Some(c) = conn_line(app) {
        main = main.push(c);
    }
    main = main.push(page);
    if let Some(m) = &app.state.message {
        main = main.push(container(body(m.clone())).padding([10, 14]).width(Fill).style(fill_style(RAISED, 6.0)));
    }
    row![rail(app), main].into()
}

fn rail(app: &App) -> Element<'_, Msg> {
    let s = &app.state;
    let tab = |k: Key, tb: Tab| {
        let on = s.tab == tb;
        let b = button(text(t(app, k)).size(15).font(if on { BOLD } else { FONT })).width(Fill).padding([9, 14]).on_press(Msg::Tab(tb)).style(move |_: &Theme, status| button::Style {
            background: if on { Some(Background::Color(RAISED)) } else { matches!(status, button::Status::Hovered).then_some(Background::Color(GROUND)) },
            text_color: if on { PAPER } else { MUTED },
            border: border::rounded(6),
            ..Default::default()
        });
        row![mark(if on { AMBER } else { RAIL }, 20), b].spacing(6).align_y(Center)
    };
    let mut state = column![].spacing(6);
    if let Some(st) = &s.snapshot().status {
        let stale = overview_stale(s);
        let enforce = st.mode == Mode::Enforce;
        let c = if stale { MUTED } else if enforce { AMBER } else { MOON };
        state = state.push(container(text(t(app, if enforce { Key::Enforce } else { Key::Shadow })).size(13).font(BOLD).color(RAIL)).padding([3, 10]).style(fill_style(c, 5.0)));
        state = state.push(muted(profile_label(app, &st.profile)));
    }
    let lang = segments(vec![(Lang::En, "English", MOON), (Lang::Tr, "Türkçe", MOON)], s.lang, |l| Some(Msg::Lang(l)));
    container(
        column![
            container(text("Vigil").size(26).font(BOLD).color(AMBER)).padding(Padding { left: 10.0, bottom: 22.0, ..Padding::ZERO }),
            tab(Key::Overview, Tab::Overview),
            tab(Key::Activity, Tab::Activity),
            tab(Key::Network, Tab::Network),
            tab(Key::Changes, Tab::StartFiles),
            tab(Key::Checkup, Tab::Checkup),
            tab(Key::Settings, Tab::Settings),
            space::vertical(),
            container(state).padding([0, 10]),
            space().height(12),
            lang,
        ]
        .spacing(4),
    )
    .padding(Padding { top: 26.0, right: 14.0, bottom: 20.0, left: 12.0 })
    .width(196)
    .height(Fill)
    .style(fill_style(RAIL, 0.0))
    .into()
}

fn conn_line(app: &App) -> Option<Element<'_, Msg>> {
    let (k, extra) = match app.state.conn() {
        Conn::Ok => return None,
        Conn::Connecting => (Key::Connecting, None),
        Conn::NoSocket => (Key::NoSocket, None),
        Conn::NoAccess => (Key::NoAccess, Some("sudo usermod -aG vigil-view $USER")),
        Conn::CoreDown => (Key::CoreDown, None),
    };
    let mut c = column![text(t(app, k)).size(15)].spacing(8).width(Fill);
    if let Some(cmd) = extra {
        c = c.push(text(cmd).size(14).font(Font::MONOSPACE).color(AMBER));
    }
    Some(container(row![mark(CRIMSON, if extra.is_some() { 46 } else { 22 }), c].spacing(12)).padding(14).width(Fill).style(fill_style(RAISED, 6.0)).into())
}

fn overview(app: &App) -> Element<'_, Msg> {
    let s = &app.state;
    let snap = s.snapshot();
    // Before the first answer the connection line above says it all.
    let Some(st) = &snap.status else { return space().into() };
    let stale = overview_stale(s);
    let now = glance::now();
    let facts = Facts {
        connected: !stale,
        status: Some(st),
        boot_changes: snap.boot_pending.len(),
        active: snap.actions.iter().filter(|a| a.reversible && a.status == "active").count(),
    };
    let h = headline(&facts, &snap.decisions, now, turkish(app));
    let tone = match h.tone {
        Tone::Calm => SAGE,
        Tone::Attention => AMBER,
        Tone::Alarm => CRIMSON,
        Tone::Off => MUTED,
    };
    let head = column![text(h.title).size(30).font(BOLD).color(tone), text(h.detail).size(15).color(MUTED)].spacing(6);

    let mut left = column![heading(t(app, Key::Mode)), modes(app, st.mode, stale)].spacing(10).width(FillPortion(3));
    if let Some(l) = lowered_line(s) {
        left = left.push(button(text(l).size(14).color(AMBER)).padding(0).style(button::text).on_press(Msg::Tab(Tab::Settings)));
    }
    left = left.push(alarms(app));

    let page = column![head, band(app, &Band::new(&snap.decisions, now)), row![left, watch(app, stale)].spacing(40)].spacing(30);
    scroll(page).into()
}

/// The last 24 hours: one bar for each half-hour, with its hour below.
fn band<'a>(app: &'a App, b: &Band) -> Element<'a, Msg> {
    let legend = |l: Level, k: Key| row![mark(level_color(l), 13), muted(t(app, k))].spacing(6).align_y(Center);
    let title = row![
        heading(t(app, Key::Last24)).width(Fill),
        legend(Level::Noted, Key::LegendNoted),
        legend(Level::Attention, Key::LegendActed),
        legend(Level::Critical, Key::LegendCritical)
    ]
    .spacing(18)
    .align_y(Center);
    let mut bars = Row::new().spacing(3).height(BAND);
    for (i, c) in b.cells.iter().enumerate() {
        let color = level_color(c.level);
        let h = if c.count == 0 { 3.0 } else { 6.0 + b.height(i, 12) as f32 * (BAND - 6.0) / 12.0 };
        let bar = container(container(space()).width(Fill).height(h).style(fill_style(color, 2.0))).width(FillPortion(1)).height(Fill).align_y(iced::alignment::Vertical::Bottom);
        if c.count == 0 {
            bars = bars.push(bar);
            continue;
        }
        let at = b.start + i as f64 * 1800.0;
        let tip = format!("{} {}–{}: {}", local(at).day_name(glance::now(), turkish(app)), local(at).hm(), local(at + 1800.0).hm(), c.count);
        bars = bars.push(
            tooltip(mouse_area(bar).on_press(Msg::Tab(Tab::Activity)), container(text(tip).size(13)).padding([5, 9]).style(fill_style(HOVER, 5.0)), tooltip::Position::Top),
        );
    }
    let hours = b.hours();
    let mut axis = Row::new().spacing(3);
    let mut i = 0;
    while i < b.cells.len() {
        // A label is wider than one bar: it takes the place of four.
        match hours.iter().find(|(c, _)| *c == i) {
            Some((_, l)) if i + 4 <= b.cells.len() => {
                axis = axis.push(muted(l.clone()).width(FillPortion(4)));
                i += 4;
            }
            _ => {
                axis = axis.push(space().width(FillPortion(1)));
                i += 1;
            }
        }
    }
    column![title, bars, axis].spacing(8).into()
}

fn modes(app: &App, current: Mode, stale: bool) -> Element<'_, Msg> {
    let s = &app.state;
    let busy = s.busy || stale;
    let one = |m: Mode, name: Key, means: Key, accent: Color| {
        let on = m == current;
        let accent = if stale { MUTED } else { accent };
        button(
            row![
                mark(if on { accent } else { LINE }, 38),
                column![text(t(app, name)).size(16).font(BOLD).color(if on { accent } else { PAPER }), muted(t(app, means))].spacing(3).width(Fill)
            ]
            .spacing(12)
            .align_y(Center),
        )
        .width(Fill)
        .padding([10, 12])
        .on_press_maybe((!on && !busy).then_some(Msg::ToggleMode))
        .style(move |_: &Theme, status| button::Style {
            background: if on { Some(Background::Color(RAISED)) } else { matches!(status, button::Status::Hovered).then_some(Background::Color(HOVER)) },
            text_color: PAPER,
            border: Border { color: if on { RAISED } else { LINE }, width: 1.0, radius: 6.0.into() },
            ..Default::default()
        })
    };
    let undo: Element<Msg> = if s.confirm_panic {
        row![
            body(t(app, Key::ConfirmUndoEverything)).width(Fill),
            action(t(app, Key::UndoEverything), Weight::Filled(CRIMSON), Some(Msg::ConfirmPanic)),
            action(t(app, Key::Cancel), Weight::Outline(PAPER), Some(Msg::CancelPanic)),
        ]
        .spacing(10)
        .align_y(Center)
        .into()
    } else {
        row![muted(t(app, Key::AsksPassword)).width(Fill), action(t(app, Key::UndoEverything), Weight::Outline(CRIMSON), (!busy).then_some(Msg::AskPanic))].spacing(10).align_y(Center).into()
    };
    column![one(Mode::Shadow, Key::Shadow, Key::ShadowMeans, MOON), one(Mode::Enforce, Key::Enforce, Key::EnforceMeans, AMBER), undo].spacing(8).into()
}

fn watch(app: &App, stale: bool) -> Element<'_, Msg> {
    let s = &app.state;
    let Some(st) = &s.snapshot().status else { return space().into() };
    let line = |k: String, v: String, c: Color| row![body(k).color(MUTED).width(Fill), body(v).color(if stale { MUTED } else { c })].spacing(12);
    let mut c = column![heading(t(app, Key::Watch))].spacing(9).width(FillPortion(2));
    for name in ["vigil-sensor", "vigil-core", "vigil-responder"] {
        let up = st.processes.iter().any(|p| p.name == name);
        let (k, col) = if stale { (Key::Unknown, MUTED) } else if up { (Key::Running, SAGE) } else { (Key::NotRunning, CRIMSON) };
        c = c.push(line(name.into(), t(app, k).into(), col));
    }
    c = c.push(line(t(app, Key::EventsPerSec).into(), format!("{:.0}", st.events_per_sec), PAPER));
    c = c.push(line(t(app, Key::EventsLost).into(), st.drops.to_string(), if st.drops_critical > 0 { CRIMSON } else { PAPER }));
    c = c.push(line(t(app, Key::Lag).into(), format!("{} ms", st.lag_ms), if st.lag_ms >= 2000 { CRIMSON } else { PAPER }));
    c = c.push(line(t(app, Key::WatchedFiles).into(), st.watched_files.to_string(), if st.watch_overflow.is_empty() { PAPER } else { CRIMSON }));
    c = c.push(line(t(app, Key::Ceiling).into(), ceiling_label(app, &st.ceiling), PAPER));
    c.into()
}

fn alarms(app: &App) -> Element<'_, Msg> {
    let s = &app.state;
    let since = glance::now() - 7.0 * 86_400.0;
    let mut a = column![].spacing(8);
    let mut n = 0;
    for r in s.snapshot().decisions.iter().rev().filter(|r| r["kind"] == "alarm" && r["time"].as_str().and_then(parse_time).is_some_and(|t| t >= since)).take(5) {
        if n == 0 {
            a = a.push(space().height(8)).push(heading(t(app, Key::Alarms)));
        }
        n += 1;
        let text = escape(r["summary"][if turkish(app) { "tr" } else { "en" }].as_str().unwrap_or_default());
        a = a.push(row![muted(when(app, r["time"].as_str().unwrap_or_default())).width(110), body(text).width(Fill)].spacing(10));
    }
    a.into()
}

/// "Today 14:05", in local time.
fn when(app: &App, time: &str) -> String {
    parse_time(time).map(local).map(|s| format!("{} {}", s.day_name(glance::now(), turkish(app)), s.hm())).unwrap_or_else(|| "-".into())
}

fn rule_title(app: &App, id: &str) -> String {
    app.state.snapshot().rules.iter().find(|r| r.id == id).map(|r| escape(if turkish(app) { &r.title_tr } else { &r.title })).unwrap_or_else(|| escape(id))
}

fn summary<'a>(app: &App, r: &'a ActivityRow) -> &'a str {
    if turkish(app) { &r.summary.1 } else { &r.summary.0 }
}

fn activity(app: &App) -> Element<'_, Msg> {
    let s = &app.state;
    let rows = s.folded();
    if rows.is_empty() {
        return text(t(app, Key::NoActivity)).size(15).color(MUTED).into();
    }
    let now = glance::now();
    let mut list = column![].spacing(2);
    let mut day = String::new();
    for (r, n) in &rows {
        let stamp = parse_time(&r.time).map(local);
        let d = stamp.map(|x| x.day_name(now, turkish(app))).unwrap_or_default();
        if d != day {
            list = list.push(container(heading(d.clone())).padding(Padding { top: if day.is_empty() { 0.0 } else { 16.0 }, bottom: 6.0, ..Padding::ZERO }));
            day = d;
        }
        let on = s.selected == Some(r.key());
        let done = match (r.approved, r.shadow) {
            (true, true) => Key::WouldHaveActed,
            (true, false) => Key::Acted,
            (false, _) => Key::ReportedOnly,
        };
        let mut under = row![text(t(app, done)).size(12).color(level_color(r.level))].spacing(10);
        if let Some(p) = r.signals.iter().find_map(|x| x.evidence.iter().find(|(k, _)| k == "image")) {
            under = under.push(text(escape(p.1.rsplit('/').next().unwrap_or_default())).size(12).color(MUTED));
        }
        if *n > 1 {
            under = under.push(text(format!("×{n}")).size(12).color(MUTED));
        }
        let line = row![
            text(stamp.map(|x| x.hm()).unwrap_or_default()).size(13).color(MUTED).width(44),
            mark(level_color(r.level), 36),
            column![body(escape(summary(app, r))), under].spacing(3).width(Fill),
        ]
        .spacing(12);
        list = list.push(button(line).width(Fill).padding([8, 10]).on_press(Msg::Select(Some(r.key()))).style(move |_: &Theme, status| button::Style {
            background: if on { Some(Background::Color(RAISED)) } else { matches!(status, button::Status::Hovered).then_some(Background::Color(HOVER)) },
            text_color: PAPER,
            border: border::rounded(6),
            ..Default::default()
        }));
    }
    let detail: Element<Msg> = match rows.iter().find(|(r, _)| s.selected == Some(r.key())) {
        Some((r, _)) => detail(app, r),
        None => text(t(app, Key::PickEntry)).size(15).color(MUTED).into(),
    };
    row![
        container(scroll(list)).width(FillPortion(5)).height(Fill),
        container(scroll(container(detail).padding(20).width(Fill))).width(FillPortion(6)).height(Fill).style(fill_style(RAISED, 8.0))
    ]
    .spacing(20)
    .into()
}

fn detail<'a>(app: &'a App, r: &'a ActivityRow) -> Element<'a, Msg> {
    let s = &app.state;
    let title = match r.case {
        Some(c) => format!("{} {c}", t(app, Key::Case)),
        None => t(app, Key::NoCase).to_string(),
    };
    let mut c = column![
        row![text(title).size(22).font(BOLD).width(Fill), muted(when(app, &r.time))].align_y(Center),
        text(escape(summary(app, r))).size(15),
        space().height(4),
        heading(t(app, Key::WhatVigilDid)),
    ]
    .spacing(10);
    // Every action of the case, not only this record's.
    let of_case: Vec<_> = s.snapshot().actions.iter().filter(|a| Some(a.case) == r.case || r.actions.contains(&a.id)).collect();
    if of_case.is_empty() {
        c = c.push(body(t(app, if r.approved && !r.shadow { Key::NoLongerActive } else { Key::DidNothing })).color(MUTED));
    }
    for a in of_case {
        let undo = a.reversible && a.status == "active";
        let mut line = row![column![body(describe_action(&a.action, turkish(app))), muted(format!("{}, {}", status_label(app, &a.status), escape(&a.id)))].spacing(2).width(Fill)].spacing(10).align_y(Center);
        if undo {
            line = line.push(action(t(app, Key::Undo), Weight::Outline(CRIMSON), (!s.busy).then(|| Msg::Undo(a.id.clone()))));
        }
        if a.status == "held" {
            line = line.push(action(t(app, Key::Approve), Weight::Outline(AMBER), (!s.busy).then(|| Msg::Approve(a.id.clone()))));
        }
        c = c.push(line);
    }
    if !r.signals.is_empty() {
        c = c.push(space().height(4)).push(heading(t(app, Key::Why)));
    }
    let mut done: Vec<&str> = Vec::new();
    for sig in &r.signals {
        // The buttons are about the rule: once is enough.
        let first = !done.contains(&sig.rule.as_str());
        done.push(&sig.rule);
        c = c.push(reason(app, r.case, sig, first));
    }
    c.into()
}

fn status_label(app: &App, s: &str) -> String {
    match s {
        "active" => t(app, Key::StActive).into(),
        "held" => t(app, Key::StHeld).into(),
        "pending" => t(app, Key::StPending).into(),
        "undone" => t(app, Key::StUndone).into(),
        "failed" => t(app, Key::StFailed).into(),
        "irreversible" => t(app, Key::StIrreversible).into(),
        other => escape(other),
    }
}

fn reason<'a>(app: &'a App, case: Option<u64>, sig: &'a Signal, buttons: bool) -> Element<'a, Msg> {
    let s = &app.state;
    let mut head = column![body(rule_title(app, &sig.rule)).font(BOLD)].spacing(2).width(Fill);
    head = head.push(muted(match sig.pid {
        Some(p) => format!("{}, pid {p}", escape(&sig.rule)),
        None => escape(&sig.rule),
    }));
    let mut c = column![row![mark(severity_color(&sig.severity), 34), head].spacing(12)].spacing(10);
    let mut facts = column![].spacing(5);
    for (k, v) in &sig.evidence {
        let shown: String = v.chars().take(400).collect();
        facts = facts.push(row![muted(escape(k)).width(110), text(escape(&shown)).size(13).font(Font::MONOSPACE).width(Fill).wrapping(text::Wrapping::WordOrGlyph)].spacing(10));
    }
    c = c.push(container(facts).padding(Padding { left: 16.0, ..Padding::ZERO }));
    if buttons {
        let mut b = row![].spacing(8);
        // Core refuses an exception for a program that runs anything.
        let launcher = sig.evidence.iter().any(|(k, v)| k == "image" && vigil_proto::launcher::is_launcher(v));
        if launcher {
            c = c.push(container(muted(t(app, Key::LauncherNote))).padding(Padding { left: 16.0, ..Padding::ZERO }));
        } else if let Some(case) = case {
            b = b.push(action(t(app, Key::ThisIsFine), Weight::Outline(SAGE), (!s.busy).then(|| Msg::Exception { case, rule: sig.rule.clone() })));
        }
        if s.can_set_rule(&sig.rule) && s.rule_choice(&sig.rule) == RuleChoice::Default {
            b = b.push(action(t(app, Key::NotifyOnlyFromNow), Weight::Outline(MOON), (!s.busy).then(|| Msg::NotifyOnly(sig.rule.clone()))));
        }
        c = c.push(container(b.wrap()).padding(Padding { left: 16.0, bottom: 8.0, ..Padding::ZERO }));
    }
    c.into()
}

fn page_head<'a>(app: &App, title: Key, means: Key) -> Column<'a, Msg> {
    column![text(t(app, title)).size(22).font(BOLD), muted(t(app, means))].spacing(4).width(Fill)
}

fn pick(app: &App, x: &(String, String)) -> String {
    if turkish(app) { x.1.clone() } else { x.0.clone() }
}

/// What a program or a person wrote, as it is in the file.
fn verbatim<'a>(s: String, c: Color) -> Element<'a, Msg> {
    text(s).size(13).font(Font::MONOSPACE).color(c).width(Fill).wrapping(text::Wrapping::WordOrGlyph).into()
}

fn network(app: &App) -> Element<'_, Msg> {
    let s = &app.state;
    let head = page_head(app, Key::Network, Key::NetworkMeans);
    let Some(all) = s.net.as_ref().filter(|n| !n.is_empty()) else { return column![head, body(t(app, Key::NoNetwork)).color(MUTED)].spacing(24).into() };
    let now = glance::now();
    let mut list = column![].spacing(20);
    for p in all.iter().take(150) {
        let open = s.net_open.as_ref() == Some(&p.program);
        let name = p.program.rsplit('/').next().unwrap_or(&p.program);
        let mut about = column![body(escape(name)).font(BOLD), text(escape(&p.program)).size(12).font(Font::MONOSPACE).color(MUTED)].spacing(3).width(Fill);
        if p.runs_as != p.program {
            about = about.push(muted(format!("{} {}", t(app, Key::RunsAs), escape(&p.runs_as))));
        }
        if p.blocked {
            about = about.push(text(t(app, Key::IsCutOff)).size(13).color(CRIMSON));
        }
        let few = if open { p.places.len() } else { 3 };
        let place = |x: &vigil_proto::ipc::NetPlace| {
            let at = local(x.last as f64);
            row![
                text(format!("{} {}", at.day_name(now, turkish(app)), at.hm())).size(12).color(MUTED).width(110),
                text(escape(&x.name)).size(13).color(PAPER).width(Fill),
                text(format!("{:?} {}", x.proto, x.port).to_lowercase()).size(12).color(MUTED).width(80),
                text(format!("{}×", x.count)).size(12).color(MUTED).width(60),
            ]
            .spacing(10)
        };
        let mut places = column![].spacing(4);
        for x in p.places.iter().take(few) {
            places = places.push(place(x));
        }
        let mut buttons = row![].spacing(8);
        if p.places.len() > 3 {
            let k = if open { Key::FewerPlaces } else { Key::AllPlaces };
            buttons = buttons.push(action(t(app, k), Weight::Outline(PAPER), Some(Msg::OpenNet(p.program.clone()))));
        }
        // Of a script the interpreter would be hit, and every other script
        // with it: that is for the command line.
        if p.runs_as == p.program && p.program.starts_with('/') {
            let (k, c) = if p.blocked { (Key::LetBack, SAGE) } else { (Key::CutOff, CRIMSON) };
            buttons = buttons.push(action(t(app, k), Weight::Outline(c), (!s.busy).then(|| Msg::NetBlock(p.program.clone(), !p.blocked))));
        }
        list = list.push(row![mark(if p.blocked { CRIMSON } else { MOON }, 34), column![row![about, buttons].spacing(12), places].spacing(8).width(Fill)].spacing(12));
    }
    column![head, scroll(list)].spacing(24).into()
}

fn start_files(app: &App) -> Element<'_, Msg> {
    let s = &app.state;
    let head = page_head(app, Key::StartFiles, Key::StartFilesMeans);
    let empty = |k: Key| body(t(app, k)).color(MUTED);
    let Some(all) = &s.changes else { return column![head, empty(Key::NoVersions)].spacing(24).into() };
    if all.is_empty() {
        return column![head, empty(Key::NoChanges)].spacing(24).into();
    }
    let now = glance::now();
    let mut list = column![].spacing(4);
    let mut day = String::new();
    for c in all.iter().take(200) {
        let stamp = local(c.at as f64);
        let d = stamp.day_name(now, turkish(app));
        if d != day {
            list = list.push(container(heading(d.clone())).padding(Padding { top: if day.is_empty() { 0.0 } else { 16.0 }, bottom: 4.0, ..Padding::ZERO }));
            day = d;
        }
        let (what, color) = match c.what() {
            "added" => (Key::WasAdded, AMBER),
            "removed" => (Key::WasRemoved, CRIMSON),
            _ => (Key::WasChanged, MOON),
        };
        let open = s.shown.as_ref().filter(|(id, _)| *id == c.id);
        let line = row![
            text(stamp.hm()).size(13).color(MUTED).width(44),
            mark(color, 34),
            column![verbatim(escape(&c.path), PAPER), text(t(app, what)).size(12).color(color)].spacing(3).width(Fill),
            action(t(app, Key::WhatChanged), Weight::Outline(PAPER), (!s.busy && open.is_none()).then_some(Msg::ShowChange(c.id))),
            action(t(app, Key::TakeBack), Weight::Outline(CRIMSON), (!s.busy).then_some(Msg::TakeBack(c.id))),
        ]
        .spacing(12)
        .align_y(Center);
        list = list.push(container(line).padding([6, 0]));
        if let Some((_, diff)) = open {
            let mut d = column![].spacing(2);
            for l in diff.lines().take(200) {
                let color = match l.as_bytes().first() {
                    Some(b'+') => SAGE,
                    Some(b'-') => CRIMSON,
                    _ => MUTED,
                };
                // `vigil changes` escaped it already.
                d = d.push(verbatim(l.to_string(), color));
            }
            if diff.trim().is_empty() {
                d = d.push(muted(t(app, Key::NoTextChange)));
            }
            list = list.push(container(container(d).padding(14).width(Fill).style(fill_style(RAIL, 6.0))).padding(Padding { left: 60.0, bottom: 8.0, ..Padding::ZERO }));
        }
    }
    column![head, scroll(list)].spacing(24).into()
}

fn checkup(app: &App) -> Element<'_, Msg> {
    let s = &app.state;
    let head = page_head(app, Key::Checkup, Key::CheckupMeans);
    let Some(c) = &s.checkup else { return column![head, body(t(app, Key::Checking)).color(MUTED)].spacing(24).into() };
    let weak: Vec<_> = c.of("weak").collect();
    let tone = match weak.iter().map(|i| i.weight.as_str()).collect::<Vec<_>>() {
        w if w.contains(&"high") => CRIMSON,
        w if w.contains(&"medium") => AMBER,
        _ => SAGE,
    };
    // The bar is the score: how much of the weight is in order.
    let share = c.score.min(100) as u16;
    let mut bar = Row::new().height(6).width(Fill);
    for (n, color) in [(share, tone), (100 - share, LINE)] {
        if n > 0 {
            bar = bar.push(container(space()).width(FillPortion(n)).height(Fill).style(fill_style(color, 2.0)));
        }
    }
    let score = column![row![text(c.score.to_string()).size(44).font(BOLD).color(tone), text(t(app, Key::OutOf)).size(15).color(MUTED)].spacing(8).align_y(iced::alignment::Vertical::Bottom), bar].spacing(10);

    let mut list = column![score].spacing(16);
    match c.signs.as_deref() {
        None => {}
        Some([]) => list = list.push(body(t(app, Key::SignsNone)).color(SAGE)),
        Some(all) => {
            list = list.push(heading(t(app, Key::SignsSome)));
            for x in all.iter().take(40) {
                let color = match x.severity.as_str() {
                    "critical" | "high" => CRIMSON,
                    "medium" => AMBER,
                    _ => MOON,
                };
                let c = column![body(pick(app, &x.title)).font(BOLD), text(escape(&x.evidence)).size(12).font(Font::MONOSPACE).color(MUTED)].spacing(6).width(Fill);
                list = list.push(row![mark(color, 34), c].spacing(12));
            }
        }
    }
    if weak.is_empty() {
        list = list.push(body(t(app, Key::AllGood)).color(SAGE));
    } else {
        list = list.push(heading(t(app, Key::ToFix)));
    }
    for i in weak {
        let (label, color) = match i.weight.as_str() {
            "high" => (Key::SevHigh, CRIMSON),
            "medium" => (Key::SevMedium, AMBER),
            _ => (Key::SevLow, MOON),
        };
        let mut about = row![text(t(app, label)).size(12).color(color)].spacing(10);
        if !i.found.is_empty() {
            about = about.push(text(escape(&i.found)).size(12).font(Font::MONOSPACE).color(MUTED));
        }
        let fix = pick(app, &i.fix);
        // The same in both languages: a command, not advice.
        let command = (i.fix.0 == i.fix.1).then(|| Msg::Copy(fix.clone()));
        let mut step = row![if command.is_some() { verbatim(fix, PAPER) } else { body(fix).into() }].spacing(12).align_y(Center);
        if command.is_some() {
            step = step.push(action(t(app, Key::Copy), Weight::Outline(PAPER), command));
        }
        let c = column![body(pick(app, &i.title)).font(BOLD), about, muted(pick(app, &i.why)), container(step).padding([10, 12]).width(Fill).style(fill_style(RAIL, 6.0))].spacing(6).width(Fill);
        list = list.push(row![mark(color, 34), c].spacing(12));
    }
    let names = |state: &str| c.of(state).map(|i| pick(app, &i.title)).collect::<Vec<_>>();
    let unseen = names("unknown");
    if !unseen.is_empty() {
        let mut l = column![heading(t(app, Key::NotSeen))].spacing(5).width(Fill);
        for n in unseen {
            l = l.push(muted(n));
        }
        list = list.push(row![l, action(t(app, Key::LookAtAll), Weight::Outline(AMBER), (!s.busy).then_some(Msg::FullCheckup))].spacing(20).align_y(Center));
    }
    let good = c.of("good").count();
    if good > 0 {
        list = list.push(muted(format!("{}: {good}", t(app, Key::InOrder))));
    }
    column![head, scroll(list)].spacing(24).into()
}

const CEILINGS: [(&str, Key, Key); 5] = [
    ("observe", Key::CeilObserve, Key::ObserveMeans),
    ("notify", Key::CeilNotify, Key::NotifyMeans),
    ("contain", Key::CeilContain, Key::ContainMeans),
    ("remediate", Key::CeilRemediate, Key::RemediateMeans),
    ("full", Key::CeilFull, Key::FullMeans),
];

fn ceiling_label(app: &App, v: &str) -> String {
    CEILINGS.iter().find(|(n, _, _)| *n == v).map(|(_, k, _)| t(app, *k).to_string()).unwrap_or_else(|| escape(v))
}

fn profile_label(app: &App, v: &str) -> String {
    match v {
        "server" => t(app, Key::Server).into(),
        "desktop" => t(app, Key::Desktop).into(),
        other => escape(other),
    }
}

/// The option equal to `v`, or "" (nothing selected).
fn known(options: &[&'static str], v: &str) -> &'static str {
    options.iter().copied().find(|o| *o == v).unwrap_or("")
}

fn settings(app: &App) -> Element<'_, Msg> {
    let s = &app.state;
    let setting = |k: Key, control: Element<'static, Msg>, means: String| {
        row![column![text(t(app, k)).size(15), muted(means)].spacing(3).width(Fill), control].spacing(20).align_y(Center)
    };
    let (mode, profile, ceiling) = (known(&["shadow", "enforce"], &s.mode()), known(&["desktop", "server"], &s.profile()), known(&CEILINGS.map(|c| c.0), &s.ceiling()));
    let send = |f: fn(String) -> Msg| move |v: &'static str| Some(f(v.to_string()));
    let mut general = column![
        setting(
            Key::Mode,
            segments(vec![("shadow", t(app, Key::Shadow), MOON), ("enforce", t(app, Key::Enforce), AMBER)], mode, send(Msg::SetMode)),
            t(app, if mode == "enforce" { Key::EnforceMeans } else { Key::ShadowMeans }).into(),
        ),
        setting(
            Key::Ceiling,
            segments(CEILINGS.iter().map(|(v, k, _)| (*v, t(app, *k), AMBER)).collect(), ceiling, send(Msg::SetCeiling)),
            CEILINGS.iter().find(|c| c.0 == ceiling).map(|c| t(app, c.2).to_string()).unwrap_or_default(),
        ),
        setting(Key::Profile, segments(vec![("desktop", t(app, Key::Desktop), MOON), ("server", t(app, Key::Server), MOON)], profile, send(Msg::SetProfile)), t(app, if profile == "server" { Key::ServerMeans } else { Key::DesktopMeans }).into()),
    ]
    .spacing(18);

    if let Some(m) = s.option("login_block_minutes") {
        let choices = vec![("0", t(app, Key::OnlyTell), MOON), ("60", t(app, Key::OneHour), AMBER), ("1440", t(app, Key::OneDay), AMBER)];
        // Another value from vigil.toml: none of the three is marked.
        let m = known(&["0", "60", "1440"], m);
        let pick = move |v: &'static str| Some(Msg::SetOption("login_block_minutes", v.to_string()));
        general = general.push(setting(Key::KeepOut, segments(choices, m, pick), t(app, if m == "0" { Key::KeepOutOff } else { Key::KeepOutMeans }).into()));
    }
    if let Some(l) = s.option("listed_hash") {
        let l = known(&["contain", "notify"], l);
        let pick = move |v: &'static str| Some(Msg::SetOption("listed_hash", v.to_string()));
        let choices = vec![("notify", t(app, Key::OnlyTell), MOON), ("contain", t(app, Key::ListedStop), AMBER)];
        general = general.push(setting(Key::ListedFiles, segments(choices, l, pick), t(app, if l == "notify" { Key::ListedTellMeans } else { Key::ListedStopMeans }).into()));
    }

    if let Some(k) = s.option("new_keyboard") {
        let k = known(&["hold", "notify"], k);
        let pick = move |v: &'static str| Some(Msg::SetOption("new_keyboard", v.to_string()));
        let choices = vec![("notify", t(app, Key::OnlyTell), MOON), ("hold", t(app, Key::KeyboardHold), AMBER)];
        general = general.push(setting(Key::NewKeyboards, segments(choices, k, pick), t(app, if k == "hold" { Key::KeyboardHoldMeans } else { Key::KeyboardTellMeans }).into()));
    }

    if let Some(h) = s.option("service_habits") {
        let h = known(&["notify", "off"], h);
        let pick = move |v: &'static str| Some(Msg::SetOption("service_habits", v.to_string()));
        let choices = vec![("off", t(app, Key::Off), MOON), ("notify", t(app, Key::Tell), AMBER)];
        general = general.push(setting(Key::Habits, segments(choices, h, pick), t(app, Key::HabitsMeans).into()));
    }

    let mut lists = column![].spacing(12);
    if !s.snapshot().lists.is_empty() {
        let mut names = column![text(t(app, Key::Lists)).size(22).font(BOLD), muted(t(app, Key::ListsMeans))].spacing(4).width(Fill);
        for (name, state) in &s.snapshot().lists {
            let state = match state {
                Some((n, h)) => format!("{n} {}, {h} {}", t(app, Key::Hashes), t(app, Key::HoursOld)),
                None => t(app, Key::NotDownloaded).to_string(),
            };
            names = names.push(row![body(escape(name)), muted(state)].spacing(10).align_y(Center));
        }
        let update = action(t(app, Key::UpdateLists), Weight::Outline(PAPER), (!s.busy).then_some(Msg::UpdateLists));
        lists = lists.push(space().height(6)).push(row![names, update].spacing(20).align_y(Center));
    }

    let q = s.search.to_lowercase();
    let mut rules: Column<Msg> = column![].spacing(2);
    let title = |r: &vigil_proto::ipc::RuleInfo| if turkish(app) { r.title_tr.clone() } else { r.title.clone() };
    let shown: Vec<_> = s.snapshot().rules.iter().filter(|r| q.is_empty() || title(r).to_lowercase().contains(&q) || r.id.contains(&q)).collect();
    if shown.is_empty() {
        rules = rules.push(muted(t(app, Key::NoRuleFound)));
    }
    type Pick = fn(&vigil_proto::ipc::RuleInfo) -> bool;
    let groups: [(Key, Pick); 5] = [
        (Key::ChangedRules, |r| r.state != "default"),
        (Key::SevCritical, |r| r.state == "default" && r.severity == "critical"),
        (Key::SevHigh, |r| r.state == "default" && r.severity == "high"),
        (Key::SevMedium, |r| r.state == "default" && r.severity == "medium"),
        (Key::SevLow, |r| r.state == "default" && !["critical", "high", "medium"].contains(&r.severity.as_str())),
    ];
    for (name, pick) in groups {
        let group: Vec<_> = shown.iter().filter(|r| pick(r)).collect();
        if group.is_empty() {
            continue;
        }
        rules = rules.push(container(row![heading(t(app, name)), muted(group.len().to_string())].spacing(8).align_y(Center)).padding(Padding { top: 14.0, bottom: 4.0, ..Padding::ZERO }));
        for r in group {
            let c = s.rule_choice(&r.id);
            let mut under = row![muted(escape(&r.id))].spacing(10);
            if r.state != "default" {
                under = under.push(text(format!("{} {}", t(app, Key::SetBy), escape(r.source.rsplit('/').next().unwrap_or_default()))).size(13).color(AMBER));
            }
            let id = r.id.clone();
            let choice = segments(
                vec![(RuleChoice::Default, t(app, Key::Shipped), LINE), (RuleChoice::NotifyOnly, t(app, Key::NotifyOnly), MOON), (RuleChoice::Off, t(app, Key::Off), CRIMSON)],
                c,
                move |v| Some(Msg::SetRule(id.clone(), v)),
            );
            rules = rules.push(container(row![mark(severity_color(&r.severity), 34), column![body(escape(&title(r))), under].spacing(2).width(Fill), choice].spacing(12).align_y(Center)).padding([6, 0]));
        }
    }

    let mut exc = column![].spacing(12);
    if s.snapshot().exceptions.is_empty() {
        exc = exc.push(muted(t(app, Key::NoExceptions)));
    }
    for e in &s.snapshot().exceptions {
        let last = e.last_hit.as_deref().map(|x| format!(", {}", when(app, x))).unwrap_or_default();
        exc = exc.push(
            row![
                column![body(rule_title(app, &e.rule)), text(escape(&e.exe)).size(13).font(Font::MONOSPACE).color(MUTED), muted(format!("{} {}{last}", e.hits, t(app, Key::Hits)))].spacing(2).width(Fill),
                action(t(app, Key::Remove), Weight::Outline(CRIMSON), (!s.busy).then_some(Msg::RemoveException(e.id))),
            ]
            .spacing(10)
            .align_y(Center),
        );
    }

    let search = text_input(t(app, Key::Search), &s.search).on_input(Msg::Search).padding([9, 12]).size(14).width(280).style(|_: &Theme, status| text_input::Style {
        background: Background::Color(RAIL),
        border: Border { color: if matches!(status, text_input::Status::Focused { .. }) { AMBER } else { LINE }, width: 1.0, radius: 6.0.into() },
        icon: MUTED,
        placeholder: MUTED,
        value: PAPER,
        selection: LINE,
    });
    let page = column![
        general,
        lists,
        space().height(6),
        row![text(t(app, Key::Rules)).size(22).font(BOLD).width(Fill), search].align_y(Center),
        rules,
        space().height(6),
        text(t(app, Key::Exceptions)).size(22).font(BOLD),
        exc,
    ]
    .spacing(12);

    let mut c = column![scroll(page)].spacing(12);
    if s.settings_change().is_some() {
        c = c.push(
            container(
                row![
                    text(t(app, Key::Unsaved)).size(15).width(Fill),
                    action(t(app, Key::Discard), Weight::Outline(PAPER), (!s.busy).then_some(Msg::Discard)),
                    action(t(app, Key::Save), Weight::Filled(AMBER), (!s.busy).then_some(Msg::Save)),
                ]
                .spacing(10)
                .align_y(Center),
            )
            .padding([12, 16])
            .style(|_: &Theme| container::Style { background: Some(Background::Color(RAISED)), border: Border { color: AMBER, width: 1.0, radius: 8.0.into() }, ..Default::default() }),
        );
    }
    c.into()
}
