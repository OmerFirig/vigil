// SPDX-License-Identifier: Apache-2.0
//! The interactive loop. `ratatui::init` installs a panic hook that restores
//! the terminal; `ratatui::restore` runs on every normal exit path.

use super::app::{App, Tab};
use super::ui::{draw, dump};
use crate::client::Client;
use anyhow::Result;
use ratatui::crossterm::event::{self, Event, KeyEventKind};
use ratatui::DefaultTerminal;
use std::time::{Duration, Instant};
use vigil_proto::ipc::ToCore;

fn apply_request(app: &mut App, client: &Client, req: &ToCore) {
    match client.request(req) {
        Ok(replies) => {
            if matches!(req, ToCore::Status) {
                app.connected = true;
            }
            for r in replies {
                app.apply(r);
            }
        }
        Err(e) => {
            if matches!(req, ToCore::Status) {
                app.connected = false;
            } else {
                app.message = Some(format!("{e:#}"));
            }
        }
    }
}

/// The warm-up report needs the whole decision log, not the TUI's tail.
fn refresh_report(app: &mut App, client: &Client) {
    // Bounded: core reads these on its own loop (review M9).
    let Ok(replies) = client.request(&ToCore::Decisions { limit: 50_000, follow: false }) else { return };
    let recs: Vec<serde_json::Value> = replies.into_iter().filter_map(|r| if let vigil_proto::ipc::FromCore::Decision { record } = r { Some(record) } else { None }).collect();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
    app.set_report(crate::report::build(&recs, now, 7));
}

/// The list `vigil keep` writes, and what the selected change did.
fn refresh_changes(app: &mut App) {
    use crate::keep;
    let dir = std::path::Path::new(keep::DATA);
    // The file appears with the first change.
    let all = dir.is_dir().then(|| keep::Store::changes(dir).ok()).flatten().map(|mut c| {
        c.reverse();
        c
    });
    app.set_changes(all);
    show_change(app);
}

fn show_change(app: &mut App) {
    let Some(c) = app.selected_change().cloned() else { return };
    if app.change_text.as_ref().is_some_and(|(id, _)| *id == c.id) {
        return;
    }
    // Only root may read the kept versions.
    let text = if app.read_only { None } else { crate::keep::Store::open(std::path::Path::new(crate::keep::DATA)).ok().map(|s| crate::keep::describe(&s, &c)) };
    app.change_text = text.map(|t| (c.id, t));
}

/// `sudo vigil restore`: this program is root when changes are allowed.
fn take_back(app: &mut App, id: u64) {
    let done = crate::keep::Store::open(std::path::Path::new(crate::keep::DATA)).and_then(|s| s.restore(id, false));
    app.message = Some(match done {
        Ok(c) => format!("{}: {}", crate::render::escape_untrusted(&c.path), if app.turkish { "geri alındı" } else { "taken back" }),
        Err(e) => crate::render::escape_untrusted(&format!("{e:#}")),
    });
    if let Err(e) = crate::keep::run(std::path::Path::new(crate::scan::ETC), std::path::Path::new(crate::keep::DATA)) {
        eprintln!("vigil: {e:#}");
    }
    refresh_changes(app);
}

fn refresh_checkup(app: &mut App, client: &Client) {
    let c = crate::audit::here(client.socket(), !app.read_only);
    app.checkup = Some(crate::audit::render(&c, app.turkish));
}

fn refresh_case(app: &mut App, client: &Client) {
    if let Some(id) = app.selected_case() {
        apply_request(app, client, &ToCore::Case { id });
    }
}

/// `read_only`: connected to the view socket (no root): changes are refused
/// in the TUI before core would refuse them.
pub fn run(client: Client, turkish: bool, read_only: bool) -> Result<()> {
    let mut term = ratatui::init();
    let r = run_loop(&mut term, client, turkish, read_only);
    ratatui::restore();
    r
}

fn run_loop(term: &mut DefaultTerminal, client: Client, turkish: bool, read_only: bool) -> Result<()> {
    let mut app = App::new();
    app.theme = super::theme::Theme::from_env(|k| std::env::var(k).ok());
    app.turkish = turkish;
    app.read_only = read_only;
    let events = client.follow(ToCore::Events { limit: 500, follow: true });
    let decisions = client.follow(ToCore::Decisions { limit: 500, follow: true });
    let long_ago = Instant::now() - Duration::from_secs(60);
    let (mut last_status, mut last_cases, mut last_report) = (long_ago, long_ago, long_ago);
    let (mut last_changes, mut last_checkup, mut checkup_tr) = (long_ago, None::<Instant>, false);
    let mut last_net = long_ago;
    loop {
        while let Ok(m) = events.try_recv() {
            app.apply(m);
        }
        while let Ok(m) = decisions.try_recv() {
            app.apply(m);
        }
        if last_status.elapsed() >= Duration::from_secs(1) {
            last_status = Instant::now();
            apply_request(&mut app, &client, &ToCore::Status);
        }
        if app.connected && last_cases.elapsed() >= Duration::from_secs(2) {
            last_cases = Instant::now();
            apply_request(&mut app, &client, &ToCore::Cases);
            apply_request(&mut app, &client, &ToCore::Ports);
            apply_request(&mut app, &client, &ToCore::Actions);
            apply_request(&mut app, &client, &ToCore::Exceptions);
            apply_request(&mut app, &client, &ToCore::Boot);
            if app.tab == Tab::Cases {
                refresh_case(&mut app, &client);
            }
        }
        if app.tab == Tab::Report && app.connected && last_report.elapsed() >= Duration::from_secs(300) {
            last_report = Instant::now();
            refresh_report(&mut app, &client);
        }
        if let Some(id) = app.take_back.take() {
            take_back(&mut app, id);
        }
        if app.tab == Tab::Changes {
            if last_changes.elapsed() >= Duration::from_secs(10) {
                last_changes = Instant::now();
                refresh_changes(&mut app);
            }
            show_change(&mut app);
        }
        if app.tab == Tab::Checkup && (checkup_tr != app.turkish || last_checkup.is_none_or(|t| t.elapsed() >= Duration::from_secs(300))) {
            (last_checkup, checkup_tr) = (Some(Instant::now()), app.turkish);
            refresh_checkup(&mut app, &client);
        }
        if app.tab == Tab::Network && last_net.elapsed() >= Duration::from_secs(2) {
            last_net = Instant::now();
            apply_request(&mut app, &client, &ToCore::Net);
        }
        term.draw(|f| draw(f, &app))?;
        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(k) = event::read()? {
                if k.kind == KeyEventKind::Press {
                    let had_prompt = app.confirm.is_some();
                    let req = app.on_key_event(k);
                    if !had_prompt && app.confirm.is_some() {
                        // Discard keys typed ahead (or pasted) before the
                        // prompt was drawn: only a `y` pressed after seeing it counts.
                        while event::poll(Duration::ZERO)? {
                            let _ = event::read()?;
                        }
                    }
                    if let Some(req) = req {
                        let changes = !matches!(req, ToCore::Case { .. });
                        apply_request(&mut app, &client, &req);
                        if changes {
                            last_status = long_ago;
                            last_cases = long_ago;
                            last_net = long_ago;
                        }
                    }
                }
            }
        }
        if app.quit {
            return Ok(());
        }
    }
}

/// One frame as text, for scripts and tests: `vigil tui --dump <tab>`.
/// An error when core does not answer.
pub fn dump_once(client: &Client, tab: Tab, turkish: bool, read_only: bool) -> Result<String> {
    let mut app = App::new();
    app.turkish = turkish;
    app.read_only = read_only;
    for r in client.request(&ToCore::Status)? {
        app.apply(r);
    }
    apply_request(&mut app, client, &ToCore::Cases);
    apply_request(&mut app, client, &ToCore::Events { limit: 200, follow: false });
    apply_request(&mut app, client, &ToCore::Decisions { limit: 50, follow: false });
    apply_request(&mut app, client, &ToCore::Ports);
    apply_request(&mut app, client, &ToCore::Actions);
    apply_request(&mut app, client, &ToCore::Exceptions);
    apply_request(&mut app, client, &ToCore::Boot);
    if let Some(s) = &app.status {
        app.mode_choice = s.mode;
    }
    app.tab = tab;
    if tab == Tab::Cases {
        refresh_case(&mut app, client);
    }
    if tab == Tab::Changes {
        refresh_changes(&mut app);
    }
    if tab == Tab::Checkup {
        refresh_checkup(&mut app, client);
    }
    if tab == Tab::Network {
        apply_request(&mut app, client, &ToCore::Net);
    }
    if tab == Tab::Report {
        refresh_report(&mut app, client);
    }
    Ok(dump(&app, 120, 40))
}
