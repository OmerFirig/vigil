// SPDX-License-Identifier: Apache-2.0
//! `vigil-gui`: Vigil's desktop app. Runs as the user, reads the read-only
//! view socket, and makes every change through `pkexec vigil …`.

use iced::{Element, Subscription, Task};
use std::path::{Path, PathBuf};
use std::time::Duration;
use vigil_cli::client::Client;
use vigil_gui::app::{main_guard, App, Effect, Msg};
use vigil_gui::backend::{fetch, find_vigil, run_pkexec, VIGIL_CANDIDATES};
use vigil_gui::i18n::{lang_from_env, load_lang, save_lang};

const VIEW_SOCKET: &str = "/run/vigil/view.sock";
const POLL: Duration = Duration::from_secs(2);

struct Gui {
    app: App,
    client: Client,
}

/// Runs blocking work (socket reads, pkexec) on its own thread.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = iced::futures::channel::oneshot::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.await.expect("the worker thread sends its result")
}

fn effect(g: &Gui, e: Effect) -> Task<Msg> {
    match e {
        Effect::Poll => {
            let c = g.client.clone();
            let known = g.app.state.known_seq();
            Task::perform(blocking(move || Box::new(fetch(&c, known))), Msg::Polled)
        }
        Effect::Pkexec { args } => {
            let Some(vigil) = g.app.vigil.clone() else { return Task::none() };
            Task::perform(
                blocking(move || {
                    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                    run_pkexec(&vigil, &refs)
                }),
                Msg::Done,
            )
        }
        Effect::Checkup => {
            let c = g.client.clone();
            Task::perform(blocking(move || Box::new(vigil_gui::extra::checkup(c.socket()))), Msg::Checked)
        }
        Effect::Network => {
            let c = g.client.clone();
            Task::perform(blocking(move || vigil_gui::backend::network(&c)), Msg::Network)
        }
        Effect::Changes => Task::perform(blocking(vigil_gui::extra::changes), Msg::Changed),
        Effect::Copy(s) => iced::clipboard::write(s),
        Effect::SaveLang(l) => {
            if let Err(e) = save_lang(&g.app.config_dir, l) {
                eprintln!("vigil-gui: saving the language: {e}");
            }
            Task::none()
        }
    }
}

fn update(g: &mut Gui, m: Msg) -> Task<Msg> {
    let fx = g.app.update(m);
    Task::batch(fx.into_iter().map(|e| effect(g, e)).collect::<Vec<_>>())
}

fn view(g: &Gui) -> Element<'_, Msg> {
    vigil_gui::view::view(&g.app)
}

fn subscription(_: &Gui) -> Subscription<Msg> {
    iced::time::every(POLL).map(|_| Msg::Tick)
}

fn config_dir() -> PathBuf {
    match std::env::var_os("XDG_CONFIG_HOME").filter(|v| Path::new(v).is_absolute()) {
        Some(d) => PathBuf::from(d).join("vigil"),
        None => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config/vigil"),
    }
}

fn main() -> iced::Result {
    // SAFETY: geteuid has no preconditions.
    if let Err(e) = main_guard(unsafe { libc::geteuid() }) {
        eprintln!("{e}");
        std::process::exit(1);
    }
    let mut socket = PathBuf::from(VIEW_SOCKET);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--socket" => socket = args.next().map(PathBuf::from).unwrap_or(socket),
            "--help" | "-h" => {
                println!("usage: vigil-gui [--socket PATH]\nShows what Vigil did; changes ask for your password through polkit.");
                return Ok(());
            }
            "--licenses" => {
                println!("The Geologica typeface in this program:\n\n{}", vigil_gui::view::FONT_LICENSE);
                return Ok(());
            }
            other => {
                eprintln!("vigil-gui: unknown argument {other:?}");
                std::process::exit(2);
            }
        }
    }
    let dir = config_dir();
    let mut settings = iced::Settings { default_font: vigil_gui::view::FONT, ..Default::default() };
    settings.fonts.extend(vigil_gui::view::FONTS.iter().map(|f| std::borrow::Cow::Borrowed(*f)));
    let lang = load_lang(&dir).unwrap_or_else(|| lang_from_env(|k| std::env::var(k).ok()));
    let vigil = find_vigil(&VIGIL_CANDIDATES.map(Path::new));
    iced::application(
        move || {
            let g = Gui { app: App::new(lang, vigil.clone(), dir.clone()), client: Client::new(socket.clone()) };
            (g, Task::done(Msg::Tick))
        },
        update,
        view,
    )
    .title("Vigil")
    .settings(settings)
    .theme(vigil_gui::view::theme())
    .subscription(subscription)
    .window(iced::window::Settings { size: iced::Size::new(1120.0, 760.0), min_size: Some(iced::Size::new(900.0, 560.0)), ..Default::default() })
    .run()
}
