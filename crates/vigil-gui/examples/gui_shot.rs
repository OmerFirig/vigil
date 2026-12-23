// SPDX-License-Identifier: Apache-2.0
//! Draws one screen of the desktop app into a PPM file without a window, to
//! look at the design:
//!
//!     cargo run -p vigil-gui --example gui_shot -- <view socket> <out.ppm> <screen> [tr] [WxH]
//!
//! Screens: overview, activity, settings, unsaved, panic. Nothing is changed.
use iced_runtime::core::renderer::{Headless, Style};
use iced_runtime::core::{clipboard, mouse, window, Event, Pixels, Size};
use iced_runtime::user_interface::{Cache, UserInterface};
use std::path::PathBuf;
use vigil_gui::app::{App, Msg};
use vigil_gui::i18n::Lang;
use vigil_gui::state::Tab;
use vigil_gui::view;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [socket, out, screen, ..] = args.as_slice() else { panic!("usage: gui_shot <view socket> <out.ppm> <screen> [tr] [WxH]") };
    let has = |s: &str| args.iter().any(|a| a == s);
    let (w, h) = args.iter().skip(3).find_map(|a| a.split_once('x').and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)))).unwrap_or((1120, 760));

    let mut app = App::new(if has("tr") { Lang::Tr } else { Lang::En }, None, PathBuf::new());
    let mut snap = vigil_gui::backend::fetch(&vigil_cli::client::Client::new(PathBuf::from(socket)), None);
    if let Some(s) = snap.as_mut().ok().filter(|s| s.lists.is_empty()) {
        // Not installed here: show what an installed one looks like.
        s.lists = vec![("eset".into(), Some((6162, 5))), ("signature-base".into(), None)];
    }
    app.update(Msg::Polled(Box::new(snap)));
    match screen.as_str() {
        "overview" => {}
        "activity" => {
            app.state.tab = Tab::Activity;
            app.state.selected = app.state.activity().first().map(|r| r.key());
        }
        "settings" => app.state.tab = Tab::Settings,
        "unsaved" => {
            app.state.tab = Tab::Settings;
            app.state.set_rule("reverse_shell_args", vigil_cli::settings::RuleChoice::Off);
        }
        "checkup" => {
            app.state.tab = Tab::Checkup;
            let mut c = vigil_gui::extra::checkup(&PathBuf::from(socket));
            if has("signs") {
                let one = |s: &str, en: &str, tr: &str, e: &str| vigil_gui::extra::Sign { severity: s.into(), title: (en.into(), tr.into()), evidence: e.into() };
                c.signs = Some(vec![
                    one("critical", "A program that guards this machine is not the one its package brought", "Bu makineyi koruyan bir program, paketinin getirdiği program değil", "/usr/lib/security/pam_unix.so"),
                    one("low", "SSH authorized keys changed in the last 7 days (check that you added them)", "SSH yetkili anahtarları son 7 günde değişmiş (sizin eklediğinizi kontrol edin)", "/home/user/.ssh/authorized_keys"),
                ]);
            }
            app.state.checkup = Some(c);
        }
        "network" => {
            use vigil_proto::{ipc::{NetPlace, NetProgram}, Proto};
            app.state.tab = Tab::Network;
            let now = vigil_cli::glance::now() as u64;
            let place = |name: &str, port, count, ago| NetPlace { name: name.into(), port, proto: if port == 53 { Proto::Udp } else { Proto::Tcp }, count, last: now - ago };
            let one = |program: &str, runs_as: &str, blocked, ago, places| NetProgram { program: program.into(), runs_as: runs_as.into(), blocked, connections: 9, last: now - ago, places };
            app.state.net = Some(vec![
                one("/usr/lib/firefox/firefox", "/usr/lib/firefox/firefox", false, 20, vec![place("www.wikipedia.org", 443, 41, 20), place("github.com", 443, 12, 300), place("fonts.example.net", 443, 3, 900), place("192.0.2.7", 443, 1, 950)]),
                one("/usr/bin/yt-dlp", "/usr/bin/python3.14", false, 4000, vec![place("video.example.com", 443, 6, 4000)]),
                one("/opt/game/launcher", "/opt/game/launcher", true, 90_000, vec![place("telemetry.example.org", 443, 210, 90_000)]),
            ]);
        }
        "startfiles" => {
            use vigil_cli::keep::{Body, Change, Entry};
            app.state.tab = Tab::StartFiles;
            let e = Some(Entry { body: Body::Link("x".into()), mode: 0o644, uid: 0, gid: 0 });
            let c = |id, at, path: &str, before, after| Change { id, at, base: "/".into(), path: path.into(), class: "system_start".into(), before, after };
            let now = vigil_cli::glance::now() as u64;
            app.state.changes = Some(vec![
                c(4, now - 600, "/home/user/.config/autostart/updater.desktop", None, e.clone()),
                c(3, now - 4000, "/home/user/.ssh/authorized_keys", e.clone(), e.clone()),
                c(2, now - 90_000, "/etc/systemd/system/multi-user.target.wants/cups.service", None, e.clone()),
                c(1, now - 90_100, "/etc/profile.d/old.sh", e.clone(), None),
            ]);
            app.state.shown = Some((3, "+ ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ someone@elsewhere".into()));
        }
        "panic" => app.state.confirm_panic = true,
        other => panic!("no screen {other}"),
    }

    for f in view::FONTS {
        iced_graphics::text::font_system().write().expect("font system").load_font(f.into());
    }
    let mut renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(view::FONT, Pixels(16.0), None)).expect("software renderer");
    let theme = view::theme();
    let mut ui = UserInterface::build(view::view(&app), Size::new(w as f32, h as f32), Cache::new(), &mut renderer);
    // Buttons take their enabled or disabled look on the first redraw.
    let redraw = Event::Window(window::Event::RedrawRequested(std::time::Instant::now()));
    let _ = ui.update(&[redraw], mouse::Cursor::Unavailable, &mut renderer, &mut clipboard::Null, &mut Vec::new());
    ui.draw(&mut renderer, &theme, &Style { text_color: view::PAPER }, mouse::Cursor::Unavailable);
    let rgba = renderer.screenshot(Size::new(w, h), 1.0, view::GROUND);
    let mut ppm = format!("P6\n{w} {h}\n255\n").into_bytes();
    for px in rgba.as_chunks::<4>().0 {
        ppm.extend_from_slice(&px[..3]);
    }
    std::fs::write(out, ppm).expect("writing the picture");
}
