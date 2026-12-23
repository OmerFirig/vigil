// SPDX-License-Identifier: Apache-2.0
use ratatui::crossterm::event::KeyCode;
use vigil_cli::tui::app::*;
use vigil_cli::tui::ui::dump;
use vigil_proto::ipc::*;
use vigil_proto::ProcessKey;

fn app() -> App {
    let mut a = App::new();
    a.apply(FromCore::Status {
        status: StatusReport { options: Default::default(), held: 0, ceiling: "remediate".into(), last_seq: 0,
            mode: Mode::Enforce,
            profile: "server".into(),
            processes: vec![ProcStat { name: "vigil-core".into(), pid: 10, rss_kb: 4096, cpu_percent: 0.1 }],
            events_per_sec: 40.0,
            drops: 0,
            open_cases: 2,
            watched_files: 48,
            watch_overflow: vec![],
            drops_critical: 0,
            lag_ms: 3,
        },
    });
    a.apply(FromCore::Actions {
        actions: vec![
            ActionEntry { id: "a-1-0".into(), case: 1, action: Action::FreezeProcess { targets: vec![ProcessKey { pid: 5, start_time_ns: 1 }], scripts: vec![] }, status: "active".into(), reversible: true },
            ActionEntry { id: "a-1-1".into(), case: 1, action: Action::KillProcessTree { targets: vec![ProcessKey { pid: 5, start_time_ns: 1 }] }, status: "irreversible".into(), reversible: false },
        ],
    });
    a.apply(FromCore::Exceptions {
        exceptions: vec![ExceptionEntry { subvol: 0,
            id: 4,
            rule: "portless_listener".into(),
            exe: "/usr/sbin/dhcp\x1b[2Jcd".into(),
            file: Some((1, 2, 3)), ctime: None,
            note: "lab dhcp".into(),
            added: "2026-12-09T20:00:00Z".into(),
            by_uid: 0,
            hits: 17,
            last_hit: Some("2026-12-09T21:00:00Z".into()),
        }],
    });
    a.apply(FromCore::Cases { cases: vec![CaseSummary { id: 1, severity: "critical".into(), rules: vec!["reverse_shell_args".into(), "server_spawns_shell".into()], actions: 2, updated: "t".into() }] });
    a
}

fn screen(a: &App) -> String {
    dump(a, 120, 40)
}

#[test]
fn overview_has_cards_for_mode_cases_actions_and_exceptions() {
    let s = screen(&app());
    assert!(s.contains("ENFORCE"), "{s}");
    assert!(s.contains("active actions") && s.contains("Exceptions"), "{s}");
    assert!(s.contains("watched files     48"), "{s}");
}

#[test]
fn actions_tab_describes_each_action() {
    let mut a = app();
    a.on_key(KeyCode::Char('6'));
    let s = screen(&a);
    assert!(s.contains("freeze pid 5") && s.contains("irreversible") && s.contains("a-1-0"), "{s}");
    a.turkish = true;
    assert!(screen(&a).contains("pid 5 dondur"));
}

#[test]
fn exceptions_tab_lists_and_escapes() {
    let mut a = app();
    a.on_key(KeyCode::Char('7'));
    let s = screen(&a);
    assert!(s.contains("portless_listener") && s.contains("17") && s.contains("lab dhcp") && s.contains("pinned"), "{s}");
    assert!(s.contains("\\x1b[2J") && !s.contains('\x1b'), "{s}");
    let mut empty = App::new();
    empty.on_key(KeyCode::Char('7'));
    assert!(screen(&empty).contains("No exceptions"), "{}", screen(&empty));
}

#[test]
fn control_tab_shows_modes_panic_off_and_access() {
    let mut a = app();
    a.on_key(KeyCode::Char('8'));
    let s = screen(&a);
    assert!(s.contains("SHADOW") && s.contains("ENFORCE") && s.contains("panic-off"), "{s}");
    assert!(s.contains("admin"), "{s}");
    a.read_only = true;
    assert!(screen(&a).contains("read-only"), "{}", screen(&a));
}

#[test]
fn help_picker_and_input_overlays_render() {
    let mut a = app();
    a.on_key(KeyCode::Char('?'));
    assert!(screen(&a).contains("Keys"), "{}", screen(&a));
    a.on_key(KeyCode::Char('3'));
    a.on_key(KeyCode::Char('3'));
    a.on_key(KeyCode::Char('x'));
    let s = screen(&a);
    assert!(s.contains("server_spawns_shell") && s.contains("Exception"), "{s}");
    a.on_key(KeyCode::Esc);
    a.on_key(KeyCode::Char('2'));
    a.on_key(KeyCode::Char('/'));
    for c in "bash".chars() {
        a.on_key(KeyCode::Char(c));
    }
    assert!(screen(&a).contains("bash"), "{}", screen(&a));
}

#[test]
fn every_tab_draws_at_80_by_24_and_tiny_sizes() {
    let mut a = app();
    for k in vigil_cli::tui::app::Tab::KEYS {
        a.on_key(KeyCode::Char(k));
        let s = dump(&a, 80, 24);
        assert!(!s.is_empty());
        let _ = dump(&a, 20, 6);
    }
}

#[test]
fn the_report_tab_shows_the_warm_up_report() {
    let mut a = app();
    a.on_key(KeyCode::Char('9'));
    assert!(screen(&a).contains("loading") || screen(&a).contains("yükleniyor"), "{}", screen(&a));
    let now = vigil_cli::report::parse_time("2026-12-10T00:00:00Z").unwrap();
    a.set_report(vigil_cli::report::build(&[], now, 7));
    let s = screen(&a);
    assert!(s.contains("Warm-up report") && s.contains("Keep shadow mode"), "{s}");
}

#[test]
fn a_change_is_shown_and_taken_back_only_after_yes() {
    use vigil_cli::keep::Change;
    let mut a = app();
    a.on_key(KeyCode::Char('0'));
    assert!(screen(&a).contains("Nothing is kept yet"), "{}", screen(&a));
    let c = |id: u64, path: &str| serde_json::from_value::<Change>(serde_json::json!({ "id": id, "at": 1790000000, "base": "/", "path": path, "class": "persistence", "before": null, "after": { "body": { "file": "00" }, "mode": 420, "uid": 0, "gid": 0 } })).unwrap();
    a.set_changes(Some(vec![c(9, "/etc/cron.d/new\u{1b}[2J"), c(8, "/etc/profile")]));
    a.change_text = Some((9, "+* * * * * root /tmp/x\n".into()));
    let s = screen(&a);
    assert!(s.contains("/etc/cron.d/new\\x1b") && s.contains("+* * * * *") && s.contains("added"), "{s}");
    a.on_key(KeyCode::Char('u'));
    a.on_key(KeyCode::Char('n'));
    assert_eq!(a.take_back, None);
    a.on_key(KeyCode::Down);
    a.on_key(KeyCode::Char('u'));
    assert_eq!(a.on_key(KeyCode::Char('y')), None);
    assert_eq!(a.take_back.take(), Some(8));
    a.read_only = true;
    a.on_key(KeyCode::Char('u'));
    assert!(a.confirm.is_none());
}

#[test]
fn a_program_is_kept_off_the_network_only_after_yes() {
    use vigil_proto::ipc::{FromCore, NetPlace, NetProgram, ToCore};
    let mut a = app();
    a.on_key(KeyCode::Char('='));
    assert!(screen(&a).contains("loading"), "{}", screen(&a));
    let p = |program: &str, blocked| NetProgram {
        program: program.into(),
        runs_as: program.into(),
        blocked,
        connections: 7,
        last: 1,
        places: vec![NetPlace { name: "ads.example\u{1b}[2J".into(), port: 443, proto: vigil_proto::Proto::Tcp, count: 7, last: 1 }],
    };
    a.apply(FromCore::Net { programs: vec![p("/usr/bin/a", false), p("/usr/bin/b", true)] });
    let s = screen(&a);
    assert!(s.contains("/usr/bin/a") && s.contains("ads.example\\x1b") && s.contains("tcp/443") && s.contains("off"), "{s}");
    a.on_key(KeyCode::Char('b'));
    assert!(screen(&a).contains("Keep /usr/bin/a and all it starts off the network"), "{}", screen(&a));
    assert_eq!(a.on_key(KeyCode::Char('n')), None);
    a.on_key(KeyCode::Down);
    // The other one connects and moves up: the selection stays with the program.
    a.apply(FromCore::Net { programs: vec![p("/usr/bin/b", true), p("/usr/bin/a", false)] });
    a.on_key(KeyCode::Char('b'));
    assert_eq!(a.on_key(KeyCode::Char('y')), Some(ToCore::NetAllow { path: "/usr/bin/b".into() }));
    a.read_only = true;
    a.on_key(KeyCode::Char('b'));
    assert!(a.confirm.is_none());
}
