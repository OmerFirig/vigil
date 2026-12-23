// SPDX-License-Identifier: Apache-2.0
use std::io::BufReader;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::time::Duration;
use vigil_cli::client::Client;
use vigil_proto::ipc::*;

fn sock(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vigil-client-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("core.sock")
}

/// A fake core: for each connection, read one request and answer `replies`.
fn fake_core(path: &PathBuf, replies: Vec<FromCore>, connections: usize) -> std::thread::JoinHandle<Vec<ToCore>> {
    let l = UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        let mut seen = Vec::new();
        for c in l.incoming().take(connections) {
            let mut c = c.unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            seen.push(read_msg::<_, ToCore>(&mut r).unwrap().unwrap());
            for m in &replies {
                write_msg(&mut c, m).unwrap();
            }
        }
        seen
    })
}

#[test]
fn request_reads_until_eof() {
    let p = sock("req");
    let h = fake_core(&p, vec![FromCore::Ok, FromCore::Verify { records: 2, first_bad: None, removed_before: None, unrecorded_removal: false }], 1);
    let out = Client::new(p).request(&ToCore::Verify).unwrap();
    assert_eq!(out, vec![FromCore::Ok, FromCore::Verify { records: 2, first_bad: None, removed_before: None, unrecorded_removal: false }]);
    assert_eq!(h.join().unwrap(), vec![ToCore::Verify]);
}

#[test]
fn request_errors_when_socket_missing() {
    let p = sock("missing");
    let e = Client::new(p).request(&ToCore::Status).unwrap_err().to_string();
    assert!(e.contains("vigil-core"), "{e}");
}

#[test]
fn follow_streams_and_reconnects() {
    let p = sock("follow");
    let h = fake_core(&p, vec![FromCore::Ok], 2);
    let rx = Client::new(p).follow(ToCore::Events { limit: 5, follow: true });
    for _ in 0..2 {
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), FromCore::Ok, "one reply per connection, then a reconnect");
    }
    assert_eq!(h.join().unwrap().len(), 2);
}

#[test]
fn request_times_out_when_core_hangs() {
    let p = sock("hang");
    let l = UnixListener::bind(&p).unwrap();
    let hold = std::thread::spawn(move || {
        let (c, _) = l.accept().unwrap();
        std::thread::sleep(Duration::from_secs(8));
        drop(c);
    });
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(Client::new(p).request(&ToCore::Status).is_err());
    });
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(true), "a hung core must not block the caller forever");
    drop(hold);
}

#[test]
fn tui_dump_fails_when_core_is_unreachable() {
    let p = sock("dumpmissing");
    let r = vigil_cli::tui::run::dump_once(&Client::new(p), vigil_cli::tui::app::Tab::Overview, false, false);
    assert!(r.is_err(), "scripts must be able to detect that core is down");
}

#[test]
fn a_user_outside_vigil_view_is_told_how_to_get_access() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        return; // root ignores the mode
    }
    let path = sock("denied");
    let _l = UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let e = format!("{:#}", Client::new(path).request(&ToCore::Status).unwrap_err());
    assert!(e.contains("vigil-view") && e.contains("sudo"), "{e}");
}

#[test]
fn a_one_shot_request_to_a_stalled_core_times_out() {
    // A core that stalls after accepting hung `vigil status`, and with it
    // install.sh, forever (VM fedora45, 2026-12-17).
    let p = sock("stall");
    let l = UnixListener::bind(&p).unwrap();
    let h = std::thread::spawn(move || {
        let (c, _) = l.accept().unwrap();
        std::thread::sleep(Duration::from_secs(3));
        drop(c);
    });
    let t0 = std::time::Instant::now();
    let mut r = vigil_cli::client::open_one_shot(&p, &ToCore::Status, Some(Duration::from_millis(300))).unwrap();
    let e = read_msg::<_, FromCore>(&mut r).unwrap_err();
    assert!(t0.elapsed() < Duration::from_secs(2), "took {:?}: {e}", t0.elapsed());
    h.join().unwrap();
}

#[test]
fn one_shot_timeouts_leave_room_for_slow_requests() {
    use vigil_cli::client::one_shot_timeout;
    assert_eq!(one_shot_timeout(&ToCore::Events { limit: 5, follow: true }), None, "a follow waits for events");
    assert!(one_shot_timeout(&ToCore::Verify).unwrap() >= Duration::from_secs(300), "verify hashes the whole log first");
    assert_eq!(one_shot_timeout(&ToCore::Status), Some(Duration::from_secs(30)));
}

#[test]
fn writes_are_wrapped_with_the_user_behind_pkexec_or_sudo() {
    use vigil_cli::client::wrap_change;
    let env = |pairs: &'static [(&'static str, &'static str)]| move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string());
    let set = ToCore::SetMode { mode: Mode::Enforce };
    assert_eq!(
        wrap_change(set.clone(), env(&[("PKEXEC_UID", "1000"), ("SUDO_UID", "1001")])),
        ToCore::As { uid: 1000, via: "pkexec".into(), req: Box::new(set.clone()) }
    );
    assert_eq!(wrap_change(set.clone(), env(&[("SUDO_UID", "1001")])), ToCore::As { uid: 1001, via: "sudo".into(), req: Box::new(set.clone()) });
    assert_eq!(wrap_change(set.clone(), env(&[])), set, "plain root");
    assert_eq!(wrap_change(set.clone(), env(&[("PKEXEC_UID", "x")])), set, "garbage is ignored");
    assert_eq!(wrap_change(ToCore::Status, env(&[("PKEXEC_UID", "1000")])), ToCore::Status, "reads are never wrapped");
}
