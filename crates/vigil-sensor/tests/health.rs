// SPDX-License-Identifier: Apache-2.0
use vigil_proto::{Event, EventKind, ExitEvent, ProcessRef, SCHEMA_VERSION};

fn at(boot_ns: u64) -> Event {
    Event {
        schema: SCHEMA_VERSION.into(),
        seq: 0,
        boot_ns,
        process: ProcessRef { pid: 1, tid: 1, uid: 0, gid: 0, comm: "x".into(), cgroup_id: 0, start_time_ns: 0 },
        kind: EventKind::Exit(ExitEvent { exit_code: 0 }),
    }
}

#[test]
fn lag_is_the_age_of_the_oldest_event() {
    use vigil_sensor::loader::max_lag_ns;
    let mut c = vigil_runtime::clock::AwakeClock::starting_at(10_000, 10_000);
    assert_eq!(max_lag_ns(&c, &[at(9_000), at(4_000), at(9_900)]), 6_000);
    assert_eq!(max_lag_ns(&c, &[]), 0);
    assert_eq!(max_lag_ns(&c, &[at(12_000)]), 0, "clock skew is not lag");
    // An hour asleep between the event and the read.
    let hour = 3_600_000_000_000;
    c.tick_at(20_000 + hour, 20_000);
    assert_eq!(max_lag_ns(&c, &[at(9_000)]), 11_000);
}

#[test]
fn critical_events_keep_queue_headroom_and_are_counted_apart() {
    use vigil_sensor::serve::{admits, is_critical_event, MAX_QUEUE};
    // Review I1: bulk events stop at 90 %, critical ones only when full.
    assert!(admits(MAX_QUEUE * 9 / 10 - 1, false));
    assert!(!admits(MAX_QUEUE * 9 / 10, false));
    assert!(admits(MAX_QUEUE - 1, true));
    assert!(!admits(MAX_QUEUE, true));
    assert!(!is_critical_event(&at(1).kind), "exit is bulk");
    let mut ex = at(1);
    ex.kind = EventKind::FileAccess(vigil_proto::FileAccessEvent {
        file: vigil_proto::FileKey { dev: 1, ino: 2, generation: 0, ctime_sec: 0, ctime_nsec: 0, subvol: 0 },
        path: String::new(),
        class: String::new(),
        write: false, op: Default::default(),
        denied: false,
    });
    assert!(is_critical_event(&ex.kind));
    // Tamper travels on the critical ring too (`is_critical` in the common crate).
    ex.kind = EventKind::Tamper(vigil_proto::TamperEvent { op: vigil_proto::TamperOp::Signal, target_pid: 1, detail: 9 });
    assert!(is_critical_event(&ex.kind), "attacks on Vigil itself are critical");
    assert!(vigil_ebpf_common::is_critical(vigil_ebpf_common::KIND_TAMPER));
}

#[test]
fn sd_notify_sends_ready_to_the_notify_socket() {
    // Review I5: Type=notify, so "active" means the programs are attached.
    use std::os::unix::net::UnixDatagram;
    let p = std::env::temp_dir().join(format!("vigil-notify-{}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    let sock = UnixDatagram::bind(&p).unwrap();
    assert!(vigil_runtime::notify::sd_notify_to(p.to_str().unwrap(), "READY=1"));
    let mut buf = [0u8; 64];
    let n = sock.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"READY=1");
    assert!(!vigil_runtime::notify::sd_notify_to("", "READY=1"), "no socket: nothing to do");
    let _ = std::fs::remove_file(&p);
}
