// SPDX-License-Identifier: Apache-2.0
use std::io::{BufReader, Cursor};
use vigil_proto::ipc::*;
use vigil_proto::*;

fn key() -> FileKey {
    FileKey { dev: 1, ino: 2, generation: 3, ctime_sec: 4, ctime_nsec: 5, subvol: 0 }
}

fn event() -> Event {
    Event {
        schema: SCHEMA_VERSION.into(),
        seq: 1,
        boot_ns: 2,
        process: ProcessRef { pid: 3, tid: 3, start_time_ns: 4, uid: 0, gid: 0, cgroup_id: 5, comm: "sh".into() },
        kind: EventKind::Fork(ForkEvent { child: ProcessKey { pid: 6, start_time_ns: 7 }, shares: false }),
    }
}

fn round_trip<T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(msgs: Vec<T>) {
    let mut buf = Vec::new();
    for m in &msgs {
        write_msg(&mut buf, m).unwrap();
    }
    assert_eq!(buf.iter().filter(|&&b| b == b'\n').count(), msgs.len(), "one line per message");
    let mut r = BufReader::new(Cursor::new(buf));
    for m in &msgs {
        let back: T = read_msg(&mut r).unwrap().expect("message");
        assert_eq!(&back, m);
    }
    assert!(read_msg::<_, T>(&mut r).unwrap().is_none());
}

#[test]
fn round_trip_every_message() {
    let procs = vec![ProcessKey { pid: 1, start_time_ns: 2 }];
    round_trip(vec![
        ToSensor::Hello { version: IPC_VERSION.into(), role: Role::Subscriber },
        ToSensor::Hello { version: IPC_VERSION.into(), role: Role::Commander },
        ToSensor::DenyExec { req: 1, file: key() },
        ToSensor::AllowExec { req: 2, file: key() },
        ToSensor::DenyBind { req: 3, proto: Proto::Tcp, port: 80 },
        ToSensor::AllowBind { req: 4, proto: Proto::Udp, port: 53 },
        ToSensor::Listeners { req: 5 },
    ]);
    round_trip(vec![
        FromSensor::Event { event: event() },
        FromSensor::Drops { total: 9 },
        FromSensor::Health { drops_bulk: 3, drops_critical: 1, lag_ms: 2500, away: 4 },
        FromSensor::Ack { req: 1, error: None },
        FromSensor::Ack { req: 2, error: Some("not authorised".into()) },
    ]);
    let actions = vec![
        Action::FreezeProcess { targets: procs.clone(), scripts: vec![] },
        Action::KillProcessTree { targets: procs.clone() },
        Action::DenyExec { file: key() },
        Action::DenyBind { proto: Proto::Tcp, port: 4444 },
        Action::BlockPort { proto: Proto::Udp, port: 5353 },
    ];
    let mut to_resp = vec![ToResponder::Hello { version: IPC_VERSION.into() }];
    for (i, a) in actions.iter().enumerate() {
        to_resp.push(ToResponder::Execute { expires_in_secs: None, action_id: format!("a-{i}"), case: 7, decision_seq: 8, action: a.clone() });
    }
    to_resp.extend([
        ToResponder::Undo { action_id: "a-1".into() },
        ToResponder::ThawAll { keep_cases: vec![1, 2] },
        ToResponder::Active,
    ]);
    round_trip(to_resp);
    round_trip(vec![
        FromResponder::Done { action_id: "a".into(), undo: Some("u".into()), error: None },
        FromResponder::Undone { action_id: "a".into(), error: Some("irreversible".into()) },
        FromResponder::ActiveActions { actions: vec![ActiveAction { action_id: "a".into(), case: 1, action: actions[0].clone() }] },
    ]);
    round_trip(vec![
        ToCore::Hello { version: IPC_VERSION.into() },
        ToCore::Status,
        ToCore::Events { limit: 10, follow: true },
        ToCore::Cases,
        ToCore::Case { id: 3 },
        ToCore::Decisions { limit: 5, follow: false },
        ToCore::Verify,
        ToCore::Undo { action_id: Some("a".into()), case: None },
        ToCore::SetMode { mode: Mode::Enforce },
        ToCore::PanicOff,
        ToCore::Ports,
    ]);
    round_trip(vec![
        FromCore::Status {
            status: StatusReport { options: Default::default(), held: 0, ceiling: "remediate".into(), last_seq: 0,
                mode: Mode::Shadow,
                profile: "desktop".into(),
                processes: vec![ProcStat { name: "vigil-core".into(), pid: 9, rss_kb: 1000, cpu_percent: 0.5 }],
                events_per_sec: 3.5,
                drops: 0,
                open_cases: 1,
                watched_files: 0,
                watch_overflow: vec![],
                drops_critical: 0,
                lag_ms: 0,
            },
        },
        FromCore::Event { event: event() },
        FromCore::Cases { cases: vec![CaseSummary { id: 1, severity: "critical".into(), rules: vec!["r".into()], actions: 2, updated: "t".into() }] },
        FromCore::Case { case: serde_json::json!({"id": 1}) },
        FromCore::Decision { record: serde_json::json!({"seq": 1}) },
        FromCore::Verify { records: 3, first_bad: Some(2), removed_before: Some(4), unrecorded_removal: false },
        FromCore::Ports {
            ports: vec![PortEntry {
                proto: Proto::Tcp,
                addr: "::".parse().unwrap(),
                port: 8080,
                class: "unexpected".into(),
                exe: Some("/usr/bin/python3".into()),
                pids: vec![7],
                uid: 1000,
                blocked: false,
            }],
        },
        FromCore::Ok,
        FromCore::Error { message: "root required".into() },
    ]);
}

#[test]
fn messages_are_tagged_with_msg() {
    let mut buf = Vec::new();
    write_msg(&mut buf, &ToCore::SetMode { mode: Mode::Shadow }).unwrap();
    assert_eq!(String::from_utf8(buf).unwrap(), "{\"msg\":\"set_mode\",\"mode\":\"shadow\"}\n");
}

#[test]
fn read_msg_eof_is_none() {
    let mut r = BufReader::new(Cursor::new(Vec::new()));
    assert!(read_msg::<_, ToCore>(&mut r).unwrap().is_none());
}

#[test]
fn oversized_line_is_invalid_data() {
    let mut line = vec![b'x'; MAX_LINE + 1];
    line.push(b'\n');
    let mut r = BufReader::new(Cursor::new(line));
    let err = read_msg::<_, ToCore>(&mut r).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn garbage_is_invalid_data() {
    let mut r = BufReader::new(Cursor::new(b"{not json}\n".to_vec()));
    assert_eq!(read_msg::<_, ToCore>(&mut r).unwrap_err().kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn verify_reply_without_removed_before_still_parses() {
    let v: FromCore = serde_json::from_str(r#"{"msg":"verify","records":3,"first_bad":null}"#).unwrap();
    assert_eq!(v, FromCore::Verify { records: 3, first_bad: None, removed_before: None, unrecorded_removal: false });
}

#[test]
fn messages_from_a_newer_peer_are_skipped_not_fatal() {
    // During an upgrade core and sensor may differ by a release: an unknown
    // message must not break the connection (review 1G m3).
    assert_eq!(serde_json::from_str::<FromSensor>(r#"{"msg":"from_the_future","x":1}"#).unwrap(), FromSensor::Unknown);
    assert_eq!(serde_json::from_str::<FromCore>(r#"{"msg":"from_the_future"}"#).unwrap(), FromCore::Unknown);
    assert_eq!(serde_json::from_str::<FromResponder>(r#"{"msg":"from_the_future","a":[1]}"#).unwrap(), FromResponder::Unknown);
    // A known message with a bad body is still an error, not Unknown.
    assert!(serde_json::from_str::<FromSensor>(r#"{"msg":"ack","req":"x"}"#).is_err());
    assert!(serde_json::from_str::<FromCore>(r#"{"msg":"error"}"#).is_err());
    // Requests stay strict: an unknown request is refused.
    assert!(serde_json::from_str::<ToCore>(r#"{"msg":"from_the_future"}"#).is_err());
}
