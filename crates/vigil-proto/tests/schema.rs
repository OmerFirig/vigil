// SPDX-License-Identifier: Apache-2.0
use vigil_proto::*;

fn sample_exec() -> Event {
    Event {
        schema: SCHEMA_VERSION.to_string(),
        seq: 1,
        boot_ns: 1000,
        process: ProcessRef {
            pid: 10,
            tid: 10,
            start_time_ns: 5,
            uid: 0,
            gid: 0,
            cgroup_id: 1,
            comm: "bash".into(),
        },
        kind: EventKind::Exec(ExecEvent {
            filename: "./true".into(),
            image: Image {
                path: "/usr/bin/true".into(),
                path_truncated: false,
                file: FileKey { dev: 2049, ino: 42, generation: 7, ctime_sec: 1, ctime_nsec: 2, subvol: 0 },
                flags: FileFlags { unlinked: false, memfd: true, other_mnt_ns: false, sandbox: false },
            },
            interpreter: None,
            argv: vec!["true".into(), "a b".into()],
            argv_truncated: false,
            parent: ProcessKey { pid: 1, start_time_ns: 3 },
            verdict: Verdict::Allowed,
            stdin: Default::default(), stdout: Default::default(),
        }),
    }
}

#[test]
fn exec_event_round_trips() {
    let ev = sample_exec();
    let text = serde_json::to_string(&ev).unwrap();
    let back: Event = serde_json::from_str(&text).unwrap();
    assert_eq!(ev, back);
}

#[test]
fn exec_event_has_pinned_json_shape() {
    let text = serde_json::to_string(&sample_exec()).unwrap();
    for needle in [
        r#""schema":"vigil.event/2""#,
        r#""type":"exec""#,
        r#""verdict":"allowed""#,
        r#""file":{"dev":2049,"ino":42,"generation":7,"ctime_sec":1,"ctime_nsec":2}"#,
        r#""flags":{"unlinked":false,"memfd":true,"other_mnt_ns":false}"#,
        r#""interpreter":null"#,
        r#""argv":["true","a b"]"#,
        r#""parent":{"pid":1,"start_time_ns":3}"#,
    ] {
        assert!(text.contains(needle), "missing {needle} in {text}");
    }
}

#[test]
fn every_fixture_line_parses() {
    let fixture = include_str!("fixtures/events.jsonl");
    let mut kinds = Vec::new();
    for line in fixture.lines().filter(|l| !l.trim().is_empty()) {
        let ev: Event = serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}"));
        let again = serde_json::to_value(&ev).unwrap();
        let orig: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(again, orig, "fixture line does not round-trip");
        kinds.push(match ev.kind {
            EventKind::Exec(_) => "exec",
            EventKind::Connect(_) => "connect",
            EventKind::Bind(_) => "bind",
            EventKind::FileIdentity(_) => "file_identity",
            EventKind::Fork(_) => "fork",
            EventKind::Exit(_) => "exit",
            EventKind::Snapshot(_) => "snapshot",
            EventKind::Listen(_) => "listen",
            EventKind::Listener(_) => "listener",
            EventKind::RawSocket(_) => "raw_socket",
            EventKind::SocketFilter(_) => "socket_filter",
            EventKind::FileAccess(_) => "file_access",
            EventKind::Dns(_) => "dns",
            EventKind::Tls(_) => "tls",
            EventKind::MapDenied(_) => "map_denied",
            EventKind::Tamper(_) => "tamper",
            EventKind::FileChurn(_) => "file_churn",
            EventKind::ModuleLoad(_) => "module_load",
            EventKind::PrivilegeJump(_) => "privilege_jump",
            EventKind::MemoryAccess(_) => "memory_access",
            EventKind::BpfLoad(_) => "bpf_load",
            EventKind::Cgroup(_) => "cgroup",
        });
    }
    for k in ["exec", "connect", "bind", "file_identity", "fork", "exit", "snapshot", "listen", "raw_socket", "socket_filter", "listener", "file_access", "dns", "tls", "map_denied", "file_churn", "module_load", "privilege_jump", "memory_access", "bpf_load", "cgroup"] {
        assert!(kinds.contains(&k), "fixture lacks {k}");
    }
}

#[test]
fn committed_schema_is_current() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../training/schema/event.schema.json");
    let committed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("schema file missing")).unwrap();
    assert_eq!(json_schema(), committed, "run: cargo run -p vigil-proto --bin gen-schema > training/schema/event.schema.json");
}
