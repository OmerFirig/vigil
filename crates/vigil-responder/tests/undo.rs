// SPDX-License-Identifier: Apache-2.0
use std::os::unix::fs::PermissionsExt;
use vigil_proto::ipc::Action;
use vigil_proto::*;
use vigil_responder::cgroup::FrozenState;
use vigil_responder::undo::*;

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("vigil-undo-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn k(pid: u32) -> ProcessKey {
    ProcessKey { pid, start_time_ns: 5 }
}

fn frozen(id: &str, case: u64) -> UndoRecord {
    UndoRecord {
        action_id: id.into(),
        case,
        action: Action::FreezeProcess { targets: vec![k(1)], scripts: vec![] },
        state: UndoState::Frozen(FrozenState { case, moved: vec![(k(1), "/user.slice/x.scope".into())] }),
        boot_id: String::new(),
        expires_unix: None,
        expires_boot_ns: None,
    }
}

#[test]
fn undo_store_round_trip_and_modes() {
    let d = dir("rt");
    let s = UndoStore::open(&d).unwrap();
    let r = frozen("a-1", 7);
    s.put(&r).unwrap();
    assert_eq!(s.get("a-1").unwrap(), Some(r));
    assert_eq!(s.get("missing").unwrap(), None);
    assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(std::fs::metadata(d.join("a-1.json")).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn hostile_action_ids_are_refused() {
    let s = UndoStore::open(&dir("ids")).unwrap();
    for bad in ["../x", "a/b", "", ".", "a b"] {
        assert!(s.put(&frozen(bad, 1)).is_err(), "{bad:?}");
        assert!(s.get(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn active_lists_only_not_undone() {
    let s = UndoStore::open(&dir("active")).unwrap();
    s.put(&frozen("a-1", 1)).unwrap();
    s.put(&frozen("a-2", 2)).unwrap();
    s.put(&UndoRecord { action_id: "a-3".into(), case: 2, action: Action::KillProcessTree { targets: vec![k(1)] }, state: UndoState::Killed, boot_id: String::new(), expires_unix: None, expires_boot_ns: None }).unwrap();
    s.put(&UndoRecord {
        action_id: "a-4".into(),
        case: 3,
        action: Action::DenyBind { proto: Proto::Tcp, port: 1 },
        state: UndoState::Denied,
        boot_id: String::new(),
        expires_unix: None,
        expires_boot_ns: None,
    })
    .unwrap();
    s.remove("a-1").unwrap();
    let mut ids: Vec<String> = s.active().unwrap().into_iter().map(|r| r.action_id).collect();
    ids.sort();
    assert_eq!(ids, vec!["a-2".to_string(), "a-4".into()], "undone and irreversible records are not active");
}

#[test]
fn killed_undo_is_error() {
    let r = UndoRecord { action_id: "a".into(), case: 1, action: Action::KillProcessTree { targets: vec![k(1)] }, state: UndoState::Killed, boot_id: String::new(), expires_unix: None, expires_boot_ns: None };
    let e = r.reversible().unwrap_err().to_string();
    assert!(e.contains("irreversible"), "{e}");
    assert!(frozen("b", 1).reversible().is_ok());
}

#[test]
fn undo_store_refuses_symlinked_dir() {
    let real = dir("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = dir("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(UndoStore::open(&link).is_err(), "a symlinked undo directory could redirect root writes");
}
