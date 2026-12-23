// SPDX-License-Identifier: Apache-2.0
use anyhow::Result;
use std::io::BufReader;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use vigil_proto::ipc::*;
use vigil_proto::*;
use vigil_responder::cgroup::FrozenState;
use vigil_responder::daemon::{peer_allowed, Containment, Responder, SensorLink};
use vigil_responder::undo::UndoStore;

#[derive(Clone, Default)]
struct FakeCg {
    calls: Arc<Mutex<Vec<String>>>,
    fail_kill: bool,
}

impl Containment for FakeCg {
    fn freeze(&self, case: u64, targets: &[ProcessKey], _scripts: &[ProcessKey]) -> Result<FrozenState> {
        self.calls.lock().unwrap().push(format!("freeze {case}"));
        Ok(FrozenState { case, moved: targets.iter().map(|k| (*k, "/user.slice".to_string())).collect() })
    }
    fn thaw(&self, st: &FrozenState) -> Result<()> {
        self.calls.lock().unwrap().push(format!("thaw {}", st.case));
        Ok(())
    }
    fn kill(&self, case: u64) -> Result<()> {
        self.calls.lock().unwrap().push(format!("kill {case}"));
        if self.fail_kill {
            anyhow::bail!("processes still present");
        }
        Ok(())
    }
    fn thaw_all(&self, keep: &[u64], known: &[FrozenState]) -> Result<Vec<u64>> {
        let v: Vec<u64> = known.iter().map(|s| s.case).filter(|c| !keep.contains(c)).collect();
        self.calls.lock().unwrap().push(format!("thaw_all keep={keep:?} thawed={v:?}"));
        Ok(v)
    }
}

/// A fake sensor commander socket: acks everything (or fails with `error`).
fn fake_sensor(error: Option<&'static str>) -> (SensorLink, Arc<Mutex<Vec<ToSensor>>>) {
    let (a, b) = UnixStream::pair().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    std::thread::spawn(move || {
        let mut w = b.try_clone().unwrap();
        let mut r = BufReader::new(b);
        while let Ok(Some(m)) = read_msg::<_, ToSensor>(&mut r) {
            let req = match &m {
                ToSensor::DenyExec { req, .. } | ToSensor::AllowExec { req, .. } | ToSensor::DenyBind { req, .. } | ToSensor::AllowBind { req, .. } | ToSensor::DenyNet { req, .. } | ToSensor::AllowNet { req, .. } => *req,
                ToSensor::Hello { .. } | ToSensor::Listeners { .. } | ToSensor::Watch { .. } => {
                    s2.lock().unwrap().push(m);
                    continue;
                }
            };
            s2.lock().unwrap().push(m);
            let _ = write_msg(&mut w, &FromSensor::Ack { req, error: error.map(String::from) });
        }
    });
    (SensorLink::new(a).unwrap(), seen)
}

fn fk() -> FileKey {
    FileKey { dev: 1, ino: 2, generation: 3, ctime_sec: 0, ctime_nsec: 0, subvol: 0 }
}

fn k(pid: u32) -> ProcessKey {
    ProcessKey { pid, start_time_ns: 1 }
}

fn responder(name: &str) -> (Responder<FakeCg>, FakeCg) {
    let d = std::env::temp_dir().join(format!("vigil-respd-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let cg = FakeCg::default();
    (Responder::new(cg.clone(), UndoStore::open(&d).unwrap()), cg)
}

fn commands(seen: &Arc<Mutex<Vec<ToSensor>>>) -> Vec<String> {
    seen.lock()
        .unwrap()
        .iter()
        .filter_map(|m| match m {
            ToSensor::DenyExec { .. } => Some("deny_exec".to_string()),
            ToSensor::AllowExec { .. } => Some("allow_exec".to_string()),
            ToSensor::DenyBind { port, .. } => Some(format!("deny_bind {port}")),
            ToSensor::AllowBind { port, .. } => Some(format!("allow_bind {port}")),
            ToSensor::DenyNet { .. } => Some("deny_net".to_string()),
            ToSensor::AllowNet { .. } => Some("allow_net".to_string()),
            ToSensor::Hello { .. } | ToSensor::Listeners { .. } | ToSensor::Watch { .. } => None,
        })
        .collect()
}

#[test]
fn execute_deny_waits_for_sensor_ack() {
    let (mut r, _) = responder("ack");
    let (link, seen) = fake_sensor(None);
    r.sensor_connected(link);
    let done = r.execute("a-1", 7, Action::DenyExec { file: fk() });
    assert_eq!(done, FromResponder::Done { action_id: "a-1".into(), undo: Some("a-1".into()), error: None });
    assert_eq!(commands(&seen), vec!["deny_exec"]);

    let (mut r, _) = responder("nack");
    let (link, _) = fake_sensor(Some("map full"));
    r.sensor_connected(link);
    let done = r.execute("a-2", 7, Action::DenyBind { proto: Proto::Tcp, port: 80 });
    assert!(matches!(done, FromResponder::Done { undo: None, error: Some(e), .. } if e.contains("map full")));
    assert!(r.active().is_empty(), "a failed deny leaves no record");

    let (mut r, _) = responder("nosensor");
    assert!(matches!(r.execute("a-3", 7, Action::DenyExec { file: fk() }), FromResponder::Done { error: Some(_), .. }));
}

#[test]
fn responder_reapplies_denies_after_sensor_restart() {
    let (mut r, _) = responder("reapply");
    let (link, _) = fake_sensor(None);
    r.sensor_connected(link);
    r.execute("a-1", 7, Action::DenyExec { file: fk() });
    r.execute("a-2", 7, Action::DenyBind { proto: Proto::Tcp, port: 4444 });
    let (link2, seen2) = fake_sensor(None);
    r.sensor_connected(link2);
    let mut got = commands(&seen2);
    got.sort();
    assert_eq!(got, vec!["deny_bind 4444", "deny_exec"]);
}

#[test]
fn rejects_non_core_peer() {
    assert!(peer_allowed(999, 999));
    assert!(!peer_allowed(0, 999), "root is not core");
    assert!(!peer_allowed(1000, 999));
}

#[test]
fn undo_removes_deny_and_record() {
    let (mut r, _) = responder("undo");
    let (link, seen) = fake_sensor(None);
    r.sensor_connected(link);
    r.execute("a-1", 7, Action::DenyBind { proto: Proto::Tcp, port: 4444 });
    assert_eq!(r.undo("a-1"), FromResponder::Undone { action_id: "a-1".into(), error: None });
    assert_eq!(commands(&seen), vec!["deny_bind 4444", "allow_bind 4444"]);
    assert!(r.active().is_empty());
    assert!(matches!(r.undo("a-1"), FromResponder::Undone { error: Some(_), .. }), "unknown action");
}

#[test]
fn freeze_then_undo_thaws() {
    let (mut r, cg) = responder("thaw");
    assert!(matches!(r.execute("a-1", 3, Action::FreezeProcess { targets: vec![k(5)], scripts: vec![] }), FromResponder::Done { undo: Some(_), error: None, .. }));
    assert_eq!(r.active().len(), 1);
    assert_eq!(r.undo("a-1"), FromResponder::Undone { action_id: "a-1".into(), error: None });
    assert_eq!(*cg.calls.lock().unwrap(), vec!["freeze 3", "thaw 3"]);
}

#[test]
fn kill_freezes_first_and_is_irreversible() {
    let (mut r, cg) = responder("kill");
    let done = r.execute("a-1", 4, Action::KillProcessTree { targets: vec![k(5)] });
    assert_eq!(done, FromResponder::Done { action_id: "a-1".into(), undo: None, error: None });
    assert_eq!(*cg.calls.lock().unwrap(), vec!["freeze 4", "kill 4"]);
    assert!(r.active().is_empty());
    assert!(matches!(r.undo("a-1"), FromResponder::Undone { error: Some(e), .. } if e.contains("irreversible")));
}

#[test]
fn kill_after_freeze_drops_the_freeze_record() {
    let (mut r, cg) = responder("kill2");
    r.execute("a-1", 4, Action::FreezeProcess { targets: vec![k(5)], scripts: vec![] });
    r.execute("a-2", 4, Action::KillProcessTree { targets: vec![k(5)] });
    assert_eq!(*cg.calls.lock().unwrap(), vec!["freeze 4", "kill 4"]);
    assert!(r.active().is_empty(), "nothing left to thaw");
}

#[test]
fn thaw_all_keeps_only_listed_cases() {
    let (mut r, _) = responder("thawall");
    r.execute("a-1", 1, Action::FreezeProcess { targets: vec![k(5)], scripts: vec![] });
    r.execute("a-2", 2, Action::FreezeProcess { targets: vec![k(6)], scripts: vec![] });
    r.thaw_all(&[1]);
    let left: Vec<u64> = r.active().iter().map(|a| a.case).collect();
    assert_eq!(left, vec![1]);
}

#[test]
fn startup_reconcile_keeps_recorded_frozen_cases() {
    let (mut r, cg) = responder("reconcile");
    r.execute("a-1", 1, Action::FreezeProcess { targets: vec![k(5)], scripts: vec![] });
    let thawed = r.reconcile();
    assert!(thawed.is_empty());
    assert_eq!(cg.calls.lock().unwrap().last().unwrap(), "thaw_all keep=[1] thawed=[]");
    assert_eq!(r.active().len(), 1, "a frozen case survives a responder or core restart");
}

#[test]
fn failed_kill_keeps_a_freeze_record() {
    let d = std::env::temp_dir().join(format!("vigil-respd-failkill-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let cg = FakeCg { fail_kill: true, ..FakeCg::default() };
    let mut r = Responder::new(cg.clone(), UndoStore::open(&d).unwrap());
    let done = r.execute("a-1", 4, Action::KillProcessTree { targets: vec![k(5)] });
    assert!(matches!(done, FromResponder::Done { error: Some(_), .. }));
    let active = r.active();
    assert_eq!(active.len(), 1, "the frozen tree must stay undoable: {active:?}");
    assert!(matches!(active[0].action, Action::FreezeProcess { .. }));
}

#[test]
fn failed_record_write_thaws_the_freeze() {
    use std::os::unix::fs::PermissionsExt;
    let d = std::env::temp_dir().join(format!("vigil-respd-rofail-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let store = UndoStore::open(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o500)).unwrap();
    let cg = FakeCg::default();
    let mut r = Responder::new(cg.clone(), store);
    let done = r.execute("a-1", 3, Action::FreezeProcess { targets: vec![k(5)], scripts: vec![] });
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    if unsafe { libc::geteuid() } == 0 {
        return; // root ignores the read-only directory
    }
    assert!(matches!(done, FromResponder::Done { error: Some(_), .. }));
    assert_eq!(*cg.calls.lock().unwrap(), vec!["freeze 3", "thaw 3"], "no record, so no frozen processes either");
}

#[derive(Clone, Default)]
struct FakeFw {
    calls: Arc<Mutex<Vec<String>>>,
}

impl vigil_responder::nft::Firewall for FakeFw {
    fn block(&self, proto: Proto, port: u16) -> Result<()> {
        self.calls.lock().unwrap().push(format!("block {proto:?} {port}"));
        Ok(())
    }
    fn unblock(&self, proto: Proto, port: u16) -> Result<()> {
        self.calls.lock().unwrap().push(format!("unblock {proto:?} {port}"));
        Ok(())
    }
    fn remove_all(&self) -> Result<()> {
        self.calls.lock().unwrap().push("remove".into());
        Ok(())
    }
    fn block_addr(&self, (addr, source): (std::net::IpAddr, bool)) -> Result<()> {
        self.calls.lock().unwrap().push(format!("{} {addr}", if source { "ban" } else { "block_addr" }));
        Ok(())
    }
    fn unblock_addr(&self, (addr, source): (std::net::IpAddr, bool)) -> Result<()> {
        self.calls.lock().unwrap().push(format!("{} {addr}", if source { "unban" } else { "unblock_addr" }));
        Ok(())
    }
    fn sync(&self, blocked: &[(Proto, u16)], addrs: &[(std::net::IpAddr, bool)]) -> Result<()> {
        if addrs.is_empty() {
            self.calls.lock().unwrap().push(format!("sync {blocked:?}"));
        } else {
            self.calls.lock().unwrap().push(format!("sync {blocked:?} {addrs:?}"));
        }
        Ok(())
    }
}

fn with_fw(name: &str) -> (Responder<FakeCg>, FakeFw) {
    let (r, _) = responder(name);
    let fw = FakeFw::default();
    (r.with_firewall(Box::new(fw.clone())), fw)
}

#[test]
fn block_port_is_recorded_and_the_table_goes_with_the_last_block() {
    let (mut r, fw) = with_fw("block");
    assert!(matches!(r.execute("a-1", 1, Action::BlockPort { proto: Proto::Tcp, port: 6379 }), FromResponder::Done { undo: Some(_), error: None, .. }));
    r.execute("a-2", 1, Action::BlockPort { proto: Proto::Udp, port: 11211 });
    assert_eq!(r.active().len(), 2);
    assert_eq!(r.undo("a-1"), FromResponder::Undone { action_id: "a-1".into(), error: None });
    assert_eq!(r.undo("a-2"), FromResponder::Undone { action_id: "a-2".into(), error: None });
    assert_eq!(*fw.calls.lock().unwrap(), vec!["block Tcp 6379", "block Udp 11211", "unblock Tcp 6379", "unblock Udp 11211", "remove"]);
}

#[test]
fn reconcile_reapplies_recorded_blocks() {
    let (mut r, fw) = with_fw("reblock");
    r.execute("a-1", 1, Action::BlockPort { proto: Proto::Tcp, port: 8080 });
    fw.calls.lock().unwrap().clear();
    r.reconcile();
    assert_eq!(*fw.calls.lock().unwrap(), vec!["sync [(Tcp, 8080)]"], "after a reboot the kernel table is gone; the record is the truth");
}

#[test]
fn release_all_unblocks_and_drops_block_records() {
    let (mut r, fw) = with_fw("release");
    r.execute("a-1", 1, Action::BlockPort { proto: Proto::Tcp, port: 8080 });
    r.release_firewall();
    assert!(r.active().is_empty());
    assert_eq!(fw.calls.lock().unwrap().last().unwrap(), "remove");
}

#[test]
fn duplicate_blocks_keep_the_port_closed_until_the_last_undo() {
    let (mut r, fw) = with_fw("dupblock");
    r.execute("a-1", 1, Action::BlockPort { proto: Proto::Tcp, port: 8080 });
    r.execute("a-2", 2, Action::BlockPort { proto: Proto::Tcp, port: 8080 });
    fw.calls.lock().unwrap().clear();
    r.undo("a-1");
    assert!(fw.calls.lock().unwrap().is_empty(), "another record still blocks tcp/8080");
    r.undo("a-2");
    assert_eq!(*fw.calls.lock().unwrap(), vec!["unblock Tcp 8080", "remove"]);
}

#[test]
fn sync_rebuilds_every_recorded_block() {
    let (mut r, fw) = with_fw("sync");
    r.sync_firewall();
    assert!(fw.calls.lock().unwrap().is_empty(), "nothing blocked: nothing to sync");
    r.execute("a-1", 1, Action::BlockPort { proto: Proto::Tcp, port: 8080 });
    r.execute("a-2", 1, Action::BlockPort { proto: Proto::Udp, port: 53 });
    fw.calls.lock().unwrap().clear();
    r.sync_firewall();
    assert_eq!(*fw.calls.lock().unwrap(), vec!["sync [(Tcp, 8080), (Udp, 53)]"]);
}

#[test]
fn freezes_from_an_earlier_boot_are_dropped_not_thawed() {
    let d = std::env::temp_dir().join(format!("vigil-respd-boot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let cg = FakeCg::default();
    let mut r = Responder::new(cg.clone(), UndoStore::open(&d).unwrap()).with_boot_id("boot-a".into());
    r.execute("a-1", 1, Action::FreezeProcess { targets: vec![k(5)], scripts: vec![] });
    r.execute("a-2", 1, Action::DenyExec { file: fk() }); // fails (no sensor) — not recorded
    let mut r = Responder::new(cg.clone(), UndoStore::open(&d).unwrap()).with_boot_id("boot-b".into());
    cg.calls.lock().unwrap().clear();
    r.reconcile();
    assert!(r.active().is_empty(), "the frozen processes died with the old boot");
    assert!(!cg.calls.lock().unwrap().iter().any(|c| c.starts_with("thaw ")), "never move a pid from another boot");
}

#[test]
fn blocked_addresses_are_recorded_restored_and_undone() {
    let (mut r, fw) = with_fw("blockaddr");
    let a: std::net::IpAddr = "203.0.113.7".parse().unwrap();
    assert!(matches!(r.execute("a-1", 1, Action::BlockAddr { addr: a }), FromResponder::Done { undo: Some(_), error: None, .. }));
    r.execute("a-2", 1, Action::BlockPort { proto: Proto::Tcp, port: 8080 });
    fw.calls.lock().unwrap().clear();
    r.reconcile();
    assert_eq!(*fw.calls.lock().unwrap(), vec!["sync [(Tcp, 8080)] [(203.0.113.7, false)]"]);
    fw.calls.lock().unwrap().clear();
    r.undo("a-1");
    r.undo("a-2");
    assert_eq!(*fw.calls.lock().unwrap(), vec!["unblock_addr 203.0.113.7", "unblock Tcp 8080", "remove"]);
}

#[test]
fn an_address_can_be_kept_out_and_blocked_at_once() {
    let (mut r, fw) = with_fw("ban");
    let a: std::net::IpAddr = "203.0.113.7".parse().unwrap();
    assert!(matches!(r.execute_with("a-1", 0, Action::BlockSource { addr: a }, Some(60)), FromResponder::Done { undo: Some(_), error: None, .. }));
    r.execute("a-2", 1, Action::BlockAddr { addr: a });
    r.undo("a-2");
    assert_eq!(*fw.calls.lock().unwrap(), ["ban 203.0.113.7", "block_addr 203.0.113.7", "unblock_addr 203.0.113.7"], "each direction on its own");
    let later = boot_ns() + 61_000_000_000;
    assert_eq!(r.expire(std::time::SystemTime::now(), later).len(), 1);
    assert_eq!(fw.calls.lock().unwrap()[3..], ["unban 203.0.113.7", "remove"]);
}

#[test]
fn undoing_one_ipv6_host_keeps_its_64_blocked_for_the_other() {
    // Review 2A M2: IPv6 blocks are /64s.
    let (mut r, fw) = with_fw("v6pair");
    r.execute("a-1", 1, Action::BlockAddr { addr: "2001:db8::1".parse().unwrap() });
    r.execute("a-2", 2, Action::BlockAddr { addr: "2001:db8::2".parse().unwrap() });
    fw.calls.lock().unwrap().clear();
    r.undo("a-1");
    assert!(fw.calls.lock().unwrap().is_empty(), "the /64 is still needed by a-2");
}

// ---- Protected addresses and expiry (phase 2D) ---------------------------

fn with_fw_protecting(name: &str, nets: Vec<(std::net::IpAddr, u8)>) -> (Responder<FakeCg>, FakeFw, std::path::PathBuf) {
    let d = std::env::temp_dir().join(format!("vigil-respd-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let fw = FakeFw::default();
    let r = Responder::new(FakeCg::default(), UndoStore::open(&d).unwrap()).with_firewall(Box::new(fw.clone())).with_protected_addrs(Box::new(move |_| nets.clone()));
    (r, fw, d)
}

#[test]
fn a_protected_address_is_never_blocked() {
    let (mut r, fw, _) = with_fw_protecting("prot4", vec![("198.51.100.0".parse().unwrap(), 24)]);
    let out = r.execute("a-1", 1, Action::BlockAddr { addr: "198.51.100.9".parse().unwrap() });
    let FromResponder::Done { error: Some(e), undo: None, .. } = out else { panic!("{out:?}") };
    assert!(e.contains("protected"), "{e}");
    assert!(fw.calls.lock().unwrap().is_empty());
    assert!(r.active().is_empty());
    assert!(matches!(r.execute("a-2", 1, Action::BlockAddr { addr: "203.0.113.7".parse().unwrap() }), FromResponder::Done { error: None, .. }));
}

#[test]
fn an_ipv6_block_whose_64_covers_a_protected_address_is_refused() {
    let (mut r, _fw, _) = with_fw_protecting("prot6", vec![("2001:db8:0:1::53".parse().unwrap(), 128)]);
    let out = r.execute("a-1", 1, Action::BlockAddr { addr: "2001:db8:0:1::99".parse().unwrap() });
    assert!(matches!(out, FromResponder::Done { error: Some(_), .. }), "{out:?}");
    let out = r.execute("a-2", 1, Action::BlockAddr { addr: "2001:db8:0:2::99".parse().unwrap() });
    assert!(matches!(out, FromResponder::Done { error: None, .. }), "another /64: {out:?}");
}

fn boot_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: valid pointer to a timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

const S: u64 = 1_000_000_000;

#[test]
fn address_blocks_expire_on_the_boot_clock_and_survive_a_restart() {
    let (r, fw, d) = with_fw_protecting("ttl", vec![]);
    let mut r = r.with_boot_id("boot-a".into());
    let wall = std::time::SystemTime::now();
    let boot = boot_ns();
    r.execute_with("a-1", 1, Action::BlockAddr { addr: "203.0.113.7".parse().unwrap() }, Some(60));
    r.execute("a-2", 1, Action::BlockPort { proto: Proto::Tcp, port: 8080 });
    assert!(r.expire(wall, boot + 30 * S).is_empty());
    // Setting the wall clock forward does not end a block early in the same boot.
    assert!(r.expire(wall + std::time::Duration::from_secs(3600), boot + 30 * S).is_empty());
    // A new responder (restart, same boot) reads the expiry from the record.
    let mut r = Responder::new(FakeCg::default(), UndoStore::open(&d).unwrap()).with_firewall(Box::new(fw.clone())).with_boot_id("boot-a".into());
    fw.calls.lock().unwrap().clear();
    let out = r.expire(wall, boot + 61 * S);
    assert_eq!(out, vec![FromResponder::Undone { action_id: "a-1".into(), error: None }]);
    assert_eq!(*fw.calls.lock().unwrap(), vec!["unblock_addr 203.0.113.7"]);
    assert_eq!(r.active().len(), 1, "the port block has no expiry");
}

#[test]
fn after_a_reboot_address_blocks_expire_on_the_wall_clock() {
    let (r, _fw, d) = with_fw_protecting("ttl-reboot", vec![]);
    let mut r = r.with_boot_id("boot-a".into());
    let wall = std::time::SystemTime::now();
    r.execute_with("a-1", 1, Action::BlockAddr { addr: "203.0.113.7".parse().unwrap() }, Some(60));
    let mut r = Responder::new(FakeCg::default(), UndoStore::open(&d).unwrap()).with_firewall(Box::new(FakeFw::default())).with_boot_id("boot-b".into());
    assert!(r.expire(wall + std::time::Duration::from_secs(30), 0).is_empty());
    assert_eq!(r.expire(wall + std::time::Duration::from_secs(61), 0).len(), 1);
}

#[test]
fn notices_wait_in_the_outbox_until_core_can_read_them() {
    // Review M3: expiry notices were dropped while core was disconnected.
    let mut o = vigil_responder::daemon::Outbox::default();
    o.push(FromResponder::Undone { action_id: "a-1".into(), error: None });
    struct Broken;
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("gone"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    assert!(!o.send(&mut Broken), "a failed write keeps the notice");
    let mut buf = Vec::new();
    assert!(o.send(&mut buf));
    assert!(String::from_utf8(buf).unwrap().contains("a-1"));
    assert!(o.is_empty());
}

#[test]
fn quarantine_is_recorded_and_undone() {
    use std::os::unix::fs::MetadataExt;
    let (r, _cg) = responder("quar");
    let base = std::env::temp_dir().join(format!("vigil-respd-quar-files-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let mut r = r.with_quarantine(vigil_responder::quarantine::Quarantine::new(&base.join("store")).unwrap());
    let p = base.join("payload");
    std::fs::write(&p, b"evil").unwrap();
    let file = FileKey { dev: 1, ino: std::fs::metadata(&p).unwrap().ino(), generation: 0, ctime_sec: 0, ctime_nsec: 0, subvol: 0 };
    let out = r.execute("a-1-2", 1, Action::QuarantineFile { file, path: p.to_str().unwrap().into(), pid: None });
    assert!(matches!(out, FromResponder::Done { undo: Some(_), error: None, .. }), "{out:?}");
    assert!(!p.exists());
    assert_eq!(r.active().len(), 1);
    assert!(matches!(r.undo("a-1-2"), FromResponder::Undone { error: None, .. }));
    assert_eq!(std::fs::read(&p).unwrap(), b"evil");
}

#[test]
fn a_start_without_blocks_removes_a_leftover_table() {
    // Review M5: a table from an older layout (input chain) was never
    // rebuilt while no block was recorded, and later blocks used it.
    let (mut r, fw) = with_fw("leftover");
    r.reconcile();
    assert_eq!(*fw.calls.lock().unwrap(), vec!["remove"]);
}

#[test]
fn bind_denies_end_with_the_boot_exec_denies_stay() {
    // Audit 2026-12-11 I-4: a user squatting a database port before it
    // started became a port deny that came back after every reboot.
    let d = std::env::temp_dir().join(format!("vigil-respd-bindboot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let mut r = Responder::new(FakeCg::default(), UndoStore::open(&d).unwrap()).with_boot_id("boot-a".into());
    let (link, _) = fake_sensor(None);
    r.sensor_connected(link);
    r.execute("a-1", 7, Action::DenyExec { file: fk() });
    r.execute("a-2", 7, Action::DenyBind { proto: Proto::Tcp, port: 5432 });
    let mut r = Responder::new(FakeCg::default(), UndoStore::open(&d).unwrap()).with_boot_id("boot-b".into());
    r.reconcile();
    let (link, seen) = fake_sensor(None);
    r.sensor_connected(link);
    assert_eq!(commands(&seen), vec!["deny_exec"], "the file stays denied; the port is free again");
    assert_eq!(r.active().len(), 1);
}

#[test]
fn a_program_stays_off_the_network_until_it_is_undone_also_after_a_new_sensor() {
    let (mut r, _) = responder("net");
    let (link, seen) = fake_sensor(None);
    r.sensor_connected(link);
    let action = Action::DenyNet { file: fk(), path: "/usr/bin/x".into() };
    assert!(matches!(r.execute("n-1-0", 0, action), FromResponder::Done { error: None, undo: Some(_), .. }));
    assert_eq!(commands(&seen), ["deny_net"]);
    let (link, seen) = fake_sensor(None);
    r.sensor_connected(link);
    assert_eq!(commands(&seen), ["deny_net"], "applied again");
    assert!(matches!(r.undo("n-1-0"), FromResponder::Undone { error: None, .. }));
    assert_eq!(commands(&seen), ["deny_net", "allow_net"]);
}

#[test]
fn vital_processes_are_never_frozen_whoever_asks() {
    // A core that was taken over must not stop systemd or Vigil itself.
    let dir = std::env::temp_dir().join(format!("vigil-resp-vital-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cg = FakeCg::default();
    let mut r = Responder::new(cg.clone(), UndoStore::open(&dir).unwrap()).with_vital(Box::new(|pid| (pid == 1).then(|| "it is PID 1".to_string())));
    let key = |pid| ProcessKey { pid, start_time_ns: 5 };
    let exec = |id: &str, action| ToResponder::Execute { action_id: id.into(), case: 7, decision_seq: 1, action, expires_in_secs: None };
    for (id, a) in [
        ("a", Action::FreezeProcess { targets: vec![key(50), key(1)], scripts: vec![] }),
        ("b", Action::FreezeProcess { targets: vec![key(50)], scripts: vec![key(1)] }),
        ("c", Action::KillProcessTree { targets: vec![key(1)] }),
    ] {
        let out = r.handle(exec(id, a));
        assert!(matches!(&out, Some(FromResponder::Done { undo: None, error: Some(e), .. }) if e.contains("PID 1")), "{out:?}");
    }
    assert!(cg.calls.lock().unwrap().is_empty(), "nothing was touched");
    let out = r.handle(exec("d", Action::FreezeProcess { targets: vec![key(50)], scripts: vec![] }));
    assert!(matches!(&out, Some(FromResponder::Done { error: None, .. })), "{out:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vital_is_what_the_system_says() {
    use vigil_responder::vital::why_vital;
    let dir = std::env::temp_dir().join(format!("vigil-vital-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (proc, sessions) = (dir.join("proc"), dir.join("sessions"));
    for (pid, cg) in [(50, "/user.slice/user-1000.slice/session-2.scope"), (60, "/vigil.slice/vigil-core.service"), (61, "/vigil.slice/vigil-responder.service/responder"), (62, "/vigil.slice/vigil-responder.service/quarantine/7"), (63, "/user.slice/evil/vigil-core.service"), (70, "/user.slice/user-1000.slice/session-2.scope")] {
        std::fs::create_dir_all(proc.join(pid.to_string())).unwrap();
        std::fs::write(proc.join(pid.to_string()).join("cgroup"), format!("0::{cg}\n")).unwrap();
    }
    std::fs::create_dir_all(&sessions).unwrap();
    std::fs::write(sessions.join("2"), "UID=1000\nLEADER=70\n").unwrap();
    let vital = |pid| why_vital(pid, &proc, &sessions).is_some();
    let got: Vec<u32> = [1, 50, 60, 61, 62, 63, 70, 99].into_iter().filter(|p| vital(*p)).collect();
    assert_eq!(got, [1, 60, 61, 70], "systemd, Vigil's daemons, the login; not what Vigil froze, nor a cgroup named like Vigil");
    let _ = std::fs::remove_dir_all(&dir);
}
