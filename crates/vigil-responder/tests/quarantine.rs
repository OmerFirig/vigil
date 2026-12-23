// SPDX-License-Identifier: Apache-2.0
//! File quarantine (phase 2G): taken out of a user-writable directory into
//! the responder's store, restored on undo.
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use vigil_responder::quarantine::{allowed, CgroupView, Quarantine};

fn dirs(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let base = std::env::temp_dir().join(format!("vigil-q-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("work")).unwrap();
    (base.join("work"), base.join("store"))
}

#[test]
fn a_file_is_taken_and_restored_with_its_mode() {
    let (work, store) = dirs("round");
    let p = work.join("payload");
    std::fs::write(&p, b"evil bytes").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ino = std::fs::metadata(&p).unwrap().ino();
    let q = Quarantine::new(&store).unwrap();
    let s = q.take("a-1-0", p.to_str().unwrap(), ino, None, &CgroupView::default()).unwrap();
    assert!(!p.exists(), "the original is gone");
    let kept = std::fs::metadata(&s.stored).unwrap();
    assert_eq!(kept.permissions().mode() & 0o777, 0o400, "stored read-only, never executable");
    assert_eq!(std::fs::read(&s.stored).unwrap(), b"evil bytes");
    assert_eq!(s.sha256.len(), 64);
    q.restore(&s, &CgroupView::default()).unwrap();
    assert_eq!(std::fs::read(&p).unwrap(), b"evil bytes");
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o755);
    assert!(!s.stored.exists(), "the stored copy is removed after the restore");
}

#[test]
fn a_replaced_file_is_not_taken() {
    let (work, store) = dirs("swap");
    let p = work.join("payload");
    std::fs::write(&p, b"x").unwrap();
    let ino = std::fs::metadata(&p).unwrap().ino();
    std::fs::remove_file(&p).unwrap();
    std::fs::write(work.join("other"), b"y").unwrap(); // keeps the old inode from being reused
    std::fs::write(&p, b"innocent").unwrap();
    let q = Quarantine::new(&store).unwrap();
    assert!(q.take("a-1-0", p.to_str().unwrap(), ino, None, &CgroupView::default()).is_err());
    assert_eq!(std::fs::read(&p).unwrap(), b"innocent", "untouched");
}

#[test]
fn symlinks_system_paths_and_relative_paths_are_refused() {
    let (work, store) = dirs("refuse");
    let target = work.join("t");
    std::fs::write(&target, b"x").unwrap();
    symlink(&target, work.join("link")).unwrap();
    let q = Quarantine::new(&store).unwrap();
    let ino = std::fs::metadata(&target).unwrap().ino();
    assert!(q.take("a-1", work.join("link").to_str().unwrap(), ino, None, &CgroupView::default()).is_err(), "a symlink is never followed");
    assert!(target.exists());
    for p in ["/usr/bin/true", "/etc/passwd", "relative/x", "/tmp/../etc/passwd", "/lib/x"] {
        assert!(!allowed(p), "{p}");
    }
    assert!(allowed("/tmp/x") && allowed("/var/tmp/.h/x") && allowed("/home/u/x") && allowed("/dev/shm/x"));
}

#[test]
fn a_restore_never_overwrites_what_is_there_now() {
    let (work, store) = dirs("noclobber");
    let p = work.join("payload");
    std::fs::write(&p, b"evil").unwrap();
    let ino = std::fs::metadata(&p).unwrap().ino();
    let q = Quarantine::new(&store).unwrap();
    let s = q.take("a-1-0", p.to_str().unwrap(), ino, None, &CgroupView::default()).unwrap();
    std::fs::write(&p, b"new file").unwrap();
    assert!(q.restore(&s, &CgroupView::default()).is_err());
    assert_eq!(std::fs::read(&p).unwrap(), b"new file");
    assert!(s.stored.exists(), "kept for a later restore");
}

// ---- Review 2026-12-10 (C1, I1, M1, M4) ----------------------------------

#[test]
fn a_symlinked_directory_on_the_way_is_never_followed() {
    // C1: only the last component was checked; /tmp/d -> / made root write
    // into /etc on restore.
    let (work, store) = dirs("midlink");
    let real = work.join("real");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::write(real.join("payload"), b"x").unwrap();
    symlink(&real, work.join("d")).unwrap();
    let ino = std::fs::metadata(real.join("payload")).unwrap().ino();
    let q = Quarantine::new(&store).unwrap();
    assert!(q.take("a-1", work.join("d/payload").to_str().unwrap(), ino, None, &CgroupView::default()).is_err());
    assert!(real.join("payload").exists());
}

#[test]
fn a_restore_goes_only_into_the_same_directory() {
    // C1: the attacker swaps the directory for a symlink to /etc (or for
    // another directory) before the owner undoes the quarantine.
    let (work, store) = dirs("swapdir");
    let d = work.join("d");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("payload"), b"evil").unwrap();
    let ino = std::fs::metadata(d.join("payload")).unwrap().ino();
    let q = Quarantine::new(&store).unwrap();
    let s = q.take("a-1", d.join("payload").to_str().unwrap(), ino, None, &CgroupView::default()).unwrap();
    let victim = work.join("victim");
    std::fs::create_dir_all(&victim).unwrap();
    std::fs::rename(&d, work.join("old")).unwrap();
    symlink(&victim, &d).unwrap();
    assert!(q.restore(&s, &CgroupView::default()).is_err(), "a symlinked directory");
    assert!(!victim.join("payload").exists(), "nothing written through the link");
    std::fs::remove_file(&d).unwrap();
    std::fs::create_dir_all(&d).unwrap();
    assert!(q.restore(&s, &CgroupView::default()).is_err(), "another directory with the same name");
    assert!(!d.join("payload").exists());
    std::fs::remove_dir(&d).unwrap();
    std::fs::rename(work.join("old"), &d).unwrap();
    q.restore(&s, &CgroupView::default()).unwrap();
    assert_eq!(std::fs::read(d.join("payload")).unwrap(), b"evil");
}

#[test]
fn a_failed_restore_leaves_no_empty_file() {
    // M1.
    let (work, store) = dirs("emptyleft");
    let p = work.join("payload");
    std::fs::write(&p, b"evil").unwrap();
    let ino = std::fs::metadata(&p).unwrap().ino();
    let q = Quarantine::new(&store).unwrap();
    let s = q.take("a-1", p.to_str().unwrap(), ino, None, &CgroupView::default()).unwrap();
    std::fs::remove_file(&s.stored).unwrap();
    assert!(q.restore(&s, &CgroupView::default()).is_err());
    assert!(!p.exists(), "an empty file was left behind");
}

#[test]
fn the_store_has_a_budget() {
    // I1: a growing or huge payload must not fill the disk.
    let (work, store) = dirs("budget");
    let q = Quarantine::new(&store).unwrap().with_budget(10);
    let p = work.join("big");
    std::fs::write(&p, b"0123456789abcdef").unwrap();
    let ino = std::fs::metadata(&p).unwrap().ino();
    assert!(q.take("a-1", p.to_str().unwrap(), ino, None, &CgroupView::default()).is_err());
    assert!(p.exists());
}

#[test]
fn root_s_home_is_not_user_writable() {
    // M4.
    assert!(!allowed("/root/.ssh/authorized_keys"));
}

#[test]
fn a_namespace_pid_must_be_a_system_service() {
    // Audit 2026-12-11 I-3: a compromised core named any process (one
    // that chrooted into a tree whose `tmp` links to /etc) and root
    // deleted files outside the user-writable roots.
    let (work, store) = dirs("nspid");
    let p = work.join("payload");
    std::fs::write(&p, b"x").unwrap();
    let ino = std::fs::metadata(&p).unwrap().ino();
    let q = Quarantine::new(&store).unwrap();
    let e = q.take("a-1-0", p.to_str().unwrap(), ino, Some(std::process::id()), &CgroupView::default()).unwrap_err();
    assert!(format!("{e:#}").contains("system service"), "{e:#}");
    assert!(p.exists(), "nothing taken");
    assert!(vigil_responder::quarantine::service_cgroup("0::/system.slice/nginx.service\n"));
    assert!(vigil_responder::quarantine::service_cgroup("0::/system.slice/php-fpm.service/.control\n"));
    assert!(!vigil_responder::quarantine::service_cgroup("0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n"));
    assert!(!vigil_responder::quarantine::service_cgroup("0::/system.slice/docker-abc.scope\n"));
}

#[test]
fn a_frozen_process_is_judged_by_the_cgroup_it_came_from() {
    // VM fedora45 2026-12-17: the freeze moves the process into Vigil's
    // quarantine cgroup before the file is taken, so its current cgroup
    // is never the service's. Under Delegate=yes that cgroup is inside
    // vigil-responder.service and passed the service check for any frozen
    // process.
    use vigil_responder::quarantine::attested_service;
    let delegated = CgroupView {
        quarantine: "/system.slice/vigil-responder.service/quarantine".into(),
        own_unit: Some("/system.slice/vigil-responder.service".into()),
        origins: vec![(42, "/system.slice/vt-ptmp.service".into()), (43, "/user.slice/user-1000.slice/session-2.scope".into())],
    };
    assert!(attested_service(&delegated, 42, "0::/system.slice/vigil-responder.service/quarantine/8\n"));
    assert!(!attested_service(&delegated, 43, "0::/system.slice/vigil-responder.service/quarantine/8\n"), "a frozen session process");
    assert!(!attested_service(&delegated, 44, "0::/system.slice/vigil-responder.service/quarantine/8\n"), "in quarantine without a record");
    assert!(!attested_service(&delegated, 45, "0::/system.slice/vigil-responder.service/responder\n"), "the responder's own unit");
    assert!(attested_service(&delegated, 46, "0::/system.slice/nginx.service\n"));
    assert!(!attested_service(&delegated, 47, "0::/user.slice/user-1000.slice/session-2.scope\n"));
    let plain = CgroupView { quarantine: "/vigil/quarantine".into(), own_unit: None, origins: vec![(42, "/system.slice/vt-ptmp.service".into())] };
    assert!(attested_service(&plain, 42, "0::/vigil/quarantine/8\n"));
    assert!(!attested_service(&plain, 42, "0::/vigil/quarantinex/8\n"), "a sibling with a longer name is not the quarantine");
}
