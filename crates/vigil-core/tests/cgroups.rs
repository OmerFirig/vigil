// SPDX-License-Identifier: Apache-2.0
use std::os::unix::fs::MetadataExt;
use vigil_core::cgroups::CgroupNames;

#[test]
fn a_cgroup_created_just_after_a_scan_is_found_soon() {
    // A systemd-run service execs right after systemd created its cgroup;
    // its exec must be attributed to the service (test host, 2026-12-09).
    let root = std::env::temp_dir().join(format!("vigil-cg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("system.slice/a.service")).unwrap();
    let mut c = CgroupNames::new(root.clone());
    let a = std::fs::metadata(root.join("system.slice/a.service")).unwrap().ino();
    assert_eq!(c.resolve(a).as_deref(), Some("/system.slice/a.service"));
    std::fs::create_dir_all(root.join("system.slice/b.service")).unwrap();
    let b = std::fs::metadata(root.join("system.slice/b.service")).unwrap().ino();
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert_eq!(c.resolve(b).as_deref(), Some("/system.slice/b.service"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_fresh_lookup_ignores_the_scan_throttle() {
    let root = std::env::temp_dir().join(format!("vigil-cg-fresh-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("system.slice/a.service")).unwrap();
    let mut c = CgroupNames::new(root.clone());
    let a = std::fs::metadata(root.join("system.slice/a.service")).unwrap().ino();
    assert!(c.resolve(a).is_some());
    std::fs::create_dir_all(root.join("system.slice/b.service")).unwrap();
    let b = std::fs::metadata(root.join("system.slice/b.service")).unwrap().ino();
    std::fs::create_dir_all(root.join("user.slice/x.scope")).unwrap();
    let x = std::fs::metadata(root.join("user.slice/x.scope")).unwrap().ino();
    assert_eq!(c.resolve(x), None, "throttled");
    assert_eq!(c.resolve_fresh(x).as_deref(), Some("/user.slice/x.scope"));
    assert_eq!(c.resolve_fresh(b).as_deref(), Some("/system.slice/b.service"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_service_is_found_while_the_scan_is_throttled() {
    // VM test 88 on debian12 (2026-12-22): a second service started within
    // 100 ms of a scan was no service, and its program from /tmp ran on. Any
    // user could keep the scan throttled with cgroups of their own.
    let root = std::env::temp_dir().join(format!("vigil-cg-svc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("system.slice/a.service")).unwrap();
    let mut c = CgroupNames::new(root.clone());
    let ino = |p: &str| std::fs::metadata(root.join(p)).unwrap().ino();
    assert!(c.resolve(ino("system.slice/a.service")).is_some());
    for n in ["system.slice/b.service", "system.slice/system-x.slice/x@1.service", "system.slice/c.service"] {
        std::fs::create_dir_all(root.join(n)).unwrap();
        assert_eq!(c.resolve(ino(n)), Some(format!("/{n}")));
    }
    let _ = std::fs::remove_dir_all(&root);
}
