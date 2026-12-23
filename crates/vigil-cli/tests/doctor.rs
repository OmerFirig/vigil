// SPDX-License-Identifier: Apache-2.0
use std::path::{Path, PathBuf};
use vigil_cli::doctor::{check, Level};

fn root(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vigil-doctor-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn put(root: &Path, rel: &str, text: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

fn healthy(name: &str) -> PathBuf {
    let r = root(name);
    put(&r, "proc/sys/kernel/osrelease", "6.12.38-1-amd64\n");
    put(&r, "sys/kernel/btf/vmlinux", "btf");
    put(&r, "sys/kernel/security/lsm", "lockdown,capability,landlock,yama,apparmor,bpf");
    put(&r, "sys/fs/cgroup/cgroup.controllers", "cpu memory pids\n");
    put(&r, "sys/kernel/security/lockdown", "[none] integrity confidentiality\n");
    r
}

fn level_of(r: &Path, name: &str) -> (Level, String) {
    let c = check(r).into_iter().find(|c| c.name == name).unwrap_or_else(|| panic!("no check {name}"));
    (c.level, format!("{} {}", c.detail, c.fix))
}

#[test]
fn healthy_system_passes() {
    let r = healthy("ok");
    for c in check(&r) {
        assert_eq!(c.level, Level::Ok, "{}: {}", c.name, c.detail);
    }
}

#[test]
fn old_kernel_and_missing_btf_fail() {
    let r = healthy("old");
    put(&r, "proc/sys/kernel/osrelease", "5.15.0-91-generic\n");
    std::fs::remove_file(r.join("sys/kernel/btf/vmlinux")).unwrap();
    assert_eq!(level_of(&r, "kernel").0, Level::Fail);
    assert_eq!(level_of(&r, "btf").0, Level::Fail);
}

#[test]
fn inactive_bpf_lsm_warns_with_the_exact_fix() {
    let r = healthy("nolsm");
    put(&r, "sys/kernel/security/lsm", "lockdown,capability,landlock,yama,apparmor");
    let (lvl, text) = level_of(&r, "bpf_lsm");
    assert_eq!(lvl, Level::Warn);
    assert!(text.contains("lsm=lockdown,capability,landlock,yama,apparmor,bpf"), "{text}");
    assert!(text.contains("connect"), "say what stops working: {text}");
}

#[test]
fn cgroup_v1_and_confidentiality_lockdown() {
    let r = healthy("v1");
    std::fs::remove_file(r.join("sys/fs/cgroup/cgroup.controllers")).unwrap();
    put(&r, "sys/kernel/security/lockdown", "none integrity [confidentiality]\n");
    assert_eq!(level_of(&r, "cgroup_v2").0, Level::Warn);
    assert_eq!(level_of(&r, "lockdown").0, Level::Fail);
    let r = healthy("integrity");
    put(&r, "sys/kernel/security/lockdown", "none [integrity] confidentiality\n");
    assert_eq!(level_of(&r, "lockdown").0, Level::Ok);
}

#[test]
fn unreadable_lsm_list_is_a_warning_not_a_crash() {
    let r = healthy("nosecfs");
    std::fs::remove_file(r.join("sys/kernel/security/lsm")).unwrap();
    std::fs::remove_file(r.join("sys/kernel/security/lockdown")).unwrap();
    assert_eq!(level_of(&r, "bpf_lsm").0, Level::Warn);
    assert_eq!(level_of(&r, "lockdown").0, Level::Ok, "no lockdown file: lockdown is not built in");
}

#[test]
fn doctor_text_escapes_what_it_read_from_the_system() {
    use vigil_cli::doctor::{render_checks, Check};
    let c = Check { name: "lsm", level: Level::Warn, detail: "lsm list: \u{1b}]0;pwned\u{7}".into(), fix: "\u{1b}[2J".into() };
    let out = render_checks(&[c]);
    assert!(out.starts_with("WARN lsm"), "{out}");
    assert!(!out.contains('\u{1b}') && !out.contains('\u{7}'), "{out:?}");
}

#[test]
fn a_service_of_vigil_that_does_not_run_is_told() {
    let r = root("services");
    let find = || check(&r).into_iter().find(|c| c.name == "services");
    assert!(find().is_none(), "Vigil is not installed here");
    let wants = r.join("etc/systemd/system/multi-user.target.wants");
    let run = |slice: &str, unit: &str| {
        let d = r.join("sys/fs/cgroup").join(slice).join(unit);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
    };
    std::fs::create_dir_all(&wants).unwrap();
    for u in ["vigil-sensor", "vigil-responder", "vigil-core", "vigil-scan", "vigil-execgate"] {
        std::fs::write(wants.join(format!("{u}.service")), "").unwrap();
    }
    for u in ["vigil-sensor", "vigil-responder", "vigil-core"] {
        run("vigil.slice", &format!("{u}.service"));
    }
    let c = find().unwrap();
    assert_eq!(c.level, Level::Warn);
    assert!(c.detail.contains("vigil-scan") && c.detail.contains("vigil-execgate") && !c.detail.contains("vigil-core"), "{c:?}");
    assert!(c.fix.contains("journalctl -u vigil-scan"), "{c:?}");
    run("vigil.slice", "vigil-scan.service");
    run("system.slice", "vigil-execgate.service");
    assert_eq!(find().unwrap().level, Level::Ok);
}
