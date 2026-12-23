// SPDX-License-Identifier: Apache-2.0
//! `vigil doctor`: which kernel features Vigil needs are present. Support is
//! defined by kernel features, not by a list of distributions.

use serde::Serialize;
use std::path::Path;

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub level: Level,
    pub detail: String,
    /// What to do about it (empty when nothing is needed).
    pub fix: String,
}

/// Oldest kernel the eBPF programs are verified on.
pub const MIN_KERNEL: (u32, u32) = (6, 1);

fn read(root: &Path, rel: &str) -> Option<String> {
    std::fs::read_to_string(root.join(rel)).ok()
}

fn kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut it = release.trim().split(|c: char| !c.is_ascii_digit());
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

fn ok(name: &'static str, detail: impl Into<String>) -> Check {
    Check { name, level: Level::Ok, detail: detail.into(), fix: String::new() }
}

/// Runs every check against the filesystem under `root` (`/` normally).
pub fn check(root: &Path) -> Vec<Check> {
    let mut out = Vec::new();

    let release = read(root, "proc/sys/kernel/osrelease").unwrap_or_default();
    out.push(match kernel_version(&release) {
        Some(v) if v >= MIN_KERNEL => ok("kernel", format!("Linux {}", release.trim())),
        _ => Check {
            name: "kernel",
            level: Level::Fail,
            detail: format!("Linux {} is older than {}.{} (or unknown)", release.trim(), MIN_KERNEL.0, MIN_KERNEL.1),
            fix: format!("use a kernel >= {}.{}", MIN_KERNEL.0, MIN_KERNEL.1),
        },
    });

    out.push(if root.join("sys/kernel/btf/vmlinux").exists() {
        ok("btf", "kernel BTF present (/sys/kernel/btf/vmlinux)")
    } else {
        Check {
            name: "btf",
            level: Level::Fail,
            detail: "no kernel BTF: the eBPF programs cannot be relocated for this kernel".into(),
            fix: "use a kernel built with CONFIG_DEBUG_INFO_BTF=y (all major distributions ship one)".into(),
        }
    });

    out.push(match read(root, "sys/kernel/security/lsm") {
        Some(l) if l.trim().split(',').any(|m| m == "bpf") => ok("bpf_lsm", format!("active LSMs: {}", l.trim())),
        Some(l) => Check {
            name: "bpf_lsm",
            level: Level::Warn,
            detail: "the BPF LSM is not active: exec, fork and exit are still seen, but connect/bind events and every kernel deny (exec, bind) do not work".into(),
            fix: format!("add `lsm={},bpf` to the kernel command line (bootloader), then reboot", l.trim()),
        },
        None => Check {
            name: "bpf_lsm",
            level: Level::Warn,
            detail: "cannot read /sys/kernel/security/lsm (securityfs not mounted?)".into(),
            fix: "mount securityfs, or check `cat /sys/kernel/security/lsm` as root".into(),
        },
    });

    out.push(if root.join("sys/fs/cgroup/cgroup.controllers").exists() {
        ok("cgroup_v2", "unified cgroup hierarchy (cgroup v2)")
    } else {
        Check {
            name: "cgroup_v2",
            level: Level::Warn,
            detail: "no cgroup v2 at /sys/fs/cgroup: processes cannot be frozen or killed as a tree (denies still work)".into(),
            fix: "boot with `systemd.unified_cgroup_hierarchy=1` (default on current distributions)".into(),
        }
    });

    out.push(match read(root, "sys/kernel/security/lockdown") {
        Some(l) if l.contains("[confidentiality]") => Check {
            name: "lockdown",
            level: Level::Fail,
            detail: "kernel lockdown is in confidentiality mode: eBPF programs may not read kernel memory, so the sensor cannot work".into(),
            fix: "use lockdown=integrity (the Secure Boot default) or none".into(),
        },
        Some(l) => ok("lockdown", format!("lockdown: {}", l.trim())),
        None => ok("lockdown", "kernel lockdown not built in"),
    });
    out.extend(services(root));
    out
}

/// Services that are turned on and do not run: Vigil works without its
/// helpers, so nobody would notice. `vigil-alerts` ends by itself while no
/// target is named.
fn services(root: &Path) -> Option<Check> {
    const UNITS: [&str; 7] = ["vigil-sensor", "vigil-core", "vigil-responder", "vigil-scan", "vigil-logins", "vigil-keyboards", "vigil-execgate"];
    let targets: Vec<_> = std::fs::read_dir(root.join("etc/systemd/system")).ok()?.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "wants")).collect();
    let on: Vec<&str> = UNITS.into_iter().filter(|u| targets.iter().any(|t| t.join(format!("{u}.service")).symlink_metadata().is_ok())).collect();
    if on.is_empty() {
        return None;
    }
    let runs = |u: &&str| ["vigil.slice", "system.slice"].iter().any(|s| read(root, &format!("sys/fs/cgroup/{s}/{u}.service/cgroup.events")).is_some_and(|e| e.lines().any(|l| l == "populated 1")));
    let (up, down): (Vec<&str>, Vec<&str>) = on.into_iter().partition(runs);
    Some(match down.first() {
        None => ok("services", format!("{} run", up.join(", "))),
        Some(first) => Check {
            name: "services",
            level: Level::Warn,
            detail: format!("turned on, but not running: {}", down.join(", ")),
            fix: format!("sudo systemctl restart {}; the reason: journalctl -u {first}", down.join(" ")),
        },
    })
}

/// The checks as text; details come from system files and are escaped.
pub fn render_checks(checks: &[Check]) -> String {
    use crate::render::escape_untrusted;
    let mut out = String::new();
    for c in checks {
        let tag = match c.level {
            Level::Ok => "ok  ",
            Level::Warn => "WARN",
            Level::Fail => "FAIL",
        };
        out.push_str(&format!("{tag} {:<10} {}\n", c.name, escape_untrusted(&c.detail)));
        if !c.fix.is_empty() {
            out.push_str(&format!("     {:<10} fix: {}\n", "", escape_untrusted(&c.fix)));
        }
    }
    out
}

/// The worst level of all checks.
pub fn worst(checks: &[Check]) -> Level {
    checks.iter().map(|c| c.level).max().unwrap_or(Level::Ok)
}
