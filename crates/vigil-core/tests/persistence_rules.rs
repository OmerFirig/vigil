// SPDX-License-Identifier: Apache-2.0
//! Phase 3A: programs that arrange to be started again, or let someone in.
mod common;
use common::*;

const RULES: &[&str] = &["persistence_write_by_server", "persistence_write_from_temp", "ld_preload_changed", "login_access_changed", "autostart_added", "system_start_changed"];

/// The persistence rules that fired, in the order of RULES, and whether any freezes.
fn fired(w: &mut World, pid: u32, path: &str, class: &str) -> (Vec<&'static str>, bool) {
    let f = open_file(w, pid, path, class, true);
    let ids: Vec<&str> = RULES.iter().copied().filter(|r| rule(&f, r).is_some()).collect();
    let freezes = ids.iter().any(|r| actions(rule(&f, r).unwrap()).contains(&ActionKind::FreezeProcess));
    (ids, freezes)
}

const AUTOSTART: &str = "/home/u/.config/autostart/x.desktop";

#[test]
fn an_app_that_adds_itself_to_the_session_is_named() {
    let mut w = World::new(Profile::Desktop);
    snap(&mut w, 40, 1, "/opt/discord/Discord", &["Discord"], USER_CG);
    assert_eq!(fired(&mut w, 40, AUTOSTART, "user_start"), (vec!["autostart_added"], false));
    assert!(open_file(&mut w, 40, AUTOSTART, "user_start", false).is_empty(), "reading is nothing");
}

#[test]
fn the_owner_editing_their_files_is_silent_and_a_package_script_is_not() {
    let mut w = World::new(Profile::Desktop);
    terminal(&mut w);
    let shell = 21;
    for (pid, exe) in [(60, "/usr/bin/cp"), (61, "/usr/bin/nvim"), (62, "/usr/bin/systemctl")] {
        snap(&mut w, pid, shell, exe, &["x"], USER_CG);
        assert_eq!(fired(&mut w, pid, "/home/u/.bashrc", "user_start").0, Vec::<&str>::new(), "{exe}");
    }
    assert!(fired(&mut w, shell, "/home/u/.bashrc", "user_start").0.is_empty(), "echo >> ~/.bashrc");
    snap(&mut w, 63, shell, "/usr/bin/node", &["node", "postinstall.js"], USER_CG);
    assert_eq!(fired(&mut w, 63, "/home/u/.bashrc", "user_start"), (vec!["autostart_added"], false));
}

#[test]
fn a_program_from_tmp_is_stopped_and_an_installer_in_a_terminal_only_named() {
    let mut w = World::new(Profile::Desktop);
    snap(&mut w, 40, 1, "/tmp/.x/upd", &["upd"], USER_CG);
    let (ids, freezes) = fired(&mut w, 40, AUTOSTART, "user_start");
    assert!(ids.contains(&"persistence_write_from_temp") && freezes, "{ids:?}");
    // Through a shell and cp of its own.
    snap(&mut w, 41, 40, "/usr/bin/bash", &["sh", "-c", "cp a b"], USER_CG);
    snap(&mut w, 42, 41, "/usr/bin/cp", &["cp", "a", "b"], USER_CG);
    assert!(fired(&mut w, 42, "/home/u/.ssh/authorized_keys", "ssh_access").1);
    terminal(&mut w);
    let shell = 21;
    snap(&mut w, 70, shell, "/tmp/tmp.abc/rustup-init", &["rustup-init"], USER_CG);
    assert_eq!(fired(&mut w, 70, "/home/u/.profile", "user_start"), (vec!["autostart_added"], false));
}

#[test]
fn a_server_never_writes_start_files() {
    let mut w = World::new(Profile::Server);
    nginx(&mut w);
    snap(&mut w, 80, 10, "/usr/bin/tee", &["tee"], USER_CG);
    let (ids, freezes) = fired(&mut w, 80, "/etc/cron.d/x", "system_start");
    assert!(ids.contains(&"persistence_write_by_server") && freezes, "{ids:?}");
}

#[test]
fn package_managers_and_their_scripts_are_silent() {
    let mut w = World::new(Profile::Server);
    snap(&mut w, 40, 1, "/usr/bin/dpkg", &["dpkg"], USER_CG);
    snap(&mut w, 41, 40, "/usr/bin/dash", &["sh", "postinst"], USER_CG);
    snap(&mut w, 42, 41, "/usr/bin/perl", &["perl"], USER_CG);
    for pid in [40, 41, 42] {
        for (p, c) in [("/etc/cron.d/x", "system_start"), ("/etc/ld.so.preload", "system_start"), ("/etc/pam.d/common-auth", "privileges")] {
            assert!(fired(&mut w, pid, p, c).0.is_empty(), "{pid} {p}");
        }
    }
}

#[test]
fn a_changed_preload_file_or_login_is_reported() {
    let mut w = World::new(Profile::Server);
    snap(&mut w, 40, 1, "/usr/bin/python3.12", &["python3"], USER_CG);
    let (ids, freezes) = fired(&mut w, 40, "/etc/ld.so.preload", "system_start");
    assert!(ids.contains(&"ld_preload_changed") && freezes, "{ids:?}");
    assert_eq!(fired(&mut w, 40, "/root/.ssh/authorized_keys", "ssh_access"), (vec!["login_access_changed"], false));
}

fn ids(f: &[Finding]) -> Vec<(&'static str, bool)> {
    f.iter().map(|x| (x.rule_id, actions(x).contains(&ActionKind::FreezeProcess))).collect()
}

const CORE_PATTERN: &str = "/proc/sys/kernel/core_pattern";

#[test]
fn a_container_that_names_a_kernel_helper_is_stopped() {
    for p in [Profile::Desktop, Profile::Server] {
        let mut w = World::new(p);
        snap_as(&mut w, 40, 1, foreign(image("/usr/bin/bash", 4000)), &["sh"], USER_CG, 0);
        for path in [CORE_PATTERN, "release_agent"] {
            assert!(ids(&open_file(&mut w, 40, path, "kernel_helper", true)).contains(&("container_changes_kernel_helper", true)), "{path}");
        }
        assert_eq!(ids(&open_file(&mut w, 40, "/proc/sys/fs/binfmt_misc/register", "kernel_helper", true)), [("kernel_helper_changed", false)]);
    }
}

#[test]
fn the_system_and_the_owner_may_set_kernel_helpers() {
    let mut w = World::new(Profile::Desktop);
    terminal(&mut w);
    snap(&mut w, 40, 1, "/usr/lib/systemd/systemd-sysctl", &["systemd-sysctl"], USER_CG);
    snap(&mut w, 41, 21, "/usr/bin/tee", &["tee", CORE_PATTERN], USER_CG);
    for pid in [40, 41, 21] {
        assert!(open_file(&mut w, pid, CORE_PATTERN, "kernel_helper", true).is_empty(), "{pid}");
    }
    snap(&mut w, 42, 1, "/usr/bin/python3.12", &["python3"], USER_CG);
    assert_eq!(ids(&open_file(&mut w, 42, CORE_PATTERN, "kernel_helper", true)), [("kernel_helper_changed", false)]);
}

#[test]
fn changes_to_vigils_own_files_are_named() {
    let mut w = World::new(Profile::Server);
    let f = "/etc/vigil/rules.d/99-x.toml";
    snap(&mut w, 40, 1, "/usr/local/bin/vigil", &["vigil", "settings"], USER_CG);
    assert!(open_file(&mut w, 40, f, "vigil", true).is_empty());
    snap(&mut w, 41, 1, "/usr/bin/python3.12", &["python3"], USER_CG);
    assert_eq!(ids(&open_file(&mut w, 41, f, "vigil", true)), [("vigil_files_changed", false)]);
    snap(&mut w, 42, 1, "/tmp/.x/upd", &["upd"], USER_CG);
    assert!(ids(&open_file(&mut w, 42, f, "vigil", true)).contains(&("persistence_write_from_temp", true)));
}

#[test]
fn a_browser_is_given_settings_by_somebody_else() {
    let hit = |exe: &str, path: &str| {
        let mut w = World::new(Profile::Desktop);
        snap(&mut w, 40, 1, exe, &["x"], USER_CG);
        open_file(&mut w, 40, path, "browser_control", true).iter().map(|f| f.rule_id.to_string()).collect::<Vec<_>>()
    };
    let policy = "/etc/chromium/policies/managed/x.json";
    assert_eq!(hit("/home/u/.cache/upd", policy), ["browser_settings_forced"]);
    assert_eq!(hit("/usr/bin/python3.13", "/home/u/.mozilla/firefox/a.default/user.js"), ["browser_settings_forced"]);
    for exe in ["/usr/bin/pacman", "/usr/bin/nvim", "/usr/lib/firefox/firefox"] {
        assert!(hit(exe, policy).is_empty(), "{exe}");
    }
}

#[test]
fn a_program_that_colours_the_desktop_writes_shell_settings_too() {
    // Seen on a desktop at every start of the session.
    let mut w = World::new(Profile::Desktop);
    let path = "/home/u/.config/fish/conf.d/colors.fish";
    snap(&mut w, 40, 1, "/usr/bin/matugen", &["matugen", "image", "x.png"], USER_CG);
    assert!(fired(&mut w, 40, path, "user_start").0.is_empty());
    snap(&mut w, 41, 1, "/home/u/matugen", &["matugen"], USER_CG);
    assert_eq!(fired(&mut w, 41, path, "user_start"), (vec!["autostart_added"], false));
}
