// SPDX-License-Identifier: Apache-2.0
//! Processes the arbiter must never act on (DESIGN §12.4, spec §7.4).

use crate::rules::config::any_match;
use crate::tree::ProcessTree;
use vigil_arbiter::Protected;

/// Always protected by path: init system daemons and display servers.
pub const BUILTIN_PATHS: &[&str] = &[
    "/usr/lib/systemd/systemd*",
    "/lib/systemd/systemd*",
    "/usr/bin/Xorg",
    "/usr/lib/Xorg",
    "/usr/lib/xorg/Xorg",
    "/usr/bin/Xwayland",
    "/usr/bin/gnome-shell",
    "/usr/bin/kwin_wayland",
    "/usr/bin/kwin_x11",
    "/usr/bin/sway",
    "/usr/bin/Hyprland",
    "/usr/bin/niri",
    "/usr/bin/weston",
    "/usr/bin/labwc",
    "/usr/bin/river",
    "/usr/bin/gdm*",
    "/usr/sbin/gdm*",
    "/usr/bin/sddm",
    "/usr/sbin/lightdm",
];

const SSHD: &[&str] = &["/usr/sbin/sshd", "/usr/bin/sshd"];

/// PID 1, Vigil's own processes, session leaders, built-in paths (root
/// processes only, so a user cannot start an "Xwayland" to veto
/// containment), configured paths (not from private mount namespaces, where
/// paths can be disguised), and the root `sshd` listener. Only the
/// processes themselves are protected, not their descendants.
pub fn protected(tree: &ProcessTree, own_pids: &[u32], session_leaders: &[u32], extra_paths: &[String]) -> Protected {
    let builtin: Vec<String> = BUILTIN_PATHS.iter().map(|s| s.to_string()).collect();
    let sshd: Vec<String> = SSHD.iter().map(|s| s.to_string()).collect();
    let mut out = Protected::default();
    for p in tree.live() {
        let path = p.image.as_ref().map(|i| i.path.as_str()).unwrap_or("");
        let disguisable = p.image.as_ref().is_none_or(|i| i.flags.other_mnt_ns);
        let pid = p.key.pid;
        let root = p.uid == 0;
        let listener = root && any_match(&sshd, path) && p.parent.is_some_and(|pk| pk.pid == 1);
        let vital = pid == 1 || own_pids.contains(&pid) || session_leaders.contains(&pid);
        if vital || (root && any_match(&builtin, path)) || (!disguisable && any_match(extra_paths, path)) || listener {
            out.processes.insert(p.key);
            if !vital {
                out.conditional.insert(p.key);
            }
            if let Some(img) = &p.image {
                out.files.insert(img.file.clone());
            }
        }
    }
    out
}
