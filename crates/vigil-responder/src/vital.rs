// SPDX-License-Identifier: Apache-2.0
//! What the responder never freezes or kills, whoever asks. The arbiter in
//! core protects more, but core may be the part that was taken over: these
//! few are looked up here, in what the kernel and systemd say.

use std::path::Path;

const DAEMONS: [&str; 3] = ["/vigil.slice/vigil-core.service", "/vigil.slice/vigil-sensor.service", "/vigil.slice/vigil-responder.service"];

/// Why process `pid` must not be stopped, if there is a reason: PID 1,
/// Vigil's daemons, and the first process of a login session.
pub fn why_vital(pid: u32, proc: &Path, sessions: &Path) -> Option<String> {
    if pid == 1 {
        return Some("it is PID 1".into());
    }
    let cgroup = std::fs::read_to_string(proc.join(pid.to_string()).join("cgroup")).unwrap_or_default();
    let own = cgroup.lines().filter_map(|l| l.strip_prefix("0::")).any(|p| {
        DAEMONS.iter().any(|d| p.strip_prefix(d).is_some_and(|rest| (rest.is_empty() || rest.starts_with('/')) && !rest.starts_with("/quarantine/")))
    });
    if own {
        return Some("it is one of Vigil's daemons".into());
    }
    // The directory also holds FIFOs (*.ref): regular files only.
    let leader = std::fs::read_dir(sessions)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .any(|t| t.lines().any(|l| l.strip_prefix("LEADER=").is_some_and(|v| v.trim() == pid.to_string())));
    leader.then(|| "it leads a login session".into())
}
