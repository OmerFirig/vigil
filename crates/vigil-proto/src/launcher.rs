// SPDX-License-Identifier: Apache-2.0
//! Programs that run whatever they are given. Core refuses exceptions for
//! them; the desktop app does not offer any.

/// Base names of programs that run arbitrary code given to them.
const LAUNCHERS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "fish", "ksh", "mksh", "ash", "yash", "tcsh", "csh", "busybox", "env", "nc", "ncat", "netcat", "nc.openbsd",
    "nc.traditional", "socat", "node", "nodejs", "deno", "bun", "sudo", "su", "doas", "pkexec", "xargs", "nohup", "setsid", "timeout", "nice",
    "ionice", "chroot", "nsenter", "unshare", "ld.so", "script", "expect", "awk", "gawk", "mawk", "nawk", "find", "gdb", "strace", "ltrace",
    "make", "gmake", "vi", "vim", "nvim", "emacs", "ed", "ssh", "systemd-run", "runuser", "setpriv", "stdbuf", "taskset", "flock", "watch",
    "tmux", "screen", "R", "Rscript", "julia", "pwsh", "dotnet", "xargs", "parallel", "at", "batch", "crontab", "env", "doas",
];
const LAUNCHER_PREFIXES: &[&str] = &["python", "perl", "ruby", "php", "lua", "tclsh", "ld-linux", "ld-musl", "pypy", "java", "node"];

pub fn is_launcher(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    LAUNCHERS.contains(&base) || LAUNCHER_PREFIXES.iter().any(|p| base.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shells_and_interpreters_are_launchers() {
        for p in ["/usr/bin/bash", "/usr/bin/python3.14", "/usr/lib/ld-linux-x86-64.so.2"] {
            assert!(is_launcher(p), "{p}");
        }
        assert!(!is_launcher("/usr/sbin/dhcpcd"));
    }
}
