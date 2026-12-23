# Phase 2B — install-time compromise assessment (`vigil assess`)

Status: built 2026-12-10.

## Why

Vigil judges what happens after it starts. A machine that was compromised
before the install keeps its attacker: a preload library, a cron job, a
backdoor already running. DESIGN §12.6 asks for an assessment at install,
before the warm-up shadow period.

## What

`sudo vigil assess [--json] [--root <dir>]` reads the system once and prints
findings; it changes nothing and needs no daemon. `install.sh` runs it at
the end and stores the JSON in `/var/log/vigil-assessment.json`; its exit
code never fails the install.

| id | looks at | severity |
|---|---|---|
| `ld_preload` | `/etc/ld.so.preload` names a library | high |
| `extra_uid0` | an account other than `root` with UID 0 in `/etc/passwd` | critical |
| `temp_exe_running` | a process whose executable is under `/tmp`, `/var/tmp`, `/dev/shm` (also deleted, or deleted from a home), or a memfd | high |
| `deleted_exe_running` | a process whose executable outside temp directories was deleted and not replaced | medium |
| `upgraded_exe_running` | the same, but a new file is at that path (a package upgrade, rustup, a self-updating tool in a home) | low |
| `kthread_disguise` | a process with an executable whose name looks like a kernel thread (`[...]`) | critical |
| `suspicious_cron` | crontab lines with temp paths, `/dev/tcp/`, downloads piped into a shell, or `base64 -d` | high |
| `suspicious_unit` | systemd units (`/etc/systemd/system`, user units in homes) whose `Exec*=` runs from a temp dir or pipes a download into a shell | high |
| `suspicious_shell_rc` | shell start files (`/etc/profile`, `/etc/profile.d/*`, `/etc/bash.bashrc`, `~/.bashrc`, `~/.profile`, `~/.zshrc`) with `/dev/tcp/`, downloads piped into a shell or `base64 -d` piped into a shell | high |
| `temp_setuid` | setuid or setgid files under `/tmp`, `/var/tmp`, `/dev/shm` | high |
| `recent_authorized_keys` | `authorized_keys` changed in the last 7 days | low (an admin adding a key is normal) |

Exit code: 0 nothing found, 1 only low/medium, 2 any high/critical.

AppImages (running from their own FUSE mount `/tmp/.mount_*`) are not
reported. Cron lines are checked for temp paths after output redirections
are removed (`> /tmp/backup.log` names a log, not a program); a unit's
temp-path check looks at the program it starts, not its arguments.

## Rules

- Read-only, no network, bounded: at most 4096 processes, 64 KiB per file,
  directory walks at depth 3 and 10 000 entries.
- Never follow symlinks while walking or reading, and never block: files are
  opened with `O_NOFOLLOW | O_NONBLOCK` and must be regular files (a user
  could swap a start file for a FIFO and hang the installer); directories
  with a symlinked component (a linked `~/.config`) are skipped.
- Every string from the system is escaped before printing.
- `--root` exists for tests (fixtures with a fake `/proc` and `/etc`).
- Findings are only reported, never acted on, also in
  enforce mode (same reasoning as 1G: an install must never kill what was
  already running).
