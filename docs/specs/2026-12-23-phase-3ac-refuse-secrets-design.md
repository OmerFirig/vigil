# Phase 3AC: saved secrets are refused, not only answered

**Status:** built 2026-12-23. **Reason:** an outside reviewer
asked what the unit of containment is: if a child opens a secret and is frozen,
can its parent still read the descriptor through a shared table (`CLONE_FILES`)?
It could, and just as well through a descriptor sent over a socket or a plain
pipe (`tests/vm/72b-shared-fds.sh`, failing before this change). The reader
itself ran on for about 10 ms. A freeze comes after the read, so no wider freeze
closes this.

## Refusing the open

- A rule may respond with `refuse`. Its condition must have the form
  `file.class == "x" and not trusted_exe ~ @list …`, optionally with
  `not ancestors(3).trusted_exe ~ @list`. The compiler reads the lists from the
  condition and rejects every other form: there is one source of truth, and the
  kernel refuses exactly what the rule would report. One class, one refusing rule.
- `Engine::guards` gives the lists to the sensor with the watch list: only in
  enforce mode, from the ceiling `contain` on, for the active profile, without
  rules that are off or `notify_only`, with the owner's exceptions as readers.
- The kernel knows a program by the directory it is in (inode key) and the hash
  of its name. Not by its inode, which an update changes; not by its path, which
  a mount namespace fakes; not by `mm->exe_file`, which `PR_SET_MM_MAP` changes.
  The identity is noted at each exec in task storage and inherited in
  `lsm/task_alloc`, with the programs of three generations of parents.
- The first file of an exec counts (the script, not its interpreter), as in rules.
- A script that begins with `#!/usr/bin/env` makes two execs, and the second is
  of the interpreter alone. It keeps the script's identity if it comes from
  env's own directory (`guard_who.env`, `Process::script`). Without this,
  `pass` was refused and frozen in enforce mode; the soak of a desktop found it,
  no test had, because the stand-in began with `#!/bin/bash`.
- The sensor's own look into guarded directories is not reported.
- Never refused: PID 1, kernel threads, Vigil's daemons, processes older than the
  sensor (nobody saw what they executed) and their children until an exec.
- Fail-open: core renews the guard every minute; without it, it ends after three.
- The sensor applies guards only to files in home directories, so that a
  compromised core cannot make system files unreadable.
- A refused open of a program that the rules allow raises `refused_by_mistake`
  and asks for a new walk.

## Also changed

- **Freeze:** processes sharing memory or a descriptor table are frozen together
  (`ForkEvent.shares`, `ProcessTree::joined_root`), except for a finding about an
  exec, where the sharing ends (`posix_spawn`).
- **Files replaced by a new one** (Chromium's `Local State`) were unknown until
  the next walk, up to 60 s. Files whose reads count are now also watched by name.
- **A false `/proc/<pid>/exe`** (`tests/vm/fixtures/disguise.py`: any user, after
  `unshare -r`, with `PR_SET_MM_MAP`) freed a program from `vigil net block`,
  and let a root service pass for `systemd-executor` and write to Vigil's
  cgroups. Both now go by what was executed. A process that was disguised before
  the sensor started is still listed under its false name.
- **The network ban was lost on the way to grandchildren:** it was passed on in
  the fork tracepoint, which Linux 7 skips on a crowded CPU. In the test of
  `26-deny-net.sh` 172 and 194 of 1600 processes came out free; with
  `lsm/task_alloc` none.
- **Lost forks:** two copies of the fork program still lost 18 to 29 of 1350
  under load, and 120 once. `lsm/task_alloc` now notes the parent in the
  child's task storage; if the tracepoint was skipped, the first LSM program
  the child meets reports the fork (`fork_late()`). None lost, also under
  `preempt=full`, where the version without it loses 9 and 31.
- **The scanner could be frozen by anybody:** it opens the files a script gets as
  arguments, and its own unit, in `/vigil.slice`, was not trusted as a service.
  A script with a cookie file as argument was enough. Vigil's units count now.
- **Responder:** PID 1, Vigil's daemons and session leaders are never frozen or
  killed, whoever asks (`vital.rs`).

## Files that move

A file made since the last walk is known only by its directory or name, so a hard
link or `mv` to another place took it out of sight at once; one known by its inode
was forgotten by the next walk after a move (also of a directory above it). Now the inode itself is noted
(`MOVED`) when a file comes to such a place or leaves it (`inode_rename`,
`inode_link`, an open that creates it), and the sensor keeps guarded inodes it does not find any more. Both
entries end when the inode does (`inode_free_security` with no links left). A full
map refuses the move. Creating such a file is neither refused nor reported.

## Limits

Files moved away before the sensor started, or while it restarted, are unknown.
A user who owns a btrfs subvolume can take a snapshot of it: its files are others.

A listed program can be misused: a plugin, `LD_PRELOAD`, `--remote-debugging-port`,
`rsync` run by the thief, an editor started by `pass edit`, a false `gpg` that
`pass` finds through `PATH`. SSH keys on desktops
and cloud tokens stay notifications: too many programs read them.
