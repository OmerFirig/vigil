# Phase 3J — earlier versions of start and login files

The first slice of self-healing (DESIGN §13): Vigil reported changes of these
files; now it can also take them back.

- **What is kept:** the files the `write = true` classes of `watch.toml` name
  (shell start files, autostart, systemd units and their links, cron, profile
  scripts, PAM, sudoers, polkit, sshd settings, `authorized_keys`, Vigil's own
  settings), of the system and of every home. Contents up to 1 MiB, links as
  links, with owner and mode.
- **When:** `vigil-keep.timer`, every five minutes, about 10 ms. Unchanged
  files (inode, ctime, size) are not read. The first look only learns.
- **Commands:** `vigil changes` (list), `sudo vigil changes 12` (what changed),
  `sudo vigil restore 12` (the version before, or no file when it was added).
  A restore appears in the list and can be taken back the same way. A file that
  changed again since is only touched with `--force`.
- **Nothing is put back without the owner.** Most changes of these files are
  updates and the owner's own work, and Vigil cannot tell them apart well
  enough to undo them alone.
- **Store:** `/var/lib/vigil-keep`. Contents are root's; the list (paths and
  times) is readable for the `vigil-view` group. At most 400 changes per home
  and 40 per file, so that nobody can push the changes of others out.

## Safety

Root reads and writes in directories that belong to users. Every path is
opened below the home with `openat2(RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV |
RESOLVE_BENEATH)`; only regular files are opened, through an `O_PATH` handle; a
restored file in a home must have belonged to its user; it is written next to
its place and renamed. A home that is not there (locked, encrypted) is left
out, not taken for empty.

## Limits

- Between two looks only the last state counts.
- A service or program started by the changed file goes on running.
- Extended attributes are not kept; a restored file gets the SELinux type of
  its directory.

Tests: `crates/vigil-cli/src/keep.rs`, `tests/vm/97d-restore.sh`.
