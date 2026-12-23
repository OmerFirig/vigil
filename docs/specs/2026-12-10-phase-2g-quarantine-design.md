# Phase 2G — file quarantine with undo

Status: built 2026-12-10.

## Why

An exec deny keys the file's inode: the payload stays on disk, readable,
copyable (a copy is a new inode, not denied) and changeable by the
attacker's other processes. DESIGN §22 asks for quarantine with restore.

## What

- New action `quarantine_file { file, path }` (rule response `quarantine`,
  exec rules only; level `remediate`). Core proposes it only for images in
  PID 1's mount namespace that are not memfd, deleted, truncated or system
  files, and sends the image path recorded with the case.
- The responder takes the file only from user-writable directories
  (`/tmp`, `/var/tmp`, `/dev/shm`, `/home`, `/var/home`, `/root`,
  `/run/user`, `/dev/mqueue`). It opens the parent directory
  (`O_NOFOLLOW`), opens the file with `O_NOFOLLOW | O_NONBLOCK`, checks it
  is the named inode, copies it to `/var/lib/vigil-responder/quarantine/
  <action id>` (directory 0700, file 0400, root), checks the name is still
  that inode, and removes the name. Files over 256 MiB are refused.
- The undo record keeps path, mode, owner, size and sha256. Undo recreates
  the file with `O_CREAT | O_EXCL | O_NOFOLLOW` (never over a file that is
  there now), restores the permission bits (not setuid/setgid) and, as
  root, the owner; then removes the stored copy.
- Shipped rules: `exec_from_tmp_by_service` responds
  `freeze, deny_exec, quarantine` on servers; desktops keep `freeze,
  deny_exec`.

## After the review (2026-12-11)

Paths are resolved beneath their user-writable root with `openat2`
(`RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV | RESOLVE_BENEATH`); the file must
match inode and device; the parent directory's (device, inode) is stored
and a restore goes only into that directory (C1). The copy reads at most
the size seen, within a 1 GiB store budget and a 64 MiB free-space
reserve (I1). A trusted service sandbox (PrivateTmp) is resolved in the
process's mount namespace through `/proc/<pid>/root` (I2). A failed
restore leaves no file (M1). `/root` is not taken (M4).

Known limits:
- A file whose directory is gone (a reboot cleared `/tmp/<dir>`, a
  PrivateTmp service stopped) cannot be restored in place; it stays in the
  store for manual recovery (M2).
- The restored file is a new inode: undoing only the quarantine lets it
  run although the case's exec deny still shows active; undo the whole case
  (M3).

## Not done

- The store is not encrypted (DESIGN asks for it); its files are root-only
  and not executable. Authenticated, re-scanned restore waits for operator
  authentication and file scanning (phase 3).
