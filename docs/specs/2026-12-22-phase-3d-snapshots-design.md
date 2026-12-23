# Phase 3D — btrfs snapshots

Status: built 2026-12-22. The ransomware rule (3B) freezes
a program after about 20 files. Those files are gone unless a copy from
before exists; on btrfs a copy costs nothing to make.

- `vigil snapshots take`, run hourly by `vigil-snapshot.timer`: a read-only
  snapshot `<path>/.vigil-snapshots/<UTC time>` of every subvolume in
  `/etc/vigil/snapshots.toml` (default `/home`), through the btrfs ioctls (no
  `btrfs` program needed). The directory is root's, mode 0700: a snapshot
  must not show a user files whose permissions were tightened later.
- Kept: the newest of each of 24 hours and of 7 days. Below 10 % free space
  the oldest goes first, but never the last two.
- `vigil snapshots restore <path> [--at NAME]` copies into a new directory
  `<subvolume>/vigil-restored-<time>`. It writes over nothing and builds the
  copy where only root can enter: a user (or malware) cannot plant a symlink
  in root's way. When complete, the directory goes to the owner of the data,
  mode 0700. A symlink on the way to the path inside the snapshot is refused
  (`openat2`, `RESOLVE_NO_SYMLINKS`).
- Off by default: snapshots hold on to the space of
  deleted files, and that is the owner's call. `install.sh --snapshots`.

Limits: btrfs only; a subvolume below a path must be listed itself; root can
delete snapshots (as it can everything else); they are no backup against a
broken disk.
