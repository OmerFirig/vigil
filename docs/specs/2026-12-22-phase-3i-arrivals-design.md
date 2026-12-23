# Phase 3I — files are looked at when they arrive

Until now a file was scanned right after its program started. Now
`vigil-scan.service` also watches the places where foreign files arrive and
scans programs, scripts and archives half a second after they were written.

- **Where:** `arrivals` in `/etc/vigil/scan.toml`: every user's download
  directory (`~/Downloads` and the `XDG_DOWNLOAD_DIR` of `user-dirs.dirs`,
  so `~/İndirilenler` too), `/tmp`, `/var/tmp`, `/dev/shm` and the usual web
  roots, with everything below. An empty list turns it off.
- **How:** inotify; no privilege beyond reading. At most 8192 directories
  (4096 below one entry) and 8192 waiting files, at most half of one processor.
  FUSE and network mounts are left out.
- **What happens:**
  - The SHA-256 is listed: core denies the start of that very file
    (`ToCore::ListedFile` → `DenyExec`, module `scan`), before anybody ran it.
    Undo: `sudo vigil undo l-…` (the number is in the log and in the alarm's
    record). `listed_hash = "notify"` in `vigil.toml` turns the deny off.
  - Anything else that matches (byte signatures, YARA rules, something listed
    inside an archive): the alarm `malware_arrived`, for several files at once,
    at most one in ten minutes. Nothing is changed.

## Naming a file as the kernel does

Denies are keyed by (device, inode, generation, btrfs subvolume). Only the
kernel knew these; the sensor learned them from its own hooks.
`crates/vigil-cli/src/filekey.rs` takes them from `name_to_handle_at` (inode,
generation, subvolume) and mountinfo (device). `tests/vm/97b-arrivals.sh`
compares both on tmpfs, btrfs (also in a subvolume), xfs and ext4. A file
system with handles Vigil does not know (overlayfs) gives no key: only the
alarm remains, and the look at the start of the program.

## Limits

- A program started within the first half second after it was written is
  met by the look at its start, as before.
- Scripts given to an interpreter (`bash x.sh`) and pages opened by a web
  server do not go through exec: the deny does not stop them, the alarm comes.
- A file with a changed byte has another hash.
