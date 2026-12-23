# Phase 3AA — USB sticks, memory cards and disk images

**Goal.** Malware that comes on a stick, a card or in a downloaded `.iso` is told before anybody starts it.

**How.** A thread of `vigil-scan.service` waits on `/proc/self/mountinfo`. A new mount of a block device is scanned when it is below `/run/media` or `/media` (where desktops mount what a person plugs in or opens), or when sysfs says that the device is removable or hangs on USB. Programs, scripts and archives are read, as in the scheduled scan; on FAT and NTFS every file is "executable", so only the content and the name count there. Matches become the alarm `malware_arrived`.

**Limits, on purpose.**
- One minute at most: a stick cannot be taken out while a file on it is open. The rest is looked at when it runs, like every program outside the system directories.
- What is mounted when the service starts is not scanned: the service starts again now and then.
- Report only. A match on a stick that runs is `known_malware`, which freezes.
- `media = false` in `scan.toml` turns it off.

**Not covered.** Sticks that are keyboards (3N), phones (MTP is no block device), network shares.

**Tests.** `media.rs` (which mounts count), `tests/vm/97x-media.sh` (with loop devices; no real stick was tried).
