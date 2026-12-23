# Phase 3F — file scanner (first slices)

Goal: name known malware when it runs or lies on the disk. Everything here
**only notifies**: signatures can be wrong, and lists come from others.

## What is scanned

| When | What | How |
|---|---|---|
| after an exec | the program, unless it is in a directory of the system (`/usr/bin`, `/usr/lib`, …) of the host | `/proc/<pid>/exe`, else `/proc/<pid>/root/<path>`; the inode must be the kernel's |
| after an exec | the script an interpreter was given (`python3 -W ignore x.py`): the first argument that is a file | relative names from `/proc/<pid>/cwd` |
| 1 s later | executable files the process mapped from outside those directories (`LD_PRELOAD`, plugins) | `/proc/<pid>/maps`; the inode must match |
| when the service starts, also after new lists | everything that already runs: program, script, libraries | `/proc`; core fills in the exact start time |
| daily, opt-in (`install.sh --scan-files`) | programs, scripts and libraries in the directories of `scan.toml` whose ctime is newer than the last complete run; all of them after new signatures | idle priority, 25% of one CPU, not on battery, no network mounts |
| by hand | `vigil scan <path>` | every file |

Containers and private `/tmp` directories are reached through `/proc`. A
container's own `/usr` is not trusted. A file is read once per content
(device, inode, ctime, size).

## Parts

- `vigil scan --watch` (`vigil-scan.service`, root with `CAP_DAC_READ_SEARCH`,
  `CAP_DAC_OVERRIDE`, `CAP_SYS_PTRACE`, no network) follows core's events and
  answers with `ToCore::ScanHit`; core makes a `malware_signature` finding for
  the process, so it joins the case the rules opened. An exception for that
  rule works as for any other; core refuses one for an interpreter, so a
  single script is allowed by its hash: `vigil signatures allow FILE`.
- `vigil scan --scheduled` answers with one `ToCore::ScanReport`: the alarm
  `malware_files`. The time mark is written only after core took the report.
- Signatures: `signatures.toml` (Vigil's byte patterns, replaced on upgrades),
  `hashes.txt` (the owner's SHA-256 list), downloaded lists in
  `/var/lib/vigil-scan`.

It is a process of its own: a crash or a slow disk does not touch the sensor,
core or the responder, and Vigil works without it.

## Lists

`feeds.toml` names them. Vigil never fetches by itself. `vigil notify` asks
once a day; "Yes", then an administrator password (polkit), runs `vigil
signatures update`. The desktop app has the same as a button. curl runs as
`nobody`, https only, with addresses on stdin (one may hold a key). Only
SHA-256 hashes and cleaned names are kept; the empty file's hash is dropped; a
list that fails keeps its last good copy.

Chosen: ESET malware-ioc (BSD-2) and Neo23x0 signature-base (DRL 1.1). Not
chosen: MalwareBazaar (an account key since 2026-10-21, commercial terms),
Linux Malware Detect (its server's licence forbids use for similar software).

## Limits

- The program has started when it is scanned. Scanning before the exec is the
  exec gate's work (`vigil-execgate`), still not enabled.
- A process that ends within milliseconds may be gone before its file is
  opened; a file still on the host's disk is read anyway.
- Code given on the command line or through a pipe is not seen here, nor
  modules a script imports, nor what is inside archives.
- A hash finds only the identical file. Many hashes are of Windows malware.
- YARA-X needs a C toolchain for musl; not in the static build yet.

## Limits of effort (2026-12-22, later)

- A file larger than 256 MiB: its first 256 MiB are searched for signatures
  (padding must not hide it); it has no hash, and a scan by hand says so.
- More program starts than the queue (1024) holds: the starts are skipped, and
  once the queue is empty everything that still runs is looked at again, at
  most every 10 seconds. What started and ended within the rush is missed.
- Of an interpreter's first four arguments the first file is scanned, and later
  ones when they look like programs: `python3 -W ./decoy real.py` hides nothing.
- A library deleted within a second of being loaded is not scanned.
