# Review of the 2026-12-10 day work (0d73838..profile-switch) — FIXED 2026-12-11

A separate AI reviewer read the day's commits (2F boot integrity, Report
tab, early start, runtime profile, prerouting port blocks, per-source rate
limit, 2G quarantine). They were fixed on 2026-12-11, each with a
test that failed first. Commit ids refer to the history before publication.

## Outcome

| Finding | Fix | Commit |
|---|---|---|
| C1, I1, I2, M1, M4 | quarantine: openat2 without symlinks or mount crossing, inode + device, parent identity for restore, bounded copy + store budget, PrivateTmp through `/proc/<pid>/root`, no empty file on failure, `/root` excluded | e36d20a |
| I3 | rate-limit source = system unit, else the session's user, else ancestry; at most 30 actions of a type a minute per source | 0d36c7b |
| I4, I6, M6, M7 | boot: alarm per new manifest; drop-ins, ESP, GRUB modules, initramfs hooks, generators; `BOOT_IMAGE=`/`initrd=` ignored; no clone per wake-up | afd2177 |
| I5 | units without default dependencies (after local-fs and tmpfiles only), sensor `Type=notify` after attach; reboot check verifies | a48a97c |
| M5, M11 | fib `daddr type != unicast` (broadcast and multicast too); leftover table removed at a start without blocks; nft test checks the fib attributes | (M5 commit) |
| M8, M9 | install `--mode` keeps a runtime profile; Report tab bounded (50 000 decisions, 5 min) | 424619e |
| M2, M3, M10 | documented limits (restore needs the original directory; undoing only the quarantine re-enables execution; a port block stays after a profile switch until undone) | 424619e |
| VM 69, 78, 80, 88 | test fixes (prerouting hook, Fedora's merged sbin, missing `/etc/cron.d`, correct case id + PrivateTmp and C1 cases) | several |

## Critical

- **C1 Quarantine restore is a root write through an attacker-controlled
  path (privilege escalation).** `quarantine.rs` `open_parent` uses
  `O_NOFOLLOW`, which covers only the last component; `Stored.path` is
  replayed at undo. A compromised service (or, on Debian/Ubuntu, any user
  with a crontab: cron jobs run in `cron.service`) runs
  `/tmp/d/etc/ld.so.preload` (its own ELF with `\n/tmp/evil.so\n`
  appended), Vigil quarantines it, the attacker replaces `/tmp/d` with a
  symlink to `/`, the owner undoes the "false positive", and root creates
  `/etc/ld.so.preload` owned by the attacker. `take` compares `st_ino`
  only, never the device. Fix: walk with
  `openat2(RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV|RESOLVE_BENEATH)` from the
  allowed root; store the parent directory's (dev, ino, owner) and restore
  only into that directory; compare dev (and generation).

## Important

- **I1 Quarantine copy has no byte bound or store budget.** `MAX_SIZE` is
  checked on fstat but the loop reads to EOF; a writer outside the frozen
  tree keeps appending (or a sparse tmpfs file): disk fills, and the single
  responder loop is busy meanwhile. Fix: copy at most `size` bytes, a store
  budget and free-space check, a time bound.
- **I2 Quarantine misses services with PrivateTmp** (php-fpm, httpd,
  redis, mariadb): the trusted image path `/tmp/x` is really
  `/tmp/systemd-private-*/tmp/x` on the host (ENOENT). Fix: resolve through
  `/proc/<pid>/root` with `RESOLVE_IN_ROOT` + dev/ino check; add a
  PrivateTmp case to VM test 88.
- **I3 Per-source rate limit: no ceiling, and sources can be split.**
  (a) A known source is never limited again (only `per_case=5`): on a
  desktop `systemd --user` is the source of almost every app; on a server
  cron or a CI runner — a bad rule can act without limit. (b) Double-fork
  daemons become their own source once the intermediate is pruned (60 s
  grace or 10k exited cap): N daemons exhaust the distinct-source budget.
  Only `fs.first()` names a case's source. Fix ideas: key the source on
  the cgroup (system unit, else uid/session); keep a finite cap per source.
- **I4 Boot changes can be re-hidden after the first alarm.** `pending`
  keeps text lines without digests (and only 50): a backdoored rewrite of
  a file already "changed" by an unaccepted update gives the same line —
  no alarm. Fix: compare full manifests with the one last alarmed on.
- **I5 Early start may create an ordering cycle on cloud images
  (suspected).** Default dependencies (After=sysinit/basic) plus
  `Before=network-pre.target`; cloud-init's network units sit between
  network-pre and sysinit on Debian/Ubuntu: systemd would delete a job,
  possibly networking (a remote server unreachable). `vm/reboot-check.sh`
  passed only because cloud-init is disabled after the first boot.
  `Type=simple` "active" is not "programs attached". Fix:
  `DefaultDependencies=no` with explicit ordering, `Type=notify` after
  attach, a cloud-init-enabled reboot test.
- **I6 Boot-chain coverage gaps not documented:** unit drop-ins
  (`*.service.d/`), the ESP (`EFI/**`, UKIs), GRUB modules,
  `dracut.conf.d`, `mkinitcpio.conf.d`, `initramfs-tools/{hooks,scripts}`,
  generators, `/usr/lib/systemd/system`.

## Minor

- M1 restore leaves an empty root-owned file if the stored copy is missing
  or the copy fails (later undos fail with EEXIST); fchown/fchmod results
  ignored.
- M2 a file whose parent directory is gone (reboot cleared `/tmp/<dir>`)
  can never be restored; offer another path.
- M3 the restored file is a new inode: undoing only the quarantine
  re-enables execution although the deny record still shows active.
- M4 `/root/` is not user-writable; a compromised core could make root's
  files (e.g. `authorized_keys`) disappear.
- M5 `fib daddr type local` lets broadcast/multicast UDP to blocked ports
  through (use local, broadcast, multicast); an old table with an `input`
  chain is never rebuilt when there are no block records.
- M6 `BootThread::latest()` clones the manifest on every loop wake-up;
  stale "no threads" comment; a failed spawn is silent.
- M7 `/proc/cmdline` carries `BOOT_IMAGE=` with the kernel version: every
  kernel update alarms twice.
- M8 `install.sh --mode` without `--profile` deletes `state.json` (a
  runtime profile reverts); `persist_mode` pins the profile so later edits
  of `vigil.toml` `profile =` are ignored.
- M9 the TUI Report tab re-reads up to 200k decisions on core's loop every
  60 s.
- M10 an existing port block stays after switching to the desktop profile.
- M11 weak tests: the nft test checks only that a fib expression exists;
  test 88 lacks a symlinked parent, PrivateTmp and a growing file.

## Checked and fine (reviewer)

Last-component `O_NOFOLLOW`, FIFO handling and the inode re-check in
`take`; store files 0400 in a 0700 directory; undo record written after
`take` with rollback; DSL refuses foreign, memfd, unlinked, truncated and
system paths; prerouting priority -150 is before dstnat and after
conntrack; the fib register byte order; loopback exemption; forwarded and
container-to-container traffic unaffected; `SetProfile`/`BootAccept`
refused on the view socket; boot manifest never follows symlinks.

## To decide together

1. C1 + I1 + I2 + M1–M4: fix the quarantine (openat2 walk, parent identity,
   bounded copy, PrivateTmp) — or ship without quarantine for now.
2. I3: how to name an attack source (cgroup/unit/session) and the ceiling.
3. I5: keep early start (with `DefaultDependencies=no` and a cloud-init
   test) or drop it.
4. I4, I6, M5–M11: fix in one pass.
5. Operator authentication for security-lowering commands (root malware
   can run `vigil mode shadow`).

## Full VM run of the newest code (profile-switch, c466e89)

| Distribution | Passed | Failed |
|---|---|---|
| Debian 12 (6.1) | 45/46 | 88 |
| Debian 13 (6.12) | 45/46 | 88 |
| Ubuntu 24.04 (6.8) | 44/46 | 69, 88 |
| Fedora 45 (7.2) | 42/46 | 69, 78, 80, 88 |
| Arch | 43/46 | 69, 80, 88 |

Logs: `vm/images/test-logs/<vm>/` (git-ignored). Not fixed:

- **88 quarantine — "undo failed" on all five** (it passed when run alone
  on Debian 13). In the full run it follows 87 (ART subset); the undo
  error is not printed: investigate (wrong first case id, or the restore
  itself — see C1/M1).
- **69 firewall — test is out of date** (Ubuntu, Fedora, Arch: the images
  that have `nft`): it still expects `hook input`; port blocks moved to
  `prerouting`.
- **80 assess — test issue** (Fedora, Arch): `/etc/cron.d` does not exist
  there, so the planted cron file is never written.
- **78 TUI 2 — Fedora: the exception list was empty after a core
  restart.** Unexplained; investigate (corrupt-file set-aside M7? SELinux?).

Reboot check (`vm/reboot-check.sh`): PASS on all five, but see I5
(cloud-init was disabled on those reboots).
