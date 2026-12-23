# Phase 2E — self-protection of Vigil's BPF objects

Status: built 2026-12-10, after 2C.

## Why

2C refuses signals and ptrace to the daemons, but root could still reach
Vigil's kernel side directly: `bpftool map delete name DENY_EXEC ...` lifts
an exec deny, `bpftool map update name PROTECT ...` or deleting the
daemons' entries turns 2C off, and opening a link by id and detaching it
removes an LSM program.

## What

Two more BPF LSM programs (always attached; inert until the sensor fills
the `OWN` map, which it does only with `--self-protect`):

- `lsm/bpf_map(map, fmode)`: opening a map whose id is in `OWN` with
  `FMODE_WRITE` is refused unless the caller is in `PROTECT` (a Vigil
  daemon). Read-only opens (`bpftool map dump`, which asks for a read-only
  fd) pass. The hook runs whenever a new fd for a map is created
  (`BPF_MAP_GET_FD_BY_ID`, `BPF_OBJ_GET`).
- `lsm/bpf(cmd, attr, size)`: `BPF_LINK_GET_FD_BY_ID` for a link in `OWN`
  is refused unless the caller is a Vigil daemon. Without a link fd nobody
  can detach or update a link. Program fds are not restricted (`bpftool
  prog show` keeps working; a program fd cannot detach an LSM link).

After attaching, the sensor collects the ids of the maps its programs use
(`ProgramInfo::map_ids`) and of the links of its programs
(`loaded_links()` filtered by program id) into `OWN`. Stealing the
sensor's own fds (`pidfd_getfd`, `/proc/<pid>/fd` + ptrace) needs ptrace
access, which 2C refuses.

Refusals are tamper events (`op: bpf`, `detail` = object id) and become the
notify-only `vigil_tamper` finding.

## Escape hatches

Unchanged: `systemctl stop vigil-sensor` ends the sensor, and with it every
program, map and protection (nothing is pinned); `vigil.disable=1`.

## Limits

- Loading a new BPF program that overwrites kernel memory, unloading
  modules, or rebooting are not covered (root's remaining paths); a
  heartbeat with an off-host anchor (DESIGN §22) is still to do.
- The hook signatures used are the first arguments only (`bpf` gained a
  `kernel` argument in newer kernels), so one object runs on 6.1–7.x.
