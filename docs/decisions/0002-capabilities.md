# ADR 0002 — Minimal capabilities of the sensor and the exec gate

- Status: accepted
- Date: 2026-12-07
- Phase: 0, Task 8

## Context

DESIGN.md §6.1 assumed `vigil-sensor` needs `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_RESOURCE` and `CAP_MAC_ADMIN` (for BPF LSM), and `vigil-execgate` needs `CAP_SYS_ADMIN` (fanotify permission events). These were estimates.

## Method

`tests/vm/40-caps.sh` starts each binary as user `nobody` (uid 65534) through `setpriv`, with exactly one capability set in the inheritable, ambient and bounding sets. Sensor: `monitor --exit-after 1` (loads and attaches all four LSM programs). Exec gate: starts and marks every filesystem. A negative control (no capabilities) must fail, and `deny-exec` must actually deny with the minimal set.

## Results

Identical on Debian 12 (6.1.0-57) and Debian 13 (6.12.118):

| Binary | Capabilities | Result |
|---|---|---|
| sensor | none | fail (`loading eBPF object`) |
| sensor | `CAP_BPF` | fail (`loading vigil_exec`) |
| sensor | `CAP_PERFMON` | fail (`loading eBPF object`) |
| sensor | `CAP_BPF` + `CAP_PERFMON` | **ok**, and `deny-exec` enforced |
| sensor | + `CAP_MAC_ADMIN`, + `CAP_SYS_RESOURCE` | ok (not needed) |
| sensor | `CAP_SYS_ADMIN` | ok (superset, not used) |
| execgate | `CAP_SYS_ADMIN` | **ok** |
| execgate | `CAP_DAC_READ_SEARCH` | fail (`fanotify_init`) |
| execgate | none | fail (`fanotify_init`) |

Host, 7.x: the sensor loaded all four programs, monitored and enforced `deny-exec`/`deny-bind` when run as root through `sudo`. The minimal set was measured in the VMs only, not again on the host.

## Decision

- `vigil-sensor`: `CAP_BPF` + `CAP_PERFMON` only. `CAP_MAC_ADMIN` is **not** required for BPF LSM programs on these kernels. `CAP_SYS_RESOURCE` is not needed on kernels with memcg-based BPF accounting (≥ 5.11); the sensor still tries to raise `RLIMIT_MEMLOCK` and ignores failure.
- `vigil-execgate`: `CAP_SYS_ADMIN` (fanotify permission events and `FAN_MARK_FILESYSTEM`). It is the reason the gate is a separate, small process.

## Consequences

- The sensor can run as a dedicated unprivileged user with two capabilities.
- The exec gate holds `CAP_SYS_ADMIN`; keep it small, seccomp-restricted, and do not add features to it.
- Files the gate must scan may be unreadable to an unprivileged user; such scans return `Unverified`. Whether the gate needs `CAP_DAC_READ_SEARCH` in addition is decided with the real scanner.
- Re-run `40-caps.sh` on every new minimum kernel.
