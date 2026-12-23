# Phase 2C — self-protection (signals and ptrace)

Status: built 2026-12-10.

## Why

Malware that gains root often kills security agents first (`pkill`, `kill
-9` of known names) or injects into them with ptrace. Vigil's daemons are
ordinary processes: one `kill -9` of the sensor released every deny.

## What

Two BPF LSM programs, attached by every sensor:

- `lsm/task_kill`: a signal to a process in the `PROTECT` map is refused
  with `EPERM`, unless the sender is PID 1 (systemd), the target itself, or
  another protected process. Signal 0 (existence checks) and SIGCHLD,
  SIGCONT, SIGURG, SIGWINCH pass. Signals the kernel sends itself (OOM
  killer, faults, `SIGKILL` on exit of a PID namespace) do not go through
  this hook.
- `lsm/ptrace_access_check`: an access with `PTRACE_MODE_ATTACH`
  (attaching, writing `/proc/<pid>/mem`) to a protected process is
  refused. Read modes (`/proc/<pid>/fd` for `ss -p`, `lsof`) pass.

The `PROTECT` map is empty unless the sensor runs with `--self-protect`
(the systemd unit does; tests that run the sensor by hand do not). Then it
holds the sensor's own tgid, core's (the authorised subscriber) and the
responder's (the commander uid) while they are connected. Nothing is
pinned: when the sensor exits the programs and the map go away.

A refusal is reported as a `tamper` event (op, target pid, signal or ptrace
mode) and becomes the finding `vigil_tamper`: high, notify only, second
signal (with any other finding the case turns critical).

## Escape hatches (unchanged)

- `systemctl stop|restart|kill vigil-*` (signals come from PID 1).
- `vigil.disable=1` on the kernel command line.
- `uninstall.sh` (uses systemctl).

## Limits

- A root attacker can still use systemd (`systemctl stop vigil-sensor`),
  write `1` to the units' `cgroup.kill` or `cgroup.freeze` (no signal is
  sent through `task_kill`), or reboot. Since 2E, Vigil's maps and links
  cannot be opened by others. This raises the bar for scripts that kill
  agents by name; it is not a full tamper barrier.
- Out-of-memory killers that are not PID 1 (systemd-oomd, earlyoom) are
  refused too; the kernel's own OOM killer is not (it does not use this
  hook). Vigil's daemons are small.
- Read-only diagnostics that need `PTRACE_MODE_ATTACH` (`/proc/<pid>/mem`,
  `/proc/<pid>/stack`, `process_vm_readv`, gdb, py-spy) are refused and
  reported; `/proc/<pid>/status`, `cmdline` and `fd` listings keep working.
- Only processes in the `vigil-core.service` and `vigil-responder.service`
  cgroups are protected (review M4: any root process could otherwise
  connect to the sensor and protect itself).

## Open questions

- Self-protection is on in both modes. Shadow mode promises that Vigil acts
  on nothing else; refusing signals to itself does not touch any other
  process, so it stays on. An owner who types `sudo kill` at a Vigil daemon
  now gets "Operation not permitted" and must use `systemctl`.
- Findings only notify, also in enforce mode: an administrator typing `kill`
  is the common case, and the refusal already did the protecting.
