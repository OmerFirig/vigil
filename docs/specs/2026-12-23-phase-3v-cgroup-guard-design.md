# Phase 3V: Vigil cannot be frozen, starved or thawed through its cgroup

**Why.** Signals and ptrace to Vigil's daemons are refused (2C), its BPF objects are closed (2E). But `echo 1 > /sys/fs/cgroup/vigil.slice/cgroup.freeze` stopped all of it silently, `cgroup.kill` ended it, `prlimit --cpu=1` had the kernel kill it, and `echo 0` to the quarantine's `cgroup.freeze` set a frozen payload free. All were known gaps since 2026-12-10.

**Refused in the kernel** (told as `vigil_tamper`):
- Opening any file below `/sys/fs/cgroup/vigil.slice` for writing (`lsm/file_open`; the directory's inode number, so another mount of cgroupfs changes nothing). Allowed: PID 1, its children that have not run a program yet (before systemd 254 they enter the cgroup themselves), Vigil's daemons, and processes directly in one of Vigil's units (not in its quarantine).
- `prlimit`, `chrt`, `renice`, `ionice` on a protected daemon.

**What no hook can refuse:** moving a daemon to another cgroup and freezing it there (only where the cpuset controller looks at the move is it refused). So:
- the move is told (`tp_btf/cgroup_attach_task`);
- core raises the alarm `sensor_silent` after 30 seconds without a word from the sensor;
- systemd's watchdog (`WatchdogSec=`: sensor 60 s, core and responder 120 s) kills and starts a daemon whose main loop stands still. This also helps against ordinary hangs.

Until then the kernel keeps every deny of a frozen sensor.

**Not covered.** `systemctl stop`, `systemctl set-property`, `systemd-run --slice=vigil.slice`: whoever may command systemd may stop Vigil, and the log says so. A module or program in the kernel. Processes that were frozen can be moved out of the quarantine by root, which thaws them.

**Test.** `tests/vm/97q-cgroup-tamper.sh`.
