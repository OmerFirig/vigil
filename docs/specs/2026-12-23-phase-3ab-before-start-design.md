# Phase 3AB — listed malware does not start even once

**Goal.** `vigil-scan.service` looks at a program after it started: listed malware ran for some milliseconds. With `vigil-execgate.service` the start waits until the file was compared with the lists.

**Off by default**, turned on with `install.sh --scan-before-start` or `systemctl enable --now vigil-execgate`. Every start of a program on the machine passes this process; the owner decides.

**How.** fanotify permission events (`FAN_OPEN_EXEC_PERM`) on every local file system, also those mounted later.
- Programs of the system directories pass at once (owned by root, not writable by others, and the path means the same file for everybody: a user can mount anything over `/usr/bin/x` in a namespace of their own).
- Other files are hashed by one of four workers. The start waits 200 ms at most, then goes on (fail-open); `vigil-scan` still looks at it.
- A clean file gets an ignore mark in the kernel, which a write to the file takes away. After that its starts cost nothing: 339 to 363 µs with the gate, 365 to 410 µs without it (300 starts of `true`, two VMs; the difference is noise).
- A listed file: the gate asks core (`ListedStart`), which answers from mode, ceiling and the `listed_hash` option, writes one record and denies the file for later starts. In shadow mode, without core and for files allowed with `vigil signatures allow` it starts.
- The answer does not depend on how many actions Vigil took lately, so a hundred copies of a listed file do not use it up.
- Only hashes: this process has `CAP_SYS_ADMIN` and parses nothing.

**The machine must not depend on it.**
- The first version froze the test machines for good: the test stopped the gate (`SIGSTOP`), systemd wanted to start a service, waited for that exec, and so could not fire its own `WatchdogSec=` for the gate. Now a child of the gate watches two counters in shared memory and kills the gate after four quiet seconds; the kernel then releases every waiting start. If the child is gone, the gate ends itself.
- The reader reads no file contents and writes no log lines (journald may itself wait). The memory is locked. A panic ends the process.
- Not in `vigil.slice`: its processor limit, shared with the scanners, could slow down every start.
- FUSE and network file systems are not watched: their answers may never come.

**Limits.**
- A write through a shared memory mapping does not take the ignore mark away. `vigil-scan` notices it by the ctime when the program runs.
- Somebody who keeps the four workers busy with large files gets a listed file through; it is then frozen as `known_malware`.
- File systems in mount namespaces of their own are not watched; scripts given to an interpreter (`bash x.sh`), libraries and code without a file are not starts of a file.
- Patterns and YARA rules are not used here: they take longer, and they can be wrong.

**Tests.** Host: list, table of waiting starts, choice of file systems, core's answer (`a_listed_file_cannot_be_started_after_it_arrived`). VM: `30-execgate.sh` (deadline, death), `97y-before-start.sh` (never runs, rewritten files, later mounts, faked system paths, undo and allow, shadow, no core, cost, a gate that hangs while systemd starts something). Both soaks and the reboot check run with the gate on.
