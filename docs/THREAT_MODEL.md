# Vigil: architecture and threat model

[Türkçe](THREAT_MODEL.tr.md) · [README](../README.md) · State: 2026-12-23

A summary for people who want to judge the design in ten minutes. Vigil is
experimental: no independent expert has audited it, most of the code was
written with AI coding tools, and enforce mode has only run in test VMs. The
open questions at the end are the ones where I need help.

## Goal

Notice an intrusion on a single Linux host, desktop or small server, contain
it within a moment, explain it, and make every containment reversible except a
kill. Vigil is an additional layer. It does not replace updates, a firewall,
SELinux/AppArmor or backups.

## Architecture

| Part | Runs as | Job |
|---|---|---|
| eBPF programs | kernel | BPF LSM hooks and tracepoints. Report events; refuse exec, executable mappings and binds listed in deny maps; refuse saved secrets to programs that do not own them; refuse interference with Vigil |
| `vigil-sensor` | user `vigil`; `CAP_BPF`, `CAP_PERFMON`, `CAP_DAC_READ_SEARCH` | loads the programs, reads two ring buffers (critical, bulk), keeps the list of watched files |
| `vigil-core` | user `vigil`; no capabilities, no network, seccomp | process tree, port table, 98 rules, arbiter, decision log |
| `vigil-responder` | root | freeze and kill (cgroup v2), nftables, file quarantine, undo records. Accepts typed actions, no commands or scripts |
| `vigil-scan` | root with 3 capabilities, no network | hash lists, byte patterns, YARA subset, after a program started |
| `vigil-execgate` (optional) | root with 3 capabilities, no network | fanotify: a file is checked before it runs; allows after 200 ms without an answer |

Path of a decision: kernel event, sensor, core. A rule makes a finding, findings
form a case, the arbiter checks the proposed action (protected assets, profile
ceiling, rate limits, shadow mode), the log record is written, the responder acts.

The parts talk over Unix sockets and check the peer's uid with `SO_PEERCRED`.
Changing state needs root. Members of the group `vigil-view` may read, with
secrets in command lines masked. No part listens on the network.

## What is trusted

- the kernel, its BPF verifier and LSM framework, and the boot chain
- PID 1 (systemd), which may always stop Vigil
- root when it installs, configures and stops Vigil
- file identity as the kernel gives it: device, inode, generation, btrfs subvolume

**Not** trusted: process names, `argv`, paths seen in a private mount
namespace, names of user-created cgroups, file contents, network names.

## Attackers

| Attacker | What Vigil does today | What remains |
|---|---|---|
| **Remote, through a service** (web shell, reverse shell, download and run) | rules on descent and behaviour; freeze, kill, deny the file, block the port or remote address | the first command runs; a payload that stays inside the server process and touches nothing watched is not seen |
| **Malware running as the user** (infostealer, bad package, ransomware) | refuses browser secrets, keyrings and wallets to every program that does not own them; watches persistence places and mass rewriting of documents | a program that is allowed to read can be misused (see below); SSH keys on desktops and cloud tokens are only reported; about 20 files are lost before a ransomware freeze; X11 key logging is not seen |
| **Local user who wants root** | a process that becomes root without a system call that grants it is frozen | an exploit that never starts a program afterwards is missed |
| **Local user against Vigil** | event budgets per process and per user, reserved ring buffer, bounded queues, limits per user on the socket | Linux 7 skips tracing programs on a crowded CPU ([why](KERNEL_NOTES.md#1-a-preempted-tracing-program-hides-events-of-other-tasks)); a skipped fork is reported when the child first opens a file, uses a socket or executes something, so a child that does none of this stays unknown to the rules (a freeze finds it in `/proc`); wrongly triggering a response against someone else is limited by the arbiter, not ruled out |
| **Root, without kernel code** | signals, ptrace, access to Vigil's BPF objects and writes to its cgroups are refused | `systemctl stop` works by design; changes to Vigil's files are reported, **not** refused; a reboot with `vigil.disable=1` works and is reported only afterwards, if Vigil starts again |
| **Kernel control** | module and BPF loads from unusual places are reported | Vigil is defeated. Out of scope |

## What each response guarantees

Only in enforce mode. "Before" means the kernel answers inside the system call;
"after" means the call that triggered the response has succeeded.

| Response | When | What it guarantees | What it does not |
|---|---|---|---|
| **Refuse a saved secret** (browser secrets, keyrings, wallets; SSH keys on servers) | before, `file_open` | a program outside the rule's list gets no descriptor, so there is nothing to pass on over a shared descriptor table, a socket or a pipe. Holds for every try, for hard links, and for files moved away or replaced by a new one | misuse of a listed program (its plugins, `LD_PRELOAD`, remote debugging, `rsync` as a copier, and programs that find others through `PATH`: where `pass` is installed, what it starts may open the password store); processes older than the sensor; files Vigil does not know yet (a new profile: up to 60 s; moved away before Vigil started); a btrfs snapshot taken by the owner of the subvolume; a copy that a listed program made elsewhere |
| **Refuse exec, executable mapping, bind** | before, but only for what is already on a list | this very file (inode) does not run again, this port is not bound again | the first run. A changed copy is another file |
| **Exec gate** (optional) | before, at most 200 ms | a file on a hash list does not start | allows without an answer in time; scripts given to an interpreter |
| **Refuse interference** | before | signals, ptrace, `bpf()` and cgroup writes against Vigil fail | root through systemd, the disk or a reboot |
| **Freeze** | after; about 10 ms on one CPU | the unit below stops running and can be thawed | whatever it did, sent or handed over before |
| **Kill** | after a freeze | the same unit is gone. Cannot be undone | the same |
| **Block a port or address** | after | no new inbound TCP connection to the port, no traffic with the address | what was sent before; block of an address ends after 60 minutes |
| **Quarantine a file** | after | the file is out of its place, with a record to put it back | copies |

**Unit of containment** (freeze, kill): the process, all its descendants, every
process that shares its memory or descriptor table (`CLONE_VM`, `CLONE_FILES`)
with their descendants, and for secrets the shell scripts above it. **Not** a
parent that shares nothing, and not a process that received a descriptor or
data: it may be the session or a server. That is why secrets are refused, not only answered
with a freeze.

**TOCTOU.** Decisions use what the kernel has resolved (inode, directory entry,
socket address), never system call arguments read from user memory. A process is
judged by the file it executed, noted at that exec, not by `/proc/<pid>/exe`,
which a user can change. The gap that remains is between an event and an
"after" response, and in lists that user space refreshes once a minute.

If core stops asking, refusals of secrets end by themselves after three minutes.
`vigil mode shadow` or `vigil panic-off` lifts them at once.

## If a part of Vigil is taken over

- **Core** parses the most hostile data. It has no capabilities, but it
  commands the responder. The responder re-checks some things itself (where a
  quarantined file lies, that resolvers and gateways are not blocked, that
  PID 1, Vigil's daemons and the first process of a login session are not frozen
  or killed). The wider protection, such as display servers and the paths in
  `protected.toml`, exists only in core's arbiter. A compromised core can
  therefore still freeze or kill most processes, and have the sensor refuse files
  in home directories: denial of service. No way from there to root code
  execution is known to me.
- **Sensor** can load BPF programs and read any file. Treat it as equal to
  root. It also shares the uid `vigil` with core, so the responder, which checks
  only the uid, would accept its commands.
- **Responder, scanner and exec gate** are root. The scanner and gate read
  hostile files. Their parsers have limits on size and work. They were fuzzed for
  one night on part of one CPU, 1.2 million inputs (YARA) to 19 million
  (network names) for each target, without a finding ([how](../fuzz/README.md)).
  That is a start, not proof.

## Failure behaviour

Vigil fails open. No BPF object is pinned, so denies disappear with the sensor.
Lost events, lag and a full disk raise an alarm. The exec gate has its own
watchdog process. An action waits until its record is on disk; other records may
lose the last second in a power cut. The log's hash chain shows changes inside
it, but root can rewrite the whole chain unless a hash was sent elsewhere
(`vigil alerts` includes one in its messages).

## Evidence so far

859 host tests and 87 VM scripts on Debian 12/13, Ubuntu 24.04, Fedora 45 and
Arch, kernels 6.1 to 7.x. Costs: [measured](OVERHEAD.md). There is no measured false-positive
rate, no test against real malware families, and no comparison with other tools.

## Questions for reviewers

1. **Hooks.** Exec is reported from `bprm_committed_creds`, denies sit in
   `bprm_check_security`, `mmap_file` and `file_mprotect`, connections in
   `socket_connect` and `socket_sendmsg`. `io_uring` passes
   the same hooks and has a VM test. Which other ways to run code or to connect
   get past this set?
2. **Root against Vigil.** With signals, ptrace, `bpf()` and cgroup writes
   refused, what is the simplest way left for root to silence the sensor without
   systemd and without a kernel module?
3. **The core/responder boundary.** The responder repeats only a small part of
   the protection check. Is it worth repeating all of it and giving the sensor
   its own uid, or is a compromised core lost anyway?
4. **Response as a weapon.** How would you make Vigil freeze or block something
   its victim needs?
5. **Rules.** Which of the freezing rules in
   [`rules.toml`](../packaging/etc/rules.toml) would you never enable on a server?

Known findings that are still open are listed in the files under
[`docs/decisions/`](decisions/) ("Deferred minors").
