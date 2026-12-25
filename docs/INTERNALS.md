# Inside Vigil

[Türkçe](INTERNALS.tr.md) · [PDF](INTERNALS.pdf) · [README](../README.md) · If you know nothing about this: [How does Vigil work?](HOW_IT_WORKS.md)

The whole way from an `execve()` to a frozen cgroup: which hooks, which maps, which assumptions about trust, and the reason for each decision. Written for people who know Linux and eBPF. The code described is `cd00a43` of 25 December 2026.

## 1. State and scope

Vigil is a rule-based endpoint defender for a single Linux machine: desktop or small server, x86_64, Linux 6.1 or newer, systemd, cgroup v2, BTF, and an active BPF LSM. With its unit tests it has about 55,000 lines; the kernel side is 3,230 lines of C.

What to know before reading on:

- No independent audit. Most of the code was written with AI coding tools, directed by one person.
- Enforce mode has only run in virtual machines. Real use is one desktop, in shadow mode.
- There is no measured false-positive rate, no trial against a real malware family, and no side-by-side comparison with other tools.
- An attacker who controls the kernel is out of scope.

For the short version see the [threat model](THREAT_MODEL.md), for the design document [DESIGN.md](../DESIGN.md).

## 2. Four decisions that shape the design

1. **Look at what the kernel resolved, not at what the user said.** Another thread can change a system call argument after it was read from user memory. Vigil reads the `linux_binprm`, `file` and `sock` structures in LSM hooks.
2. **What reasons must have no power.** The part that handles hostile data has no capabilities; the part that is root does not interpret data.
3. **Fail towards open.** No BPF object is pinned in `bpffs`. If the sensor dies, every refusal is gone.
4. **What cannot be undone is the exception.** The default response is to freeze; a kill needs a higher level of authority.

> **Why not one process?** The price of the split is IPC latency and three units to manage. In return the number of hooks, rules and parsers can grow without growing the attack surface of the code that runs as root.

## 3. Architecture

![The parts, their privileges and the sockets between them](img/x-arch.en.svg)

| Part | Identity | Restrictions |
|---|---|---|
| `vigil-sensor` | `vigil`; `CAP_BPF`, `CAP_PERFMON`, `CAP_DAC_READ_SEARCH` | `ProtectSystem=strict`, `NoNewPrivileges`, limit of 65,536 files |
| `vigil-core` | `vigil`; empty `CapabilityBoundingSet=` | `PrivateNetwork`, `AF_UNIX` only, seccomp `@system-service`, `MemoryDenyWriteExecute` |
| `vigil-responder` | root, `Delegate=yes` | typed actions; no commands or scripts |
| `vigil-scan`, `vigil-execgate` | root with three capabilities, no network | limits on size and work |

All sockets are Unix sockets. The peer's uid is read with `SO_PEERCRED`; each line is one JSON object of at most 1 MiB. `core.sock` wants root for changes. `view.sock` gives the group `vigil-view` a read-only view with secrets masked.

> **Why no `CAP_MAC_ADMIN`?** It was measured: `CAP_BPF` and `CAP_PERFMON` are enough to load a BPF LSM program ([ADR 0002](decisions/0002-capabilities.md)). `CAP_DAC_READ_SEARCH` is there to learn the kernel's keys of secret files in other users' homes.

The eBPF side is C with CO-RE, loaded from Rust by Aya. Rust could not emit BTF relocations, hence the choice ([ADR 0001](decisions/0001-ebpf-language.md)). One binary runs from 6.1 to 7.3.

## 4. The journey of an exec

![From execve to the freeze, in order](img/x-event-path.en.svg)

1. `lsm/bprm_check_security`: if the inode is in `DENY_EXEC`, `-EACCES`. The decision is made before any space is reserved in a ring buffer.
2. `lsm/bprm_committed_creds`: the exec cannot be taken back now. Image, interpreter, `argv` (from the kernel's copy at `bprm->p`, at most 1 KiB), credentials and namespace flags go into one record.
3. The sensor drains both buffers, sorts the records by time and sends them to core.
4. Core runs its modules on the process tree **as it was before the event**, and applies the event afterwards. That lets a rule see a process's previous image through `prior.`.
5. A finding goes into a case, the case to the arbiter. The decision is written into the log, reaches the disk, and only then leaves for the responder.
6. The responder freezes the process.

The time between step two and step six was measured at about 10 ms on a Debian 13 VM with one CPU. What is done in that time is done. This is the limit of every response that comes "after".

> **Why not `sched_process_exec`?** It used to be there. Under load on Linux 7, 37 of 1350 execs disappeared without a trace (section 7). LSM programs do not have this loss.

## 5. Hooks

![All hooks, by purpose](img/x-hooks.en.svg)

The reasons for some of them:

- **`mmap_file` and `file_mprotect`:** a denied file can also be run as `ld.so /tmp/x`, through `LD_PRELOAD` or `dlopen`. All of them pass a `PROT_EXEC` mapping.
- **`socket_sendmsg`:** for unconnected UDP and `MSG_FASTOPEN`; DNS queries and TLS ClientHellos are read here as well. They are parsed in user space.
- **`task_fix_setuid` with `bprm_creds_for_exec`:** Vigil keeps the effective uid each thread *should* have. A process that is root without a system call that grants root is the mark of a kernel exploit.
- **`bpf` and `bpf_map`:** keep root from reaching Vigil's maps by id and deleting `DENY_*` entries.
- **`socket_create`:** `AF_PACKET`, `SOCK_RAW` and SMC. An SMC socket speaks plain TCP if the other side does not know SMC, over an internal socket of the kernel.

`io_uring` passes the same LSM hooks; there is a VM test for it.

## 6. Getting events out of the kernel

![Two ring buffers, the budget of a user, the limits of a process](img/x-rings.en.svg)

The cheapest attack on a defender is to drown it in events. There are three layers:

- **A token bucket for each process.** Events over the limit are counted, not reported; the count rides on the next event of the same process. The first event of a flood is marked and goes into the critical buffer.
- **A budget for each user.** In the critical buffer 2 MiB at once, 2 MiB a second. In a user namespace, the owner of the namespace pays.
- **A fill limit.** With more than 3 MiB waiting in the buffer, only root's records are taken.

> **Why was the third one needed?** A token bucket assumes that somebody is reading the buffer. On a slow machine, with the reader standing still, one user's refill alone filled it, and a port opened by root was lost. A test showed this only because the machine was slow (`18-user-flood.sh`).

The two buffers have no common order. So a batch is sorted by time before it is judged. Otherwise a file write could be judged before the fork of the process that did it.

## 7. Events the kernel skips

![What happens when a tracing program is skipped, and how the child reports itself](img/x-skipped.en.svg)

Tracing programs (`tp_btf`, `fentry` and so on) have a recursion counter for each CPU. Since Linux 7.0, tracepoint handlers can be preempted. Until a preempted program has finished, it does not run for **any other task** on that CPU either. The buffer is not full, the tool's own drop counter is zero; `recursion_misses` goes up.

Vigil's answer:

- Whatever must not be missed is on an LSM hook; `bpf_prog_check_recur()` does not apply to LSM.
- `lsm/task_free` takes a second look at exits. Only tasks with an `exit_state` count, because a failed fork passes this hook too, and at that moment it is a copy of its living parent.
- There is no LSM hook for a fork that knows the pid. `lsm/task_alloc` writes the parent into the child's storage, and the child reports itself in its first LSM program.

Measured with `preempt=full`: two copies of the program lost 9 and 31 forks; with `fork_late()` it was zero in both runs. What remains: a child that opens no file, uses no socket and executes nothing stays invisible to the rules; a freeze finds it in `/proc`. Details and sources are in the [kernel notes](KERNEL_NOTES.md).

## 8. How is a file recognised?

![The key of a file, and why it holds no time stamp](img/x-fileid.en.svg)

The key of the deny maps is `(dev, ino, generation, subvol)`. `ctime` was left out: `ln`, `mv` and `chmod` change it, so a deny that contained it could be escaped with `mv`. New content does not make a denied inode innocent.

`subvol` is for btrfs. Subvolumes share `s_dev`, and snapshots copy inode and generation numbers; without the fourth part, a deny would also hit the copy in every snapshot. btrfs is usually a module, and Aya does not relocate against module BTF, so the sensor reads the offsets from `/sys/kernel/btf/btrfs` and hands them to the program in a map.

User space does **not** compute this key with `stat`. It opens the file, and the `file_open` program itself tells the key.

## 9. How is a program recognised?

![Names that can be changed, and the identity noted at exec](img/x-identity.en.svg)

`/proc/<pid>/exe` proves nothing. `prctl(PR_SET_MM, PR_SET_MM_MAP, …)` changes it, and anybody gets the needed capability with `unshare -r`. The same trick fools every BPF program that reads `mm->exe_file`.

Vigil writes the identity into task storage during the exec and passes it on to children in `task_alloc`, together with three generations of ancestors. Three details:

- For scripts the first file counts, not the interpreter. Otherwise every permitted script would be "bash".
- `#!/usr/bin/env` makes two execs. The second keeps the script's identity only if it comes from the same directory as `env`, because `PATH` belongs to the user.
- Paths are not trusted outside PID 1's mount namespace. The one exception is a systemd sandbox inside a `/system.slice/*.service` cgroup.

## 10. Refusing a secret

![The order of the questions in file_open](img/x-refuse.en.svg)

The first design protected secrets by freezing alone. An outside reviewer asked: if a child opens the file and is frozen, what about its parent, with which it shares a descriptor table? A test was written and confirmed the gap; the secret got out through a shared table, through a socket and through a plain pipe. Since a freeze comes after the read, no freeze, however wide, could have closed this.

Now a rule may say `refuse`:

```toml
on = "file_access"
when = 'file.class == "browser_secrets" and not trusted_exe ~ @browsers and not trusted_exe ~ @backup_tools …'
respond = ["refuse", "freeze"]
```

The compiler takes the list of permitted programs **from the condition itself** and rejects every condition of another form. What the kernel refuses and what the rule reports therefore come from one source.

Never refused: PID 1, kernel threads, Vigil's services, and processes older than the sensor. Nobody saw what the last ones executed.

Known gaps: misuse of a permitted program (plugins, `LD_PRELOAD`, remote debugging), scripts that find other programs through `PATH`, the first 60 seconds of a new profile, and a btrfs snapshot taken by the owner of the subvolume.

## 11. What core remembers

Core keeps its state in three structures:

- **The process tree.** The key is `(pid, start time)`, which tells reused pids apart. Processes that ended stay for a while so that questions about ancestors can still be answered.
- **The port table.** Who listens on which address, and was it there at the time of installation?
- **Names of cgroups.** Learned from the `cgroup_mkdir` event, because the cgroup of a short service is gone by the time user space looks.

Two things are forbidden on core's main loop: waiting for the disk, and work that grows with the log. Both were found in long load tests. A slow disk became event lag, and lag became a missed response.

Processes that were running before Vigil started are judged once as well, but the result is only a notification.

## 12. The rule language

![From rules to a finding, and the direction of trust](img/x-pipeline.en.svg)

```toml
[[rule]]
id = "server_spawns_shell"
on = "exec"
severity = "critical"
when = 'shell and ancestors(3).exe ~ @tier1_servers'
respond = ["freeze", "kill"]
```

The language is small on purpose: typed fields, lists, macros, regular expressions in linear time. No loops, variables or state. Patterns over time (file destruction, port scans, habits) are counted in the kernel or in modules of their own.

The most important check is the direction of trust. The compiler rejects exemptions such as `not exe ~ …` or `not cmdline contains …`: `exe` can be faked in a private mount namespace, and `cmdline` is text the attacker wrote. An exemption needs `trusted_exe`.

![Rules by event and by response](img/x-rules.en.svg)

The chart counts the responses of the server profile. Many rules only notify on desktops, through `respond_desktop`.

> **Why not Sigma or Rego?** Sigma has no search along the chain of ancestors, no notion of trust and no responses. A general policy language does not check by itself that "this exemption rests on a name that can be faked". The price is plain: existing collections of rules cannot be used directly. Importing from Sigma is planned, not built.

## 13. Cases

A finding joins an open case if its subject is an ancestor or a descendant of the case's processes. A case closes 60 seconds after its last finding.

Weak rules marked `second_signal` raise a case to critical only together with a finding of **another rule**. The same rule again is not enough. A case keeps 256 findings and counts the rest; the first finding of a rule that is new to the case is always kept, or a flood of one rule could hide the second signal.

## 14. The arbiter

![Levels of authority, five checks and three outcomes](img/x-arbiter.en.svg)

The arbiter is deterministic: it reads no clock, opens no file and uses no randomness. Time is handed to it as a parameter; its only memory is the recent approvals it counts for the limits. The same input with the same history gives the same decision, so it can be put through property tests.

**Conditional protection:** a process on the owner's protected list loses its protection when there is a critical finding about that very process, but nothing is done automatically. The proposal becomes `approval_required` and waits for `vigil approve`.

> **Why a limit for each source?** The sentence "if rule X fires, the process is frozen" hands a weapon to an attacker who can make X fire in somebody else's process. The limits do not close this, they make it smaller. It is one of the subjects on which I am looking for review.

## 15. Responses

### Freezing

![The steps of a freeze, and the difference from SIGSTOP](img/x-freeze.en.svg)

Against reuse of pids the order matters: first `pidfd_open`, then the start time, then the move, then: is the pidfd still alive? If the process died in between and its number went to another one, that one is moved back.

Freezes survive a restart of core and of the responder. Only quarantine cgroups without a record are thawed automatically.

### What is held together

![The unit of containment: what freezes and what stays outside](img/x-unit.en.svg)

### The others

| Response | Means | When | Lasts |
|---|---|---|---|
| Refuse to run | `DENY_EXEC`, inode | before, but from the second start on | until undone |
| Refuse a port | `DENY_BIND`, protocol and port | before, at the next `bind()` | until undone |
| Shut a port | nftables, `prerouting` −150 | after, new connections only | until undone |
| Block an address | nftables, `output` | after, cuts open connections too | 60 minutes |
| Quarantine a file | store owned by root, with a record | after | until undone |
| Kill | `cgroup.kill` | after the freeze | cannot be undone |

The nftables rules are written through `NETLINK_NETFILTER` directly, without a library. The priority is −150 because ports published by Docker are redirected by DNAT (−100) and never reach the `input` hook. TCP is matched by flags (SYN without ACK) and not by state: conntrack takes connections older than its first rule for new ones, and open sessions would be cut.

## 16. Counting ransomware

What encryptors have in common is that they read a file and then destroy the original: by writing over it, deleting it or renaming over it. Deleting alone (`rm -rf`) and reading alone (a backup) are ordinary. The kernel counts the combination.

- Counted are regular files that are not empty, not owned by root, and existed for at least two minutes before the program came.
- At 20 files within 30 seconds, and at every doubling, a `file_churn` event appears. It carries the ends of the last 16 file names.
- The first two files of each process also count for its parent. Tools that start one process for each file add up this way.
- `ransomware_pattern` wants at least three kinds of documents, one of them personal (`docx`, `pdf`, `kdbx` and others).

An encryptor that stays below the threshold (slow, fewer than 20 files in 30 seconds) is not seen. About 20 files are lost in any case. On btrfs, the optional hourly snapshots are there for that.

## 17. File scanning and the optional exec gate

`vigil-scan` checks programs from outside the system directories, scripts given to interpreters and loaded libraries **after** they started: SHA-256 lists, byte patterns and a subset of YARA (`vigil-yara`, with its own parser). Only an exact hash match can lead to containment; patterns always notify.

For those who do not want a listed file to run even once there is `vigil-execgate`:

![Timeline of the exec gate and its four safeguards](img/x-gate.en.svg)

fanotify permission events have no timeout: without an answer, the program waits for ever. Since the whole machine then depends on one process, there are four safeguards. The watchdog is a process of its own and cannot be systemd, because systemd itself waits for the gate's answer when it starts a service.

## 18. The decision log

![The order of writing, and the fields of a record](img/x-logbook.en.svg)

An action does not leave until the record that contains it is on the disk. Records without an action are synced together once a second in a thread; a power cut loses at most the last moment of those. Command lines are written with the secrets in them removed.

`vigil decisions verify` checks the chain. `vigil decisions verify <seq:hash>` tells whether the record named in an alert that was sent out is still the same.

## 19. Self-protection and boundaries

Signals, `ptrace`, access to Vigil's BPF objects, changes of priority and resource limits, and writes to Vigil's cgroups are refused in the kernel. The exception is PID 1: `systemctl stop vigil-*` works on purpose.

![What each part could do if it were taken over](img/x-blast.en.svg)

The weakest point today is that `vigil-sensor` and `vigil-core` share a uid. Separating them, and letting the responder repeat the whole protection check, are open design questions.

## 20. How it fails

![What happens when each part breaks](img/x-failing.en.svg)

> **Would failing closed not be safer?** For a firewall, perhaps. Here, what gets locked is the user's own session or a running server. The most likely failure of an unproven defence tool is its own bug, and that bug must not lock the machine.

## 21. Cost

![Time of system calls with and without Vigil](img/x-cost.en.svg)

There is no hook on reads and `stat`. Opening a file takes 0.3 to 0.4 µs longer. The last two rows are the worst case: the services share the only CPU with the program that is measured, and the rounds differ a lot. For each program started, all services together spend about 0.2 ms of processor time. At rest it is about 0.05 % of one CPU, and 34 to 36 MiB of memory.

Not measured: enforce mode, the desktop profile, real server load, hardware without virtualisation. The method is in [OVERHEAD.md](OVERHEAD.md).

## 22. Evidence

| What | How much | What it does not show |
|---|---|---|
| Unit and property tests | 859 | how a real kernel behaves |
| VM scripts | 87; Debian 12 and 13, Ubuntu 24.04, Fedora 45, Arch | that the intention is right; the same hand wrote the tests and the code |
| Fuzzing | 6 targets, 37.5 million inputs, no finding | it does not replace months of it |
| Soak scripts | desktop and server work | the variety of real users |

The tests run imitated attacks in enforce mode and check that each is contained, explained and undone. Most wrong freezes were found not by green tests but by the soak scripts, which imitate ordinary work: `depmod`, `apk add` and `pass` were once frozen.

## 23. Open questions

1. Is there another way to run code or to connect that gets past this set of hooks?
2. What is the easiest way for root to silence the sensor without systemd and without a kernel module?
3. Should the boundary between core and responder be thicker, or is a compromised core lost anyway?
4. How would you make Vigil freeze something its victim needs?
5. Which of the freezing rules would you never switch on for a server?

If you have an answer, please open an issue. If you found a vulnerability, follow [SECURITY.md](../SECURITY.md).

## 24. An order for reading the code

| Step | File | Why |
|---|---|---|
| 1 | `crates/vigil-ebpf/vigil.h` | records and map keys |
| 2 | `crates/vigil-ebpf/vigil.bpf.c` | `exec_check`, `guard_refuses`, `fork_late`, `handle_net` |
| 3 | `crates/vigil-sensor/src/loader.rs`, `watch.rs` | loading, ordering, the watch list |
| 4 | `crates/vigil-core/src/engine.rs` | `on_event`, `process_findings`, `decide` |
| 5 | `crates/vigil-core/src/rules/dsl/check.rs` | the checks on rules and the direction of trust |
| 6 | `crates/vigil-arbiter/src/lib.rs` | the whole arbiter, under 700 lines |
| 7 | `crates/vigil-responder/src/cgroup.rs`, `undo.rs`, `vital.rs` | freezing, undoing, the untouchable |
| 8 | `packaging/etc/rules.toml` | the rules and their reasons |
| 9 | `tests/vm/72b-shared-fds.sh`, `98-exec-complete.sh` | the two most instructive tests |
