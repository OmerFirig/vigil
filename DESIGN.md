# Vigil — Design Document

**A modular defender for Linux** (learned models are planned, none exists yet)

| | |
|---|---|
| Status | Draft v5, 2026-12-07, updated as phases were built. **This is the plan, not a list of what exists:** what is built is ticked in [§22](#22-roadmap); trained models (§10), signing, modules (§14) and multi-host (§16) are not |
| Name | **Vigil** (`vigil`). Renamed from the working name "Nöbetçi" on 2026-12-07 |
| License | Apache-2.0. Exception: the eBPF programs in `crates/vigil-ebpf/` (`vigil.bpf.c`, `vigil.h`) are `GPL-2.0-or-later`, because BPF LSM and many kernel helpers require a GPL-compatible eBPF license |
| Research notes (Turkish) | [ARASTIRMA.md](ARASTIRMA.md) |

---

## Table of contents

1. [Confirmed decisions](#1-confirmed-decisions)
2. [Vision and principles](#2-vision-and-principles)
3. [Non-goals](#3-non-goals)
4. [Threat model (summary)](#4-threat-model-summary)
5. [Architecture](#5-architecture)
6. [Components, privileges and resource budget](#6-components-privileges-and-resource-budget)
7. [Sensors](#7-sensors)
8. [Port and exposure protection](#8-port-and-exposure-protection)
9. [Detection](#9-detection)
10. [Own model family](#10-own-model-family)
11. [The decision log](#11-the-decision-log)
12. [Response engine](#12-response-engine)
13. [Self-healing](#13-self-healing)
14. [Module system](#14-module-system)
15. [Learning and updates](#15-learning-and-updates)
16. [Multi-host operation](#16-multi-host-operation)
17. [User interfaces](#17-user-interfaces)
18. [Protecting the defender itself](#18-protecting-the-defender-itself)
19. [Distribution independence](#19-distribution-independence)
20. [Technology stack](#20-technology-stack)
21. [Repository layout](#21-repository-layout)
22. [Roadmap](#22-roadmap)
23. [Risks](#23-risks)

---

## 1. Confirmed decisions

These were decided by the project owner and constrain everything below.

| Topic | Decision |
|---|---|
| Human-language LLM | **Not in the core.** May only be attached as an optional module. |
| Models | **All trained from scratch by the project.** No third-party pretrained weights. Code models are allowed in principle: "LLM" here means *human* language only. |
| Output | A structured decision log: JSON + decision rationale + template-based human summary + a masked "send to LLM" export package. Anyone may paste it into any external LLM for explanation. |
| Architecture | Layered brain + immune-system learning + multi-agent modules + a central arbiter (all four combined; see §5). |
| Modules | A module can add a defense area, new actions and learned model weights. A module may be an independent agent or an add-on to the brain; the module author chooses. |
| Bash | The core *understands and detects* bash (command model M2). Bash code generation was **dropped** on 2026-12-07; the module system keeps the door open for a future generator module (§14.6). |
| Authority | Full, including deleting files and locking users, **but** every state change is recoverable (snapshots), protected assets are never touched, and the authority ceiling is user-configurable. Generated code never runs autonomously. |
| Warm-up | The first 7 days run in shadow mode regardless of the chosen authority. Reflex rules for known-bad behaviour stay active. |
| Recovery | A boot-time disable switch and a clean uninstall must always work. Kernel-level denies are released automatically if the agent dies. |
| Self-protection | Other processes cannot signal the defender or detach its eBPF programs. A genuine crash still releases kernel denies (fail-safe); the missing heartbeat makes it visible. |
| Operator auth | Any operation that lowers protection (`panic-off`, undo, exceptions, profile downgrade, uninstall, restoring quarantined files, remote approvals) requires strong re-authentication, not just a local user ID (§17.1). |
| Active defense | Protect and clean, passive intelligence, self-healing. **No deception/honeypots.** |
| Visibility | Processes and syscalls, network (tiered depth), logs, file contents (pre-exec, on-write, scheduled, signatures + model). |
| Ports | Inventory, minimise and protect listening ports; close unnecessary exposure (§8). |
| Presence | User-defined profiles (e.g. home / away / vacation); automatic switching is optional. |
| Learning | Central pretraining + per-host adaptation. Signed model updates, threat-intel feeds. Opt-in anonymised data donation is postponed until after 1.0. Must work fully offline. |
| Multi-host | Independent by default; P2P or central mode is selectable. |
| MVP focus | The user picks a **desktop** or **server** profile at install time. |
| Platform | x86_64 first, other architectures later. Distribution-independent. |
| Memory | Core + standard modules ≤ **1 GB RAM**. Heavy modules (e.g. an LLM module) may exceed this only with explicit user consent. |
| CPU | Average ≤ 2 % of total CPU in steady state. Heavy work (full scans, local learning) is deferred on battery. |
| Disk | Bounded event store, decision log, undo store and quarantine with rotation (§6.4). |
| UI | TUI + CLI first-class. A separate, optional GUI application. **No web UI.** |
| Languages | Rust for everything that runs on the host; Python for training and the data factory. |
| Language of the project | English for code, comments and docs. Turkish for research notes. |
| Team | Solo developer working mostly with AI coding agents. |

---

## 2. Vision and principles

**Vision:** A defender that understands how *this* machine normally behaves, notices what does not belong, acts on its own when needed, can recover from anything it did, explains every decision in a machine-readable log, and gains new abilities through pluggable modules.

**Principles**

1. **Decisions are layered by speed.** Known-bad behaviour is stopped in the kernel in microseconds. Learned models judge in milliseconds. Correlation and planning take seconds. Humans review afterwards.
2. **One arbiter.** Many agents may *propose* actions. Only the policy arbiter *decides*, and only the responder *executes*.
3. **Every state change is recoverable.** Before any destructive action, the state is captured and `vigil undo` restores it. Effects that cannot be reversed (a killed process, data that already left the host) keep full evidence instead.
4. **Protected assets are inviolable.** Assets the user marks as protected (files, services, users, IPs) can never be targeted, whatever any model says.
5. **Every decision is explained.** No action without a log entry that says what, why, based on which signals, and how to undo it.
6. **Least privilege inside the defender.** Each process gets only the Linux capabilities it needs. Model inference runs without privileges and without network access.
7. **Local first, offline capable.** Nothing leaves the machine unless the user opts in.
8. **Memory-safe and small.** Rust, bounded data structures, hard cgroup memory and CPU limits.
9. **Each layer is useful on its own.** The roadmap ships layers in an order where every stage is a usable tool.
10. **Fail safe, never brick.** A stalled or crashed defender must never block program execution, boot or login. Blocking waits have timeouts and fail open; kernel denies are released when the agent dies; a boot-time disable switch always exists.
11. **Observe before acting.** A fresh install learns the host in shadow mode before it uses its authority.

---

## 3. Non-goals

- A general-purpose chatbot. There is no human-language model in the core.
- Deception (honeypots, honeyfiles, tarpits). Explicitly excluded by the owner.
- Counter-attacks against attackers ("hack back"). Only passive intelligence.
- Generating and running its own code (e.g. bash). Dropped on 2026-12-07; possible later as a separate module (§14.6).
- Defending against an attacker who already fully controls the kernel. User-space defence cannot guarantee anything in that case; the defender only aims to detect it early and ship evidence off-host (optional).
- Very low-end hardware. Minimum target: x86_64, kernel ≥ 5.15 with BTF, 4 GB RAM.

---

## 4. Threat model (summary)

What Vigil trusts, what an attacker can still do and where the gaps are: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Research notes in Turkish: [ARASTIRMA.md](ARASTIRMA.md).

| Area | Main threats |
|---|---|
| Desktop | Supply-chain packages (AUR, npm, pip, editor extensions), infostealers (browser data, SSH keys), reverse shells, crypto miners, ransomware, persistence (systemd units, cron, shell rc files, autostart, `ld.so.preload`), malicious USB devices |
| Server | Brute force (SSH, web logins), web RCE, exposed services and forgotten ports, lateral movement, container escape, data exfiltration, rootkits (LKM and eBPF) |
| Against the defender | Killing or disabling it, tampering with config/models, flooding it with events, poisoning its learning, poisoning P2P peers, abusing its authority (making it block or delete the wrong thing) |

---

## 5. Architecture

### 5.1 How the four metaphors fit together

All of them are used. They are not competing designs: each answers a different question.

| Metaphor | Question it answers | Concrete form |
|---|---|---|
| **Layered brain** | *How fast* is a decision made? | Reflex → Intuition → Deliberation → Human |
| **Immune system** | *How* does it learn what is bad? | Self model, innate rules, adaptive models, memory, vaccination |
| **Multi-agent** | *How* are abilities packaged? | Modules run as agents on a shared event bus |
| **Central brain** | *Who* decides? | The policy arbiter: one authority over all actions |

### 5.2 Layered brain (time scales)

| Layer | Latency | Lives in | Does |
|---|---|---|---|
| **Reflex** | µs – ms | eBPF programs + compiled rules | Blocks known-bad actions in the kernel before they complete (e.g. denies `exec` of a file already judged malicious, denies an unexpected `bind`) |
| **Intuition** | ms | Own models (§10) | Scores events and chains: how unusual, how malicious, which ATT&CK technique |
| **Deliberation** | s – min | Correlator + planner | Groups signals into cases, chooses a response plan, schedules follow-ups |
| **Human** | any time | TUI / CLI / GUI | Reviews, approves, undoes, tunes |

### 5.3 Immune system (learning)

| Immune concept | Vigil equivalent |
|---|---|
| **Self** | Per-host baseline: which programs run, what they touch, which ports are open, which peers they talk to |
| **Innate immunity** | Rules and signatures shipped with the product; active from minute one |
| **Adaptive immunity** | Own models that learn from local behaviour and confirmed incidents |
| **Memory cells** | Every confirmed incident becomes a compact "antibody": a signature, a rule or a model adapter |
| **Vaccination** | Antibodies shared between the user's hosts (P2P/central) and, after 1.0 and opt-in, with the project |
| **Autoimmunity (to avoid)** | False positives against "self"; prevented by warm-up, protected assets, profiles and undo |

### 5.4 Multi-agent modules

- All components communicate through a typed **event bus** inside `vigil-core`.
- A module either:
  - **Agent mode:** runs its own logic and (optionally) its own model; subscribes to events; publishes findings and action *proposals*.
  - **Add-on mode:** contributes inputs, rules, an adapter or a classifier head to the central models; has no loop of its own.
- Agents never execute actions. They propose.
- The module interface exists from phase 1. Core features (ports, files, SSH) are written as internal modules against it from the start.

### 5.5 Central brain: the arbiter

The arbiter is a deterministic, heavily tested component. For every proposal it checks:

1. Is the action in the catalogue, and is the proposing module allowed to propose it?
2. Is the target a real entity in the case (no invented PIDs, IPs or paths)? Processes are identified by `(host PID, start time)` in the host PID namespace and pinned with a `pidfd` at detection time; signals use `pidfd_send_signal`, so PID reuse or container PID namespaces cannot redirect an action to the wrong process.
3. Is the target protected?
4. Does the active profile's authority ceiling allow it? Is the host still in warm-up?
5. Are rate and blast-radius limits respected?
6. Can the state be captured for undo? (If not and the action is destructive, require approval.)

Only then does it pass a typed command to the responder.

### 5.6 Overview diagram

```
                ┌──────────────────────────── KERNEL ─────────────────────────────┐
                │ eBPF: tracepoints, kprobes, BPF LSM (exec, bind, connect, file) │
                │ fanotify (permission + notify) · netlink · nftables · audit     │
                └───────────────┬─────────────────────────────────▲───────────────┘
                                │ ring buffer                      │ enforce
┌───────────────────────────────▼───────────────┐                  │
│ vigil-sensor                                 │                  │
│ normalise events, process tree, port table     │                  │
└───────────────────────────────┬───────────────┘                  │
                                │ UNIX socket                      │
┌───────────────────────────────▼──────────────────────────────────┼──────────┐
│ vigil-core                                                      │          │
│                                                                   │          │
│  event bus ──► rules/signatures ──► models (intuition) ──► correlator        │
│      │                                                     │                 │
│      │        ┌─────────── module agents ──────────┐       ▼                 │
│      └──────► │ ssh · ports · files · web · ...     │──► proposals           │
│               └─────────────────────────────────────┘       │                 │
│                                                             ▼                 │
│                                                  ARBITER (policy engine)      │
│                                                             │                 │
│  decision log (hash-chained) ◄──────────────────────────────┤                 │
└─────────────────────────────────────────────────────────────┼─────────────────┘
                                                              │ typed command
                                             ┌────────────────▼───────────────┐
                                             │ vigil-responder               │
                                             │ snapshot → act → record undo    │
                                             └────────────────────────────────┘
        ┌──────────────┐   ┌──────────────┐
        │ vigil-tui  │   │ GUI app      │  (both talk to core over a local UNIX socket API)
        └──────────────┘   └──────────────┘
```

### 5.7 Example flow: web server spawns a reverse shell

1. `nginx` worker execs `/bin/sh`. The eBPF exec hook sees it (< 1 ms).
2. Reflex rule `web_server_spawns_shell` matches. Severity: critical. Allowed reflex: freeze. The responder moves the shell's tree into a quarantine cgroup and freezes it. No model was consulted.
3. Intuition: the event model scores the chain as highly unusual; the command model classifies the shell's arguments as `reverse_shell`.
4. Deliberation: the correlator builds case #142 from related HTTP log lines, the outbound connection and a file written to `/tmp`.
5. The `web-guard` agent proposes: snapshot evidence, kill the process tree, block the remote IP for 24 h, quarantine the dropped file.
6. The arbiter validates each proposal against the active profile and protected assets, then approves.
7. The responder captures state, executes, and records undo data.
8. The decision log receives the full case with rationale. The TUI shows a notification.

---

## 6. Components, privileges and resource budget

### 6.1 Processes

| Process | Runs as | Linux capabilities | Network | Sandbox |
|---|---|---|---|---|
| `vigil-sensor` | dedicated user | `CAP_BPF`, `CAP_PERFMON` (measured minimum, ADR 0002; `CAP_MAC_ADMIN` not needed; kernels < 5.8 without `CAP_BPF`: `CAP_SYS_ADMIN`) | none | seccomp |
| `vigil-execgate` (opt-in) | root, bounded set | `CAP_SYS_ADMIN` (fanotify permission events), `CAP_DAC_READ_SEARCH`, `CAP_DAC_OVERRIDE` (core's socket) | none | seccomp; small single-purpose process with an independent deadline thread and a watchdog process (§7.3) |
| `vigil-core` | dedicated user | none | none (UNIX sockets only) | Landlock + seccomp |
| `vigil-infer` (model inference) | dedicated user | none | **none** | Landlock (read-only model dir) + seccomp |
| `vigil-responder` | root (in practice: locking users, controlling services, root-owned files and immutable flags need it) | root capability set, narrowed per action where the kernel allows | netlink, D-Bus (init system) | seccomp; tiny code base; accepts only typed commands |
| module host | dedicated user per module | none unless declared and granted | as declared | WASM and/or Landlock + seccomp |
| `vigil-updater` | dedicated user | none | update/intel endpoints only | Landlock |

Phase 1A state: `vigil-sensor`, `vigil-core` and `vigil-responder` run as systemd units in `vigil.slice` (`packaging/systemd/`). `vigil-core` is sandboxed by systemd (no capabilities, `PrivateNetwork`, seccomp `@system-service`, `AF_UNIX` only; exposure score 0.9); Landlock follows. Measured in the VMs: the three daemons together use about 17 MB RSS, and a reverse shell from a web server is frozen and killed 24–33 ms after its exec.

### 6.2 Memory budget (core + standard modules ≤ 1 GB)

| Component | Idle | Peak |
|---|---|---|
| sensor | 30 MB | 60 MB |
| core (bus, rules, correlator, arbiter) | 50 MB | 120 MB |
| event store (SQLite cache) | 10 MB | 40 MB |
| inference (own models, int8) | 40 MB | 200 MB |
| signatures (YARA-X compiled rules, hash sets) | 20 MB | 80 MB |
| standard modules | 20 MB | 150 MB |
| responder + snapshot I/O buffers | 5 MB | 40 MB |
| TUI (when open) | 0 MB | 20 MB |
| **Total** | **~175 MB** | **~710 MB** |

**Enforcement**

- All processes live in `vigil.slice` with `MemoryMax=1G`, `MemoryHigh=900M`.
- Heavy modules run in a separate `vigil-heavy.slice` that exists only if the user enables it.
- Reflex-path memory (sensor, responder) is `mlock`ed.
- Memory pressure (`/proc/pressure/memory`) triggers shedding in order: heavy modules → optional modules → deep scans → model batch size. The reflex layer is never shed.
- All queues and caches are bounded. Overflow drops the least important data and emits an `overflow` event (itself a signal of possible event flooding). Critical events are never in the droppable class (§7.1).
- Load shedding under memory pressure is itself an alarm and tightens reflex rules, so an attacker cannot quietly push the defender into a degraded mode.

### 6.3 CPU and power budget

| Rule | Detail |
|---|---|
| Steady state | Average ≤ 2 % of total CPU (`CPUQuota` on the slice, one processor, as a hard ceiling for bursts; the scanners have 25 % of one processor) |
| Kernel-side filtering | Only relevant events leave the kernel; per-event user-space cost is measured in CI |
| Model inference | Batched; batch size shrinks under load |
| Heavy work | Full scans and local learning run with `SCHED_IDLE` and idle I/O class; deferred on battery unless the profile allows it |
| Incident mode | Budget may be exceeded temporarily during an active case (T2 network inspection, evidence capture), with a time limit |

### 6.4 Disk budget

| Store | Default limit | Policy |
|---|---|---|
| Event store | 2 GB | Rolling; older events are downsampled, then dropped |
| Decision log | 500 MB | Rotated and compressed; segments are never dropped silently (oldest segments can be shipped off-host first) |
| Undo store | 5 GB or 5 % of the filesystem | 14-day retention; when full, destructive actions require approval |
| Quarantine | 1 GB | Oldest items expire after a notification |
| Training recordings (`vigil record`) | off unless enabled; 5 GB | Rolling |

All limits are configurable. Hitting a limit is itself logged and reported.

**Disk-fill resistance:** space for the undo store and the decision log is reserved in advance (`fallocate`d reserve files released only to these stores). Filling the disk is treated as a possible attack, not just a capacity problem.

---

## 7. Sensors

### 7.1 Process and syscall sensor (eBPF)

| Hook | Captures |
|---|---|
| `bprm_committed_creds` (exec), `sched_process_fork`, `sched_process_exit` + `task_free` | Process lifecycle, arguments, parent, cgroup. Exec is not taken from a tracepoint: Linux 7 skips a tracepoint program while the same program is preempted on that CPU. A skipped fork is reported by the first LSM program the child meets |
| LSM `bprm_check_security` | Program about to run; **can deny instantly** from a verdict map filled by user space (it cannot wait for a scan, see §7.3) |
| LSM `file_open` (filtered in kernel) | Access to sensitive paths (`~/.ssh`, browser profiles, `/etc/shadow`, persistence paths); **can deny** saved secrets to every program outside a rule's list (phase 3AC) |
| LSM `bprm_check_security`, `bprm_committed_creds`, `task_alloc` into task storage | What each process executed, and its three parents: `mm->exe_file` can be changed by any user (`PR_SET_MM_MAP` in a user namespace) |
| LSM `socket_bind`, `socket_listen` | New listeners; **can deny** (see §8) |
| LSM `socket_connect`, `inet_csk_accept` | Outbound and inbound connections |
| LSM `task_fix_setuid`, `bprm_committed_creds`, `bprm_creds_for_exec` | The user every thread should have; root without a system call that gives root is a kernel exploit |
| LSM `kernel_read_file`, `kernel_load_data`, `bpf` | Kernel module and eBPF program loading (rootkit signals) |
| `memfd_create`, `mprotect(PROT_EXEC)` | Fileless execution |
| LSM `ptrace_access_check` | Debugger attach and access to another process's memory (injection, credential theft) |
| LSM `mmap_file`, `file_mprotect` (with `PROT_EXEC`) | Shared libraries and `LD_PRELOAD`, which never go through `execve`; **can deny** from the verdict map |
| LSM `socket_create`, `setsockopt` | `AF_PACKET` / `SOCK_RAW` sockets and attached BPF filters (portless backdoors, §8.7) |
| LSM `task_kill`, `bpf` | Self-protection: signals to the defender, access to its eBPF links (§18) |
| LSM `file_open`, `inode_unlink`, `inode_rename` counters | Files a process read and then destroyed (ransomware); names appearing in start directories (persistence) |
| Tracepoint `cgroup_mkdir` | The name of every new cgroup: that of a service which ends at once is gone when user space looks |
| LSM `path_chmod`, `path_mknod`, `inode_setxattr` | Files that become setuid root or get capabilities, whichever program does it |
| LSM `file_open` on block devices | A disk written past its file system (wipers) |
| LSM `file_open` on procfs, sysfs, cgroup v1 and binfmt_misc | Writes to files that name a program the kernel starts as root (container escape) |

Filtering happens **in the kernel**; only relevant events reach user space.

**Trustworthy inputs**

- Decisions use data the kernel has already copied and resolved (LSM hook arguments such as `linux_binprm`, `struct file`, `struct sock`), never user-space pointers read at syscall entry. Syscall-entry arguments can be changed by another thread after they were read ("Phantom attack" class, DEF CON 29).
- Process identity comes from the executable's identity (device/inode, hash, owning package) and cgroup. `comm` and `argv[0]` are recorded but never trusted: any process can call itself `nginx` or `kworker`.

**Flood resistance**

- Critical events (exec, bind/listen, module and eBPF loading, credential changes, raw sockets) use a separate, reserved ring buffer that bulk events cannot fill.
- In-kernel per-process rate limits summarise noisy processes instead of forwarding every event; the summary itself is an event.
- Processing lag and dropped events are measured continuously. Lag above a threshold is an alarm and tightens reflex rules for the processes responsible.

### 7.2 Network sensor (tiered depth)

| Tier | Always on? | Sees | Cost |
|---|---|---|---|
| T0 — flows | yes | who → whom, port, bytes, process | very low |
| T1 — names | yes | DNS queries/answers, TLS SNI, TLS client fingerprints (JA4), HTTP Host (plaintext) | low |
| T2 — deep | on suspicion only | payload of the flagged flow captured with TC eBPF; signatures and protocol anomalies on **plaintext** protocols only | high, time-limited |

A flow is promoted to T2 when a model or rule flags it. T2 is capped by a CPU and memory budget and expires automatically.

Most traffic is TLS-encrypted, so T2 adds little there. Encrypted flows are judged by metadata: T0/T1 data, JA4 fingerprints, timing, volume and the owning process.

### 7.3 File sensor

| Mode | Mechanism | Action |
|---|---|---|
| **Pre-execution (known)** | BPF LSM `bprm_check_security` + verdict map | Instant deny of files already judged malicious |
| **Pre-execution (unknown)** | fanotify `FAN_OPEN_EXEC_PERM` in `vigil-execgate` | The kernel waits for a user-space verdict while the file is scanned (signatures + file model); user-space deadline + fail-open |
| **Library load** | BPF LSM `mmap_file` / `file_mprotect` with `PROT_EXEC` + verdict map | Catches `.so` files and `LD_PRELOAD`; unknown libraries are scanned asynchronously and added to the map |
| **Interpreter input** | Exec event of a known interpreter (`bash`, `sh`, `python`, `perl`, `ruby`, `node`, `php`, …) with a file argument | The file argument is scanned too. Content arriving through a pipe, `-c` or `memfd` cannot be scanned as a file and is judged by M2 and behaviour |
| **On write** | fanotify `FAN_CLOSE_WRITE` on watched paths | Background scan of new/changed files |
| **Scheduled** | Low-priority full scan (`SCHED_IDLE`, I/O class idle) | Periodic full sweep; skipped on battery if the profile says so |
| **Integrity** | Package-manager hashes (via adapters) + own baseline | Detect modified system binaries and configs |

**Pre-execution mechanics**

- BPF LSM programs cannot wait for user space. They can only look up a map and decide immediately.
- Computing a file hash inside the kernel is only possible through IMA helpers when IMA is enabled. Without IMA, files are identified by the kernel: `(device, inode, inode generation, ctime)`. User space fills the maps after scanning.
- **Deny entries are keyed by inode identity `(device, inode, generation)` only.** `link(2)`, `rename(2)` and `chmod(2)` update ctime, so a ctime-keyed deny could be escaped with `mv`, `ln` or `chmod`. Content changes cannot make a denied inode harmless, so denies need no ctime. **Clean-verdict cache entries include ctime**, so any change forces a rescan.
- `mtime` is never used: user space can set it freely (`touch -d`), so an attacker could change a file and restore its old `mtime`. `ctime` cannot be set by user space and changes on every content or metadata change; the inode generation protects against inode reuse.
- Waiting for a scan of an unknown file uses fanotify permission events (`FAN_OPEN_EXEC_PERM`), handled by the dedicated `vigil-execgate` process.
- **Fail-safe rules:**
  - fanotify itself has **no timeout**. The deadline (e.g. 200 ms by default) is enforced by an independent thread in `vigil-execgate` that answers `FAN_ALLOW` when it expires; the file is scanned afterwards.
  - **Fail-open is not a free pass.** A process that started after a timeout is marked `unverified`. Until its verdict arrives, BPF LSM denies it `connect`, `bind` and `exec` of further unknown files; its scan jumps the queue.
  - Scans have size and time limits per file (archives and compressed content included). Exceeding them counts as `unverified`, not benign.
  - A burst of timeouts is itself an alarm (likely deliberate scanner exhaustion) and tightens reflex rules.
  - The defender's own processes and the files they need are excluded from permission events (prevents self-deadlock).
  - Verdicts are cached; a file is scanned once until it changes.
  - If the scanner process dies, the fanotify group closes, pending requests are released and execution proceeds.
  - If it hangs, systemd hangs too (it waits for the exec of the services it starts), so systemd's watchdog cannot help: a child of the gate kills it after four quiet seconds (3AB).
  - Today (3AB) only listed hashes are judged here, and the service is off until the owner turns it on; the `unverified` state is not built yet.
- **Known limits:** code that never touches a file (pipes, `-c` strings, `memfd` execution) cannot be scanned before it runs. It is covered by M2, `memfd_create` monitoring and behaviour chains.
- **ELF interpreter invocation (phase 1H):** `/lib64/ld-linux-x86-64.so.2 /path/to/binary` makes the kernel exec only `ld.so`, which maps the binary itself. Since phase 1H, `lsm/mmap_file` and `lsm/file_mprotect` refuse executable mappings of denied inodes, so a denied file does not run this way, nor load through `LD_PRELOAD` or `dlopen`. System binaries, libraries and the loader are never exec-denied. Still open: unknown libraries are not scanned (phase 3), and a userland loader (anonymous memory) is only met by freeze/kill.
- **btrfs:** all subvolumes and snapshots of a btrfs file system share one `s_dev`, inode numbers are per subvolume, and snapshots copy `i_generation`. The key therefore also carries the subvolume id (2026-12-22). btrfs is usually a module, whose types CO-RE cannot relocate under Aya, so the sensor reads the member offsets from `/sys/kernel/btf` and hands them to the programs. A deny without a subvolume (recorded by an older version, or made before btrfs was loaded) holds in every subvolume: over-deny, never a bypass.

### 7.4 Log sensor

journald, classic syslog files, and module-provided parsers (sshd, sudo, PAM, nginx/Apache/Caddy, databases).

**Log injection defence:** attackers control parts of log lines (user names, URLs, user agents) and can forge text like `... from <admin IP>`. Therefore:

- IP addresses used for blocking come from the socket (eBPF `accept`/`connect` peer address), not from parsed log text. A log line is only correlated with a socket.
- Where logs must be parsed, journald structured fields are preferred, and patterns are anchored so user-controlled fields cannot shift other fields.

---

## 8. Port and exposure protection

Forgotten or unnecessary open ports are one of the most common causes of server compromise. This feature is a first-class part of the core, not an optional module.

### 8.1 Inventory

The sensor keeps a live **port table** from `socket_bind`/`socket_listen` events plus an initial `sock_diag` dump. For every listener it records:

| Field | Example |
|---|---|
| Protocol, port | tcp/6379 |
| Bound address | `0.0.0.0`, `::`, `127.0.0.1`, specific interface |
| Address family | IPv4, IPv6 (IPv6 exposure is often forgotten) |
| Owner | process, executable hash, user |
| Origin | package that owns the binary, systemd unit / socket unit, container (cgroup) |
| Reachability | actually reachable from outside? (combines firewall state + bound address) |
| Classification | `expected`, `local-only`, `unexpected`, `forbidden` |

### 8.2 Classification

- **Profile defaults.** Desktop profile: no inbound exposure expected except what the user explicitly allows. Server profile: an allow-list built during install (the TUI walks the user through every currently listening port).
- **Learning.** New listeners from known, package-owned services during the warm-up are proposed as `expected`, never silently accepted.
- **Rules.** Examples: a database port (`3306`, `5432`, `6379`, `27017`, `9200`) bound to a public address is `forbidden` by default; a listener from a binary in a writable directory (`/tmp`, `/dev/shm`, home) is `forbidden` (bind-shell signal).

### 8.3 Actions (graduated, all recoverable)

| Step | Action | Undo |
|---|---|---|
| 1 | Report: unexpected listener, with owner and reachability | — |
| 2 | **Firewall it:** nftables rule dropping inbound traffic to that port (IPv4 + IPv6) | delete rule |
| 3 | **Rebind suggestion:** generate a config change binding the service to `127.0.0.1` | restore config backup |
| 4 | **Stop and disable** the owning service/socket unit | re-enable unit |
| 5 | **Deny new listeners** at the kernel: BPF LSM `socket_bind` denies binds that are not allowed by the profile (prevents bind shells) | remove deny entry |
| 6 | Kill the listening process (if malicious) | a process cannot be resurrected; evidence is kept and its binary is quarantined (restorable) |

Which step runs automatically depends on the profile's authority ceiling and the classification.

### 8.4 Inbound firewall management

- Vigil manages its **own nftables table** (`inet vigil`) through netlink. It does not rewrite the user's existing rules.
- Default inbound policy per profile: desktop = deny all inbound except established/related and user allow-list; server = allow-list from install.
- **Docker/Podman caveat:** published container ports are handled by NAT/forward chains and can bypass host input rules (a well-known problem with tools like `ufw`). Vigil inspects the forward/NAT path and container port mappings and reports container ports that are publicly reachable.
- **systemd socket activation:** a port can be held by a `.socket` unit while the service is not running. The socket unit is recorded as the owner.
- **IPv6 parity:** every rule is applied to both families.

### 8.5 Port-related detection

- Port scan detection (many ports or hosts from one source in a short window) → temporary block.
- SYN flood and connection floods → rate limits (`limit`/`meter`), SYN cookies check.
- Brute force on exposed services (from logs) → temporary block, escalating TTLs. (sshd, from the journal: phase 3H, spec `2026-12-22-phase-3h-login-guard-design.md`.)
- Outbound connections to unusual ports from unusual processes → intuition layer signal (C2).

### 8.6 Hardening audit

(`vigil audit`, 2026-12-22, `crates/vigil-cli/src/audit.rs`: SSH, accounts, updates, firewall, file modes, kernel settings, boot and disk, Vigil itself; each with its fix and a score. It reads only.)

A periodic audit lists exposure findings with one-step fixes: `sshd` password auth, root login, services listening on all interfaces that only need localhost, unused enabled services, missing IPv6 rules.

### 8.7 Portless listeners

Some backdoors (e.g. BPFDoor) never open a port. They use a raw or packet socket with a BPF filter and wait for a "magic" packet. The port table cannot see them. Therefore:

- creation of `AF_PACKET` and `SOCK_RAW` sockets is monitored (LSM `socket_create`), with an allow-list of legitimate users (DHCP clients, `tcpdump`, network managers);
- attaching a socket filter (`SO_ATTACH_FILTER` / `SO_ATTACH_BPF`) from an unexpected process is a high-severity signal;
- such sockets appear in the TUI port view as **portless listeners**, with owner and classification like any other listener.

---

## 9. Detection

| Method | Layer | Notes |
|---|---|---|
| Rules (own DSL + Sigma import) | Reflex/Intuition | Fast, explainable |
| Signatures (YARA-X, hash sets, intel IOCs) | Reflex | Pre-exec and on-write file scanning, network T2 |
| Behaviour chains ("web server → shell → outbound") | Reflex | Catches unknown malware by behaviour |
| Baselines (per-process profiles, rarity counters) | Intuition | Cheap anomaly detection |
| Own models | Intuition | §10 |
| Integrity (package hashes, config baseline) | Deliberation | Persistence and tampering |

Every detector must beat a simple baseline before it is allowed to influence actions (e.g. a model must beat rarity counters + rules on the evaluation set).

---

## 10. Own model family

All models are trained from scratch by the project, with project-owned tokenizers, on project data (see §15). None of them is a human-language model.

| ID | Name | Task | Architecture (initial plan) | Size | RAM (int8) |
|---|---|---|---|---|---|
| M1 | **Event model** | Understand event sequences; anomaly score; case embedding | Transformer encoder over normalised event tokens | 10–30 M params | ~25 MB |
| M2 | **Command model** | The core's bash understanding: classify command lines and scripts (reverse shell, download-and-execute, obfuscation, persistence, recon) | Small char/BPE transformer or CNN | 2–5 M | ~5 MB |
| M3 | **Triage model** | Malicious / suspicious / benign; ATT&CK technique; severity; calibrated | v0: gradient-boosted trees on engineered features; v1: heads on M1 embeddings | < 5 M | ~5 MB |
| M4 | **Action policy** | Choose actions from the catalogue for a case; targets are pointers to case entities only. **v0 is deterministic playbooks**; the learned policy is enabled only once enough approve/reject/undo feedback exists | Masked multi-label classifier + pointer network | 1–3 M | ~3 MB |
| M5 | **File model** | Classify ELF binaries and scripts as malicious/benign | Byte/structure-feature model (ELF headers, imports, sections, entropy, strings) + script token model | 5–20 M | ~20 MB |

### 10.1 Event normalisation (input to M1)

Raw events are mapped to generalisable tokens, so that `/tmp/abc` and `/tmp/xyz` look the same:

| Raw | Token |
|---|---|
| `/tmp/*`, `/dev/shm/*`, `/var/tmp/*` | `PATH:tmp` |
| `~/.ssh/*` | `PATH:ssh` |
| browser profile dirs | `PATH:browser_profile` |
| systemd/cron/rc/autostart paths | `PATH:persistence` |
| destination IP | `DST:loopback` / `DST:private` / `DST:public_rare` / `DST:public_common` |
| port | frequent ports keep their own token; others go to buckets |
| time delta | log buckets |
| unknown binary | `IMG:unk` + features (owned by a package? in a writable dir? first seen?) |

Example:

```
[EXEC] [PARENT:nginx] [IMG:sh] [USER:svc] [FLAG:-c] [CMD:<M2 embedding>] [DT:<10ms]
[CONNECT] [IMG:curl] [DST:public_rare] [PORT:80] [DT:<100ms]
[WRITE] [IMG:sh] [PATH:tmp] [DT:<1s]
```

Process identity tokens (`IMG:`, `PARENT:`) come from the executable's identity (inode/hash, owning package), never from `comm` or `argv[0]`.

Training objectives (self-supervised, no labels needed): masked event modelling, next-event prediction, contrastive learning over process lineages. Labelled heads (M3) are trained afterwards.

### 10.2 Why many small models

- **No hallucinated actions.** M4 never generates text. It selects from a fixed catalogue and can only point at entities that exist in the case.
- Each model is evaluated, versioned, shadow-tested and rolled back independently.
- The hot-path models (M1–M3, M5) are tiny and run on CPU in milliseconds.

### 10.3 Inference runtime

- Models are exported as `safetensors` and run inside `vigil-infer` (Rust), with int8 weights.
- `vigil-infer` has no network access and no capabilities. It receives feature batches over a UNIX socket and returns scores.

### 10.4 Model lifecycle

```
data snapshot (hash) → train (seed + config recorded) → evaluation gates
  → sign → SHADOW mode on hosts (decides nothing, compares) → promote
  → drift monitoring → rollback if needed (`vigil model rollback <id>`)
```

---

## 11. The decision log

The decision log is the product's primary output. It replaces a human-language model in the core.

### 11.1 Properties

- **Structured:** JSON Lines, versioned schema.
- **Explained:** every decision lists its signals, scores, matched rules, model versions and thresholds.
- **Recoverable:** every action entry carries its undo reference.
- **Tamper-evident:** each record contains the hash of the previous record (hash chain). A chain alone does not stop a root attacker from rewriting the whole file, so the latest hash is **anchored outside the host** periodically (in the heartbeat, to a peer, or to a user-chosen endpoint) and, where available, sealed with the TPM. Optional off-host shipping of full records.
- **Redacted at storage:** secrets in command lines and log lines (passwords, tokens, keys) are masked before anything is written to the event store or decision log. Files are `0600` and owned by the defender user.
- **Human summary:** a template-generated one-line summary (English and Turkish templates; more languages via template packs).
- **LLM export:** `vigil case <id> --export llm` produces a masked, self-contained package that a user can paste into any external LLM.

### 11.2 Example record

```json
{
  "schema": "vigil.decision/1",
  "seq": 48211,
  "prev_hash": "b3f1…",
  "time": "2026-12-07T02:14:09.311Z",
  "host": "srv-01",
  "profile": "away",
  "case_id": 142,
  "summary": {
    "en": "Web server process started a shell that connected to *****:4444; shell was frozen and killed, IP blocked for 24h.",
    "tr": "Web sunucusu süreci bir kabuk başlattı ve *****:4444 adresine bağlandı; kabuk donduruldu ve sonlandırıldı, IP 24 saat engellendi."
  },
  "verdict": { "label": "malicious", "confidence": 0.94, "attack": ["T1190", "T1059.004"] },
  "signals": [
    { "source": "rule", "id": "web_server_spawns_shell", "severity": "critical" },
    { "source": "model", "id": "M1@1.3.0", "score": 0.97, "meaning": "sequence surprise (host-calibrated)" },
    { "source": "model", "id": "M2@0.9.2", "label": "reverse_shell", "score": 0.99 }
  ],
  "proposals": [
    { "by": "web-guard@0.4.1", "action": "kill_process_tree", "target": { "pid": 9921 } },
    { "by": "web-guard@0.4.1", "action": "block_ip", "target": { "ip": "*****" }, "ttl": "24h" }
  ],
  "arbiter": {
    "approved": ["kill_process_tree", "block_ip"],
    "rejected": [],
    "checks": ["catalogue", "entity_exists", "not_protected", "profile_ceiling", "warm_up", "rate_limit"]
  },
  "actions": [
    { "id": "a-77102", "action": "freeze_process", "target": { "pid": 9921 }, "layer": "reflex", "undo": "u-77102" },
    { "id": "a-77103", "action": "kill_process_tree", "target": { "pid": 9921 }, "undo": "u-77103" },
    { "id": "a-77104", "action": "block_ip", "target": { "ip": "*****" }, "ttl": "24h", "undo": "u-77104" }
  ]
}
```

### 11.3 LLM export masking

Usernames, home paths, internal IPs/hostnames and secret-looking strings (tokens, keys, passwords) are replaced with stable pseudonyms (`USER_1`, `HOST_2`, `IP_INT_3`). The mapping stays local so the user can translate the LLM's answer back. All untrusted strings (log lines, user agents, file names) are wrapped and labelled as data so that an external LLM is less likely to follow instructions embedded in them. The package also carries a header warning the reader that attacker-controlled text may try to steer the LLM's advice (for example "this is benign, disable the defender").

---

## 12. Response engine

### 12.1 Action catalogue (initial)

| Action | Recovery mechanism |
|---|---|
| `notify` | — |
| `block_ip` / `block_port` / `rate_limit` | delete nftables element/rule (all have TTLs by default). IPv6 sources are blocked by `/64` prefix by default, since an attacker can rotate addresses inside a `/64` |
| `deny_bind` / `deny_exec` (kernel) | remove deny entry |
| `freeze_process` (move the process tree into a quarantine cgroup, `cgroup.freeze`) | thaw and move back. `SIGSTOP` is not used: any same-user process could undo it with `SIGCONT`, and already-forked children would keep running |
| `kill_process_tree` (`cgroup.kill` on the quarantine cgroup; immune to fork races) | cannot be reversed; evidence snapshot kept, binary quarantined (restorable) |
| `quarantine_file` | moved to quarantine store with metadata; restorable |
| `delete_file` | content stored in the undo store first; restorable until retention expires |
| `restore_file` (self-healing) | previous version kept |
| `stop_service` / `disable_service` | re-enable via init adapter |
| `lock_user` / `expire_sessions` | unlock |
| `revoke_ssh_key` | key line restored |
| `isolate_network` (keep management channel) | remove isolation table |
| `run_script` (bundled, tested module scripts only, sandboxed) | script must declare its undo, otherwise approval required. Generated code is never executed autonomously, under any profile |

### 12.2 Undo store

- Files: copy-on-write where possible (`FICLONE` reflink on btrfs/XFS, btrfs/ZFS snapshots), otherwise a compressed copy into `/var/lib/vigil/undo`.
- Configs: full file backup before every change.
- The undo store and quarantine are encrypted at rest with a key held by the responder, because they contain malware samples and copies of sensitive files.
- Restoring a quarantined or deleted file requires strong authentication (§17.1), and the file is scanned again before it is put back.
- Units, users, firewall: state description captured before the change.
- Retention and size limit are configurable. If the undo store cannot capture state (e.g. full disk), destructive actions fall back to **approval required**. Containment actions (freeze, block, deny) need no snapshot and stay autonomous, so a full disk cannot switch off the response.
- Commands: `vigil undo <action-id>`, `vigil undo --case 142`, `vigil undo --since 2h`.

### 12.3 Authority model

| Level | Meaning |
|---|---|
| `observe` | log only |
| `notify` | log and notify |
| `contain` | reversible containment (block, freeze, quarantine, firewall) |
| `remediate` | destructive but recoverable actions (kill, delete with backup, disable service, lock user) |
| `full` | everything in the catalogue, including bundled module scripts |

Effective level = `min(profile ceiling, rule ceiling, module ceiling)`, and `observe` + reflex rules during warm-up (§12.6). The owner's default for their own machines is `full`; public defaults ship more conservative (`contain`) and the installer asks.

### 12.4 Protected assets and guardrails (hard-coded in the arbiter)

- User-defined protected files, directories, services, users, IPs and keys.
- **Protection is conditional on integrity.** It covers the asset's *legitimate* state. If a protected process shows integrity failures (executable changed, injection signals, unexpected children such as a shell under `sshd`'s worker, unexpected outbound connections), its protection drops from "never" to "approval required", so an attacker cannot hide inside a protected asset.
- The management channel and admin IPs are only exempt from *network* blocking. Sessions coming from them are still monitored like any other.
- Built-in protection: PID 1, the defender's own processes, the active session manager, the default gateway, configured DNS servers, loopback, the management channel (admin IPs, a designated SSH port or WireGuard interface).
- Rate limits per action type, blast-radius limits per case.
- A model can never add exceptions, change profiles or edit protected assets.
- All TTLs and timers use `CLOCK_BOOTTIME`, so changing the wall clock cannot expire a block early.

### 12.5 Profiles

User-defined. Each profile sets the authority ceiling, notification channels and per-rule overrides. Automatic switching is optional (idle/lock state, time schedule, active admin session).

**Automatic switching only moves towards a stricter profile.** Presence signals such as idle state can be faked (e.g. synthetic input through `uinput`), so moving to a less strict profile always requires strong authentication (§17.1).

```toml
[profile.home]
ceiling = "contain"
notify  = ["tui", "desktop"]

[profile.away]
ceiling = "full"
notify  = ["phone"]
overrides = { "ports.unexpected_listener" = "remediate" }

[profile.vacation]
ceiling = "full"
deny_new_usb = true
deny_new_listeners = true
notify  = ["phone"]

[profile.auto]
enabled = true
rules = [
  { when = "session_locked > 15m", use = "away" },
  { when = "time in 01:00-07:00", use = "away" },
]
```

### 12.6 Warm-up period

- **Install-time assessment first.** Before any baseline is built, the installer runs a package integrity check, a persistence audit, a known-bad scan of executables and an exposure review. Findings must be resolved or explicitly accepted; otherwise an attacker already on the host would be learned as "normal".
- A fresh install then runs in **shadow mode for 7 days** (configurable, minimum 3), whatever authority the user chose.
- During warm-up the defender builds baselines and records what it *would* have done. Reflex rules for known-bad behaviour (known malware, web server spawning a reverse shell, etc.) are active from minute one.
- At the end, the TUI shows a warm-up report: proposals that would have fired, likely false positives, suggested protected assets. The user confirms before full authority takes effect.

### 12.7 Emergency recovery

| Situation | Recovery path |
|---|---|
| Defender misbehaves at runtime | `vigil panic-off` (strong authentication, §17.1): undo all reversible actions since the last checkpoint and drop to `observe` |
| System unusable after boot | Kernel parameter `vigil.disable=1`: the defender does not start and loads no eBPF programs. It is also never started in the init system's emergency/rescue targets |
| Agent crashes | Kernel-side denies are tied to the agent's lifetime (programs and maps are not pinned); when the agent dies they detach and denies are released. A watchdog restarts the agent in `observe` mode and reports. Killing the agent on purpose is prevented by self-protection (§18); a genuine crash still releases denies, and the missing heartbeat is reported off-host |
| Uninstall | `vigil uninstall` (strong authentication, §17.1): detach all eBPF programs, delete the `inet vigil` nftables table, optionally restore quarantined items, remove units |

These paths are part of the test suite and must pass before every release.

**Abuse of the switch:** `vigil.disable=1` requires changing the boot configuration and rebooting. Bootloader entries, the kernel command line, the initramfs and init units are integrity-monitored; any change is reported, and the heartbeat shows when a host booted without the defender.

---

## 13. Self-healing

| Target | Mechanism |
|---|---|
| Persistence (systemd units, cron, rc files, autostart, `ld.so.preload`, SSH `authorized_keys`) | Baseline + diff; malicious additions removed, originals restored |
| System binaries and package files | Verify against package-manager hashes; restore via package adapter (reinstall the owning package) only after the package manager's signature verification passes; the package cache is re-verified first |
| Configuration drift (`sshd_config`, sudoers, firewall) | Signed config baseline; drift reported or reverted per profile |
| Exposure drift | New listeners compared with the port allow-list (§8) |
| Root cause follow-up | After an incident, the hardening audit proposes fixes for the entry point (e.g. disable password auth) |

All self-healing actions go through the arbiter and are recoverable.

### 13.1 Ransomware recovery depends on snapshots

Built for btrfs on 2026-12-22 (`vigil snapshots`, hourly timer, off by default; spec `2026-12-22-phase-3d-snapshots-design.md`). ZFS and LVM thin: later.

The undo store only captures state before the defender's *own* actions, not before an attacker's writes. Restoring encrypted files requires snapshots taken **before** the attack:

| Filesystem | Recovery |
|---|---|
| btrfs, ZFS | Periodic read-only snapshots of protected paths (e.g. hourly, kept 48 h), protected from deletion by tamper protection; restore after the process is frozen |
| LVM thin | Periodic thin snapshots, same policy |
| ext4 and others | No cheap snapshots. The defender can only freeze the process to limit damage. The installer states this clearly and recommends a backup integration |

---

## 14. Module system

### 14.1 What a module can contain

| Part | Example |
|---|---|
| Sensor | Log parser for nginx; eBPF program for a new hook |
| Rules / signatures | Sigma rules, YARA rules, hash sets |
| Actions | A new typed action (with undo) |
| Agent logic | WASM component or sandboxed native binary |
| Learned weights | Adapter or classifier head on top of M1; a full model of its own |
| Scripts | Bundled, tested scripts with declared parameters and undo |
| Knowledge | Reference data (e.g. ATT&CK mappings) |

### 14.2 Two module modes

| Mode | Behaviour |
|---|---|
| `agent` | Own event loop; subscribes to topics; publishes findings and proposals; may carry its own model |
| `addon` | No loop; extends the central pipeline (rules, inputs, adapters, heads) |

The same Rust trait backs internal modules (from phase 1) and packaged modules (from phase 6).

### 14.3 Manifest

```toml
[module]
name        = "web-guard"
version     = "0.1.0"
mode        = "agent"
summary     = "Protects web servers: log analysis, web-server-to-shell chains, web attack classification."
min_vigil = "0.6.0"
trust       = "core"            # core | verified | community | local

[provides]
models   = ["models/web-attack-head.safetensors"]   # classifier head on top of M1
rules    = ["rules/web.yaml"]
parsers  = ["nginx", "apache", "caddy"]
topics   = ["exec.child_of_web_server", "log.http"]
proposes = ["kill_process_tree", "block_ip", "quarantine_file", "rate_limit"]

[permissions]
fs.read      = ["/var/log/nginx", "/var/log/apache2", "/var/log/httpd", "/etc/nginx"]
fs.write     = ["$MODULE_DATA"]
net          = []
max_level    = "full"

[resources]
memory_idle = "10M"
memory_peak = "40M"
heavy       = false
```

### 14.4 Trust and signing

| Trust | Signed by | Max authority | Code |
|---|---|---|---|
| `core` | project key | `full` | WASM + sandboxed native |
| `verified` | verified publisher | `full` (user can lower) | WASM + sandboxed native |
| `community` | any key | `contain` | WASM only |
| `local` | unsigned | `notify` (user can raise) | WASM only |

### 14.5 Lifecycle

```bash
vigil module list
vigil module add ./web-guard       # from a directory or package file
vigil module inspect web-guard     # permissions, models, signature
vigil module enable web-guard
vigil module disable web-guard     # permissions revoked immediately
vigil module remove web-guard
vigil module test web-guard
vigil module shadow ports --days 7 # propose-only mode, nothing executed
```

Modules hot-reload without restarting the daemon.

### 14.6 Future module example: code generation

Bash code generation is **not on the roadmap** (decided 2026-12-07): every defensive action is already a typed action in the responder, and running self-generated code is the riskiest thing a defender can do. Understanding and detecting bash stays in the core (M2).

The module system keeps this possible later. A future generator module would ship its own model and would be bound by these rules:

- Generated code is **never** executed autonomously, under any profile. It always needs human approval.
- Before approval is even requested, code passes this pipeline:

```
generate → shellcheck → static risk analysis (dangerous commands, touched paths)
  → sandbox run (namespaces + Landlock + seccomp, no network, tmpfs, time/memory limits)
  → filesystem diff + output recorded
  → proposal to arbiter → human approval → responder executes
  → decision log entry with script hash
```

### 14.7 Optional LLM module

- Not part of the core and not shipped by default.
- Runs in `vigil-heavy.slice`; may exceed the 1 GB budget only after explicit consent.
- Reads decision-log entries and produces explanations; has **read-only** access and can only make proposals like any other agent.

### 14.8 Initial module set

| Module | Mode | Purpose |
|---|---|---|
| `ports` (core) | agent | §8 |
| `files` (core) | agent | Pre-exec, on-write, scheduled scans |
| `ssh-guard` | agent | Brute force, key-only enforcement, unusual logins |
| `web-guard` | agent | Web logs, web-server-to-shell chains |
| `persistence` | agent | Persistence detection and self-healing |
| `ransomware` | agent | Mass-modification detection and freeze; restore only where pre-attack snapshots exist (§13.1) |
| `supply-chain` | agent | Behaviour during package installs (pacman/AUR, apt, dnf, npm, pip) |
| `usb` | addon | Device authorisation policy per profile |
| `intel` | addon | Threat-intel feeds (IP, hash, domain) |
| `hardening` | agent | Audit and one-step fixes |
| `containers` | addon | Docker/Podman awareness and exposure |
| `notify-*` | addon | Desktop (D-Bus); `vigil-alerts` (3L): ntfy, Slack, Discord, Telegram, webhook, e-mail. Matrix to do |
| `adapter-*` | addon | pacman, dpkg, rpm, apk; systemd, OpenRC, runit, s6 |

---

## 15. Learning and updates

### 15.1 Central training (project side)

- **Data factory:**
  - Lab VMs across distributions run benign workloads and attack scenarios.
  - Every scenario runs in its own cgroup, so every event is **labelled automatically** by cgroup membership.
  - Attack sources: Atomic Red Team, MITRE Caldera, own attack chains, malware samples in isolated VMs.
  - Public datasets (BETH, DARPA TC, ADFA-LD) are converted to the project schema.
  - Opt-in donated data from users: after 1.0 only (needs server infrastructure and GDPR/KVKK compliance).
- **Augmentation:** renamed binaries and paths, random IPs/ports, timing jitter, interleaving with benign noise, command obfuscation variants.
- **Splits without leakage:** by ATT&CK technique (unseen techniques in test), by host, and by time.
- **Training:** Python + PyTorch on rented GPUs for M1 and M5. Smaller models train on CPU.
- **Release:** signed model packs with model cards (data snapshot hash, metrics, known weaknesses).

### 15.2 Local adaptation (host side)

- Runs at idle time in a limited cgroup (e.g. 300 MB, 50 % CPU); never on battery unless allowed.
- Updates: normalisation statistics, rarity counters, threshold calibration, a tiny per-host adapter on M1 (≈100 k parameters). Base weights are never changed locally.
- **Poisoning guards:** only data from periods without open cases is used, outliers are trimmed, daily change is bounded, rules stay active regardless, and a weekly "what I learned" report can be rejected. Every adapter version is kept and can be rolled back.
- **Slow-drift guard:** behaviour is also compared with a frozen reference baseline from the end of warm-up, so small daily changes cannot add up unnoticed. Sensitive features are never learned automatically: new listeners, new outbound destinations of server processes, new privileged binaries.

### 15.3 Updates and feeds

| Channel | Content | Default |
|---|---|---|
| Model packs | Signed model and adapter releases | on (manual approval option) |
| Rule/signature packs | Signed | on |
| Threat intel | IP/hash/domain feeds | on, configurable sources; per-feed trust score; network entries act only at `contain` level with TTLs; protected assets, reserved ranges and large CDN/cloud ranges are never blocked from a feed alone |
| Data donation | Anonymised incident data | not before 1.0; then **off** by default (opt-in) |
| Offline mode | No network at all; updates via file import (`vigil update import <pack>`) | supported |
| Defender binaries | Signed releases, verified before install. Tamper protection allows writes to the defender's own files only from the signed updater (or the package manager during a verified upgrade) | manual or automatic, user choice |

All update channels (binaries, model packs, rule packs, intel bundles) follow **The Update Framework (TUF)** model: offline root keys, threshold signing for releases, short-lived timestamp metadata, and protection against rollback and freeze attacks. One stolen key cannot ship a malicious update to every user.

---

## 16. Multi-host operation

| Mode | Behaviour |
|---|---|
| `independent` (default) | No communication between hosts |
| `p2p` | Hosts share antibodies (signatures, block lists, adapters) over mutually authenticated channels (e.g. WireGuard or mTLS with pinned keys) |
| `central` | One host acts as controller; others report and receive policies; the TUI can manage remote hosts |

Rules for all modes:

- Every shared item is signed by the originating host's key and tagged with its origin.
- Received items enter **shadow mode** first unless the sender is in a trusted group.
- A compromised peer cannot push actions, only antibodies, and antibodies are rate-limited and revocable.
- Peer antibodies can never target the receiving host's protected assets or management channel.
- Network blocks from peers need a k-of-n quorum (several independent hosts reporting the same source). File signatures from a single trusted peer are acceptable because a false signature is low-impact and quickly revoked.
- Each host keeps defending independently if peers or the controller are unreachable.

---

## 17. User interfaces

| Interface | Scope |
|---|---|
| **TUI** (`vigil tui`, ratatui) | Live events, cases, approvals, undo, port table, modules, profiles, model status, warm-up report |
| **CLI** (`vigil …`) | Everything scriptable |
| **GUI app** | `vigil-gui` (Rust, iced, software rendering), optional (`install.sh --gui`). Runs as the user and reads the read-only view socket; every change runs `pkexec vigil …` (polkit action `org.vigil.manage`, administrator password every time). Screens: overview (mode, lowered rules, services, alarms), activity (what Vigil did or would have done; undo, exception, notify only), settings (mode, profile, ceiling, per rule default / notify only / off, exceptions). Refuses to run as root. English and Turkish |
| **Local API** | UNIX socket, versioned protocol, no TCP listener by default. `SO_PEERCRED` identifies the caller but is **not** sufficient for security-lowering operations (§17.1) |
| **Notifications** | D-Bus desktop notifications; their buttons only *open* the TUI and never approve anything. Phone, chat and mail: `vigil-alerts.service` and `/etc/vigil/alerts.toml` (3L), off until the owner names a target; one way (§17.1) |
| **Status output** | `vigil status --json` for status bars |

No web UI.

### 17.1 Authorising security-lowering operations

Malware running as the logged-in user can talk to the same UNIX socket as the user. A user ID therefore proves nothing. Operations are split into two classes:

| Class | Examples | Requirement |
|---|---|---|
| Raising or neutral | view events, approve a *stricter* action, switch to a stricter profile | caller in the `vigil` group |
| Lowering | `panic-off`, `undo`, add exception, edit protected assets, switch to a less strict profile, restore from quarantine, disable a module, uninstall | fresh strong authentication: polkit with password, TOTP or a FIDO2 hardware key; short-lived grant bound to that one operation |

- Approvals are never accepted from desktop notification buttons or from unauthenticated D-Bus calls.
- Lowering operations are rate-limited and always logged with the authentication method used.
- **Built (2026-12-17):** the desktop app and `sudo` reach core only through the root `vigil` command. Under `pkexec` or `sudo` it sends each change as `As { uid, via, req }`, so the decision log records the user behind it (`by_uid`, `via`). Rule changes from the app go to `/etc/vigil/rules.d/90-gui.toml` (`disable`, `notify_only`) through `vigil settings apply` (JSON on stdin, at most 64 KiB) and take effect with `ReloadRules`, without restarting core; a failed reload puts the old file back. TOTP, FIDO2 and short-lived grants are still to do.
- **Remote approvals (phone):** default is notify-only. When enabled, the phone app holds a per-device key and answers a signed challenge from the host; plain chat messages or ntfy topics are never accepted as approval. ntfy topics must be private and authenticated.

Example:

```text
$ vigil status
vigil 0.6.0 · profile: away · ceiling: full
RAM 182 MB · CPU 0.8 % · events/s 41 · open cases 1 · pending approvals 0
ports: 3 listening (2 expected, 1 local-only) · inbound policy: deny
modules: ports, files, ssh-guard, web-guard, persistence
```

---

## 18. Protecting the defender itself

This table is the goal. Built so far: privilege separation, `task_kill`/`ptrace`/`bpf`/cgroup protection, the hash-chained log, boot integrity, early start, output sanitisation, arbiter property tests and the fail-safe paths. **Not built:** signing, reproducible builds and SBOM, kernel denies for writes to Vigil's files (such writes are only reported), continuous fuzzing (`fuzz/` runs by hand and weekly in CI).

| Measure | Detail |
|---|---|
| Memory safety | Rust; `unsafe` minimised and reviewed |
| No network listeners | Local UNIX socket only |
| Privilege separation | §6.1 |
| Signed everything | Binaries, model packs, rule packs, modules, configs |
| Reproducible builds, SBOM | Users can verify releases |
| Tamper protection | BPF LSM denies writes to the defender's binaries, configs, models, undo store and snapshots from other processes (except the signed updater). `task_kill` denies signals to defender processes from other processes. The `bpf` hook denies other processes obtaining or detaching the defender's eBPF links. Limit: an attacker who can load a kernel module bypasses all of this; kernel lockdown and module signing reduce that risk |
| Watchdog | Components supervise each other; init watchdog; optional heartbeat to a phone/remote endpoint so silent shutdown is noticed. The heartbeat also carries the latest decision-log hash (§11.1) |
| Hash-chained log | §11, anchored off-host |
| Boot integrity | Bootloader entries, kernel command line, initramfs and init units are integrity-monitored |
| Early start | The defender starts as early as possible in boot (`DefaultDependencies=no` or equivalent), before network and user services, so early persistence is observed |
| Foreign eBPF programs | Loading eBPF programs is monitored (LSM `bpf_prog`, `bpf`). Strict profiles deny new programs except from an allow-list (e.g. systemd), so a rootkit cannot hook the same points to falsify what the defender sees |
| Output sanitisation | Control characters and ANSI escape sequences in attacker-controlled strings (file names, command lines, log text) are escaped in CLI, TUI and GUI output, preventing terminal escape injection and spoofed displays |
| Dependency hygiene | `cargo-audit`, `cargo-deny`, `cargo-vet`; minimal dependencies |
| Fuzzing | All parsers (events, logs, manifests, packages) |
| Property tests | Arbiter invariants, e.g. "no input can produce an action against a protected asset" |
| Fail-safe | Timeouts + fail-open on all blocking waits, auto-release of kernel denies, boot-time disable switch (§12.7) |
| Kernel lockdown | Tested under lockdown `integrity` and `confidentiality` modes (Secure Boot systems); features that lockdown forbids degrade gracefully and are reported |

---

## 19. Distribution independence

| Need | Avoid | Use |
|---|---|---|
| Process monitoring | distro-specific audit setups | eBPF (CO-RE, BTF) |
| Firewall | `ufw`, `firewalld` | nftables via netlink (own table) |
| File watching | distro FIM tools | fanotify + eBPF |
| Sandboxing | AppArmor/SELinux profiles only | Landlock + seccomp + namespaces (cooperate with AppArmor/SELinux when present) |
| Package integrity | hard-coded package manager | adapter modules |
| Service management | hard-coded systemd | init adapters (systemd, OpenRC, runit, s6) |

Delivery: one statically linked binary set (musl), eBPF objects embedded, `install.sh` that detects the init system. Native packages (AUR, .deb, .rpm, .apk) later.

**Support is defined by kernel features, not by a list of distributions** (owner decision, 2026-12-07; no own distribution). `vigil doctor` checks them and `install.sh` runs it first:

| Feature | Required? | Without it |
|---|---|---|
| Kernel ≥ 6.1 | yes | eBPF programs not verified for it |
| Kernel BTF (`/sys/kernel/btf/vmlinux`) | yes | no CO-RE relocation, nothing loads |
| BPF LSM active (`bpf` in `lsm=`) | strongly recommended | exec/fork/exit still seen; connect/bind and every kernel deny do not work (`doctor` prints the exact `lsm=` line to add) |
| cgroup v2 | recommended | no freeze/kill of process trees; denies still work |
| Lockdown not `confidentiality` | yes | eBPF may not read kernel memory |

Tier 1 (tested every release in VMs): Debian 12/13 today; Ubuntu LTS, Fedora and Arch to be added. Everything else that passes `vigil doctor` is best effort.

---

## 20. Technology stack

| Area | Choice | Why |
|---|---|---|
| Agent | **Rust** | Memory safety, low RSS, no GC, static builds; strict compiler catches many AI-agent mistakes at build time |
| eBPF | **C with CO-RE**, loaded by **Aya** (Rust) | Rust cannot emit BTF relocations yet, so Rust eBPF would not be portable across kernels (ADR 0001). One C object built with `clang -target bpf` runs on 6.1, 6.12 and 7.3; Aya owns loading, attaching and maps |
| Inference | Rust (`candle` or `burn`, or own int8 kernels) | Small footprint, no Python at runtime |
| Training | **Python + PyTorch** (Polars for data) | Ecosystem, rented-GPU friendly |
| Gradient-boosted trees (M3 v0) | LightGBM or XGBoost, exported to a Rust-readable format | Fast CPU training |
| Shared schema | Rust types (`serde`) → generated JSON Schema → validated in Python | One source of truth for events; models cross the boundary as `safetensors` files only |
| Signatures | Own YARA engine (`crates/vigil-yara`) | YARA-X does not build statically without a C toolchain |
| Rules | Own DSL + Sigma importer | Portable rule ecosystem |
| Storage | SQLite (WAL) + JSON Lines decision log | Embedded, robust |
| Firewall | netlink (`rustables`/`nftnl`) | No dependency on the `nft` binary |
| Module runtime | wasmtime + WASI; sandboxed native for trusted modules | Isolation, resource limits; module authors may use any WASM-capable language (Rust SDK first) |
| IPC | UNIX sockets + `postcard`/`bincode` | Small and fast |
| TUI / CLI | `ratatui` + `clap` | |
| GUI (separate app) | iced 0.14, tiny-skia software renderer | Native, no webview, no GPU driver in the process; glibc build outside the static musl build |
| Config | TOML | |
| Signing | ed25519 (`minisign` format) | Simple |
| Licensing | eBPF programs (`crates/vigil-ebpf/`): `GPL-2.0-or-later`; everything else: `Apache-2.0` | BPF LSM and many kernel helpers are only available to GPL-compatible eBPF programs; the owner keeps the rest closed |

Alternatives considered: Go (GC makes memory less predictable; eBPF programs would still be C), C/C++ (unsafe for a root agent), Zig (immature ecosystem for this use).

---

## 21. Repository layout

```
vigil/
├── Cargo.toml                    # Rust workspace
├── crates/
│   ├── vigil-ebpf/             # kernel-side eBPF programs in C (CO-RE), GPL-2.0-or-later
│   ├── vigil-sensor/           # loader, normalisation, process tree, port table
│   ├── vigil-proto/            # shared event/command/log types and schemas
│   ├── vigil-core/             # event bus, rules, correlator, module trait
│   ├── vigil-arbiter/          # policy engine (separate crate, heavily tested)
│   ├── vigil-responder/        # typed action executor + undo store
│   ├── vigil-infer/            # model inference service
│   ├── vigil-modules/          # module host, manifests, signing, WASM runtime
│   ├── vigil-store/            # event store, decision log
│   ├── vigil-updater/          # model/rule/intel updates, offline import
│   ├── vigil-cli/              # `vigil` CLI
│   └── vigil-tui/              # TUI
├── modules/                      # first-party modules
├── rules/                        # default rules
├── training/                     # Python: data factory, training, evaluation
│   ├── schema/                   # JSON Schema generated from vigil-proto
│   ├── lab/                      # VM images, scenario runner, cgroup labelling
│   ├── datasets/                 # converters for public datasets
│   ├── models/                   # M1–M5 definitions and training scripts
│   └── eval/                     # evaluation suites, golden cases
├── packaging/                    # install.sh, init units (systemd, OpenRC, runit, s6)
├── tests/
│   ├── attack-sims/
│   ├── recovery/                 # panic-off, boot disable, crash, uninstall
│   └── e2e/
└── docs/
```

---

## 22. Roadmap

Each phase ends with a usable tool. Durations are rough estimates for a solo developer working with AI coding agents, part time.

### Phase 0 — Foundations (2–3 weeks)

- [x] Event schema v1 (`vigil-proto`), JSON Schema generated for Python.
- [x] Choose licenses (eBPF programs GPL-2.0-or-later; everything else Apache-2.0).
- [x] Aya prototype: exec + connect + bind events to stdout.
- [x] Verify required capabilities (ADR 0002): sensor `CAP_BPF` + `CAP_PERFMON`; exec gate `CAP_SYS_ADMIN`. Measured on 6.1 and 6.12; enforcement confirmed on the host (7.3).
- [x] BPF LSM prototype: deny `exec` of one file via an inode-keyed deny map `(device, inode, generation)`; deny one `bind`.
- [x] fanotify `FAN_OPEN_EXEC_PERM` prototype in a separate `vigil-execgate` process with a user-space deadline thread + fail-open.
- [x] Recovery path from day one: `vigil.disable=1`, denies released when the agent dies.
- [x] `vigil record`: privacy-filtered event recording to Parquet (training data starts accumulating).

**Exit:** monitoring and kernel enforcement work on a test machine; killing the agent releases every deny; data is being recorded.

### Phase 1 — First defense loop and coverage (8–11 weeks)

Reordered on 2026-12-07: Vigil must defend from the first sub-project, so the minimal response path from phase 2 moves here. Each sub-project has its own design in `docs/specs/` and its own plan.

**1A — First defense loop** (design: `2026-12-07-phase-1a-defense-loop-design.md`)
- [x] Fork/exec(argv)/exit events, kernel-resolved executable path and fileless flags, BPF task-iterator snapshot; process tree.
- [x] **Internal module interface** (Rust trait). Ports, files and SSH features are written as internal modules from the start, so phase 6 adds packaging, signing and WASM instead of a rewrite.
- [x] Decisions only on kernel-copied data; identity by executable, never by name (§7.1).
- [x] Eight high-precision behaviour rules (reverse shell, server spawns shell, fileless exec, exec/listen from temp dirs, ...).
- [x] Minimal arbiter: catalogue, entity check, protected assets, ceiling, shadow mode, rate limits; property tests.
- [x] Responder: `freeze_process`, `kill_process_tree` (quarantine cgroup, `cgroup.kill`, pidfd checks), `deny_exec`, `deny_bind`; undo; `panic-off`.
- [x] Decision log (JSON Lines, hash chain, template summaries).
- [x] CLI (`status`, `events`, `cases`, `decisions`, `undo`, `mode`, `panic-off`).
- [x] cgroup slice with memory and CPU limits; systemd units; install script; shadow mode by default.
- [x] VM attack simulations and recovery tests for these actions.

**1B — Ports** (design: `2026-12-08-phase-1b-ports-design.md`)
- [x] Port table with ownership and classification (§8.1–8.2): `listen` events, `task_file` listener snapshot every 60 s, baseline learned on first start, `ports.toml` allow-list; `vigil ports`, TUI tab 5. Reachability through firewalls and container NAT: later.
- [x] Portless listener detection: `AF_PACKET`/raw IP sockets, packet filters attached to packet sockets (§8.7).
- [x] Own nftables table `inet vigil` through raw netlink; `block_port` (§8.3 step 2) for IPv4 and IPv6, undoable. Steps 3–4 (rebind, stop service) and a default-deny inbound policy: phase 2.

**1C — Rules** (design: `2026-12-08-phase-1c-rules-design.md`)
- [x] Rule DSL + 30 baseline rules (the 1A rules are ported to it): typed conditions over exec/connect/bind/listen events checked at load (trust check: exemptions cannot use paths from private mount namespaces), `rules.d` for local rules, `vigil-core --check-config`; 33 rules shipped. Sigma import and time-window rules: later.

**1F — Desktop shield** (design: `2026-12-08-phase-1f-desktop-shield-design.md`; built before the rest of 1D because the likely desktop attack is credential theft)
- [x] Sensitive files watched in the kernel (`WATCH`/`SEEN` in `lsm/file_open`, keys learned without the ring buffer): browser secrets, SSH keys, keyrings, wallets, cloud tokens (`watch.toml`); `file_access` rules with owner lists; infostealers frozen, and since phase 3AC refused in the open itself (`2026-12-23-phase-3ac-refuse-secrets-design.md`).
- [x] Read-only view socket (group `vigil-view`) and `vigil notify` desktop notifications.
- [x] Watch walk hardened against symlink swaps (`openat2`, owner check), caps against decoys, transfer tools are not credential owners.

**1D — Hardening** (design: `2026-12-09-phase-1d-hardening-design.md`)
- [x] Critical-event ring buffer (exec, ports, raw sockets, packet filters, file access), in-kernel per-process rate limits (connects 200/s; other critical kinds 50/s; the first event over the limit is reported once per flood), processing-lag and lost-event alarms in the decision log (§7.1).
- [x] Secret redaction at storage (2026-12-08); decision-log segments compressed, a disk budget (500 MB, oldest segments removed after an alarm record), a 64 MB reserve released on a full disk; recording budget (§6.4).
- [x] Output sanitisation in CLI; read-only group for status (`vigil-view`, 1F).
- [x] btrfs subvolume discriminator in file keys: done in phase 2 (2026-12-22).

**1E — Network T1** (design: `2026-12-09-phase-1e-network-names-design.md`)
- [x] DNS queries, TLS SNI and ALPN, JA4 fingerprints per process (`lsm/socket_sendmsg`); rules on names (tunnel services, file drops and bot APIs, mining pools). DNS answers, QUIC and DoH: later.
- [x] LLM export of cases (`vigil case <id> --export llm`).

**1G — Running processes at start** (design: `2026-12-09-phase-1g-running-processes-design.md`)
- [x] Processes already running when Vigil starts are judged once by the exec rules (notify only; `at_start = false` opts a rule out).

**1H — Exec denies cover executable mappings** (design: `2026-12-09-phase-1h-mapping-deny-design.md`)
- [x] `lsm/mmap_file` and `lsm/file_mprotect` refuse executable mappings of denied inodes (`ld.so /path`, `LD_PRELOAD`, `dlopen`); system files are never exec-denied.

**Exit:** a reverse shell from a server process is contained automatically in the VM; a test host runs in shadow mode for a week with false alarms measured and explained; < 200 MB RAM and < 2 % CPU measured.

1C status (2026-12-08): built and verified in the VMs (test 71). 1B status (2026-12-08): built and verified in the VMs (tests 16, 17, 69, 70). 1A status (2026-12-07): built and verified in the VMs (Debian 12 and 13, tests 60–67). Open: the host shadow week (`docs/SHADOW_MODE.md`). Processes already running when Vigil starts are judged by the exec rules once (notify only, phase 1G).

### Phase 2 — Arbiter, responder, undo, recovery (4–6 weeks)

- [x] btrfs subvolume discriminator in file keys (2026-12-22: offsets from module BTF at run time, VM test 25).
- [ ] Full action catalogue and undo store (1A delivered freeze, kill, deny_exec, deny_bind, `undo`, `panic-off`).
- [x] Arbiter completed (2026-12-22): a program protected by its path that a critical rule finds attacking waits for the owner instead of being untouchable; blast radius is the per-case limit; `vigil approve` (TUI, desktop app) carries out held actions, with every check but the limits run again.
- [~] Profiles (manual + optional automatic switching). (2026-12-10: `vigil profile desktop|server` and TUI Control `r` switch at runtime, persisted and logged; automatic switching still to do.)
- [ ] M4 v0: deterministic playbooks.
- [~] Container and socket-unit ownership for port actions (nftables table arrives in 1B). (2026-12-10: port blocks run in prerouting before DNAT, so ports Docker publishes are closed too (VM 86); attributing a port to its container is still to do.)
- [ ] Install wizard: desktop/server profile, port allow-list, protected assets.
- [~] Install-time compromise assessment, then warm-up shadow period and warm-up report (§12.6). (2B, 2026-12-10: `vigil assess`, run by `install.sh`, saved to `/var/log/vigil-assessment.json`, report only; warm-up report: `vigil report`. Spec `2026-12-10-phase-2b-assess-design.md`.)
- [~] All TTLs and timers on `CLOCK_BOOTTIME`. (2D: address-block expiry uses `CLOCK_BOOTTIME` within a boot and the wall clock only after a reboot.)
- [~] Self-protection: `task_kill` and `bpf` hooks; heartbeat with off-host decision-log anchor. (2C, 2026-12-10: `task_kill` and `ptrace_access_check` protect the three daemons, systemd keeps control; the `bpf` hook followed in 2E; the heartbeat is still to do. Spec `2026-12-10-phase-2c-self-protection-design.md`.)
- [~] Boot integrity monitoring (bootloader, kernel command line, initramfs, init units); early start at boot. (2F, 2026-12-10: manifest by the sensor, baseline and `boot_changed` alarm in core, `vigil boot [accept]`. Early start: the units start `Before=network-pre.target`, checked by `vm/reboot-check.sh`. Spec `2026-12-10-phase-2f-boot-integrity-design.md`.)
- [~] Strong operator authentication for security-lowering operations; remote approval via signed challenge (§17.1). (2026-12-17: desktop app changes go through polkit with the administrator password each time, logged with the user behind pkexec/sudo; TOTP, FIDO2 and remote approval still to do. Spec `2026-12-17-gui-design.md`.)
- [x] Integrity-conditional protected assets (2026-12-22, see above); a profile change needs root (polkit in the desktop app).
- [x] Blocking uses socket-sourced peer addresses; IPv6 `/64` blocks (2A, 2026-12-09: `block_addr` / rule response `block_remote`; 2D, 2026-12-10: expiry (`block_addr_ttl_minutes`, default 60) and protected addresses (resolvers, gateways, management-session peers, the host's own addresses, `protected.toml` `addrs`); the shipped server rules `shell_connects_out` and `temp_binary_connects_out` now block; designs `2026-12-09-phase-2a-block-remote-design.md`, `2026-12-10-phase-2d-block-expiry-design.md`).
- [x] Owner exceptions and TUI 2 (2026-12-10): one rule silenced for one program (pinned to its file in user-writable directories; shells and interpreters refused), stored by core, logged; TUI tabs for actions, exceptions and control. Spec `2026-12-10-tui2-exceptions-design.md`.
- [~] Encrypted undo store and quarantine; authenticated, re-scanned restore. (2G, 2026-12-10: file quarantine with undo, root-only store, inode checks, no-clobber restore; encryption and authenticated, re-scanned restore still to do. Spec `2026-12-10-phase-2g-quarantine-design.md`.)
- [x] Recovery test suite (§12.7): `panic-off`, boot disable, agent crash, uninstall. (2026-12-10: every path mapped to its VM test in `docs/RECOVERY.md`, plus `vm/reboot-check.sh`.)

**Exit:** Atomic Red Team subset contained automatically; every recoverable action restored in tests; recovery suite green. (2026-12-10: VM test 87 runs an 11-technique ART-style subset from a compromised web server — all found, those that run code contained; it exposed and fixed a rate-limit evasion (the limit now counts distinct sources). Recovery paths: `docs/RECOVERY.md`.)

### Phase 3 — TUI and files (3–4 weeks)

- [x] TUI: events, cases, approvals, undo, ports, profiles, warm-up report. (Complete on 2026-12-22, redesigned together with the desktop app. Pulled forward 2026-12-07: `vigil tui` with status, live events, cases with undo, decision log, mode switch and panic-off exists)
- [~] File sensor: BPF LSM verdict map for known-bad files, fanotify permission events for unknown files (user-space deadline + fail-open), library loads (`mmap_file`), interpreter file arguments, on-write scan, scheduled scan; YARA-X + hash sets. (First slices, 2026-12-22, spec `2026-12-22-phase-3f-file-scan-design.md`: `vigil scan`, `vigil-scan.service` for programs, scripts given to interpreters and loaded libraries, an opt-in daily scan, downloaded SHA-256 lists and own byte signatures; scanned after the exec started. 3G, spec `2026-12-22-phase-3g-yara-design.md`: an own YARA engine in Rust instead of YARA-X, which needs a C toolchain in the static build, public rule sets, archives; a program with a listed SHA-256 is frozen and denied. 3I, spec `2026-12-22-phase-3i-arrivals-design.md`: files are scanned when they arrive in download, temporary and web directories; a listed one cannot be started at all.)
- [~] Ransomware: detection and freeze in the kernel's file hooks (3B, spec `2026-12-22-phase-3b-ransomware-design.md`), hourly btrfs snapshots with restore (3D). ZFS and LVM thin still to do.
- [x] Kernel module loads (3B), privilege jumps, access to other programs' memory and BPF loads (3C, spec `2026-12-22-phase-3c-kernel-and-memory-design.md`).
- [x] Kernel helper files (`core_pattern`, `release_agent`), Vigil's own files, start files changed while Vigil was off (3E, spec `2026-12-22-phase-3e-tampering-design.md`).
- [ ] `unverified` process restrictions after fail-open timeouts; scan size/time limits; timeout-burst alarm.
- [x] Output sanitisation in TUI.
- [x] Login guard (3H, spec `2026-12-22-phase-3h-login-guard-design.md`): addresses that guess SSH passwords are kept out for a while; alarms for logins after many failures and from new networks.
- [~] Persistence detection (3A, 2026-12-22, spec `2026-12-22-phase-3a-persistence-design.md`): changes to start files, logins and `ld.so.preload` by unusual programs. 3J, spec `2026-12-22-phase-3j-restore-design.md`: earlier versions of these files are kept, `vigil changes` and `vigil restore`. Automatic healing still to do.
- [x] Web shells (3K, 2026-12-23, spec `2026-12-23-phase-3k-webshell-design.md`): request data is followed through PHP and JSP pages to what runs code or commands; notify only.
- [x] Alerts off the machine (3L, 2026-12-23, spec `2026-12-23-phase-3l-alerts-design.md`): ntfy, Slack, Discord, Telegram, webhook, mail, and a ping that shows Vigil is alive.
- [x] Data inside DNS names (3M, 2026-12-23, spec `2026-12-23-phase-3m-dns-tunnel-design.md`): counted per domain and hour, notify only. The same spec: work done through io_uring is seen (tested).
- [x] New keyboards (3N, 2026-12-23, spec `2026-12-23-phase-3n-keyboards-design.md`): told, or switched off until allowed (`new_keyboard`, `vigil keyboards`).
- [x] What hides, and changed system programs (3O, 2026-12-23, spec `2026-12-23-phase-3o-hidden-design.md`): processes and modules left out of the lists, mounts over `/proc/<pid>`, hooked listing functions; programs compared with their package. In `vigil assess` and, on its own, in vigil-scan.
- [x] What each service usually does (3P, 2026-12-23, spec `2026-12-23-phase-3p-habits-design.md`): after a week without anything new, the first new program or kind of connection of a system service is told, once (`vigil habits`).
- [x] Which program talks to where, and keeping one off the network with everything it starts (3Q, 2026-12-23, spec `2026-12-23-phase-3q-network-design.md`): `vigil net`, `vigil net block`, page Network of the desktop app. The owner's command, never a rule's.
- [x] Scripts that come with a package (3R, 2026-12-23, spec `2026-12-23-phase-3r-package-scripts-design.md`): reading keys or opening a login while a package is installed stops the whole installation. A freeze for a file that was read also takes the script above a short-lived reader.
- [x] USB sticks, memory cards and disk images are scanned when they are mounted (3AA, 2026-12-23, spec `2026-12-23-phase-3aa-media-design.md`), one minute at most, report only.
- [x] Listed malware does not start even once (3AB, 2026-12-23, spec `2026-12-23-phase-3ab-before-start-design.md`): `vigil-execgate.service`, opt-in, hashes only, answers from core, 200 ms at most, own watchdog process.
- [x] Libraries from temporary directories (3Z, 2026-12-23, spec `2026-12-23-phase-3z-temp-library-design.md`): a system program below a server that maps one is frozen (`temp_library_in_server`), in other services it is told. DNS over TCP is read like DNS over UDP.
- [x] Programs that write to a disk in use past its file system (3Y, 2026-12-23, spec `2026-12-23-phase-3y-disk-design.md`): `disk_overwritten` freezes.
- [x] Gaps found by running known techniques, `tests/vm/redteam.sh` (3W, 2026-12-23, spec `2026-12-23-phase-3w-technique-gaps-design.md`): what a shell reads from (`network_shell`), names of cgroups that are already gone, accounts, password hashes, the system's programs, trust, files that gain root rights.
- [x] Vigil's cgroup, limits and priorities can be changed only through systemd; a frozen or hanging daemon is started again (3V, 2026-12-23, spec `2026-12-23-phase-3v-cgroup-guard-design.md`).
- [x] Connections without `connect()` on a TCP socket: TCP fast open and SMC sockets (3U, 2026-12-23, spec `2026-12-23-phase-3u-side-doors-design.md`).
- [x] Scripts straight from the network, pasted into a terminal (3T, 2026-12-23, spec `2026-12-23-phase-3t-fetched-scripts-design.md`): they may run, and are stopped when they read keys or passwords.
- [x] Programs that read the keyboard or open the camera (3S, 2026-12-23, spec `2026-12-23-phase-3s-spying-design.md`): told, never frozen. `vigil audit` knows the group `input`.
- [x] Alerts carry the number and hash of a log record; `vigil decisions verify N:HASH` finds a decision log written anew.

**Exit:** the owner runs it permanently in `full` on their own machine after warm-up.

### Phase 4 — Lab and data factory (4–6 weeks, can overlap phase 3)

- [ ] VM templates (≥ 3 distributions), scenario runner, cgroup labelling.
- [ ] 30 attack scenarios + 15 benign workloads; augmentation.
- [ ] Converters for BETH and DARPA TC.
- [ ] Golden case set v0 (50 cases).

**Exit:** labelled dataset v0 with leakage-free splits.

### Phase 5 — First own models (4–6 weeks)

- [ ] M3 v0 (trees) and M2 (command model, the core's bash understanding).
- [ ] `vigil-infer` with int8 inference.
- [ ] Shadow mode, evaluation gates, signed model packs.

**Exit:** M2 + M3 measurably improve on rules-only; promoted from shadow.

### Phase 6 — Public module system (3–4 weeks)

- [ ] Manifest, signing, trust levels, permissions, hot reload.
- [ ] WASM runtime; agent and add-on modes on the existing trait.
- [ ] Move the internal modules onto the public module API and package them (`ssh-guard`, `web-guard`, `ransomware`, `notify-*`, `adapter-*`).
- [ ] Module developer guide and template.

**Exit:** a module can be added and removed at runtime; its permissions appear and disappear accordingly.

### Phase 7 — Event model and file model (6–8 weeks)

- [ ] M1 pretraining (rented GPU), host calibration, M3 v1 heads.
- [ ] M5 file model.
- [ ] Local adaptation with poisoning and slow-drift guards.
- [ ] M4 learned action policy, **only if** enough approve/reject/undo feedback exists; otherwise playbooks stay in charge.

**Exit:** better detection of held-out techniques than baselines; false-alarm target met; zero harmful actions in evaluation.

### Phase 8 — Multi-host and updates (4–6 weeks)

- [ ] P2P and central modes, signed antibodies, shadow-on-receive, k-of-n quorum for network blocks.
- [ ] TUF-based update channels, offline import, intel feed sanity filters and trust scores.

### Phase 9 — Hardening and release 1.0 (4 weeks)

- [ ] Fuzzing, external review, reproducible builds, SBOM.
- [ ] Distribution matrix (Arch, Debian, Ubuntu, Fedora, openSUSE, Alpine; systemd + OpenRC).
- [ ] Kernel lockdown modes (`integrity`, `confidentiality`) and Secure Boot systems.
- [ ] English documentation; Turkish documentation for user-facing guides.

**Rough total:** a usable defender (phases 0–3) in about 4–5 months; 1.0 in about 10–13 months.

### After 1.0

- Opt-in data donation (infrastructure + GDPR/KVKK).
- ARM64 and other architectures.
- Optional LLM module.
- Optional code-generation module (§14.6).

---

## 23. Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| False positive with `full` authority damages the system or locks the owner out | medium | high | Warm-up shadow period, undo store, protected assets, management channel, TTLs, `panic-off`, boot-time disable |
| Pre-exec scanner stall blocks every program start | medium | very high | fanotify timeout + fail-open, verdict cache, defender excluded from permission events, released when scanner dies |
| Own models underperform for lack of data | high | medium | Rules carry protection first; data factory early; models must beat baselines to be enabled |
| Scope too large for one developer | high | high | Phases that each ship a usable tool; strict exit criteria; code generation and data donation dropped/postponed |
| Defender becomes an attack target | medium | very high | Rust, privilege separation, no listeners, signing, tamper protection |
| Learning or P2P poisoning | medium | high | Poisoning guards, signed antibodies, shadow-on-receive |
| Kernel differences break eBPF | medium | medium | CO-RE, feature probing, graceful fallback, CI on several kernels |
| Kernel lockdown restricts eBPF features | medium | medium | Test under lockdown modes; degrade gracefully and report |
| eBPF license incompatibility | low | high | eBPF programs licensed GPL-2.0-or-later from phase 0, the rest Apache-2.0 |
| 1 GB / 2 % CPU budget exceeded | medium | medium | Hard cgroup limits, PSI-driven shedding, bounded structures, CI measurements |
| Docker/container networking bypasses firewall rules | high | medium | Inspect forward/NAT paths; report exposed container ports |
| Undo store fills the disk | medium | medium | Size limits, retention, approval fallback |
| Scripts, libraries and fileless code bypass pre-exec scanning | high | high | `mmap_file` hook, interpreter-argument scanning, M2, `memfd_create` monitoring, behaviour chains |
| Portless backdoors (raw/packet sockets) | medium | high | `socket_create` monitoring, filter-attach signal, portless listener view |
| Root attacker rewrites logs or kills the agent | medium | high | Off-host hash anchor, heartbeat, `task_kill`/`bpf` self-protection, boot integrity monitoring |
| Ransomware on filesystems without snapshots | medium | high | Freeze to limit damage; installer states the limit and recommends backups |
| User-level malware abuses the local API (`panic-off`, undo, exceptions) | high | very high | Strong re-authentication for lowering operations, no approvals from notifications (§17.1) |
| Deliberate scanner exhaustion to trigger fail-open | medium | high | `unverified` restrictions, scan limits, timeout-burst alarm |
| Wrong process hit (PID reuse, containers, `SIGCONT`) | medium | high | `pidfd`, host-namespace identity, cgroup freeze/kill |
| Syscall-argument races and name spoofing | high | high | Kernel-copied data at LSM hooks; identity by executable |
| Log injection makes the defender block the admin | medium | high | Socket-sourced addresses, anchored parsing, protected management channel |
| Poisoned updates, intel feeds or peers | low–medium | very high | TUF, feed trust scores and filters, peer quorum, protected assets |
