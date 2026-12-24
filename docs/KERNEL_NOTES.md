# Kernel behaviour that surprised us

[README](../README.md) · [Threat model](THREAT_MODEL.md)

Notes for people who write security tools with eBPF. Each point below made
Vigil miss something, refuse the wrong thing, or hang, on Linux 6.1 to 7.3.
None of them is a new kernel bug as far as I know: most are intended, one is
being fixed upstream. Every point has a test that failed first. If one is
wrong or incomplete, please open an issue.

| # | Behaviour | What goes wrong |
|---|---|---|
| 1 | Since Linux 7.0 a preempted tracing program hides events of other tasks | processes start or fork unseen, and no drop counter moves |
| 2 | `/proc/<pid>/exe` can name a program that was never executed | allow lists by path or inode |
| 3 | `#!/usr/bin/env` makes two execs | a listed script turns into plain `bash` |
| 4 | Reading another task's memory can wait for ever | the agent's only loop |
| 5 | `security_task_free` also runs for forks that failed | a live process is taken for dead |
| 6 | The address family of `bind()` is the socket's, not the caller's | port rules |
| 7 | An SMC socket talks plain TCP | network rules |
| 8 | On btrfs, device, inode and generation do not identify a file | deny lists by inode |
| 9 | `i_ctime_nsec` carries a flag since 6.13 | keys and caches with the change time |
| 10 | Helpers return 32-bit errors on 6.1 | comparisons with `-EEXIST` |
| 11 | Per-CPU maps are not private to a program run | records mixed from two processes |
| 12 | A user's share of a ring buffer grows while nobody reads | root's events lost in a user's flood |

## 1. A preempted tracing program hides events of other tasks

Tracing programs (`fentry`, `fexit`, `fmod_ret`, `tp_btf`, `raw_tp`) have a
counter for each program and CPU that keeps them from calling themselves. While
it is raised, the kernel skips the program and counts a `recursion_misses`.
That was harmless for tracepoints as long as they ran with preemption off.

Linux 7.0 changed two things: tracepoint handlers can be preempted
([tracing pull for 7.0](https://lkml.iu.edu/2602.1/07313.html)), and x86 and
arm64 have only the preemption modes `full` and `lazy`
([scheduler pull for 7.0](https://lkml.iu.edu/2602.1/00765.html)). Now a task
can lose the CPU in the middle of the program. Until it runs again, **every
other task** that reaches the program on this CPU is skipped, although nothing
called itself. The ring buffer is not full and the tool's own drop counter
stays at zero.

1350 short programs, started on one busy CPU by many tasks at once, Linux 7.3,
`tests/vm/98-exec-complete.sh`. Skipped: smallest and largest of eight runs in
each mode; lost: each of two runs.

| | `preempt=full` | `preempt=lazy` |
|---|---|---|
| skipped runs of the program on `sched_process_exit` | 933 to 1082 | 29 to 96 |
| the same for `sched_process_fork` (six runs) | 68 to 148 | 1 to 8 |
| forks lost with two copies of the program | 9 and 31 | 0 and 0 |
| forks lost with the report from LSM programs described below | 0 and 0 | 0 and 0 |

More copies make a loss rarer, not impossible: with six, the fifth was still
skipped 3 times.

Others met it too. Elastic's `quark` lost
[about 5600 of 6000 exits](https://github.com/elastic/quark/pull/557) with an
`fentry` program on 7.2 under `preempt=full`, and moved to a kprobe, which runs
with preemption off. A kernel patch that counts per task
([v4](https://github.com/kernel-patches/bpf/pull/15105)) was not merged when I
looked (2026-12-24).

**What follows**

- LSM programs have no such counter: `bpf_prog_check_recur()` returns false for
  `BPF_PROG_TYPE_LSM`. What must not be missed, and every refusal, belongs there.
- Vigil reports exec from `lsm/bprm_committed_creds` and takes a second look at
  exits in `lsm/task_free`.
- There is no LSM hook for a fork that already knows the new pid.
  `lsm/task_alloc` notes the parent in the child's task storage. If the
  tracepoint was skipped, the child's own first action (opening a file, using a
  socket, `execve`, a change of its user id) reports the fork, in an LSM
  program: `fork_late()` in `vigil.bpf.c`.
- Read `recursion_misses` of your programs (`bpftool prog show`) and count it
  as lost events.

Test: `tests/vm/98-exec-complete.sh`, with `PREEMPT=full` or `PREEMPT=lazy`.

## 2. `/proc/<pid>/exe` is a hint

`prctl(PR_SET_MM, PR_SET_MM_MAP, …)` exists for checkpoint and restore. It
replaces `mm->exe_file`, and a user gets the needed capability by
`unshare -r`. Afterwards `/proc/<pid>/exe`, and every BPF program that reads
`mm->exe_file`, names a browser that never ran. Kernel developers have said
that the link [proves nothing](https://lore.kernel.org/linux-fsdevel/20200707154504.aknxmw6qavpjkr24@wittgenstein/).

With it, a program got past Vigil's `vigil net block` and past the guard of its
cgroups. Vigil now notes at each exec, in task storage, what was executed.
The same holds for `comm` and `argv[0]`, and for paths inside a mount namespace
of the user's own, where anything can be mounted over `/usr/bin/ssh`.

Test: `tests/vm/fixtures/disguise.py`, used by `72b`, `97l` and `97q`.

## 3. `#!/usr/bin/env` makes two execs

For `#!/bin/bash` the kernel loads the interpreter inside one `execve`: the
first file of the exec is the script. `#!/usr/bin/env bash` runs env, and env
calls `execve` again, with bash. An allow list with `/usr/bin/pass` in it then
sees `/usr/bin/bash`, and in enforce mode `pass` was refused its own password
store.

Handing the script's identity on is only safe if the second program is looked
at: env searches `PATH`, which belongs to the user. Vigil accepts an interpreter
from env's own directory. That still leaves everything a script itself looks up
through `PATH`.

Test: `tests/vm/72b-shared-fds.sh`.

## 4. Reading another task's memory can wait for ever

`bpf_copy_from_user_task()` in a sleepable iterator, `/proc/<pid>/mem` and
`process_vm_readv()` go through the page fault handler. If the page belongs to
a file on a FUSE file system, its owner decides when the read ends. One process
with its arguments on such a page stopped the sensor's start-up snapshot, and
with it the only loop.

Vigil reads the arguments of running processes from `/proc/<pid>/cmdline`,
which leaves such pages out, and those of new ones from the kernel's copy
during the exec (`bprm->p`).

Test: `tests/vm/99-silent-memory.sh`.

## 5. `security_task_free` also runs for forks that failed

A refused `clone()` (say `CLONE_NEWNET` without the capability) frees a task
that never ran. At that moment it is still a copy of its parent, pid and start
time included. A program that reports "process ended" there lets any user end
themselves in the tool's process tree. Only a task with an `exit_state` counts.

Test: the second half of `tests/vm/98-exec-complete.sh`.

## 6. `bind()`: the family is the socket's

An `AF_INET` socket accepts `AF_UNSPEC` in `sin_family` if the address is 0.
An IPv6 socket accepts the 24-byte address of RFC 2133, without a scope id. An
MPTCP listener serves plain TCP clients. A program that trusts the caller's
structure misses all three.

And decide before you reserve space for the event: with a full ring buffer, a
refusal must not turn into a permission.

Test: `tests/vm/22-deny-bind.sh`.

## 7. An SMC socket talks plain TCP

`socket(AF_SMC, …)` is open to every user where the module is available. If the
other side does not know SMC, the kernel falls back to an ordinary TCP
connection over an internal socket. The hooks see a family few tools handle.

Test: `tests/vm/22-deny-bind.sh`, `tests/vm/97p-side-doors.sh`.

## 8. btrfs: device, inode and generation are not enough

`stat()` gives another device number than the kernel's `i_sb->s_dev`, so a key
from user space never matches one from a program. Subvolumes share `s_dev`, and
a snapshot copies inode numbers and generations: a deny for one file also hits
its copy in every snapshot. The missing part is the id of the subvolume
(`btrfs_inode->root`). btrfs is usually a module, and Aya's CO-RE relocations do
not reach types of modules: Vigil reads the offsets from
`/sys/kernel/btf/btrfs` and passes them in a map.

Test: `tests/vm/25-btrfs-subvolumes.sh`.

## 9. The change time carries a flag

Since the multigrain timestamps of 6.13, bit 31 of `i_ctime_nsec` says that
somebody asked for the time. A key made before and one made after such a `stat()`
differ although the file did not change. Mask the bit. For denies, leave the
change time out: `link()` and `chmod()` change it.

## 10. 32-bit errors on 6.1

On 6.1 `bpf_map_update_elem()` can hand back a negative `int` without extending
its sign. Compared as the declared `long`, it is never `-EEXIST`. The mistake
reported every fork and exit twice. Keep the result in an `int`.

## 11. Per-CPU maps are shared after all

The usual way around the 512-byte stack, a per-CPU array as scratch space,
expects that nobody else runs on the CPU meanwhile. With preemption, LSM
programs of two tasks take turns, and one writes into the other's path. Vigil has
eight slots for each CPU, each taken and given back by its owner.

Test: `tests/vm/98-exec-complete.sh` (`wrong`).

## 12. A share of a ring buffer that grows with time needs a reader

One user's records must not push out everybody else's. A token bucket for each
user looks sufficient: at most 2 MB at once in a ring of 4 MB, and 2 MB more each
second. The second part counts on somebody reading. On a slow machine, with a
reader that stood still, the refill alone filled the ring, and root's new
listener was lost. What bounds the ring is its fill level, not a rate:
`bpf_ringbuf_query(ring, BPF_RB_AVAIL_DATA)` tells it, and above three quarters
only root's records are taken. Users' records then go to the ring for bulk events.

Test: `tests/vm/18-user-flood.sh`.
