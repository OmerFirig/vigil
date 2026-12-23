# Phase 3C — privilege jumps, foreign memory, BPF loads

Status: built 2026-12-22. Three attacks the earlier rules
could not see, because no unusual program, file or connection is involved.

## Privilege jump (`privilege_jump`)

A kernel exploit makes its own process root by writing over its credentials.
No system call does that, so no setuid program and no `setuid()` shows up.
The kernel program keeps the user every thread is supposed to have
(`CREDS`): set at fork from the parent, at `task_fix_setuid` (all of the
`set*uid` family) and at `bprm_committed_creds` (setuid programs). At exec,
a thread that is root although its entry is another user jumped. The same
check runs in `task_fix_setuid` before the entry is updated: most exploits
call `setuid(0)` next, which would cover the traces. Kernel
helpers start from kernel threads, whose entry is root; user namespaces do
not change the global user. Rule `kernel_privilege_jump`: freeze, on every
profile.

Limits: an exploit that never runs a program, or only takes capabilities, is
not seen; one that also writes the map (kernel write primitive aimed at
Vigil) wins, as against any defender in the same kernel.

## Foreign memory (`memory_access`)

`ptrace_access_check` with ATTACH covers debugger attach, `/proc/<pid>/mem`,
`process_vm_readv/writev` and `pidfd_getfd`. One event per pair of programs
and minute. Rules: `memory_of_secret_holder` (a browser, key agent, password
manager or login program read by an unrelated program: freeze) and
`temp_program_reads_memory` (a program in a temporary directory reads any
unrelated program: freeze). Debuggers pass when a person started them in a
terminal. Crash handlers pass when they are the parent or child, or a part of
the same application: the same file, or a program in the same directory, if
that directory is not a shared one such as `/usr/bin`.

## BPF loads (`bpf_load`)

`BPF_PROG_LOAD` with the program's type and name. Rule
`bpf_from_user_directory`: a program in a temporary directory, a home or in
memory loads BPF: freeze on servers, notify on desktops. Kernel rootkits of
this kind come as one binary; the distribution's tools live in `/usr`.
