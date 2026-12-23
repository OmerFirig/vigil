# Phase 3O: what hides, and changed system programs

Vigil sees what happens while it runs. What came before, or came below it,
shows only when the system is asked twice in different ways.

## What hides (`crates/vigil-cli/src/hidden.rs`)

- **Processes:** every possible pid is asked for by itself (`getpgid`,
  `sched_getscheduler`); one that lives and is in none of three listings of
  `/proc` is hidden. About half a second.
- **Mounts over `/proc/<pid>`**, which need no rootkit and empty what `ps`
  reads.
- **Kernel modules** with a state in `/sys/module` that `/proc/modules` does
  not name; and a kernel marked as having loaded a foreign module when none
  is there (low: it may have been unloaded).
- **Hooks:** functions behind `ls`, `ps`, `ss`, `lsmod` and packet capture
  that a module, or code without a name, has taken over through ftrace.
  Handlers of BPF and kprobes do not count.

## Changed programs (`crates/vigil-cli/src/packages.rs`)

Programs in the system's `bin` directories, the libraries beside the loader,
PAM modules, sshd and systemd are compared with the checksums of pacman, dpkg
or rpm. Critical when it is one that guards the machine (sshd, PAM, sudo,
libc …), else high. Also: a setuid bit the package does not want (not on
Debian, which keeps no modes), setuid programs of no package, and, low, other
programs of no package.

## When

- `sudo vigil assess` does all of it (`--quick`: without the programs).
- vigil-scan.service looks for what hides every ten minutes and compares the
  programs once a day, slowly. A changed program must be there in two looks
  ten minutes apart, so that an update is not a sign. Each sign is an alarm,
  told once; for programs also across restarts.

## Limits

- A rootkit that answers every question falsely is not found, and one that
  changes the package database makes the programs look right.
- Only alarms: on a machine with a hostile kernel, no answer of Vigil's own
  can be relied on.
- Hooks in the system call table or inside functions are not seen.
- Never tried with a real rootkit. The tests use a mount, a process list with
  one entry missing, and invented listings of modules and hooks.

Measured: 5 seconds for the programs of 1427 packages on a desktop,
no finding; no finding on freshly installed Debian, Ubuntu, Fedora, Arch.
