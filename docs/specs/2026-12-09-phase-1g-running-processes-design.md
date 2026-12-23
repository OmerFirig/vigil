# Phase 1G — Judge what was already running (design)

- Date: 2026-12-09.
- Parent: DESIGN.md §22 phase 1 known limit ("processes already running when Vigil starts are recorded but not judged by rules"), §12.6 (install-time compromise assessment, phase 2).

## 1. Intent

An attacker who is already in when Vigil is installed (or who got in while it was stopped) is invisible to every exec rule: the rules only see new execs. Vigil already has a snapshot of every running process at start; this phase judges it.

## 2. Goals

1. After core receives the start snapshot (and after every re-subscription, e.g. a sensor restart), every snapshot process is judged once by the exec rules, as if it had just been executed: its image, argv, ancestry and service unit are known; `prior.` fields are empty and `reexec` is false.
2. Findings from the snapshot only **notify** (no freeze, kill or deny), whatever the rule says: a false positive at install time must not freeze the owner's running programs, and an attacker who is already in has had time anyway. The summary says the process was already running.
3. Rules can opt out with `at_start = false`; shipped rules that only make sense at the moment of an exec opt out: `deleted_binary_exec` (daemons not yet restarted after an upgrade run deleted binaries), `setuid_empty_argv` (an empty argv in a snapshot is often an unreadable one).
4. A process is judged at most once per core run (by process key), so a sensor restart does not repeat findings.

## 3. Non-goals

- Judging open files, sockets or loaded kernel modules at start (phase 2 compromise assessment).
- Containment of running processes found at start: notify only in this phase.

## 4. Decisions

- The snapshot ends when the first live (non-snapshot, non-listener) event arrives or after 2 s without snapshot events; then the queued keys are judged against the complete tree, so ancestry is right even when a child has a lower pid than its parent.
- Evidence gains `("seen", "running at start")`.

## 5. Testing

- Host: a snapshot with a web server and a shell child gives `server_spawns_shell` as notify only; `deleted_binary_exec` does not fire at start; a second snapshot of the same process gives nothing; `at_start` parsing and default.
- VM: a reverse shell started before Vigil is installed is reported (not killed) after install.

## 6. After the final review

- The sensor ends its subscription snapshot with an explicit `snapshot_done` message; core judges on it. The 2 s quiet timer is only a fallback and runs on core's own clock (event times are when the iterator ran).
- A snapshot process already known with the same image (judged live, or at an earlier start) is not judged again; judged keys are pruned when their process is gone.
- The summary starts with "Already running when Vigil started" ("Vigil başladığında zaten çalışıyordu").
- Engine-side guard: whatever a module proposes for a process found at start, only notifications pass.
- `at_start` is only valid on exec rules (the checker rejects it elsewhere).
- Known limits: snapshot argv is the process's current memory (setproctitle can rewrite it); `prior.` exemptions are empty at start (for example `memfd_exec` below a container runtime); findings about long-running processes repeat after every core restart (the judged set lives for one core run).

