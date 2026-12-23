# Phase 1G — rulings and deferred findings

Built on 2026-12-09. Spec: `docs/specs/2026-12-09-phase-1g-running-processes-design.md` (section 6: after the final review). VM test 75 (a reverse shell started before install is reported, not killed) passed on Debian 12.

## Rulings

- Processes found running at start are only reported, whatever the rule says — an install-time false positive must not freeze the owner's running programs; an intruder already in had time anyway.
- `deleted_binary_exec` and `setuid_empty_argv` opt out with `at_start = false`; `memfd_exec` stays in (a fileless implant running at install is the target) — cost: a container runtime's memfd helper running at start is reported.
- The judged set lives for one core run: long-running false positives are reported again after each core restart (documented).

## Final review (separate AI reviewer)

- I1 the end of the snapshot was measured on kernel event times; a slow transfer could judge half a snapshot without ancestry — the sensor sends `snapshot_done`; the quiet timer is a fallback on core's clock — `a_slow_snapshot_is_judged_when_the_sensor_says_it_is_complete`.
- I2 a sensor restart re-judged processes already judged live, without their `prior.` exemptions — known processes with the same image are skipped — `a_process_judged_live_is_not_judged_again_from_a_snapshot`.
- I3 summaries did not say the process was already running — prefix in English and Turkish.
- Minors fixed: M1 engine-side notify-only guard, M2 pruning of judged keys, M3 judging before the live event, M7 `at_start` only on exec rules and documentation.

## Deferred minors

- M4 install-time burst: every at-start case writes and syncs its own decision record on core's loop (measure on a large host).
- M5 snapshot argv is the process's current memory (setproctitle can rewrite it).
- M6 rules whose `prior.`/service exemptions are empty at start can repeat after each core restart.
- M8 a duplicate `trap` line in VM test 75.

## Second review (fix pass)

- m1 a snapshot process whose command line changed (re-exec of the same binary while the sensor was down) was skipped — the command line is compared too.
- m2 the recovery test could see the dying sensor as active — it waits for a new MainPID.
- Deferred: m3 new `FromSensor` variants without an `IPC_VERSION` bump (a partial upgrade loops reconnecting); m4 `at_start = false` is also rejected on non-exec rules.

