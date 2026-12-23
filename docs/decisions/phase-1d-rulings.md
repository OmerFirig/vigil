# Phase 1D — rulings and deferred findings

Built on 2026-12-09. Spec: `docs/specs/2026-12-09-phase-1d-hardening-design.md`. VM: the full suite (30 tests) passed on Debian 12, Debian 13, Ubuntu 24.04, Fedora 45 and Arch; test 73 floods 50 000 connects plus socket-filter and bind loops as an unprivileged user while a web server spawns a reverse shell: no event lost, the shell contained, ~28 MiB RSS for the three daemons.

## Rulings

- The btrfs subvolume discriminator moved to phase 2 (needs btrfs module BTF offsets at run time) — cost if wrong: snapshot copies of a denied file stay denied (over-deny, never a bypass).
- The critical ring is 4 MiB, not the spec's 2 MiB: exec records are 2464 bytes (~1700 in flight) — cost: 2 MiB more locked kernel memory.
- Disk budget (built by a parallel agent): `DecisionLog::open` keeps no budget or reserve, the engine uses `open_with`; a budget removal keeps `vigil verify` at exit 0 and reports `removed_before`; the ENOSPC test hook is `cfg(test)` only; a failed write is truncated before the retry, a failed rotation no longer advances the segment number; the reserve is re-created only at the next start; each compressed segment is decompressed and compared before the plain file is removed; `*_max_mb = 0` is a configuration error, `decision_log_reserve_mb = 0` turns the reserve off.
- Exec keeps sharing the critical ring with the other critical kinds: those are rate-limited now, so flooding it needs a fork and exec per record, bounded by `pids.max` — cost if wrong: an exec storm can still cost critical records (counted and alarmed).
- A core restart may alarm critical losses already reported once — losses while core was down are real and only reported this way — cost: one duplicate alarm.
- Events drained before core's first subscription are not counted as lost (core's snapshot covers them); after a subscription they are — cost if wrong: losses before the first subscription are invisible.
- VM test library: `kill_unit` never signals MainPID 0 (`kill -9 0` killed the recovery test's own process group: the long-standing intermittent 64-recovery failure).

## Final review (separate AI reviewer)

- C1 any user could fill the critical ring with cheap events (socket filters, binds, raw-socket attempts) and hide an exec — per-process limit for those kinds (50/s, burst 200) — VM test 73.
- I1 events the sensor could not hand to core counted as bulk losses — critical events keep the last 10 % of the queue and are counted apart — `critical_events_keep_queue_headroom_and_are_counted_apart`.
- I2 lag was measured where the sensor drains the ring, not where core falls behind — `core_lag_and_sensor_restarts_count_for_alarms`.
- I3 the loss baseline broke across sensor restarts — same test.
- I4 a flood hid connects only for shells and interpreters; a sustained flood would also have written a decision per report — `net.rate_limited` (once per flood) and `connect_flood` for every program except browsers and bulk connectors — `a_process_hitting_the_connect_limit_is_reported_once_per_flood`.
- I5 a reused pid inherited an exited process's rate bucket — buckets are deleted at exit.
- M1 (over-count) and M2 (unused macro) fixed in the same pass.

## Deferred minors

- M3 `vigil verify` reports removed segments even when no `log_segments_removed` alarm covers them (manual deletion looks like budget removal).
- M4 the reserve is re-created only at restart; a second disk-full episode in one run has none.
- M5 a retry after a failed `set_len` can append after a torn line (write at the tracked offset instead).
- M6 compression and the budget pass run on core's loop (~100 ms per 16 MiB rotation).
- M7 a new segment's directory entry is synced only after compression.
- M8 releasing the reserve and retrying at once is untested on btrfs (`syncfs` before the retry).
- M9 lowering `decision_log_max_mb` takes effect at the next rotation.
- M10 every alarm uses critical notification urgency (also `watch_cap`).
