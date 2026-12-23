# Phase 1D — Hardening (design)

- Date: 2026-12-09.
- Parent: DESIGN.md §6.2–6.4 (budgets), §7.1 (flood resistance), §22 phase 1D.

## 1. Intent

An attacker who can make the machine noisy should not be able to blind Vigil, and a full disk should not silence its decision log. Today one ring buffer carries every event, any process can fill it with `connect()` calls, lost events are only a counter in `vigil status`, and the decision log grows without a budget.

## 2. Goals

1. **Critical ring buffer.** Security-relevant events (exec, bind, listen, raw sockets and packet filters, file access, identity replies) go to a reserved ring buffer that bulk events (fork, exit, connect) cannot fill. The sensor drains it first.
2. **In-kernel rate limit for connect.** Per process (tgid): a token bucket (200 per second, burst 1000). Suppressed connects are counted and the count rides on the process's next reported connect (`suppressed`), so the summary is itself an event. The first connect over the limit is reported on the critical ring (`suppressed = 1`): padding connects to hide one is itself visible. Rule field `net.suppressed`; rule `connect_flood` (a shell or interpreter over the limit: notify, second signal).
3. **Health alarms.** The sensor reports lost events per ring and the processing lag (age of the oldest event it drained). Core writes an `alarm` record to the decision log (English/Turkish summary) when critical events were lost, when the lag exceeds 2 s, when a watch cap was hit (from 1F) or when the disk is full; at most one per kind per 10 minutes. `vigil notify` shows alarms; `vigil status` shows the counters.
4. **Disk budget.** Decision-log segments are compressed (zstd) when rotated; the log has a budget (default 500 MB). Over budget, the oldest segments are removed after an alarm record names them; `vigil verify` checks the chain from the first kept record and reports what was removed. A 64 MB reserve file is created at start and released when a write fails with `ENOSPC` (alarm). Recordings (`vigil record`) get a rolling budget (default 5 GB).
5. **Output sanitisation audit.** Every CLI path that prints an event, case or decision field escapes control characters (TUI and `render` already do; `vigil notify`, `doctor`, `ports` checked).

## 3. Non-goals

- btrfs subvolume discriminator in file keys: needs btrfs module BTF offsets at run time; the effect today is over-deny of snapshot copies (never a bypass). Moved to phase 2.
- Tightening reflex rules while lagging (DESIGN §7.1): needs the arbiter work of phase 2; this phase alarms.
- Rate limits for fork/exit: the process tree needs every fork; a fork bomb is bounded by `pids.max`.

## 4. Decisions

- Ring sizes: bulk 4 MiB (as today), critical 4 MiB. Exec records (2464 bytes) are the largest critical records: ~1700 execs in flight.
- The rate limit state is an LRU hash (8192 tgids). Tokens use nanosecond arithmetic: `tokens = min(burst, tokens + elapsed_ns * rate / 1e9)`.
- `suppressed` is a `u32` in the event header (taken from padding; layout tests pin it).
- Alarm kinds: `critical_events_lost`, `sensor_lag`, `watch_cap`, `disk_full`, `log_segments_removed`. An alarm is a decision-log record of kind `alarm` with `summary`, `alarm`, and `detail`; it never proposes actions.
- Verify: each segment's first record must link to the previous segment's last record, except the first kept segment when earlier segments were removed (reported as `removed_before`).

## 5. Testing

- Host: ring routing table (which kind goes where) in the common crate; rate limit arithmetic (a C-free model in Rust mirrored by the BPF code is not possible, so the VM test measures it); alarm de-duplication; compression and budget removal with verify; reserve release on `ENOSPC` (simulated writer); escaping.
- VM: a process making 50 000 connects in a loop while another runs a reverse shell: the reverse shell is still contained, the connect events carry `suppressed`, no critical events are lost; RSS of the three daemons stays below 200 MB (phase 1 exit budget).
