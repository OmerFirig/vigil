# Phase 1B — rulings and deferred findings

Built on 2026-12-08.

## Rulings

- Task 1: Ruling: raw_socket and socket_filter reuse struct vigil_event (port field = socket type / optname, proto field = protocol) instead of a new record — 368 bytes are enough and the converter documents the mapping — cost if wrong: none.
- Task 1: Ruling: RawSocketEvent/SocketFilterEvent use socket_family (number) — a numeric 'family' clashed with NetEvent.family (string) in the Parquet converter; found by the Python suite after Task 1's ledger line (task-done command lacked pytest; later tasks include it) — cost if wrong: none.
- Task 2: Ruling: snapshot listeners are EventKind::Listener(NetEvent) (no separate ListenerEvent type) and are sent after the process snapshot on subscribe; ToSensor::Listeners works for subscribers only — cost if wrong: none.
- Task 3: Ruling: a listener that disappears and returns within 10 minutes is not reported as new (fork-inherited sockets and restarts would otherwise re-alert) — cost if wrong: a service that closes and reopens a port within 10 minutes is not re-reported.
- Task 4: Ruling: raw_allow trust needs a listed path not from a private mount namespace, but no uid 0 — capture tools (dumpcap) run as users with file capabilities, and the loader ignores LD_PRELOAD for capability binaries — cost if wrong: a non-root process at a listed path could open raw sockets without a finding.
- Task 4: Ruling: socket filters count only on AF_PACKET sockets; filters on inet sockets (reuseport balancing, systemd) are normal — cost if wrong: a filter on a SOCK_RAW inet socket is reported only as the raw socket (medium, notify).
- Task 4: Ruling: no findings while the port baseline is being learned (the first listener snapshot on a host) — cost if wrong: a listener already present at first start is never reported (it is "self", DESIGN §5.3).
- Task 4: Ruling: the ports module lives beside the module list in Engine (it owns the port table the API reads) but implements the same Module trait — cost if wrong: none.
- Task 5: Ruling: TCP blocks match SYN without ACK instead of the spec's "ct state new" — conntrack picks up connections that existed before its first rule as NEW, so the spec's rule cut open connections (found by 69-firewall: RED with ct, GREEN with flags) — cost if wrong: none; UDP keeps ct state new.
- Task 5: Ruling: block records are re-applied at responder start (the spec said the table is not persisted across reboots) — the undo record is the source of truth, as for freezes — cost if wrong: a blocked port stays blocked after a reboot until undo/panic-off/uninstall.
- Task 5: Ruling: the firewall is a trait (Firewall) with a netlink implementation (Nft); the responder takes it via with_firewall for tests — cost if wrong: none.
- Task 5: Ruling: 65-false-positive-desktop now accepts notify-only unexpected_listener cases (python http.server on 0.0.0.0 by a user is a new exposed port, reported by design on the desktop) — cost if wrong: the shadow week shows these as cases.
- Final: Ruling: the port baseline now wins over the database rule (a database public before Vigil came is not blocked) — reviewer asked to decide with the owner; chosen because blocking a production database after a core restart is an outage — cost if wrong: a database that was already exposed on day 1 is never flagged; the owner can remove it from ports-baseline.json.
- Final: Ruling: I8's "expire blocks when no listener remains" is not done; ephemeral ports are never blocked instead — cost if wrong: a block on a fixed port outlives its listener until undo/panic-off.
- Final: Ruling: the table is rebuilt every 30 s unconditionally (one atomic delete+create batch) instead of watching NFNLGRP_NFTABLES — simpler, and the stateless TCP rule makes a rebuild invisible to open connections — cost if wrong: up to 30 s without a block after a flush; nft monitor shows the rebuild.

## Final review (separate AI reviewer)

- Final: fixed I2 (listen port 0) and I3 (MPTCP) and C1 kernel flag — 16-net-events, 17-listeners RED->GREEN on debian13 and debian12 parts; full debian13 suite green
- Final: fixed C1 (user space) netns listeners ignored — listeners_in_other_network_namespaces_are_not_host_ports RED->GREEN
- Final: fixed C2 (core) shared ports protected — a_port_shared_with_an_expected_listener_is_never_blocked RED->GREEN
- Final: fixed I1 re-reports, baseline vs database, accepted after undo — the_baseline_wins_over_the_database_rule, accepted_ports_stay_expected_and_reports_are_remembered, a_reported_listener_is_not_reported_again_after_a_restart, undoing_a_block_accepts_the_port RED->GREEN
- Final: fixed I4 failed snapshot — Ack error skips finish_resync (daemon loop; no unit harness) 
- Final: fixed I7 portless never frozen + defaults — portless_listeners RED->GREEN
- Final: fixed I8 ephemeral notify + learned by exe — ephemeral_range_listeners_only_notify_on_servers, ephemeral_ports_are_learned_by_executable RED->GREEN
- Final: fixed C2 (firewall) loopback never blocked — rules_never_match_loopback RED->GREEN; 69/70 from_lo checks
- Final: fixed I5 shared block records — duplicate_blocks_keep_the_port_closed_until_the_last_undo RED->GREEN
- Final: fixed I6 table tampering — sync_rebuilds_every_recorded_block, sync_batch_rebuilds_atomically RED->GREEN; 70 restores a removed table within 40 s

## Deferred minors

- M1 the UDP rule's ct expression loads conntrack for all traffic on the first block.
- M2 transact waits for all acks when the batch header itself is rejected (2 s timeout, errno lost).
- M3 a clean reboot runs --thaw-all (SERVICE_RESULT=success) and drops blocks; release_firewall unused.
- M4 fork-inherited sockets have only the listen() caller as owner (up to 60 s gap).
- M5 iterator: zombie leaders, bpf_sock_from_file, last_confirmed_ns monotonicity.
- M6 filters on raw inet sockets and PACKET_FANOUT_DATA not distinguished.
- M7 nft encoder tests are structural, not byte-exact against nft --debug=netlink; baseline rebuild not logged.

## Fixed later (2026-12-08)

- M2: the netlink transaction stops at the first error acknowledgement.
- M5 (part): a listener's confirmation time never moves backwards.
