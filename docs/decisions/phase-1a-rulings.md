# Phase 1A — rulings and deferred findings

Decisions made while building phase 1A, and review findings deferred to later work. 

## Rulings

- Pre-flight: T3 Mode (ipc) vs T6 Policy.mode / T9 DecisionRecord.mode: Ruling: single Mode enum lives in vigil_proto::ipc and is reused by arbiter and store — avoids duplicate enums — cost if wrong: arbiter depends on vigil-proto (acceptable, already pure).
- Pre-flight: T6 ActionKind vs T3 Action: Ruling: ActionKind defined in vigil-arbiter; core maps Proposal(ActionKind,Target) -> ipc::Action — keeps ipc free of arbiter types — cost: one mapping fn in core.
- Task 1: Ruling: path walk uses bpf_loop (kernel >= 5.17) instead of an unrolled loop — the 6.1 verifier hit 1M insns with three inlined walks — cost if wrong: kernels 5.8–5.16 unsupported (floor is 6.1 already).
- Task 1: Ruling: privacy filter extended to image/interpreter paths and argv (redact_embedded) — argv now reaches training recordings — cost if wrong: none for detection; recordings slightly less raw.
- Task 2: Ruling: exit is emitted when signal->live reaches 0 (last thread), not when the group leader exits — a leader can exit while threads keep the process alive — cost if wrong: rare duplicate exit events when two threads exit together (tree handles exits idempotently).
- Task 3: Ruling: payload variants are struct variants (Event { event }, Cases { cases }, Status { status }, Case { case }, Decision { record }) instead of the plan's newtypes — serde internally tagged enums cannot hold sequences or flattened structs — cost if wrong: none (names only).
- Task 3: Ruling: vigil_runtime also exports peer_cred (pid, uid, gid) — core needs the sensor's pid for status RSS — cost if wrong: none.
- Task 4: Ruling: VM test checks the commander uid with --commander-uid 4242 instead of a uid-65534 client — a 0660 root socket refuses other uids at connect, so the not-authorised path is only reachable that way — cost if wrong: none.
- Task 4: Ruling: subscribers must be core_uid or root; other uids are disconnected — the event stream contains every user's argv — cost if wrong: none.
- Task 5: Ruling: Process gains an 'interpreter' field and a forked child inherits the parent's image/argv until it execs — rules need the interpreter of scripts and a fork-without-exec (e.g. a shell subshell) is still that program — cost if wrong: none.
- Task 6: Ruling: the four property tests are one proptest (invariants_hold) asserting all four invariants on the same 512 generated scenarios — same coverage, one generator — cost if wrong: a failure names the combined test, not the invariant (the assertion line does).
- Task 6: Ruling: a proposal whose target kind does not fit its action (e.g. freeze on a file) is rejected as EntityExists; Notify is exempt from rate limits — cost if wrong: none.
- Task 7: Ruling: modules run on the tree as it was before the event (Ctx doc) — the memfd runtime exemption needs the process's pre-exec image — cost if wrong: core must call modules before tree.apply (Task 11 follows this).
- Task 7: Ruling: rules.toml gains interpreters, netcats, socats, home_dirs and busybox_shell_applets lists and `*` globs (versioned php-fpm, JVM paths) — the plan's list set could not express them — cost if wrong: none.
- Task 7: Ruling: for scripts the "program" is the interpreter (shell/interpreter checks), the temp-dir check uses the script path — cost if wrong: a script in /tmp run by a service is caught; a #!/bin/sh script under nginx counts as a shell.
- Task 8: Ruling: Cases gains prune(max) and all(); ProcessTree gains live() — core needs bounded memory for cases and protect() needs every live process — cost if wrong: none.
- Task 8: Ruling: display servers/compositors and display managers are protected by a built-in path list (protect::BUILTIN_PATHS) because a session leader's display server is not reliably its descendant — cost if wrong: a compositor path missing from the list is unprotected (rules rarely target it).
- Task 9: Ruling: test renamed tampered_line_breaks_chain_at_next_record (expects first_bad = tampered seq + 1) — a prev-hash chain detects an edit at the following record; an edit of the very last record is only detectable with off-host anchoring (phase 2) — cost if wrong: none (documented in decision.rs).
- Task 9: Ruling: body fields are merged into the top level of the record (as in DESIGN §11.2); a body key that collides with a header key is an error — cost if wrong: none.
- Task 10: Ruling: Quarantine::thaw_all takes the known FrozenStates as a second argument — only undo records know original cgroups; unknown leftovers go to the cgroup root — cost if wrong: a crash-orphaned process without a record lands in the root cgroup (still runs).
- Task 10: Ruling: UndoRecord::reversible() carries the killed_undo_is_error test (undo logic itself lives in the daemon, Task 12) — cost if wrong: none.
- Task 10: Ruling: tests/vm/lib.sh trap now also kills children of background processes (pkill -P) — an orphaned grandchild kept the VM ssh session open and hung run-tests — cost if wrong: none.
- Task 11: Ruling: Engine::new(cfg) opens the decision log itself (state_dir/decisions) and starts case ids at last_seq + 1 (unique across restarts); handle_api returns ApiOutcome { replies, commands } because undo/panic-off produce responder commands — cost if wrong: none (internal API).
- Task 11: Ruling: Config gains cgroup_root (tests use a temp tree); invalid config values are errors, missing files are defaults — cost if wrong: a typo stops vigil-core instead of silently weakening it.
- Task 11: Ruling: duplicate proposals (same action and target) within a case are sent once; a second rule matching the same exec does not freeze/kill twice — cost if wrong: none.
- Task 11: Ruling: API is one request per connection; the server closes after the replies (follow requests stay open) — the CLI reads until EOF — cost if wrong: none.
- Task 11: Ruling: when the responder is unreachable, each command is logged as a failed action ("responder unavailable") instead of being queued — acting late on stale targets is worse — cost if wrong: an action is lost while the responder restarts (it restarts within ~1 s under systemd).
- Task 12: Ruling: the responder socket is owned by the core uid, mode 0600, and the peer uid must equal core_uid (root is refused) — only core commands actions — cost if wrong: none.
- Task 12: Ruling: kill freezes first when the case is not frozen, and drops the case's freeze records after cgroup.kill — cgroup.kill needs the quarantine cgroup and a killed tree has nothing to thaw — cost if wrong: none.
- Task 13: Ruling: added --tr (Turkish summaries) and render_decision/render_replies helpers beyond the plan — the owner reads Turkish — cost if wrong: none.
- Task 14: Ruling: --thaw-all (ExecStopPost) does nothing when SERVICE_RESULT != success — ExecStopPost also runs after a crash, and spec §7.5 keeps active cases frozen across a responder crash — cost if wrong: if the responder crashes and is not restarted, processes stay frozen until panic-off/uninstall.
- Task 14: Ruling: install.sh takes --in-place (use --bin-dir as-is, for the VM) and otherwise copies binaries to /usr/local/bin; the vigil CLI is staged by run-tests.sh (its name has no vigil- prefix) — cost if wrong: none.
- Task 14: Ruling: vigil-core unit is sandboxed beyond the plan (PrivateNetwork, seccomp @system-service, RestrictAddressFamilies=AF_UNIX); measured exposure 0.9 — cost if wrong: a syscall missing from the filter kills core (VM tests 60-67 exercise it).
- Task 14: Ruling: fixed a phase 0 test leak (40-caps left a deny-exec sensor running) found by 67-install's uninstall check — cost if wrong: none.
- Task 15: Ruling: reverse_shell_args treats /dev/tcp|udp/ only in shell argv (found: the test's own `pgrep -f /dev/tcp/...` was frozen and killed) — cost if wrong: a non-shell program that somehow uses /dev/tcp is missed (none exists; only shells implement it).
- Task 15: Ruling: Protected gains files (image keys of protected processes); DenyExec of such a file is rejected NotProtected — protected.toml must protect the executable, not only its running process — cost if wrong: none.
- Task 15: Ruling: install.sh waits until core reports all three daemons — attacks during the sensor's load window are only visible as snapshot events, on which rules do not run in 1A — cost if wrong: none; a process already running at start-up is not judged (known 1A limit, see Review).
- Task 15: Ruling: Quarantine::discover uses service_cgroup() to find the unit from any subgroup (systemd >= 254 runs ExecStopPost in <unit>/.control) — cost if wrong: none.
- Final: Ruling: C2 is fixed by trust rules on other_mnt_ns (kernel flag, PID 1's mount namespace found by a parent walk) instead of the reviewer's identify-in-init-namespace round trip — the sensor runs in its own systemd mount namespace with PrivateTmp, so identify could not see /tmp; btrfs subvolume mounts make mnt_root != s_root useless as a bind-mount signal — cost if wrong: execs inside containers and sandboxed services (own mount ns) never get a file deny or path-based trust, only freeze.
- Final: Ruling: I3 (pidfd before identity check, ppid re-check for /proc descendants) fixed without a deterministic RED test — the race needs PID reuse between two syscalls; covered by review and 66-responder-cgroup — cost if wrong: a reordered check could still move a reused PID in a narrow race.

## Final review (separate AI reviewer)

- Final: fixed I2 stale PENDING_EXEC image — 13-exec-detail crlf loop RED (with the old lookup logic) -> GREEN on debian13 and debian12
- Final: fixed C1 listener_from_tmp port 0 / desktop loopback / tool dirs — listener_rules_spare_ephemeral_loopback_and_tool_dirs RED->GREEN, vigil-core 55/55
- Final: fixed C2 (user space) disguised paths earn no deny and no trust — foreign_mount_namespace_paths_earn_no_deny_and_no_trust RED->GREEN
- Final: fixed I7 desktop false positives — reexec_of_own_deleted_binary_is_not_a_finding, netcat_patterns_are_exact, node_is_not_a_server_on_the_desktop RED->GREEN
- Final: fixed I8 exemptions/protection abuse — memfd_exec_fires_unless_runtime, deleted_binary_exec_fires_unless_package_manager (user-uid cases), path_protection_cannot_be_borrowed_by_users RED->GREEN
- Final: fixed I1 freezes thawed by any core restart or a >60 s responder gap — startup_reconcile_keeps_recorded_frozen_cases RED->GREEN; core no longer sends ThawAll on connect; responder thaws only orphan cgroups
- Final: fixed I4 failure paths leave unrecorded frozen processes — failed_kill_keeps_a_freeze_record, failed_record_write_thaws_the_freeze RED->GREEN; freeze rolls back when not frozen in 1 s; thaw_all continues past errors
- Final: fixed I5 decision-log recovery — torn_tail_is_dropped_and_chain_continues, empty_newest_file_continues_from_previous RED->GREEN
- Final: fixed I6 root follows symlinks in vigil-owned dirs — undo_store_refuses_symlinked_dir RED->GREEN; undo dir moved to root-owned /var/lib/vigil-responder; socket via umask + lchown

## Deferred minors

- proposal targets enter case entities before the arbiter, so EntityExists always passes; liveness not checked.
- responder freezes /proc descendants without a protected check and has no hard floor (PID 1, own pid, core, sensor).
- undo records carry no boot_id; frozen records outlive a reboot.
- sent/actions/per_case/findings grow without bound; prune can evict an open case.
- argv cap 1024 lets padding hide /dev/tcp/; argv_truncated unused by rules.
- escape_untrusted leaves bidi/format characters (U+202E, U+2066-2069).
- state.json mode overrides vigil.toml silently (reinstall with --mode shadow may come up enforcing).
- no OnFailure= thaw when the responder hits its start limit.
- spec §7.4 protection of the CLI user's controlling terminal not implemented.
- DecisionLog::tail re-reads up to 16 MB per new decision.

## Fixed later (2026-12-08)

- escape_untrusted now escapes bidi and invisible format characters.
- Undo records carry the boot id; freezes from an earlier boot are dropped, never moved.
- `OnFailure=vigil-thaw.service` releases everything when systemd stops restarting the responder.
- `install.sh --mode` wins over a runtime switch, and install restarts the services.
- Closed cases are pruned first; pruned cases drop their arbiter counters; finished actions are bounded.
