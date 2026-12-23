# Recovery paths and the tests that prove them

DESIGN §12.7 asks that every way back from a misbehaving defender is part
of the test suite. Each row names the VM test (`vm/run-tests.sh <vm>
<number>`) or host script that exercises it on the five test distributions.

| Situation | Recovery path | Proven by |
|---|---|---|
| Vigil acted on something it should not have | `sudo vigil undo --case <id>` / `sudo vigil undo <action>` | 62 (exec deny + freeze undone), 70 (port block undone), 76 (address block undone), 78 (one action from the TUI), 88 (quarantined file put back) |
| Vigil misbehaves at runtime | `sudo vigil panic-off`: undo every reversible action, switch to shadow | 64 (after a responder crash), 70 (port blocks) |
| An address block outlives its reason | expiry (`block_addr_ttl_minutes`) | 82 |
| A false positive keeps coming back | `sudo vigil exceptions add …` (from a case, pinned to the file) | 78 |
| System unusable after boot | `vigil.disable=1` on the kernel command line: no daemon starts, no program loads | 23 |
| The sensor dies | programs and maps are not pinned: every deny is released | 21, 64 |
| The responder crashes | recorded freezes stay frozen and undoable; orphan quarantine cgroups are thawed | 64, 66 |
| Core restarts | mode, profile, exceptions, boot baseline and active actions survive | 64, 78, 85 |
| A Vigil daemon must be stopped although it protects itself | `systemctl stop|restart|kill vigil-*` (signals from PID 1) | 81 |
| A reboot | units start before the network; blocks are restored from the undo records; freezes from the old boot are dropped | `vm/reboot-check.sh`, 82 (wall-clock expiry after reboot: host test) |
| Uninstall | `sudo packaging/uninstall.sh [--purge]`: units, nftables table, quarantine and (with `--purge`) state removed | 67, 70 |

Not covered yet: strong operator authentication for these commands
(today: root), and an off-host heartbeat that notices a boot without Vigil.
