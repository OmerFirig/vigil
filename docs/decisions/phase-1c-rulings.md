# Phase 1C — rulings and deferred findings

Built on 2026-12-08. Spec: `docs/specs/2026-12-08-phase-1c-rules-design.md`.

## Rulings

- Task 2: `shipped_rules_compile` stayed red until Task 3 rewrote `rules.toml` (the old format still fed the native module) — cost if wrong: none.
- Task 3: tier 1 and tier 2 server shells are two rules now (`server_spawns_shell`, `app_server_spawns_shell`); a tier 1 server above a tier 2 one gives both findings (1A took only the nearest) — cost if wrong: a shell below php-fpm below nginx is contained instead of notified (unusual setup).
- Task 3: `temp_exempt` uses `trusted_exe` (1A used the raw path) — cost if wrong: a foreign-namespace exec from an exempt prefix below a service is flagged.
- Task 3: unknown string escapes stay literal so regular expressions read naturally (`\s`, `\|`) — cost if wrong: a literal backslash before a quote needs `\\`.
- Task 5: new rules freeze (undoable) and kill only clear reverse shells and kernel-thread disguises — cost if wrong: a contained attacker keeps its resources until the owner kills it.
- Final: language runtimes (node, java) no longer feed `server_near`, also for the 1A rules `exec_from_tmp_by_service` and `download_pipe_shell` (both still fire in any system service) — cost if wrong: a node app outside a service cgroup running `/tmp` payloads is not flagged.
- Final: `truncated_shell_command` freezes on servers — cost if wrong: a system service with a `sh -c` one-liner longer than 1 KiB is frozen (undoable). The real fix is a larger BPF argv cap (later).
- Final: lists that no rule or macro uses are errors (catches typos such as `terminal` for `terminals`) — cost if wrong: a local file cannot define a list "for later" without using it.
- Final: `#` starts a comment in conditions (multi-line rules need explanations) — cost if wrong: none; `#` inside strings is unchanged.

## Final review (separate AI reviewer)

Nine Important findings, all fixed with a test that failed first:

- I1 nested shells hid a webshell from the depth-3 server check — "below a server" now also means a tier 1 server at any depth or a server's system unit (`unit` field, system.slice only) — `nested_shells_below_a_server_unit_are_still_below_the_server`.
- I2 lighttpd's FastCGI/CGI children were frozen — lighttpd is tier 2 — `lighttpd_php_cgi_is_not_a_server_running_a_tool`.
- I3 a service could start tmux or its own sshd to look like a session — `below_session` requires not being in a system service — `programs_a_service_starts_are_not_sessions`.
- I4 `/tmp/go-build*`, `/tmp/.mount_*`, `/tmp/.org.chromium.*` can be created by anyone — Go's prefix needs the go tool above, the others only hold for a desktop user's programs outside services — `temp_exemptions_need_their_launcher_or_a_desktop_user`.
- I5 commands typed on a desktop were frozen (`nc -l` below an unlisted terminal, `chmod g+s ~/shared`, `insmod /tmp/x.ko`) — desktop notify; setgid in home allowed — `desktop_hand_typed_commands_only_notify`.
- I6 CI jobs in java/node services froze (sudo, `. ~/.profile`) — runtimes out of `server_near`; persistence matches writes to shell start files — `runtime_services_doing_admin_work_are_not_webshells`.
- I7 ~235 µs per 1 KiB `sh -c` exec — cheap literal gates before every regular expression: ~8 µs — `cost_per_exec` (ignored benchmark).
- I8 padding argv past the sensor's 1 KiB cap hid payloads — `argv.truncated` field and `truncated_shell_command` rule — `a_truncated_shell_command_below_a_server_is_a_finding`.
- I9 the rules.d README example put `disable` after `[lists]` (silently a list) — example fixed; a list named `disable` and unused lists are errors — `review_fixes_in_the_checker`.

Minor findings fixed in the same pass: M1 setuid spellings (`04755`, `u+x,u+s`), M3 base64 variants (`-w0 -d`, `openssl base64 -d`), M4 `argv`/`argv0`/`cmdline` cannot exempt, M6 nesting limit (100), M7 at most 8 `*` per path pattern, M9 chain-specific iptables flushes (dockerd, fail2ban) are quiet, M11 packagekitd is a package manager, M12 spec table matches the rules.

## Deferred minors

- M2 `fifo_reverse_shell` misses variants without a pipe into a shell (`sh -i < /tmp/s | openssl s_client … > /tmp/s`) and `busybox nc`.
- M5 `!=` on a missing scope is true (`parent.uid != 0` with no parent).
- M8 two second-signal findings escalate each other (one admin command clearing history and wtmp makes a critical case; no containment follows because both only notify).
- M10 `hidden_temp_exec` notifies on Rust `tempfile` directories (`/tmp/.tmpXXXXXX`) on developer desktops.
- M13 `shell_connects_out` now tests `program` (a `#!/bin/bash` script counts as a shell); the server evidence key changed from `server` to `ancestor`. No consumer found.
- Reviewer declined to judge: real software exec'ing with a bracketed `argv0`; Flatpak/Electron browsers running helpers from `/tmp/.org.chromium.*` inside their own mount namespace; a failed argv read in BPF making `argv0 == ""` for a real `sudo`; MariaDB Galera SST scripts below `mariadbd`.
