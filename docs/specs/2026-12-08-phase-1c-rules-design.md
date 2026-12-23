# Phase 1C — Rule language and baseline rules (design)

- Date: 2026-12-08.
- Parent: DESIGN.md §9 (rules: own DSL + Sigma import), §22 phase 1C.

## 1. Intent

The eight phase 1A behaviour rules are Rust code. Phase 1C moves them into a small, checked rule language so that rules can be read, reviewed, extended and switched off without a rebuild, and ships 30+ baseline rules written in it. Rules stay precise: a false positive that freezes the owner's work is worse than a miss.

## 2. Goals

1. A rule language with typed fields, list and macro references, and compile-time checks (unknown names, type errors, exemptions built on untrusted paths).
2. The 1A behaviour rules ported to it with unchanged behaviour (the existing unit tests are the acceptance test).
3. At least 30 baseline rules, each with an English and a Turkish title (the decision log stays bilingual).
4. Local rule files (`/etc/vigil/rules.d/*.toml`) that add lists, macros and rules, or disable shipped rules by id.
5. `vigil-core --check-config`: validates every config file without starting; `install.sh` runs it before restarting the services.

## 3. Non-goals

- Sigma import (later; the field model is chosen so that Sigma's `process_creation` selections map onto it).
- Stateful rules (sequences, counts over time windows): the port rules stay a native module; time-window rules come with the critical-event work in 1D.
- Rules on file opens/writes: the sensor does not report them yet.

## 4. Language

Rule files are TOML. A file has `[lists]` (name → array of strings), `[macros]` (name → condition), `[[rule]]` entries and optional `disable = [ids]` and `notify_only = [ids]` (2026-12-17: the rule keeps its findings and cases, its only response is a notification). Between `disable` and `notify_only` the last file wins; one file naming a rule in both is an error; unknown ids are errors.

```toml
[[rule]]
id = "fifo_reverse_shell"
title = "A shell command builds a reverse shell through a named pipe"
title_tr = "Bir kabuk komutu adlandırılmış boru ile reverse shell kuruyor"
on = "exec"                      # exec | connect | bind | listen
severity = "critical"            # low | medium | high | critical
when = 'shell and cmdline matches "mkfifo|mknod" and cmdline matches "\\b(nc|ncat|netcat|telnet|s_client)\\b"'
respond = ["freeze", "kill"]     # notify | freeze | kill | deny_exec | deny_bind | refuse (2026-12-23, see phase 3AC)
respond_desktop = ["notify"]     # optional, replaces respond on the desktop profile
second_signal = false            # optional
```

Condition grammar: `or`, `and`, `not`, parentheses; comparisons `field OP value`; bare boolean fields; `$macro`; `#` comments to the end of the line. In strings, `\"` and `\\` are escapes; any other backslash stays as written (regular expressions read naturally).

- Operators: `==`, `!=` (defined as `not ==`), `<`, `<=`, `>`, `>=` (integers), `in` (list), `~` (path glob: `*` matches anything except `/`), `under` (path inside a directory), `startswith`, `endswith`, `contains`, `icontains`, `matches` (regular expression, linear time).
- Values: `"string"`, integers, `true`/`false`, `@list`, `["a", "b"]`. A list on the right means "any of".
- A list-valued field on the left (`argv`, everything under `ancestors`) means "some element satisfies"; under `not` it means "no element satisfies".

Fields (prefix with `parent.`, `prior.` or `ancestors(N).` for other processes; `ancestors` alone means 16 hops):

| Field | Type | Meaning |
|---|---|---|
| `exe` | string | kernel-resolved path of the image |
| `trusted_exe` | string | `exe`, or empty when the image came from a private mount namespace (since 2026-12-09 a systemd service sandbox in a system-service cgroup counts as PID 1's) |
| `root_exe` | string | `trusted_exe` when the process runs as uid 0, else empty |
| `program` | string | interpreter of a `#!` script, else `exe` |
| `argv`, `argv0`, `argc`, `cmdline` | list, string, int, string | command line (`cmdline` = argv joined by spaces) |
| `script` | string | what a `sh -c` command runs itself: quoted text and here-documents handed to programs that are not shells are left out (`git commit -m "... /dev/tcp/..."`); empty when the process is not a shell or has no `-c` |
| `uid` | int | |
| `shell` | bool | `program` is a shell (or a busybox shell applet) |
| `exe.script` | bool | the file started with `#!`; an interpreter from disk runs it (2026-12-22) |
| `shell.bare` | bool | a shell started without a script or `-c` (2026-12-22) |
| `exe.memfd`, `exe.deleted`, `exe.foreign` | bool | image flags (`foreign` = private mount namespace) |
| `remote.addr`, `remote.port`, `remote.public` | string, int, bool | connect events |
| `local.addr`, `local.port`, `local.loopback` | string, int, bool | bind and listen events |
| `proto` | string | `tcp` / `udp` |
| `profile` | string | `desktop` / `server` |
| `service` | bool | the subject runs in a system service cgroup |
| `reexec` | bool | exec of the same file as the process's previous image or its parent's image |
| `unit` | string | the subject's systemd unit when it runs in a system service (`/system.slice/…/x.service`), else empty |
| `argv.truncated` | bool | the sensor cut the command line at its 1 KiB cap |
| `net.foreign` | bool | the socket is in a network namespace other than PID 1's (net events) |

Scopes: no prefix is the subject (for an exec: after the exec); `prior.` is the subject before the exec (exec rules only); `parent.` is the nearest ancestor; ancestors fall back to the exec event's parent when the tree never saw the fork (as in 1A).

Compile-time checks (a failing check rejects the whole configuration, as for every other config file):
- unknown fields, lists, macros, operators; type errors; bad regular expressions; recursive macros; duplicate rule ids; missing titles;
- **trust:** a raw path field (`exe`, `program`) under negation is an error. Exemptions must use `trusted_exe` or `root_exe`, because an unprivileged user can bind-mount any binary over any path in a private mount namespace. `argv`, `argv0` and `cmdline` under negation are errors too (the attacker writes them);
- lists no rule or macro uses (typos), a list named `disable` (a `disable` line after a table header), more than 8 `*` in one path pattern, nesting deeper than 100;
- `deny_exec` only in exec rules, `deny_bind` only in bind rules; `prior.` only in exec rules; `remote.*` only in connect rules; `local.*` only in bind/listen rules.

Responses: `freeze` and `kill` target the subject and its live descendants; `deny_exec` targets the image's file key and is dropped automatically when the image is foreign or a memfd; `deny_bind` targets the event's port and is dropped for port 0. The arbiter decides as before.

Evidence: the image and redacted argv (exec), the remote address (connect) or the local address (bind/listen), and each ancestor or parent path that made a positive match (`ancestor`).

## 5. Files

- `/etc/vigil/rules.toml` (shipped, replaced on install): lists, macros, the baseline rules.
- `/etc/vigil/rules.d/*.toml` (owner, kept on install), loaded in name order: may add lists (a list name that already exists is extended), macros and rules, and `disable` ids.

## 6. Baseline rules

The 1A rules keep their ids; the tier 2 variant of `server_spawns_shell` becomes `app_server_spawns_shell` (one id per rule). New rules, precision first: anything a desktop user does by hand stays notify-only or requires a server/service ancestor.

| id | on | severity | respond |
|---|---|---|---|
| server_spawns_shell | exec | critical | freeze, kill |
| app_server_spawns_shell | exec | medium (second signal) | notify |
| reverse_shell_args | exec | critical | freeze, kill |
| exec_from_tmp_by_service | exec | high | freeze, deny_exec |
| memfd_exec | exec | critical | freeze, kill |
| download_pipe_shell | exec | high | freeze |
| deleted_binary_exec | exec | high | freeze |
| shell_connects_out | connect | high | freeze |
| listener_from_tmp | bind | high | deny_bind, freeze |
| fifo_reverse_shell | exec | critical | freeze, kill |
| pipe_reverse_shell (telnet / openssl piped into a shell) | exec | critical | freeze, kill |
| awk_network_shell (`/inet/tcp/`) | exec | critical | freeze, kill |
| kernel_thread_masquerade (`argv0` like `[kworker/0:1]`) | exec | critical | freeze, kill |
| setuid_empty_argv (pkexec-style empty argv) | exec | critical | freeze |
| tty_upgrade_by_server (`pty.spawn`, `script -c`) | exec | high | freeze |
| server_runs_tool (tier 1 server runs an interpreter, downloader, netcat or recon tool) | exec | high | freeze |
| privilege_escalation_from_server (sudo/su/pkexec/doas below a server) | exec | critical | freeze |
| account_change_by_server | exec | critical | freeze |
| ssh_key_added_by_server | exec | critical | freeze |
| persistence_by_server (cron, systemd units, writes to shell start files) | exec | critical | freeze |
| ld_preload_write (`/etc/ld.so.preload`) | exec | high | freeze |
| kernel_module_from_temp | exec | high | freeze; desktop notify |
| setuid_in_temp (setuid/setgid in temp, setuid in home) | exec | high | freeze; desktop notify |
| crypto_miner_args (`stratum+tcp://`…) | exec | high | freeze; desktop notify |
| base64_pipe_shell (below a server or service) | exec | high | freeze |
| container_escape_nsenter (`nsenter -t 1` from a container) | exec | critical | freeze |
| temp_binary_connects_out | connect | high | freeze; desktop notify |
| netcat_listener (not below a terminal, not loopback) | listen | high | freeze; desktop notify |
| truncated_shell_command (argv cut at the sensor's 1 KiB cap, below a server or service) | exec | high | freeze; desktop notify |
| history_tampering | exec | medium (second signal) | notify |
| log_tampering (wtmp, btmp, lastlog, auth logs) | exec | medium (second signal) | notify |
| defense_evasion (firewall, SELinux, auditd, Vigil stopped) | exec | medium (second signal) | notify |
| hidden_temp_exec | exec | medium (second signal) | notify |

**After the final review:** "below a server" also means "in a server's system unit" (nesting shells does not hide a webshell); language runtimes no longer count as servers for the webshell rules (CI jobs in java/node services do admin work); a service's own tmux or sshd is not a session; `/tmp` exemption prefixes need their launcher (Go) or a desktop user; lighttpd is a tier 2 server (FastCGI/CGI children are its work); every regular-expression rule has a cheap literal gate (1 KiB `sh -c`: ~235 µs → ~8 µs).

 The three "evasion" rules (history, logs, defense) and hidden temp executables only notify: alone they are often an admin at work; with any other finding the case becomes critical and is contained. `crypto_miner_args` and `temp_binary_connects_out` only notify on the desktop (people mine on purpose; installers such as `rustup-init` run from `/tmp`).

## 7. Testing

- Host: parser and checker (each error class), evaluator semantics (list-any, negation, scopes, fallback lineage, captures), every 1A unit test unchanged except the tier 2 id, one positive and one look-alike negative test per new rule, `rules.d` merge and `disable`, `--check-config`.
- VM: a new end-to-end test runs several new attacks below a fake server in enforce mode and checks the cases; the desktop false-positive test (65) must stay clean on all five distributions.
