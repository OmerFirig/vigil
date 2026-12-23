# Phase 1B — Ports (design)

- Date: 2026-12-08.
- Parent: DESIGN.md §8 (port and exposure protection), §22 phase 1B.

## 1. Intent

Unnecessary open ports should be closed. 1B gives Vigil a live port table (who listens where, owned by which executable, reachable from where), classifies every listener, detects portless backdoors, and can block an unwanted listener's port in its own nftables table, undoably.

## 2. Goals

1. Kernel events for `listen` (with the real port, also after a `bind(…:0)`), raw/packet socket creation, and socket-filter attachment.
2. A listener snapshot at start: every listening TCP and bound UDP socket with its owning processes, from a BPF `task_file` iterator (no `/proc/<pid>/fd` access, so no extra capability).
3. A port table in core: `(proto, family, address, port)` → owners (process key, executable, uid, cgroup/unit), first seen, classification.
4. Classification (DESIGN §8.2): `local-only` (loopback), `expected` (allow-list or baseline), `unexpected`, `forbidden`.
5. Rules: `unexpected_listener`, `public_database_port`, `portless_listener` (raw/packet socket or attached socket filter from an unexpected program); `listener_from_tmp` stays.
6. A new action `block_port` (inbound, IPv4 and IPv6) in an nftables table `inet vigil` that the responder owns, written through netlink directly (no `nft` binary), with undo.
7. `vigil ports` and a TUI tab "Ports".

## 3. Non-goals

- A global default-deny inbound policy (DESIGN §8.4): 1B blocks single unwanted ports only. Default-deny with an allow-list needs the install wizard (phase 2), otherwise it would break LAN services (printing, KDE Connect, Syncthing) on a test desktop without warning.
- Stopping services or rewriting configs (DESIGN §8.3 steps 3–4): phase 2 (init adapters).
- Docker/Podman NAT exposure and firewall reachability analysis: later in 1B or phase 2; 1B treats "bound to a non-loopback address" as exposed.
- Port-scan and brute-force detection (§8.5): 1C/1D.

## 4. Decisions

### 4.1 Kernel side
- `lsm/socket_listen` → `listen` event with family, local address and port read from the socket (`inet_sk->inet_num`, `skc_rcv_saddr`/`skc_v6_rcv_saddr`), protocol.
- `lsm/socket_create` → `raw_socket` event when `family == AF_PACKET` or `type == SOCK_RAW` (kernel-internal sockets skipped via the `kern` argument).
- `lsm/socket_setsockopt` → `socket_filter` event for `SOL_SOCKET` + `SO_ATTACH_FILTER`/`SO_ATTACH_BPF`/`SO_ATTACH_REUSEPORT_CBPF`/`SO_ATTACH_REUSEPORT_EBPF`.
- None of these deny in 1B (no new deny path, no change to the deny-before-reserve rule).
- `iter/task_file` program `vigil_listeners`: for every file of every thread-group leader that is a socket (`S_IFSOCK`) in TCP `LISTEN` state or a bound UDP socket, one record (owner process, family, address, port, protocol). Emitted as `listener` snapshot events after the process snapshot. A subscriber may ask for a fresh listener snapshot (`ToSensor::Listeners`), so core can resync once a minute.

### 4.2 Core
- `PortTable`: key `(proto, family, addr, port)`; value: owners (`ProcessKey`s), first owner's executable path, uid, cgroup path (unit), first seen, last confirmed, classification. Entries are added by `listen`/`listener` events, an owner is dropped on its `exit`, and an entry disappears when no owner is left or when a resync no longer reports it.
- Classification:
  - `local-only`: bound to loopback (`127.0.0.0/8`, `::1`).
  - `expected`: matches `/etc/vigil/ports.toml` `allow` (e.g. `"tcp/22"`, `"udp/5353"`, optional executable path), or the **baseline**: everything that listened when Vigil first ran on this host, kept in `state_dir/ports-baseline.json` — the shadow week then shows only listeners that appeared later.
  - `forbidden`: a database port (`3306`, `5432`, `6379`, `27017`, `9200`, `11211`, configurable) on a non-loopback address, unless in `allow`.
  - `unexpected`: everything else that is exposed.
- Rules (module `ports`):
  - `unexpected_listener` (medium): proposes `block_port` on the server profile; on the desktop profile only `notify` — a desktop gains new listeners all the time (games, dev servers, casting), so blocking needs the owner's allow-list first.
  - `public_database_port` (high): proposes `block_port` on both profiles.
  - `portless_listener` (high when a filter is attached, medium for a bare raw/packet socket): proposes `freeze` for an attached filter from a program not in the raw-socket allow-list (DHCP clients, network managers, `tcpdump`, `dumpcap`, `ping`, `arping`, `traceroute`, `wpa_supplicant`, `systemd-networkd`, `NetworkManager`, `dhcpcd`, `dhclient`; root, not from a private mount namespace).
- `vigil ports` lists the table; `vigil ports --json`.

### 4.3 Responder: nftables
- Table `inet vigil`, base chain `input` (`type filter hook input priority 0; policy accept`), sets `blocked_tcp` and `blocked_udp` (`inet_service`), and two rules: `meta l4proto tcp tcp dport @blocked_tcp ct state new drop` and the UDP equivalent. Written with raw `NETLINK_NETFILTER` batches built in Rust (no C library, no `nft` binary).
- `block_port` adds a set element; undo deletes it. The table is created on the first block and deleted when the last element goes, on `panic-off`, on a deliberate responder stop and on uninstall.
- Unlike BPF denies, nftables state survives a responder crash: a blocked port stays blocked until undo, panic-off, a deliberate stop or a reboot (the table is not persisted across reboots). The undo record makes it visible and reversible.
- The arbiter: `block_port` needs `contain`; the target must be a port in the case; ports of protected processes (sshd listener, etc.) are never blocked; the management SSH port (`22` or `ports.toml` `management`) is never blocked.

## 5. Testing

- Host: classification, rules, port table bookkeeping, netlink message encoding (byte-exact against known `nft --debug=netlink` layouts), arbiter checks.
- VM: listen after `bind(:0)` reports the real port; snapshot finds a pre-existing listener and its owner; raw socket and filter events; a public `redis`-like listener on 6379 is blocked (connect from another network namespace fails, `nft list table inet vigil` shows the element), undo unblocks; `panic-off` and uninstall delete the table; the desktop false-positive workload stays clean.

## 6. Left to the builder

Message layouts, iterator details, the resync interval (default 60 s), the exact allow-list of raw-socket programs.

## 7. After the final review (2026-12-08)

The whole-branch review changed these decisions:

- **Network namespaces:** sockets in a network namespace other than PID 1's (containers, `unshare -n`) are not host ports and never enter the port table. Before, an unprivileged user could make Vigil block any host port this way.
- **A block never cuts something expected:** a port is never blocked while an expected or local-only listener uses it, and loopback traffic is never matched (local clients of a service keep working).
- **The baseline wins over the database rule:** a database that was already open to the network when Vigil first ran is treated as the host's own and is not blocked. Delete its line from `ports-baseline.json` to change that.
- **Reports are remembered:** each (protocol, port, executable) is reported once, also across restarts. Undoing a block accepts that port from then on.
- **Dynamic ports only notify:** listeners in the kernel's ephemeral range (`ip_local_port_range`, usually 32768–60999; RPC, FTP passive, TURN) are reported but never blocked, and the baseline learns them by executable.
- **Portless listeners are never frozen:** raw/packet sockets and packet filters are reported (filters as high), because DHCP servers, IDSs and VPN daemons use them too; `raw_allow` silences known programs.
- **TCP blocks are stateless** (SYN without ACK), so open connections survive the first block; UDP uses conntrack `new`.
- **The table repairs itself:** the responder rebuilds `table inet vigil` from its records every 30 s in one transaction (after `nft flush ruleset`, an edit, or a reboot that followed a crash). A clean shutdown removes the table and its records.
