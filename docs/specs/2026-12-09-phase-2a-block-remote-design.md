# Phase 2A — Block the remote end of a contained connection (design)

- Date: 2026-12-09.
- Parent: DESIGN.md §12 (response engine), §22 phase 2 ("blocking uses socket-sourced peer addresses; IPv6 /64 blocks").

## 1. Intent

When Vigil freezes a reverse shell or a miner, the remote end (the attacker's listener, the pool) stays reachable: a second foothold on the same host can call it again. Blocking the address closes that path and cuts the frozen connection.

## 2. Goals

1. A new action `block_addr` (rule response `block_remote`, valid on `connect` and `tls` rules): Vigil's own nftables table drops all traffic to and from the address, in both directions (new `output` chain), so an open connection is cut too. IPv6 addresses are blocked as their /64.
2. The address comes from the kernel event (socket-sourced), never from logs; only public addresses are blocked (never loopback, private, link-local or CGNAT ranges, never sockets in other network namespaces).
3. Recorded like port blocks: undoable, restored after reboots and table flushes, removed with the last block or by `panic-off`.
4. Shipped rules using it on servers: `shell_connects_out`, `temp_binary_connects_out`, `mining_pool_tls`.

## 3. Non-goals

- Expiry (TTL): blocks stay until undone (a CDN or cloud address shared with legitimate services stays blocked; `vigil undo` lifts it).
- A protected-address list (the management connection, DNS servers): only public addresses can be blocked, and the rules that block only fire below servers or for temp-directory binaries.
- Blocking by name.

## 4. Testing

- Host: nftables batches (sets `blocked_v4`/`blocked_v6`, output chain, address rules, /64 keys, sync), responder record/restore/undo, arbiter entity checks, module: public addresses only, checker: `block_remote` only on connect/tls rules.
- VM test 76: a shell in a system service connects to a public stand-in address in a network namespace; it is frozen, the address becomes unreachable both ways, undo restores it.

## 5. After the final review

- **Opt-in:** no shipped rule uses `block_remote`. An attacker chooses the destinations of its own connects, so "public only" would let it make Vigil block the owner's address, a log or backup host, or a package mirror; and a reverse shell that connects by name first contacts its DNS resolver. Shipping it in default rules needs a protected-address set first (peers of inbound admin connections, resolvers, gateways, the host's own addresses and on-link prefixes, an owner list) and probably a TTL.
- Only TCP peers are blocked, never port 53, never sockets in other network namespaces; addresses are canonical (an IPv4-mapped IPv6 address is blocked as IPv4); NAT64 (`64:ff9b::/96`), Teredo (`2001::/32`) and `::/64` are never blocked as /64s. `block_remote` is valid on connect rules only (TLS events carry no namespace flag).
- Undoing one IPv6 host keeps its /64 blocked while another record needs it.
- How to switch it on: a local rule in `/etc/vigil/rules.d/` with `respond = ["freeze", "block_remote"]` (VM test 76 does exactly that).

