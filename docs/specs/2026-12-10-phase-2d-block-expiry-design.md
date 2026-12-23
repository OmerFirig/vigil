# Phase 2D — address blocks: expiry and protected addresses

Status: built 2026-12-10. Follows the 2A
review, which kept `block_remote` opt-in until "a protected-address set and
probably a TTL" existed.

## Expiry

- `vigil.toml` `block_addr_ttl_minutes` (default 60, 0 = never). Core puts
  `expires_in_secs` on `execute` for `block_addr` only (port blocks and
  other actions do not expire).
- The responder stores the deadline twice in the undo record: on
  `CLOCK_BOOTTIME` (`expires_boot_ns`, with the record's `boot_id`) and on
  the wall clock (`expires_unix`). In the boot that made the block only the
  boot clock counts, so setting the wall clock forward cannot end a block
  early (DESIGN §12: TTLs on `CLOCK_BOOTTIME`). After a reboot the boot
  clock restarts, so the wall clock decides (the nftables table is rebuilt
  from the records). Every 5 s the responder undoes expired records and
  sends `undone` to core, which logs an `undo` record.

## Protected addresses

Two layers, because core runs with `PrivateNetwork=yes` and cannot see the
host's network state:

1. **Responder, at block time** (host network namespace): resolvers from
   `/etc/resolv.conf` and `/run/systemd/resolve/resolv.conf`; gateways from
   `/proc/net/route` and `/proc/net/ipv6_route`; peers of established TCP
   connections to the management port (`--management-port`, default 22:
   the administrator's SSH session); the host's own addresses. A block of
   such an address fails with "protected address" and is logged as a failed
   action.
2. **Core's arbiter**: the owner's list, `protected.toml` `addrs`
   (addresses or CIDR ranges); rejected with check `not_protected` before
   anything reaches the responder. A bad entry is a configuration error.

IPv6 blocks are /64s: a block is refused when its /64 overlaps a protected
range.

## Shipped rules

`shell_connects_out` and `temp_binary_connects_out` respond with
`["freeze", "block_remote"]` on servers; desktops keep `freeze` and
`notify`. The attack the 2A review feared (an attacker picks destinations so
Vigil blocks the owner's own hosts) now needs code running below a server,
cannot reach resolvers, gateways, the admin session or listed hosts, and
lasts at most one hour.

## Tests

Host: arbiter (owner list, /64 overlap), responder (protected refusal, IPv6
/64, expiry across a restart, system address sources from a fixture root),
core (expiry on `execute`, owner list rejection, bad CIDR). VM 82: shipped
rules, a protected stand-in address stays reachable, another is blocked and
lifts itself after the TTL.
