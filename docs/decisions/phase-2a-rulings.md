# Phase 2A and polish — rulings and deferred findings

Built on 2026-12-09. Spec: `docs/specs/2026-12-09-phase-2a-block-remote-design.md` (section 5: after the final review).

## Rulings

- `block_remote` is opt-in (no shipped rule uses it) until protected addresses exist — cost: a contained reverse shell's remote end stays reachable unless the owner enables it in `rules.d`.
- Blocks have no expiry (TTL) — cost: a shared CDN/cloud address stays blocked until `vigil undo`.
- Notification coalescing: within 60 s, repeats of the same rules show once and then as one summary; critical ones and decisions that acted always show.
- LLM export masks user names in any ASCII letter case — cost: a user named like a common word (`admin`, `test`) masks that word everywhere.

## Final review (separate AI reviewer)

- C1 a reverse shell that connects by name first connects (UDP) to its resolver: the resolver would be blocked — TCP peers only, never port 53 — `only_public_tcp_peers_are_blocked`.
- C2 attacker-chosen destinations could lock the owner out — opt-in — `no_shipped_rule_blocks_addresses`.
- I1 IPv4-mapped addresses blocked `::/64` — canonical addresses; I2 NAT64/Teredo /64s refused — same test.
- I3 TLS events carry no namespace flag — `block_remote` on connect rules only — `block_remote_needs_a_remote_address`.
- M2 undoing one IPv6 host lifted the whole /64 — `undoing_one_ipv6_host_keeps_its_64_blocked_for_the_other`.
- M4 coalescing could hide a second freeze — `decisions_that_acted_are_never_held`.

## Deferred minors

- M1 a stray old-format `inet vigil` table (saved to `/etc/nftables.conf`) makes `block_addr` fail (fail-open; the freeze still happens).
- M3 the arbiter's entity check for addresses is filled from the proposal itself (same pattern as ports).
- M5 export masking: common-word user names over-mask; non-ASCII names are matched case-sensitively.
- Not yet: a protected-address set, TTLs, blocking only peers of established connections.
