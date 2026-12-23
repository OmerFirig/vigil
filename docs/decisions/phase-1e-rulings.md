# Phase 1E — rulings and deferred findings

Built on 2026-12-09. Spec: `docs/specs/2026-12-09-phase-1e-network-names-design.md` (section 6: after the final review). JA4 matches the FoxIO worked example (`t13d1516h2_8daaf6152771_e5627efa2ab1`). VM test 74 passed on Debian 12 before the review fixes; the full suite after them is recorded in HANDOFF.

## Rulings

- LLM export (built by a parallel agent): secrets stay `[REDACTED]` (never pseudonyms, never in the mapping); users are uids 1000–59999, root and `/home` directory names (full names from passwd are not masked); masking errs toward hiding (a user named `usr` masks `/usr`); 169.254/16 is masked, loopback stays; the export reads the newest 20 000 events and 5 000 records; timestamps and uids stay; `--json` is ignored with `--export`.
- `mining_pool` is a DNS rule that exempts resolvers asking for others; after the review a TLS variant (`mining_pool_tls`) was added because nss-resolve hosts send no DNS packet from the miner.
- Tunnel and exfil rules are TLS-only and notify (second signal): browsers visit such links legitimately — cost if wrong: an infostealer sending to Telegram is reported, not frozen, unless another finding joins the case.
- The reviewer's fix for Snap/Flatpak browsers (trust the cgroup scope name) was not taken: a same-user process can name its own systemd scope. Programs in a private mount namespace get low, non-escalating variants instead — cost: Snap/Flatpak browsers still produce low notifications on those sites.
- Capture evasions (1-byte first write, HTTP CONNECT/SOCKS proxies, io_uring fixed buffers, a first buffer of 5 bytes or less, DNS over TCP) are documented known limits — cost: a careful implant hides its server name.
- Members of `vigil-view` see DNS and server names like every other event field — cost: a viewer sees other users' browsing names.

## Final review (separate AI reviewer)

- C1 payload records took 2.4 KiB of the bulk ring each and had no rate limit: a DNS query loop (or a busy resolver) could crowd fork, exit and connect out — records carry only the bytes copied (DNS ≤ 512), per-process rate limit 100/s — convert test for short records.
- I1 recordings stored DNS and server names unfiltered — salted pseudonyms keeping only the top-level domain — `recorded_names_keep_only_their_top_level_domain`.
- I2 Snap/Flatpak browsers fired tunnel/exfil rules (path not trusted) — sandboxed variants — `sandboxed_programs_get_a_low_finding_that_does_not_escalate`.
- I3 a ClientHello split over TLS records was parsed through the inner headers (forgeable SNI/JA4) — reassembly — `a_hello_split_into_several_records_is_reassembled_or_refused`.
- I4 capture evasions — documented (see rulings).
- I5 mining pools invisible on nss-resolve hosts — `mining_pool_tls` — `mining_pools_over_tls_and_browsers_visiting_pool_sites`.
- Minors fixed: M3 IPv4 destination family on IPv6 sockets, M6 trailing dots, M7 dots inside DNS labels, M8 browsers exempt from the mining rules, M10 comment placement.

## Deferred minors

- M1 a TCP Fast Open hello records no destination.
- M2 a non-blocking send retried before the connection is up is reported again.
- M4 `bpf_probe_read_user` fails on non-resident pages; the record is dropped.
- M5 JA4 is dropped when the last extension body is cut (large post-quantum hellos).
- M9 the export masks user names case-sensitively; root is masked as `USER_n`.
- M11 the hook's early exit uses CO-RE probe reads instead of direct BTF loads.
- M12 MPTCP sockets are not covered.
