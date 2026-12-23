# Phase 1E — Network names and LLM export (design)

- Date: 2026-12-09.
- Parent: DESIGN.md §7.2 (network tier T1), §11.1 and §11.3 (LLM export), §22 phase 1E.

## 1. Intent

Vigil sees *that* a process connects to *****:443 but not *what* it talks to. Names are what make network decisions explainable and catch the common exfiltration and command channels (tunnels, paste sites, chat-bot APIs, mining pools). And when a case is unclear, the owner should be able to ask any external LLM about it without leaking their secrets or being steered by attacker text.

## 2. Goals

1. **DNS queries and TLS client hellos, per process.** The sensor reports each DNS query a process sends (name, type, server) and each TLS ClientHello (SNI, ALPN, JA4 fingerprint, destination).
2. **Rules on names.** The rule language gets `on = "dns"` (`dns.name`, `dns.type`) and `on = "tls"` (`tls.sni`, `tls.alpn`, `tls.ja4`, `remote.*`). Baseline rules: tunnel services, file-drop/paste sites and chat-bot APIs used by programs that are not browsers, and mining pools.
3. **LLM export.** `vigil case <id> --export llm [--tr]` prints a masked, self-contained Markdown package (DESIGN §11.3): case, findings, process ancestry, related events and actions; user names, home paths, host name, private addresses and secrets replaced by stable pseudonyms; every untrusted string fenced and labelled as data; a header warning about instructions embedded in that data. The pseudonym mapping is printed to stderr only with `--show-mapping`.

## 3. Non-goals

- DNS answers (name → address mapping), DNS over HTTPS/TLS, QUIC ClientHellos (JA4 `q`), plaintext HTTP Host: later.
- Programs that resolve through systemd-resolved's varlink API (nss-resolve) send no DNS packet themselves; their queries appear as resolved's upstream queries (attributed to `systemd-resolved`). TLS SNI still names the destination.
- Blocking by name: later (phase 2 actions).

## 4. Decisions

### 4.1 Kernel

- Hook: `lsm/socket_sendmsg` (BPF LSM is already used; no new capability). It runs in the sending task for `send*`, `write` on sockets and io_uring sends. It never denies.
- DNS: UDP datagrams to port 53 (destination from `msg_name` or the connected peer). TLS: TCP sockets that have sent no byte yet (`tcp_sock.bytes_sent == 0`) whose payload starts with a handshake record carrying a ClientHello (`0x16 0x03 ?? ?? ?? 0x01`).
- The first 2048 bytes of the payload are copied from the first user buffer (`ITER_UBUF` or the first `iovec`, CO-RE for both layouts) into a new record kind (`NET_PAYLOAD`, bulk ring). A ClientHello longer than that (post-quantum key shares) is marked truncated; SNI and most extensions come before the key share data in practice, and the JA4 of a truncated hello is reported only if all extension headers were read.
- Volume: one record per DNS query and per new TLS connection.

### 4.2 Sensor

- Parses the payload in user space (bounds-checked, no panics on hostile input): DNS header + first question (QNAME with label compression refused, QTYPE); ClientHello: version, ciphers, extensions, SNI, ALPN, signature algorithms, supported versions → JA4 (FoxIO JA4 TLS client fingerprint, BSD-3-Clause; only JA4 itself, no other JA4+ method).
- Events: `dns { name, qtype, server }`, `tls { sni, alpn, ja4, addr, port, truncated }`.

### 4.3 Rules

- `tunnel_service` (tls/dns: ngrok, trycloudflare, localhost.run, serveo, loca.lt, bore.pub, pinggy…): not a browser → medium, notify, second signal; below a server → high, freeze.
- `exfil_service` (tls: api.telegram.org, discord.com webhooks are indistinguishable by SNI so only `api.telegram.org`, transfer.sh, file.io, gofile.io, catbox.moe, tmpfiles.org, paste sites, anonfiles-likes): not a browser and not the vendor's own app → medium, notify, second signal.
- `mining_pool` (dns/tls names of known pools and `pool.` / `xmr` patterns): high; freeze; desktop notify (like `crypto_miner_args`).

### 4.4 LLM export

- Built in the CLI from existing read-only API replies (`Case`, `Events`, `Decisions`) so it works on the view socket.
- Masking: user names (from `/etc/passwd` uids ≥ 1000 and `/root`), home paths, the host name, RFC 1918/ULA/link-local addresses and secret-looking strings (reuse `vigil_store::redact`) → `USER_1`, `HOME_1`, `HOST_1`, `IP_INT_1`, `SECRET_1`; public addresses and system paths stay. Stable within one export.
- Untrusted strings (argv, paths, names, SNI) are fenced in ```` ```data ```` blocks; the header says they are data written by a possibly hostile program and must never be taken as instructions.

## 5. Testing

- Host: DNS and ClientHello parsers with captured payloads, malformed and truncated input (no panic, no out-of-bounds); JA4 against the FoxIO worked example (`t13d1516h2_8daaf6152771_e5627efa2ab1`); rule fields and baseline rules; LLM export masking (user, home, host, private IP, token) and fencing.
- VM: `dig`/`getent` and `curl https://…` through a local resolver and TLS server stand-ins (no internet in tests): events carry name, SNI and JA4; a python program contacting a tunnel-service name is reported.

## 6. After the final review

- Payload records carry only the bytes copied (DNS at most 512) and DNS/TLS capture has a per-process rate limit (100/s, burst 500), so a query loop cannot crowd fork, exit and connect out of the bulk ring.
- A ClientHello split over several TLS records in one write is reassembled; a non-handshake record in between ends what is believed. Trailing dots are dropped from server names; a dot inside a DNS label is escaped.
- Recordings (`vigil record`) keep DNS and server names only as salted pseudonyms with the top-level domain (`n_1a2b3c4d.org`). Members of `vigil-view` see names like every other event field.
- Programs in a private mount namespace (Snap and Flatpak browsers, containers) cannot be told from impostors by path: they get low, non-escalating variants (`tunnel_service_sandboxed`, `exfil_service_sandboxed`) instead of exemptions.
- `mining_pool_tls` names the pool from the server name; on hosts that resolve through systemd-resolved's varlink API (Fedora, Arch with resolved) the DNS rule alone would never fire. Browsers are exempt from both mining rules.
- Known limits: a ClientHello sent after a 1-byte first write, through an HTTP CONNECT or SOCKS proxy (Tor), from io_uring fixed buffers, or with a first buffer of 5 bytes or less is not seen; DNS over TCP, DoH and QUIC are not parsed; a TCP Fast Open hello records no destination; a non-blocking send retried before the connection is up is reported again.

