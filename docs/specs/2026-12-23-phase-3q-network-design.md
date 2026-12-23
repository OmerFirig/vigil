# Phase 3Q: which program talks to where, and keeping one off the network

**Why.** "What does this program send, and to whom?" had no answer in Vigil, though the sensor sees every connection. And the only way to stop a program from talking was to stop the program.

## The list

`vigil net`, and the page Network of the desktop app: programs by last use, with the places they connected to. A place is the name a TLS connection asked for (SNI), else the address, with port, count and time. Loopback is left out. It is a record of what people do, so it lives in core's memory only and starts again with core: at most 300 programs with 60 places each, the longest unused go first. Members of `vigil-view` may read it, as they may read the events it is made of.

Not named: QUIC, encrypted client hello, connections through a proxy.

## The block

`sudo vigil net block PROGRAM`, `sudo vigil net allow PROGRAM`, a button in the desktop app (administrator password). It is the owner's command, never the answer to a rule: no arbiter, and it holds in shadow mode too. It is an action like others: `vigil actions` shows it, `vigil undo` and `vigil panic-off` lift it, the responder's record brings it back after restarts and reboots, and dropping the sensor releases it.

In the kernel (`DENY_NET`, keyed by the program's file):
- `lsm/socket_connect` refuses with EACCES, and the connect event says `denied`. `lsm/socket_sendmsg` refuses data on connections from before, on sockets handed over by others, and data sent without connecting (UDP, TCP fast open).
- It holds for everything the program starts, also when that runs another program or its parent is gone (`NET_MARK`, handed on at fork and before exec). Otherwise `curl` would be the way around it.
- Loopback stays, except port 53: a local resolver would carry names outside.
- With no block there is one array lookup for each connect and send.

An upgrade puts another file at the path: at its first start core adds it. The old file's entry stays, because the old version may still run.

Refused: programs that run protected processes (PID 1, Vigil, the leaders of login sessions, `protected.toml`), because their children would lose the network too. Of a script the interpreter would be hit, so the app has no button there.

## Limits

- The first moments of a new version: until core has added it (milliseconds) it may connect.
- Names asked through `nss-resolve` (a local socket to systemd-resolved) still get out, as does anything another program does on request (`systemd-run`, a browser that is asked to open a page). This is a switch for programs that talk too much, not a prison for malware: that is what freezing is for.
- Receiving is not refused; a server that cannot answer is as good as closed.
- On a crowded CPU of Linux 7 up to 1 % of forks are not seen by the program that hands the mark on. Children that run the blocked program itself are kept off all the same.
- Blocking a desktop shell cuts off everything started from it.

**Tests.** `tests/vm/26-deny-net.sh` (kernel: TCP, UDP, mapped addresses, fast open, an open connection, child, orphan, loopback), `tests/vm/97l-net.sh` (through every daemon: shadow mode, restarts, upgrade, undo), `crates/vigil-core/tests/netuse.rs`.
