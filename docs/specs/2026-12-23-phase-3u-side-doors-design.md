# Phase 3U: connections that do not look like one

**Why.** Vigil learned of a connection from `connect()` on an AF_INET or AF_INET6 socket. Two ways around it, open to every user, were found while reviewing the network block (3Q). Both also hid a reverse shell from the rules on `connect`:

| Door | What the kernel does | Now |
|---|---|---|
| `sendto(…, MSG_FASTOPEN, address)` | connects by itself, also when the server knows nothing of fast open | the first send is told as a `connect` event and can be denied |
| `socket(AF_SMC, …)`, `socket(AF_INET, …, IPPROTO_SMC)` (Linux 6.11) | opens a TCP socket of its own, which no hook sees; the module loads by itself | `connect`, `bind` and `listen` on it are told and denied as TCP |

`DENY_BIND` (a closed port) had the same hole: an SMC listener serves plain TCP clients.

A program kept off the network (`vigil net block`) now gets only sockets the hooks can judge: Unix, netlink, crypto, and IP with TCP, UDP, ICMP or MPTCP. An SMC socket it held from before is silenced as a whole, as its peer cannot be read.

**Limits.** `sctp_connectx` is not told as a connection (a blocked program cannot open SCTP). Datagrams sent without `connect()` are told only when they are DNS. An SMC listener without `bind()` is not told; its port is random.

**Tests.** `tests/vm/97p-side-doors.sh` (fails on the sensor before this), `tests/vm/22-deny-bind.sh`.
