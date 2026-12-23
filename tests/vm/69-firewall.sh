#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Vigil's nftables table (raw netlink): a blocked port refuses new TCP
# connections and drops UDP, an open connection survives, unblock and
# removal restore everything; undoing an already removed block succeeds.
source "$(dirname "$0")/lib.sh"
T="$BIN_DIR/vigil-responder-test"
[[ -x "$T" ]] || fail "missing $T"
"$T" /tmp fw-remove >/dev/null 2>&1
netns_client
trap 'netns_cleanup; "$T" /tmp fw-remove >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
start_bg srv python3 -c '
import socket, threading
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(("0.0.0.0", 47010)); t.listen(16)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("0.0.0.0", 47011))
def udp():
    while True:
        d, a = u.recvfrom(100); open("/tmp/udp.log", "a").write(d.decode() + "\n")
threading.Thread(target=udp, daemon=True).start()
while True:
    c, _ = t.accept()
    threading.Thread(target=lambda c=c: [c.sendall(b) for b in iter(lambda: c.recv(100), b"")], daemon=True).start()'
sleep 0.5
conn() { from_net 47010; }
udp() { ip netns exec vclient python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'$1', ('10.99.0.1', 47011))"; sleep 0.3; grep -qx "$1" /tmp/udp.log 2>/dev/null; }
conn || fail "server not reachable before blocking"
udp before || fail "udp not received before blocking"

# A connection opened before the block keeps working (only new ones drop).
start_bg old ip netns exec vclient python3 -c '
import socket, time
s = socket.create_connection(("10.99.0.1", 47010), timeout=2)
time.sleep(1.5)
s.sendall(b"y"); assert s.recv(1) == b"y"
open("/tmp/old.ok", "w").write("ok")'
OLD=$BG_PID
sleep 0.3
"$T" /tmp fw-block tcp 47010 || fail "block tcp failed"
"$T" /tmp fw-block udp 47011 || fail "block udp failed"
"$T" /tmp fw-block tcp 47010 || fail "blocking twice must succeed"
conn && fail "new TCP connection succeeded while blocked"
from_lo 47010 || fail "loopback must never be blocked"
udp during && fail "UDP datagram received while blocked"
wait "$OLD"; [[ -e /tmp/old.ok ]] || fail "an established connection was cut"
if command -v nft >/dev/null; then
    nft list table inet vigil >/tmp/nft.txt 2>&1 || fail "nft cannot list the table: $(cat /tmp/nft.txt)"
    grep -q "47010" /tmp/nft.txt && grep -q "hook prerouting" /tmp/nft.txt || fail "table content: $(cat /tmp/nft.txt)"
    echo "--- nft view"; cat /tmp/nft.txt
fi
"$T" /tmp fw-unblock tcp 47010 || fail "unblock failed"
"$T" /tmp fw-unblock tcp 47010 || fail "unblocking twice must succeed"
conn || fail "still blocked after unblock"
udp during2 && fail "udp should still be blocked"
"$T" /tmp fw-remove || fail "remove failed"
udp after || fail "udp blocked after the table was removed"
"$T" /tmp fw-remove || fail "removing twice must succeed"
"$T" /tmp fw-unblock udp 47011 || fail "unblock without a table must succeed"
pass
