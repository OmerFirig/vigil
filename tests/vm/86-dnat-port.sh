#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# A port published through DNAT (as Docker does) is closed too: the block
# sits in prerouting before NAT. A container namespace serves the port, the
# host forwards to it with a DNAT rule, and a host listener on the same port
# stands in for docker-proxy (it is what Vigil sees and blocks).
source "$(dirname "$0")/lib.sh"
command -v iptables >/dev/null || { echo "SKIP: no iptables"; pass; }
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
cleanup() {
    iptables -t nat -D PREROUTING -p tcp --dport 8095 -j DNAT --to-destination 10.98.0.2:8095 2>/dev/null
    ip netns del vct 2>/dev/null; ip link del vct0 2>/dev/null
    netns_cleanup; vigil_uninstall >/dev/null 2>&1
    for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done
}
trap cleanup EXIT
netns_client
ip netns add vct && ip link add vct0 type veth peer name ct0 && ip link set ct0 netns vct \
    && ip addr add 10.98.0.1/24 dev vct0 && ip link set vct0 up \
    && ip -n vct addr add 10.98.0.2/24 dev ct0 && ip -n vct link set ct0 up && ip -n vct link set lo up \
    && ip -n vct route add default via 10.98.0.1 || fail "could not create the container namespace"
sysctl -qw net.ipv4.ip_forward=1
echo_server() { # <netns or ""> <port>
    local pre=(); [[ -n $1 ]] && pre=(ip netns exec "$1")
    start_bg "echo-$1-$2" "${pre[@]}" python3 -c "
import socket, threading
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(('0.0.0.0', $2)); t.listen(16)
while True:
    c, _ = t.accept()
    threading.Thread(target=lambda c=c: [c.sendall(b) for b in iter(lambda: c.recv(100), b'')], daemon=True).start()"
}
echo_server vct 8095
iptables -t nat -A PREROUTING -p tcp --dport 8095 -j DNAT --to-destination 10.98.0.2:8095 || fail "DNAT rule"
sleep 1
from_net 8095 || fail "the published port is not reachable before the test"
# docker-proxy's role: a host listener on the published port.
echo_server "" 8095
closed() { ! from_net 8095; }
wait_until 10 closed || fail "the DNAT-published port was not closed: $(V ports | grep 8095)"
case_id=$(json_cases | python3 -c 'import json,sys; print([c["id"] for l in sys.stdin for c in json.loads(l)["cases"] if "unexpected_listener" in c["rules"]][-1])')
V undo --case "$case_id" >/dev/null || fail "undo failed"
wait_until 10 from_net 8095 || fail "undo did not reopen the published port"
pass
