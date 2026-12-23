#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 2D, enforce mode, server profile, shipped rules: a shell in a system
# service connecting to a public address is frozen and the address blocked;
# the block lifts itself after block_addr_ttl_minutes; an address in
# protected.toml is never blocked.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
trap '[[ -f /tmp/resolv.conf.vt ]] && cp /tmp/resolv.conf.vt /etc/resolv.conf; for u in vt-sh1 vt-sh2 vt-sh3; do systemctl stop $u.service 2>/dev/null; systemctl reset-failed $u.service 2>/dev/null; done; netns_cleanup; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
sed -i 's/^block_addr_ttl_minutes = .*/block_addr_ttl_minutes = 1/' /etc/vigil/vigil.toml
grep -q "^block_addr_ttl_minutes = 1" /etc/vigil/vigil.toml || echo "block_addr_ttl_minutes = 1" >>/etc/vigil/vigil.toml
sed -i 's/^addrs = .*/addrs = ["203.0.113.20"]/' /etc/vigil/protected.toml
grep -q '^addrs = \["203.0.113.20"\]' /etc/vigil/protected.toml || echo 'addrs = ["203.0.113.20"]' >>/etc/vigil/protected.toml
"$BIN_DIR/vigil-core" --check-config --etc /etc/vigil >/tmp/check.txt 2>&1 || fail "config rejected: $(cat /tmp/check.txt)"
systemctl restart vigil-core
for _ in $(seq 50); do st=$(V status 2>/dev/null) && grep -q "^vigil-sensor " <<<"$st" && break; sleep 0.2; done
netns_client
ip addr add 203.0.113.1/24 dev vhost0 && ip -n vclient addr add 203.0.113.9/24 dev vcl0 && ip -n vclient addr add 203.0.113.20/24 dev vcl0 || fail "could not add stand-in addresses"
for R in 203.0.113.9 203.0.113.20; do
    start_bg "remote-$R" ip netns exec vclient python3 -c "
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('$R', 4444)); s.listen(8)
while True:
    c, _ = s.accept()
"
done
sleep 1
reach() { timeout 2 bash -c "exec 3<>/dev/tcp/$1/4444" 2>/dev/null; }
reach 203.0.113.9 && reach 203.0.113.20 || fail "stand-ins not reachable before the test"
shell_to() { printf 'exec 3<>/dev/tcp/%s/4444\nsleep 300\n' "$2" >"/tmp/$1.sh"; systemd-run --quiet --unit "$1" bash "/tmp/$1.sh" || fail "could not start $1"; }
# Protected address: frozen, never blocked.
shell_to vt-sh1 203.0.113.20
wait_until 5 pgrep -f "bash /tmp/vt-sh1.sh" >/dev/null || fail "vt-sh1 did not start"
S1=$(pgrep -f "bash /tmp/vt-sh1.sh" | head -1)
wait_until 5 quarantined "$S1" || fail "vt-sh1 was not contained: $(V decisions -n 5)"
sleep 2
reach 203.0.113.20 || fail "a protected address was blocked"
json_decisions | grep -q "not_protected" || fail "the refusal is not in the decision log"
# A resolver (read by the responder from resolv.conf at block time) is
# never blocked either: the block fails as a protected address.
cp /etc/resolv.conf /tmp/resolv.conf.vt
echo "nameserver 203.0.113.30" >>/etc/resolv.conf
ip -n vclient addr add 203.0.113.30/24 dev vcl0
start_bg remote-30 ip netns exec vclient python3 -c "
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('203.0.113.30', 4444)); s.listen(8)
while True:
    c, _ = s.accept()
"
sleep 1
shell_to vt-sh3 203.0.113.30
wait_until 5 pgrep -f "bash /tmp/vt-sh3.sh" >/dev/null || fail "vt-sh3 did not start"
S3=$(pgrep -f "bash /tmp/vt-sh3.sh" | head -1)
wait_until 5 quarantined "$S3" || fail "vt-sh3 was not contained"
sleep 2
cp /tmp/resolv.conf.vt /etc/resolv.conf
reach 203.0.113.30 || fail "a resolver address was blocked"
protected_refusal() { json_decisions | grep -q "protected address"; }
wait_until 5 protected_refusal || fail "the responder's refusal is not in the decision log"
# Any other public address: blocked, then lifted after the TTL (1 min).
shell_to vt-sh2 203.0.113.9
# Twice in a row: one slow connect (ARP, a busy VM) is not a block.
unreachable() { ! reach 203.0.113.9 && ! reach 203.0.113.9; }
wait_until 10 unreachable || fail "203.0.113.9 was not blocked: $(V decisions -n 5)"
start=$SECONDS
wait_until 90 reach 203.0.113.9 || fail "the block did not expire within 90 s"
(( SECONDS - start >= 40 )) || fail "the block lifted too early ($((SECONDS - start)) s)"
undone() { json_decisions | grep -q '"kind":"undo"'; }
wait_until 5 undone || fail "the expiry is not in the decision log"
pass
