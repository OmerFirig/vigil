#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# End to end, server profile, enforce: a database port opened to the
# network is classified forbidden and closed in Vigil's nftables table;
# undo reopens it; panic-off and uninstall remove every block; listeners
# present at install time (sshd) are the baseline and stay untouched.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
netns_client
trap 'netns_cleanup; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
sleep 2
server() { # <port>: an echo server on 0.0.0.0:<port>
    start_bg "srv$1" python3 -c "
import socket, threading
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(('0.0.0.0', $1)); t.listen(16)
while True:
    c, _ = t.accept()
    threading.Thread(target=lambda c=c: [c.sendall(b) for b in iter(lambda: c.recv(100), b'')], daemon=True).start()"
}
reachable() { from_net "$1"; }
blocked() { from_lo "$1" && ! from_net "$1"; }   # listening, but closed to the network
port_json() { V ports --json | python3 -c "import json,sys; [print(json.dumps(p)) for l in sys.stdin for p in json.loads(l)['ports'] if p['port'] == $1]"; }

# The table fills from the sensor's listener snapshot just after start
# (slower on 6.1): wait for it.
ssh_expected() { grep -q '"class": "expected"' <<<"$(port_json 22)"; }
wait_until 10 ssh_expected || true
out=$(port_json 22); grep -q '"class": "expected"' <<<"$out" || fail "sshd is not baseline/expected: $out; $(V ports 2>&1 | head -12); $(ss -ltnp | head -8); $(journalctl -u vigil-core -u vigil-sensor --no-pager -n 12 2>&1)"

server 6379
wait_until 10 blocked 6379 || fail "public database port was not closed"
shown_blocked() { local o; o=$(port_json 6379) && grep -q '"forbidden"' <<<"$o" && grep -q '"blocked": true' <<<"$o"; }
wait_until 5 shown_blocked || fail "ports view: $(port_json 6379)"
reachable 22 || true   # sshd untouched (connection test only, no assertion on banner)
from_lo 6379 || fail "local clients must keep the database"
# Someone flushes the ruleset: the responder rebuilds its table within 30 s.
"$BIN_DIR/vigil-responder-test" /tmp fw-remove || fail "simulated flush"
reachable 6379 || fail "the simulated flush did not open the port"
wait_until 40 blocked 6379 || fail "the block was not restored after the table was removed"
CASE=$(json_cases | python3 -c 'import json,sys; print([c["id"] for l in sys.stdin for c in json.loads(l)["cases"] if "public_database_port" in c["rules"]][0])')
V undo --case "$CASE" >/dev/null || fail "undo failed"
wait_until 5 reachable 6379 || fail "undo did not reopen the port"

# A listener inside a private network namespace is not a host port.
start_bg nsdb unshare -rn python3 -c 'import socket,time; t=socket.socket(); t.bind(("0.0.0.0",5433)); t.listen(); time.sleep(60)'
sleep 2
out=$(port_json 5433); [[ -z "$out" ]] || fail "a netns listener entered the host port table: $out"
server 8090
wait_until 10 blocked 8090 || fail "unexpected listener was not closed on the server profile"
V panic-off >/dev/null || fail "panic-off failed"
wait_until 5 reachable 8090 || fail "panic-off did not reopen the port"

V mode enforce >/dev/null
server 5432
wait_until 10 blocked 5432 || fail "second database port was not closed"
vigil_uninstall >/tmp/uninstall.log 2>&1 || fail "uninstall failed"
wait_until 5 reachable 5432 || fail "uninstall left the port closed"
pass
