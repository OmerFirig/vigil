#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Listeners that exist before the sensor starts are reported with their
# owner; connected UDP client sockets are not; a subscriber can ask again.
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
[[ -x "$S" ]] || fail "missing $S"
start_bg lsn python3 -c '
import socket, time
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(("0.0.0.0", 47001)); t.listen()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("0.0.0.0", 47002))
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.connect(("127.0.0.1", 47999))
open("/tmp/client-port", "w").write(str(c.getsockname()[1]))
time.sleep(60)'
LSN=$BG_PID
# A listener in a private network namespace is not a host port.
start_bg nslsn unshare -rn python3 -c '
import socket, time
t = socket.socket(); t.bind(("0.0.0.0", 47003)); t.listen(); time.sleep(60)'
wait_until() { local s="$1" i; shift; for ((i = 0; i < s * 10; i++)); do "$@" && return 0; sleep 0.1; done; return 1; }
wait_until 5 test -s /tmp/client-port || fail "listener setup failed: $(cat /tmp/lsn.err)"
"$S" monitor --exit-after 2 --snapshot >/tmp/snap.log 2>/tmp/snap.err || fail "monitor failed: $(cat /tmp/snap.err)"
LSN=$LSN CPORT=$(cat /tmp/client-port) python3 - <<'PY' || fail "snapshot checks failed"
import json, os, sys
ev = [json.loads(l) for l in open("/tmp/snap.log") if l.strip()]
ls = [e for e in ev if e["type"] == "listener"]
pid, cport = int(os.environ["LSN"]), int(os.environ["CPORT"])
def has(pred, what):
    if not any(pred(e) for e in ls):
        print("missing", what, [ (e["proto"], e["port"], e["process"]["pid"]) for e in ls ], file=sys.stderr); sys.exit(1)
has(lambda e: e["port"] == 47001 and e["proto"] == "tcp" and e["addr"] == "0.0.0.0" and e["process"]["pid"] == pid, "tcp 47001 owned by the listener")
has(lambda e: e["port"] == 47002 and e["proto"] == "udp", "udp 47002")
if any(e["port"] == cport for e in ls): sys.exit("a connected UDP client socket was reported as a listener")
has(lambda e: e["port"] == 22 and e["proto"] == "tcp", "sshd")
has(lambda e: e["port"] == 47003 and e["other_net_ns"], "netns listener flagged")
if any(e["port"] == 47001 and e["other_net_ns"] for e in ls): sys.exit("host listener flagged as foreign")
PY
rm -rf /run/vigil-test && mkdir -p /run/vigil-test
start_bg serve "$S" serve --socket /run/vigil-test/sensor.sock
wait_for_log /tmp/serve.err "serving" 10 || fail "serve did not start"
python3 - <<'PY' || fail "listeners request failed"
import json, socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect("/run/vigil-test/sensor.sock")
f = s.makefile("rwb")
def send(m): f.write((json.dumps(m) + "\n").encode()); f.flush()
send({"msg": "hello", "version": "vigil.ipc/1", "role": "subscriber"})
send({"msg": "listeners", "req": 7})
s.settimeout(3)
n = 0; acked = False
try:
    for line in f:
        m = json.loads(line)
        if m["msg"] == "event" and m["event"]["type"] == "listener" and m["event"]["port"] == 47001: n += 1
        if m["msg"] == "ack" and m["req"] == 7: acked = True
        if acked and n >= 2: break
except (socket.timeout, TimeoutError):
    pass
if n < 2 or not acked: sys.exit(f"want the listener in the start snapshot and again on request, got {n}, ack {acked}")
PY
pass
