#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# `vigil-sensor serve`: a subscriber gets the snapshot, then the live stream;
# a commander can deny and allow exec/bind; other uids are refused; killing
# the sensor releases every deny.
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
[[ -x "$S" ]] || fail "missing $S"
SOCK=/run/vigil-test/sensor.sock
rm -rf /run/vigil-test && mkdir -p /run/vigil-test

cat >/tmp/client.py <<'PY'
import json, socket, sys, time
sock_path, role, *cmds = sys.argv[1:]
s = socket.socket(socket.AF_UNIX); s.connect(sock_path)
f = s.makefile("rwb")
def send(m): f.write((json.dumps(m) + "\n").encode()); f.flush()
send({"msg": "hello", "version": "vigil.ipc/1", "role": role})
if role == "subscriber":
    s.settimeout(float(cmds[0]))
    try:
        for line in f:
            print(line.decode().rstrip(), flush=True)
    except (socket.timeout, TimeoutError, OSError):
        pass
else:
    for c in cmds:
        send(json.loads(c))
        print(f.readline().decode().rstrip(), flush=True)
PY
key() { "$S" identify "$1" || fail "identify $1"; }

start_bg serve "$S" serve --socket "$SOCK"; spid=$BG_PID
wait_for_log /tmp/serve.err "serving" 10 || fail "serve did not start: $(cat /tmp/serve.err)"
[[ "$(stat -c %a "$SOCK")" == 660 ]] || fail "socket mode is not 0660"

# Subscriber: snapshot first, then the stream.
start_bg sub python3 /tmp/client.py "$SOCK" subscriber 3; sub=$BG_PID
sleep 1; /usr/bin/true
wait "$sub"
python3 - <<'PY' || fail "subscriber stream wrong"
import json, sys
msgs = [json.loads(l) for l in open("/tmp/sub.log") if l.strip()]
evs = [m["event"] for m in msgs if m["msg"] == "event"]
types = [e["type"] for e in evs]
if "snapshot" not in types: sys.exit("no snapshot events")
last_snap = max(i for i, t in enumerate(types) if t == "snapshot")
first_live = min(i for i, t in enumerate(types) if t != "snapshot")
if first_live < last_snap: sys.exit("live event before snapshot finished")
if not any(e["type"] == "exec" and e["image"]["path"] == "/usr/bin/true" for e in evs): sys.exit("exec of /usr/bin/true missing")
PY

# Commander: deny and allow exec.
rm -f /tmp/v && cp /usr/bin/true /tmp/v
K=$(key /tmp/v)
out=$(python3 /tmp/client.py "$SOCK" commander "{\"msg\":\"deny_exec\",\"req\":1,\"file\":$K}")
[[ "$out" == '{"msg":"ack","req":1,"error":null}' ]] || fail "deny ack: $out"
/tmp/v 2>/tmp/v.err && fail "denied exec ran"
grep -q "Permission denied" /tmp/v.err || fail "wrong error: $(cat /tmp/v.err)"
out=$(python3 /tmp/client.py "$SOCK" commander "{\"msg\":\"allow_exec\",\"req\":2,\"file\":$K}")
[[ "$out" == '{"msg":"ack","req":2,"error":null}' ]] || fail "allow ack: $out"
/tmp/v || fail "allowed exec failed"

# Commander: deny and allow bind.
bind() { python3 -c 'import socket;socket.socket().bind(("127.0.0.1",48125))'; }
python3 /tmp/client.py "$SOCK" commander '{"msg":"deny_bind","req":3,"proto":"tcp","port":48125}' >/dev/null
bind 2>/dev/null && fail "denied bind succeeded"
python3 /tmp/client.py "$SOCK" commander '{"msg":"allow_bind","req":4,"proto":"tcp","port":48125}' >/dev/null
bind || fail "allowed bind failed"

# Deny again, then kill the sensor: the deny must go with it.
python3 /tmp/client.py "$SOCK" commander "{\"msg\":\"deny_exec\",\"req\":5,\"file\":$K}" >/dev/null
/tmp/v 2>/dev/null && fail "second deny not applied"
kill -9 "$spid"; wait "$spid" 2>/dev/null
/tmp/v || fail "deny survived the sensor"

# A commander whose uid is not the configured one is refused.
start_bg serve2 "$S" serve --socket "$SOCK" --commander-uid 4242
wait_for_log /tmp/serve2.err "serving" 10 || fail "serve did not restart"
out=$(python3 /tmp/client.py "$SOCK" commander "{\"msg\":\"deny_exec\",\"req\":6,\"file\":$K}")
[[ "$out" == '{"msg":"ack","req":6,"error":"not authorised"}' ]] || fail "unauthorised commander: $out"
/tmp/v || fail "unauthorised deny was applied"
pass
