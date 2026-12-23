#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The sensor reports exec, bind and connect as schema events.
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
[[ -x "$S" ]] || fail "missing $S"

start_bg mon "$S" monitor --exit-after 6; pid=$BG_PID
wait_for_log /tmp/mon.err "monitoring" 10 || fail "sensor did not start: $(cat /tmp/mon.err)"
/usr/bin/true
python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",48123))'
python3 -c 'import socket;socket.socket().connect_ex(("127.0.0.1",1))'
python3 -c 'import socket;s=socket.socket(socket.AF_INET6);s.bind(("::1",48126))'
python3 -c 'import socket;socket.socket(socket.AF_UNIX).connect_ex("/nonexistent")'
wait "$pid" || fail "sensor exited with error: $(cat /tmp/mon.err)"

python3 - <<'PY' || fail "event checks failed"
import json, sys
events = [json.loads(l) for l in open("/tmp/mon.log") if l.strip()]
def has(pred, what):
    if not any(pred(e) for e in events):
        print("missing", what, file=sys.stderr); sys.exit(1)
assert all(e["schema"] == "vigil.event/2" for e in events)
has(lambda e: e["type"] == "exec" and e["filename"] == "/usr/bin/true" and e["image"]["file"]["ino"] > 0 and e["image"]["path"] == "/usr/bin/true", "exec /usr/bin/true")
has(lambda e: e["type"] == "bind" and e["port"] == 48123 and e["addr"] == "127.0.0.1" and e["proto"] == "tcp", "bind 48123")
has(lambda e: e["type"] == "bind" and e["port"] == 48126 and e["family"] == "inet6", "bind ::1 48126")
has(lambda e: e["type"] == "connect" and e["port"] == 1, "connect :1")
has(lambda e: e["type"] == "exec" and e["process"]["start_time_ns"] > 0, "start_time_ns")
PY
pass
