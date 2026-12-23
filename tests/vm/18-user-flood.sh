#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# One user's many short processes must not take the critical ring from the
# others (audit M-5): while nobody reads the rings, a user floods execs and
# binds, then root starts a listener. Its events must be there, and the
# user's own events must not be hidden while there is room for them.
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
cat >/tmp/uflood.py <<'PY'
import os, socket
def binds():
    for _ in range(150):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        s.close()
for i in range(100):
    if os.fork() == 0:
        binds()
        os.execv("/usr/bin/true", ["true"])
    os.wait()
s = socket.socket(); s.bind(("127.0.0.1", 47112))
PY
chmod 644 /tmp/uflood.py
start_bg ufl "$S" monitor --exit-after 60; pid=$BG_PID
wait_for_log /tmp/ufl.err "monitoring" 10 || fail "sensor did not start: $(cat /tmp/ufl.err)"
kill -STOP "$pid"
setpriv --reuid=65534 --regid=65534 --clear-groups python3 /tmp/uflood.py || fail "flood failed"
python3 -c 'import socket; s = socket.socket(); s.bind(("0.0.0.0", 47111)); s.listen()'
kill -CONT "$pid"
sleep 3
kill -TERM "$pid"; wait "$pid"
echo "binds of the flood seen: $(grep -c '"type":"bind"' /tmp/ufl.log), $(grep 'drops total=' /tmp/ufl.err | tail -1)"
grep -q '"port":47111' /tmp/ufl.log || fail "root's listener was lost in a user's flood"
pass
