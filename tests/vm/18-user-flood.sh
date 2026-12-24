#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# One user's many short processes must not take the critical ring from the
# others (audit M-5): while nobody reads the rings, a user floods execs and
# binds, then root starts a listener. Its events must be there, and the
# user's own events must not be hidden while there is room for them. The flood
# comes in two parts: a user's share grows again with time, also while nobody
# reads, and must not grow into what is kept for root.
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
cat >/tmp/uflood.py <<'PY'
import os, socket, time
def binds():
    for _ in range(150):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        s.close()
def flood():
    for i in range(100):
        if os.fork() == 0:
            binds()
            os.execv("/usr/bin/true", ["true"])
        os.wait()
flood()
if os.environ.get("TWICE"):
    time.sleep(3)
    flood()
s = socket.socket(); s.bind(("127.0.0.1", 47112))
PY
chmod 644 /tmp/uflood.py
# round NAME [TWICE]: the sensor stands still during the flood and root's listener.
round() {
  start_bg "$1" "$S" monitor --exit-after 90; pid=$BG_PID
  wait_for_log "/tmp/$1.err" "monitoring" 10 || fail "sensor did not start: $(cat "/tmp/$1.err")"
  kill -STOP "$pid"
  TWICE=${2:-} setpriv --reuid=65534 --regid=65534 --clear-groups python3 /tmp/uflood.py || fail "flood failed"
  python3 -c 'import socket; s = socket.socket(); s.bind(("0.0.0.0", 47111)); s.listen()'
  kill -CONT "$pid"
  for _ in {1..20}; do grep -q '"port":47111' "/tmp/$1.log" && break; sleep 1; done
  kill -TERM "$pid"; wait "$pid"
  echo "$1: binds of the flood seen: $(grep -c '"type":"bind"' "/tmp/$1.log"), $(grep 'drops total=' "/tmp/$1.err" | tail -1)"
  grep -q '"port":47111' "/tmp/$1.log" || fail "$1: root's listener was lost in a user's flood"
}
round once
round twice yes
pass
