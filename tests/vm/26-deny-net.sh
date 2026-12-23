#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# A program kept off the network, with everything it starts, only while the
# sensor lives. Other programs and connections within the machine go on.
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
real=$(python3 -c 'import os,sys; print(os.path.realpath(sys.executable))')
P=/usr/bin/vt-python; cp "$real" $P
me=$(ip -4 route get 10.0.2.2 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
[[ -n $me ]] || fail "no address"
cat >/tmp/vt-net.py <<'PY'
import os, socket, subprocess, sys
me, other = sys.argv[1], sys.argv[2]
def tcp(addr, port, fam=socket.AF_INET):
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(3); s.connect((addr, port)); return s
def attempt(f):
    try: f(); return "open"
    except PermissionError: return "denied"
    except BlockingIOError: return "open"  # on its way
    except OSError as e: return e.__class__.__name__
def udp(addr, port, fam=socket.AF_INET, connect=False):
    s = socket.socket(fam, socket.SOCK_DGRAM)
    if connect: s.connect((addr, port)); s.send(b"x")
    else: s.sendto(b"x", (addr, port))
def fastopen():
    s = socket.socket(); s.settimeout(3); s.sendto(b"x", 0x20000000, (me, 7001))
def child(prog):
    r = subprocess.run([prog, "-c", f"import socket; s = socket.create_connection(({me!r}, 7001), 3)"], capture_output=True, text=True)
    return "denied" if "PermissionError" in r.stderr else "open" if r.returncode == 0 else r.stderr[-200:]
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
print("tcp", attempt(lambda: tcp(me, 7001)))
print("mapped", attempt(lambda: tcp("::ffff:" + me, 7001, socket.AF_INET6)))
print("udp", attempt(lambda: udp(me, 7002)))
print("udp-connected", attempt(lambda: udp(me, 7002, connect=True)))
print("udp-mapped", attempt(lambda: udp("::ffff:" + me, 7002, socket.AF_INET6)))
print("fastopen", attempt(fastopen))
print("child", child(other))
print("local", attempt(lambda: tcp("127.0.0.1", 7001)))
print("local6", attempt(lambda: udp("::1", 7002, socket.AF_INET6)))
print("local-dns", attempt(lambda: udp("127.0.0.1", 53)))
PY
# The listener hands accepted connections back a byte at a time.
cat >/tmp/vt-serve.py <<'PY'
import socket, threading
s = socket.create_server(("0.0.0.0", 7001)); keep = []
while True: keep.append(s.accept())
PY
start_bg serve python3 /tmp/vt-serve.py
wait_until 5 python3 -c "import socket; socket.create_connection(('$me', 7001), 1)" || fail "no listener"
# One connection from before.
cat >/tmp/vt-old.py <<'PY'
import socket, sys, time
s = socket.create_connection((sys.argv[1], 7001))
while True:
    try: s.send(b"x"); print("sent", flush=True)
    except PermissionError: print("cut", flush=True)
    time.sleep(0.2)
PY
start_bg old $P /tmp/vt-old.py "$me"
wait_for_log /tmp/old.log sent 5 || fail "the open connection does not send"
before=$($P /tmp/vt-net.py "$me" "$real")
grep -q "^tcp open" <<<"$before" && grep -q "^fastopen open" <<<"$before" && grep -q "^child open" <<<"$before" || fail "before: $before"
start_bg net "$S" deny-net $P; pid=$BG_PID
wait_for_log /tmp/net.err "off the network" 10 || fail "sensor did not start: $(cat /tmp/net.err)"
out=$($P /tmp/vt-net.py "$me" "$real"); echo "$out"
for x in tcp mapped udp udp-connected udp-mapped fastopen child local-dns; do grep -q "^$x denied" <<<"$out" || fail "$x is not denied: $out"; done
for x in local local6; do grep -q "^$x open" <<<"$out" || fail "$x does not work: $out"; done
wait_for_log /tmp/old.log cut 3 || fail "the old connection still sends"
[[ $(python3 /tmp/vt-net.py "$me" "$real" | grep -c "open") -ge 8 ]] || fail "others are kept off too"
# Its parent is gone, its program another one.
$P - "$me" "$real" >/tmp/vt-orphan 2>&1 <<'PY'
import os, sys
me, other = sys.argv[1:]
if os.fork() == 0:
    os.setsid()
    if os.fork() == 0:
        os.execv(other, [other, "-c", f"import socket, time\ntime.sleep(.5)\ntry:\n socket.create_connection(({me!r}, 7001), 3); print('open')\nexcept PermissionError: print('denied')"])
    os._exit(0)
os.wait()
PY
sleep 1; [[ $(</tmp/vt-orphan) == denied ]] || fail "an orphan: $(</tmp/vt-orphan)"
# Many at once on one CPU: Linux 7 then skips some runs of a tracepoint
# program, but no child may come out free.
cat >/tmp/vt-many.py <<'PY'
import os, sys
me, n = sys.argv[1], int(sys.argv[2])
# The shell is not the program itself: its children have only its mark.
os.execv("/bin/bash", ["bash", "-c", f"for i in $(seq {n}); do ( echo x >/dev/udp/{me}/7002 && echo open ); done"])
PY
chrt -f 10 taskset -c 0 bash -c 'for i in $(seq 1500); do /bin/true; read -t 0.002 <><(:); done' & load=$!
for w in 1 2 3 4; do taskset -c 0 $P /tmp/vt-many.py "$me" 400 >/tmp/vt-many.$w 2>/dev/null & many[w]=$!; done
wait "${many[@]}"; kill $load 2>/dev/null
free=$(cat /tmp/vt-many.? | grep -c open); echo "under load: $free of 1600 children on the network"
(( free == 0 )) || fail "$free children of a program kept off the network are on it"
grep -q '"type":"connect".*"port":7001.*"verdict":"denied"' /tmp/net.log || fail "no denied connect event"
kill -TERM "$pid"; wait "$pid" || fail "sensor exit status"
$P /tmp/vt-net.py "$me" "$real" | grep -q "^tcp open" || fail "still off the network after the sensor stopped"
rm -f $P
pass
