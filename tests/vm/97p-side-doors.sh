#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# TCP without connect() on a TCP socket: data in the first packet
# (MSG_FASTOPEN), and SMC sockets, which the kernel turns into TCP by itself.
# Both are seen as connections, and a program kept off the network stays off.
. "$(dirname "$0")/lib.sh"
P=/usr/local/bin/vt-python
cleanup_doors() { rm -f $P /tmp/doors.py; vigil_uninstall; }
trap cleanup_doors EXIT
vigil_install shadow desktop
cp "$(readlink -f "$(command -v python3)")" $P
me=$(ip -4 route get 10.0.2.2 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
cat >/tmp/doors.py <<'P'
import ctypes, errno, os, socket, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
how, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
addr = struct.pack("=H", socket.AF_INET) + struct.pack("!H", port) + socket.inet_aton(host) + b"\0" * 8
def sock(*a):
    fd = libc.socket(*a)
    if fd < 0:
        e = ctypes.get_errno()
        sys.exit(13 if e == errno.EACCES else 77)
    return fd
def ok(rc):
    if rc < 0:
        e = ctypes.get_errno()
        print(errno.errorcode[e]); sys.exit(13 if e == errno.EACCES else 1)
fd = {"smc": lambda: sock(43, 1, 0), "inet-smc": lambda: sock(2, 1, 256), "fast": lambda: sock(2, 1, 0),
      "smc-listen": lambda: sock(43, 1, 0), "sctp": lambda: sock(2, 1, 132)}[how]()
if how == "fast":
    ok(libc.sendto(fd, b"GET / HTTP/1.0\r\n\r\n", 18, 0x20000000, addr, 16))
elif how == "smc-listen":
    ok(libc.bind(fd, addr, 16)); ok(libc.listen(fd, 1)); sys.stdout.flush(); __import__("time").sleep(5)
else:
    ok(libc.connect(fd, addr, 16)); os.write(fd, b"GET / HTTP/1.0\r\n\r\n")
if how != "smc-listen":
    assert os.read(fd, 4) == b"HTTP"
P
start_bg web python3 -m http.server 7004
wait_until 10 curl -s -o /dev/null "http://127.0.0.1:7004/" || fail "no web server"
seen() {
    V events -n 400 --json | python3 -c '
import json, sys
for l in sys.stdin:
    e = json.loads(l); e = e.get("event", e); s = json.dumps(e)
    if "\"type\": \"%s\"" % sys.argv[1] in s and "\"port\": %s," % sys.argv[2] in s and "\"tcp\"" in s and e["process"]["comm"] == "vt-python": sys.exit(0)
sys.exit(1)' "$1" "$2"
}
doors=()
for how in fast smc inet-smc; do
    # A port of its own for each, all leading to the same server.
    p=$((7010 + ${#doors[@]}))
    start_bg fwd$p python3 -m http.server $p
    wait_until 10 curl -s -o /dev/null "http://127.0.0.1:$p/" || fail "no web server on $p"
    rc=0; out=$($P /tmp/doors.py $how "$me" $p 2>&1) || rc=$?
    [[ $rc == 77 ]] && { echo "$how: not in this kernel"; continue; }
    [[ $rc == 0 ]] || fail "$how does not work here: $out"
    doors+=("$how")
    wait_until 5 seen connect $p || fail "$how is not seen as a connection"
done
echo "tried: ${doors[*]}"
if [[ " ${doors[*]} " == *" smc "* ]]; then
    start_bg smcl $P /tmp/doors.py smc-listen 0.0.0.0 7020
    wait_until 5 seen listen 7020 || fail "an SMC listener is not seen"
fi
V net block $P >/dev/null || fail "block refused"
blocked() { local rc=0; $P /tmp/doors.py fast "$me" 7004 >/dev/null 2>&1 || rc=$?; [[ $rc == 13 ]]; }
wait_until 5 blocked || fail "not kept off"
for how in "${doors[@]}" sctp; do
    rc=0; $P /tmp/doors.py $how "$me" 7004 >/dev/null 2>&1 || rc=$?
    [[ $rc == 13 || ($how == sctp && $rc == 77) ]] || fail "a program without network gets out through $how ($rc)"
done
pass
