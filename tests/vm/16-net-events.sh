#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# listen events carry the real port (also after bind(:0)); raw/packet
# socket creation and socket-filter attachment are reported.
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
[[ -x "$S" ]] || fail "missing $S"
start_bg mon "$S" monitor --exit-after 6; pid=$BG_PID
wait_for_log /tmp/mon.err "monitoring" 10 || fail "sensor did not start: $(cat /tmp/mon.err)"
P4=$(python3 -c 'import socket,time; s=socket.socket(); s.bind(("127.0.0.1",0)); s.listen(); print(s.getsockname()[1])')
P6=$(python3 -c 'import socket; s=socket.socket(socket.AF_INET6); s.bind(("::1",0)); s.listen(); print(s.getsockname()[1])')
python3 -c 'import socket; s=socket.socket(); s.listen()'   # listen without bind: port chosen after the hook
PM=$(python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_STREAM, 262); s.bind(("127.0.0.1",0)); s.listen(); print(s.getsockname()[1])' 2>/dev/null || echo 0)
unshare -rn python3 -c 'import socket; s=socket.socket(); s.bind(("0.0.0.0", 47004)); s.listen()' 
python3 - <<'PY' || fail "raw socket setup failed"
import ctypes, socket, struct
p = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
r = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
insn = ctypes.create_string_buffer(struct.pack("HBBI", 0x06, 0, 0, 0))  # BPF_RET | BPF_K, accept nothing
prog = struct.pack("HL", 1, ctypes.addressof(insn))
p.setsockopt(socket.SOL_SOCKET, 26, prog)  # SO_ATTACH_FILTER
PY
wait "$pid" || fail "sensor exited with error: $(cat /tmp/mon.err)"
P4=$P4 P6=$P6 PM=$PM python3 - <<'PY' || fail "event checks failed"
import json, os, sys
ev = [json.loads(l) for l in open("/tmp/mon.log") if l.strip()]
def has(pred, what):
    if not any(pred(e) for e in ev):
        print("missing", what, file=sys.stderr); sys.exit(1)
p4, p6 = int(os.environ["P4"]), int(os.environ["P6"])
has(lambda e: e["type"] == "listen" and e["port"] == p4 and e["addr"] == "127.0.0.1" and e["proto"] == "tcp", f"listen 127.0.0.1:{p4}")
has(lambda e: e["type"] == "listen" and e["port"] == p6 and e["family"] == "inet6", f"listen [::1]:{p6}")
has(lambda e: e["type"] == "raw_socket" and e["socket_family"] == 17 and e["sock_type"] == 3, "AF_PACKET socket")
has(lambda e: e["type"] == "raw_socket" and e["socket_family"] == 2 and e["sock_type"] == 3 and e["protocol"] == 1, "raw ICMP socket")
has(lambda e: e["type"] == "socket_filter" and e["optname"] == 26 and e["socket_family"] == 17, "SO_ATTACH_FILTER")
if any(e["type"] == "listen" and e["port"] == 0 for e in ev):
    sys.exit("listen() without bind reported port 0")
pm = int(os.environ["PM"])
if pm:
    has(lambda e: e["type"] == "listen" and e["port"] == pm and e["proto"] == "tcp", "MPTCP listener reported as tcp")
has(lambda e: e["type"] == "listen" and e["port"] == 47004 and e["other_net_ns"], "listen in a private netns flagged")
has(lambda e: e["type"] == "listen" and e["port"] == p4 and not e["other_net_ns"], "host listen not flagged")
if any(e["type"] == "raw_socket" and e["socket_family"] == 16 for e in ev):
    sys.exit("netlink sockets must not be reported as raw sockets")
if any(e["type"] == "raw_socket" and e["process"]["pid"] == 0 for e in ev):
    sys.exit("kernel sockets must be skipped")
PY
pass
