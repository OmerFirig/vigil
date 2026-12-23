#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# deny-bind blocks one TCP port only while the sensor lives.
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
[[ -x "$S" ]] || fail "missing $S"
bind() { python3 -c "import socket,sys;s=socket.socket(socket.AF_INET,socket.SOCK_$1);s.bind(('127.0.0.1',$2))"; }
start_bg bind "$S" deny-bind 48124; pid=$BG_PID
wait_for_log /tmp/bind.err "denying" 10 || fail "sensor did not start: $(cat /tmp/bind.err)"
bind STREAM 48124 2>/tmp/b.err && fail "tcp 48124 not denied"
grep -q PermissionError /tmp/b.err || fail "unexpected error: $(cat /tmp/b.err)"
bind STREAM 48125 || fail "tcp 48125 should bind"
bind DGRAM 48124 || fail "udp 48124 should bind (tcp-only deny)"
# Bypass attempts the reviewer found (all must be denied):
raw_bind() { python3 - "$@" <<'PY'
import ctypes, socket, struct, sys
mode = sys.argv[1]
libc = ctypes.CDLL(None, use_errno=True)
if mode == "unspec":          # AF_INET socket, sa_family=AF_UNSPEC, INADDR_ANY
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    addr = struct.pack("!HH4s8x", 0, 48124, b"\0\0\0\0"); addr = struct.pack("=H", 0) + addr[2:]
elif mode == "v6short":       # AF_INET6 with the RFC 2133 length (24 bytes)
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    addr = struct.pack("=H", socket.AF_INET6) + struct.pack("!H", 48124) + b"\0" * 4 + socket.inet_pton(socket.AF_INET6, "::1")
elif mode == "mptcp":         # MPTCP listener still serves plain TCP clients
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 262)
    s.bind(("127.0.0.1", 48124)); sys.exit(0)
elif mode in ("smc", "inet-smc"):   # SMC listeners serve plain TCP clients too
    fd = libc.socket(43, 1, 0) if mode == "smc" else libc.socket(2, 1, 256)
    if fd < 0: sys.exit(14)     # not in this kernel
    s = socket.socket(fileno=fd)
    addr = struct.pack("=H", 2) + struct.pack("!H", 48124) + b"\x7f\0\0\1" + b"\0" * 8
buf = ctypes.create_string_buffer(addr, len(addr))
rc = libc.bind(s.fileno(), buf, len(addr))
sys.exit(0 if rc == 0 else 13)
PY
}
for m in unspec v6short mptcp smc inet-smc; do raw_bind $m 2>/dev/null && fail "bind bypass via $m"; done

# Full ring buffer must not turn a deny into an allow.
kill -STOP "$pid"
for i in $(seq 6000); do /bin/true; done
bind STREAM 48124 2>/dev/null && { kill -CONT "$pid"; fail "bind allowed while ring buffer full"; }
kill -CONT "$pid"
kill -TERM "$pid"; wait "$pid" || fail "sensor exit status"
bind STREAM 48124 || fail "tcp 48124 still denied after stop"
grep -q '"type":"bind".*"port":48124.*"verdict":"denied"' /tmp/bind.log || fail "no denied bind event"
pass
