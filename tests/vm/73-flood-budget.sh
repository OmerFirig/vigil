#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 1D, enforce mode, server profile: a connect flood (50 000 connects
# from one process) must not blind Vigil. The kernel rate-limits the flood and
# reports the suppressed count, the shell is reported (connect_flood), a
# reverse shell started during the flood is still contained, no critical
# event is lost, and the three daemons stay under the 200 MB phase-1 budget.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
trap 'stop_fake_nginx; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT

# Port 9 on loopback is closed: each connect is refused at once. One
# process makes every connect (the limit is per process).
cat >/tmp/flood.py <<'EOF'
import socket
for _ in range(50000):
    s = socket.socket()
    try:
        s.connect(("127.0.0.1", 9))
    except OSError:
        pass
    s.close()
EOF
# Review C1: cheap events that share the critical ring with exec. Any
# user can attach socket filters and bind loopback ports in a loop.
cat >/tmp/flood2.py <<'EOF'
import ctypes, socket, struct
filt = ctypes.create_string_buffer(struct.pack("HBBI", 6, 0, 0, 0xFFFFFFFF))
prog = struct.pack("HL", 1, ctypes.addressof(filt))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(300000):
    s.setsockopt(socket.SOL_SOCKET, 26, prog)  # SO_ATTACH_FILTER
    if i % 10 == 0:
        b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        b.bind(("127.0.0.1", 0))
        b.close()
EOF
start_bg flood2 setpriv --reuid=65534 --regid=65534 --clear-groups python3 /tmp/flood2.py
start_bg flood python3 /tmp/flood.py; FLOOD=$BG_PID
sleep 1
fake_nginx revshell
shell_alive() { pgrep -f "/dev/tcp/127.0.0.1/4444" >/dev/null; }
start_bg listener python3 /opt/vigil/tests/vm/fixtures/listener.py
sleep 4
shell_alive && fail "the reverse shell is still running during the flood: $(pgrep -af /dev/tcp)"
wait "$FLOOD" 2>/dev/null
pkill -f /tmp/flood2.py
sleep 6 # one more health report

V status --json >/tmp/status.json || fail "status failed"
V events -n 5000 --json >/tmp/ev.json
json_cases >/tmp/cases.json
python3 - "$FLOOD" <<'PY' || fail "checks failed"
import json, sys
flood = int(sys.argv[1])
st = json.loads(open("/tmp/status.json").read())
st = st.get("status", st)
if st["drops_critical"] != 0:
    sys.exit(f"critical events lost: {st}")
rss = sum(p["rss_kb"] for p in st["processes"]) / 1024
print(f"rss {rss:.1f} MiB, drops {st['drops']} (critical {st['drops_critical']}), lag {st['lag_ms']} ms")
if rss >= 200:
    sys.exit(f"daemons use {rss:.1f} MiB")
evs = [json.loads(l)["event"] for l in open("/tmp/ev.json") if l.strip()]
conns = [e for e in evs if e["type"] == "connect" and e["process"]["pid"] == flood]
sup = sum(e.get("suppressed", 0) for e in conns)
print(f"flood: {len(conns)} connect events reported, {sup} suppressed")
if sup == 0:
    sys.exit("no suppressed connects reported")
if len(conns) > 20000:
    sys.exit(f"the rate limit did not hold: {len(conns)} reported")
rules = {r for l in open("/tmp/cases.json") for c in json.loads(l)["cases"] for r in c["rules"]}
for r in ("connect_flood", "server_spawns_shell"):
    if r not in rules:
        sys.exit(f"missing {r}: {rules}")
PY
pass
