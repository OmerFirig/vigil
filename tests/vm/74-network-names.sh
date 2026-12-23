#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 1E, enforce mode, server profile: DNS queries and TLS ClientHellos
# are reported per process with their names (no internet needed: a local
# UDP "resolver" and a TCP listener stand in). A program resolving a mining
# pool is frozen; one contacting a tunnel service is reported; JA4 is set.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
cat >/tmp/stand-in.py <<'PY'
import socket, threading
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("127.0.0.9", 53))
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(("127.0.0.9", 8443)); t.listen(16)
def tcp():
    while True:
        c, _ = t.accept(); c.recv(4096); c.close()
threading.Thread(target=tcp, daemon=True).start()
while True:
    u.recvfrom(512)
PY
start_bg standin python3 /tmp/stand-in.py
sleep 1
cat >/tmp/client.py <<'PY'
import socket, ssl, struct, sys, time
def query(name):
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\0" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(q, ("127.0.0.9", 53))
def hello(sni):
    ctx = ssl.create_default_context(); ctx.set_alpn_protocols(["h2", "http/1.1"])
    s = socket.create_connection(("127.0.0.9", 8443))
    try:
        ctx.wrap_socket(s, server_hostname=sni)
    except Exception:
        pass
query(sys.argv[1]); hello(sys.argv[2]); time.sleep(300)
PY
start_bg tunnel python3 /tmp/client.py docs.example.org abcd.trycloudflare.com
start_bg miner python3 /tmp/client.py pool.supportxmr.com www.example.org
wait_until 5 pgrep -f "client.py pool.supportxmr.com" >/dev/null || fail "miner stand-in did not start"
M=$(pgrep -f "client.py pool.supportxmr.com" | head -1)
T=$(pgrep -f "client.py docs.example.org" | head -1)
wait_until 5 quarantined "$M" || fail "mining pool lookup not contained: $(V decisions -n 10)"
sleep 1
quarantined "$T" && fail "the tunnel client was frozen (notify only)"
V events -n 3000 --json >/tmp/ev.json
json_cases >/tmp/cases.json
python3 - "$T" "$M" <<'PY' || fail "checks failed"
import json, sys
t, m = int(sys.argv[1]), int(sys.argv[2])
evs = [json.loads(l)["event"] for l in open("/tmp/ev.json") if l.strip()]
dns = [(e["process"]["pid"], e["name"]) for e in evs if e["type"] == "dns"]
tls = [e for e in evs if e["type"] == "tls"]
print("dns", dns); print("tls", [(e["process"]["pid"], e["sni"], e["alpn"], e["ja4"]) for e in tls])
if (t, "docs.example.org") not in dns or (m, "pool.supportxmr.com") not in dns:
    sys.exit("dns events missing")
mine = [e for e in tls if e["process"]["pid"] == t and e["sni"] == "abcd.trycloudflare.com"]
if not mine or not (mine[0]["ja4"] or "").startswith("t1") or mine[0]["alpn"] != "h2":
    sys.exit(f"tls event wrong: {mine}")
rules = {r for l in open("/tmp/cases.json") for c in json.loads(l)["cases"] for r in c["rules"]}
for r in ("tunnel_service", "mining_pool"):
    if r not in rules:
        sys.exit(f"missing {r}: {rules}")
PY
pass
