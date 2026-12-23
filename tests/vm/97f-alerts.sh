#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Alerts leave the machine only for the targets of alerts.toml: a webhook and
# a mail server get decisions, also those made while they could not be
# reached, and hear when Vigil falls silent.
source "$(dirname "$0")/lib.sh"
D=/tmp/vt-al; mkdir -p $D
cleanup() { trap - EXIT; pkill -f "$D/srv.py"; vigil_uninstall >/dev/null 2>&1; rm -rf $D; }
cat >$D/srv.py <<'P'
import http.server, socketserver, sys, threading
out = open(sys.argv[1], "ab", buffering=0)
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(s):
        b = s.rfile.read(int(s.headers["Content-Length"]))
        out.write(b"POST " + s.path.encode() + b" " + (s.headers["Authorization"] or "-").encode() + b" " + b.replace(b"\n", b" ") + b"\n")
        s.send_response(302 if s.path == "/moved" else 200); s.end_headers()
    def do_GET(s):
        out.write(b"GET " + s.path.encode() + b"\n"); s.send_response(200); s.end_headers()
    def log_message(s, *a): pass
class M(socketserver.StreamRequestHandler):
    def handle(s):
        s.wfile.write(b"220 vt\r\n"); data = False
        for l in s.rfile:
            if data:
                out.write(b"MAIL " + l)
                if l == b".\r\n": data = False; s.wfile.write(b"250 ok\r\n")
            elif l.upper().startswith(b"DATA"): data = True; s.wfile.write(b"354 go\r\n")
            elif l.upper().startswith(b"QUIT"): s.wfile.write(b"221 bye\r\n"); return
            else: s.wfile.write(b"250 ok\r\n")
class S(socketserver.ThreadingMixIn, socketserver.TCPServer): allow_reuse_address = True; daemon_threads = True
threading.Thread(target=S(("127.0.0.1", 2525), M).serve_forever, daemon=True).start()
S(("127.0.0.1", 8099), H).serve_forever()
P
start_server() { start_bg vt-srv python3 $D/srv.py $D/got; SRV=$BG_PID; sleep 1; }
vigil_install enforce server
trap cleanup EXIT
ended() { [[ $(systemctl show -p ActiveState --value vigil-alerts) == inactive ]]; }
wait_until 10 ended || fail "the service runs without a target: $(journalctl -u vigil-alerts -n 5 --no-pager)"
systemctl is-failed -q vigil-alerts && fail "no target is not a failure: $(journalctl -u vigil-alerts -n 5 --no-pager)"
[[ $(stat -c %a:%U /etc/vigil/alerts.toml) == 600:root ]] || fail "alerts.toml is readable"
start_server
cat >/etc/vigil/alerts.toml <<'T'
silent_seconds = 10
host = "vt-web"
[[target]]
name = "hook"
kind = "webhook"
url = "http://127.0.0.1:8099/hook"
token = "vt-secret"
plain = true
[[target]]
name = "mail"
kind = "mail"
url = "smtp://127.0.0.1:2525"
from = "vigil@vt.example"
to = "me@vt.example"
plain = true
[[target]]
name = "alive"
kind = "ping"
url = "http://127.0.0.1:8099/alive"
plain = true
T
out=$(V alerts --test) || fail "the test message was not sent: $out"
got() { grep -aqE "$1" $D/got; }
got '^POST /hook Bearer vt-secret .*Test: alerts' || fail "webhook: $(cat $D/got)"
got '^MAIL Subject: Vigil: vt-web' || fail "mail: $(cat $D/got)"
sed 's|/hook"|/moved"|' /etc/vigil/alerts.toml >$D/moved.toml
out=$(V alerts --test --config $D/moved.toml) && fail "a redirect counts as sent: $out"
: >$D/got
systemctl restart vigil-alerts
wait_until 15 got '^GET /alive' || fail "no ping: $(journalctl -u vigil-alerts -n 5 --no-pager)"
grep -a vt-secret <(ps axww -o args; journalctl -u vigil-alerts --no-pager) | grep -v grep && fail "the token can be seen"
V mode shadow >/dev/null
wait_until 15 got '^POST /hook .*Mode changed from enforce to shadow' || fail "the change was not told: $(cat $D/got)"
got '^MAIL Changed: Mode changed' || wait_until 10 got '^MAIL Changed: Mode changed' || fail "no mail: $(cat $D/got)"
got 'Critical' && fail "old decisions were sent"
# Nobody listens: the message waits.
kill $SRV; wait $SRV 2>/dev/null; : >$D/got
V mode enforce >/dev/null
unreached() { local j; j=$(journalctl -u vigil-alerts --no-pager); grep -q "trying again" <<<"$j"; }
wait_until 75 unreached || fail "the outage was not noticed: $(journalctl -u vigil-alerts -n 5 --no-pager)"
start_server
wait_until 60 got '^POST /hook .*Mode changed from shadow to enforce' || fail "lost in the outage: $(cat $D/got)"
systemctl stop vigil-core
wait_until 60 got '^POST /hook .*does not answer' || fail "the silence was not told: $(cat $D/got)"
systemctl start vigil-core
wait_until 60 got '^POST /hook .*answers again' || fail "not told that it is back: $(cat $D/got)"
# The hash in a message finds a log that somebody wrote anew.
A=$(grep -aoE 'decisions verify [0-9]+:[0-9a-f]{16}' $D/got | tail -1 | cut -d' ' -f3)
[[ -n $A ]] || fail "no hash in the messages: $(cat $D/got)"
out=$(V decisions verify "$A") || fail "the log is refused: $out"
grep -q "as it was sent" <<<"$out" || fail "the record was not found: $out"
json_decisions >$D/dec; systemctl stop vigil-core
L=/var/lib/vigil/decisions; cp -a $L $D/log
python3 - $L <<'P'
import glob, hashlib, json, sys
prev = "0" * 64
for f in sorted(glob.glob(sys.argv[1] + "/decisions-*.jsonl"), key=lambda f: int(f.split("-")[-1].split(".")[0])):
    out = []
    for l in open(f, "rb").read().splitlines():
        r = json.loads(l); r["prev_hash"] = prev; r["host"] = "other"
        l = json.dumps(r).encode(); prev = hashlib.sha256(l).hexdigest(); out.append(l)
    open(f, "wb").write(b"\n".join(out) + b"\n")
P
out=$(V decisions verify "$A") && fail "a log written anew passed: $out"
grep -q "chain intact" <<<"$out" && grep -q "written anew" <<<"$out" || fail "wrong answer: $out"
rm -rf $L; cp -a $D/log $L; systemctl start vigil-core
grep '"decision"' $D/dec | grep -q "curl" && fail "Vigil judged its own messages: $(V decisions -n 5)"
pass
