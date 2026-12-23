#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# TUI 2 and owner exceptions, enforce mode: actions are listed and shown in
# the TUI; an exception added from a case silences that rule for that
# program only, survives a core restart and is refused for shells.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
trap 'stop_fake_nginx; rm -f /usr/local/sbin/pktmon /opt/pkt.py; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
rm -f /tmp/listener.json
start_bg listener python3 /opt/vigil/tests/vm/fixtures/listener.py
wait_until 5 test -e /tmp/listener.json || fail "listener did not start"
sleep 1
fake_nginx revshell
has_rev() { local c; c=$(json_cases) && grep -q reverse_shell_args <<<"$c"; }
wait_until 10 has_rev || fail "no reverse shell case"
frozen() { local a; a=$(V actions) && grep -q "freeze pid" <<<"$a"; }
wait_until 5 frozen || fail "no freeze in the action list: $(V actions)"
out=$(V tui --dump actions) || fail "dump actions failed: $out"
grep -q "freeze pid" <<<"$out" || fail "actions tab lacks the freeze: $out"
rev_case=$(json_cases | python3 -c 'import json,sys
for l in sys.stdin:
    for c in json.loads(l)["cases"]:
        if "reverse_shell_args" in c["rules"]: print(c["id"])' | head -1)
out=$(V exceptions add --case "$rev_case" --rule reverse_shell_args 2>&1) && fail "an exception for a shell was accepted: $out"
grep -q "runs whatever" <<<"$out" || fail "unclear refusal: $out"
stop_fake_nginx

cp "$(readlink -f "$(command -v python3)")" /usr/local/sbin/pktmon
cat >/opt/pkt.py <<'PY'
import socket, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0)
time.sleep(1)
PY
# Decision records only: exception records name the rule too.
portless() { json_decisions | grep '"kind":"decision"' | grep -c portless_listener || true; }
/usr/local/sbin/pktmon /opt/pkt.py || true
has_pkt() { [[ $(portless) -ge 1 ]]; }
wait_until 5 has_pkt || fail "no portless_listener decision"
pkt_case=$(json_cases | python3 -c 'import json,sys
for l in sys.stdin:
    for c in json.loads(l)["cases"]:
        if "portless_listener" in c["rules"]: print(c["id"])' | head -1)
V exceptions add --case "$pkt_case" --rule portless_listener --note "vm test" >/dev/null || fail "exception from case refused: $(V exceptions add --case "$pkt_case" --rule portless_listener 2>&1)"
systemctl restart vigil-core
core_up() { V status >/dev/null 2>&1; }
wait_until 10 core_up || fail "core did not come back"
# The kernel-resolved path: Fedora's /usr/local/sbin is a link to bin.
grep -q "/pktmon" <<<"$(V exceptions)" || fail "exception lost on restart: $(V exceptions)"
before=$(portless)
/usr/local/sbin/pktmon /opt/pkt.py || true
sleep 2
[[ $(portless) -eq $before ]] || fail "the excepted program was reported again"
list=$(V exceptions)
grep -qE "portless_listener +1 " <<<"$list" || fail "hit not counted: $list"
out=$(V tui --dump exceptions)
grep -q "pktmon" <<<"$out" || fail "exceptions tab lacks the entry: $out"
out=$(V tui --dump control)
grep -q "admin" <<<"$out" && grep -q "ENFORCE" <<<"$out" || fail "control tab: $out"
grep -q '"kind":"exception"' <<<"$(json_decisions)" || fail "exception not in the decision log"
id=$(V exceptions --json | python3 -c 'import json,sys; print(json.loads(sys.stdin.readline())["exceptions"][0]["id"])')
V exceptions remove "$id" >/dev/null || fail "remove failed"
grep -q "no exceptions" <<<"$(V exceptions)" || fail "exception still listed"
pass
