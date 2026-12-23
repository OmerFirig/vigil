#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Shadow mode: the same attack is recorded as "would act" and nothing is touched.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install shadow server
trap 'stop_fake_nginx; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
rm -f /tmp/listener.json
start_bg listener python3 /opt/vigil/tests/vm/fixtures/listener.py
wait_until 5 test -e /tmp/listener.json || fail "listener did not start"
sleep 1
fake_nginx revshell
wait_until 10 grep -q accepted /tmp/listener.json || fail "the shell never connected"
sleep 3
grep -q closed /tmp/listener.json && fail "shadow mode closed the connection"
pgrep -f "/dev/tcp/127.0.0.1/4444" >/dev/null || fail "shadow mode killed the shell"
ls /sys/fs/cgroup/vigil.slice/vigil-responder.service/quarantine/ 2>/dev/null | grep -qE '^[0-9]+$' && fail "a quarantine cgroup exists"
json_decisions >/tmp/decisions.json
python3 - <<'PY' || fail "decision checks failed"
import json, sys
recs = [json.loads(l)["record"] for l in open("/tmp/decisions.json")]
dec = [r for r in recs if r["kind"] == "decision"]
if not dec or not all(d["arbiter"]["shadow"] for d in dec): sys.exit("decisions not marked shadow")
if not any(d["arbiter"]["approved"] for d in dec): sys.exit("nothing would have been done")
if any(d["actions"] for d in dec): sys.exit("shadow decision lists executed actions")
if any(r["kind"] == "action_result" for r in recs): sys.exit("an action ran in shadow mode")
PY
pass
