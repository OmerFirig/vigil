#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# End to end, enforce mode: a web server spawns a reverse shell; Vigil
# freezes and kills it in under a second and explains why.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
trap 'stop_fake_nginx; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
rm -f /tmp/listener.json
start_bg listener python3 /opt/vigil/tests/vm/fixtures/listener.py
wait_until 5 test -e /tmp/listener.json || fail "listener did not start"
sleep 1
fake_nginx revshell

shell_alive() { pgrep -f "/dev/tcp/127.0.0.1/4444" >/dev/null; }
sleep 3
shell_alive && fail "the reverse shell is still running: $(pgrep -af /dev/tcp)"
json_cases >/tmp/cases.json; json_decisions >/tmp/decisions.json
python3 - <<'PY' || fail "decision checks failed (see output above)"
import json, sys
from datetime import datetime
def ts(t): return datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp()
cases = [c for l in open("/tmp/cases.json") for c in json.loads(l)["cases"]]
recs = [json.loads(l)["record"] for l in open("/tmp/decisions.json")]
if len(cases) != 1: sys.exit(f"want one case, got {cases}")
for r in ("server_spawns_shell", "reverse_shell_args"):
    if r not in cases[0]["rules"]: sys.exit(f"case lacks {r}: {cases[0]}")
dec = [r for r in recs if r["kind"] == "decision" and r["arbiter"]["approved"]][0]
approved = [p["action"] for p in dec["arbiter"]["approved"]]
if approved[:2] != ["freeze_process", "kill_process_tree"]: sys.exit(f"approved {approved}")
results = {r["action_id"]: r for r in recs if r["kind"] == "action_result"}
ids = [a["id"] for a in dec["actions"]]
for i in ids:
    if i not in results or results[i]["error"] is not None: sys.exit(f"action {i} did not succeed: {results.get(i)}")
kill_done = ts(results[ids[1]]["time"])
if kill_done - ts(dec["time"]) >= 1.0: sys.exit(f"kill took {kill_done - ts(dec['time']):.3f} s")
print("contained in", round(kill_done - ts(dec["time"]), 3), "s:", dec["summary"]["en"])
PY
st=$(cat /tmp/listener.json)
python3 -c 'import json,sys; s=json.loads(sys.argv[1]); sys.exit(0 if "accepted" not in s or ("closed" in s and s["closed"]-s["accepted"] < 1.0) else 1)' "$st" \
    || fail "the attacker's connection stayed open: $st"
V decisions verify >/dev/null || fail "decision chain does not verify"
pass
