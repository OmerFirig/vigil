#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 1C baseline rules end to end, enforce mode: a compromised web server
# builds a FIFO reverse shell, starts a program disguised as a kernel
# thread, makes a temporary file setuid and runs a recon tool. Each is
# found by its rule; the reverse shell and the disguised program are gone.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
trap 'stop_fake_nginx; rm -f /tmp/rb /tmp/f; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
"$BIN_DIR/vigil-core" --check-config --etc /etc/vigil >/tmp/check.txt || fail "check-config: $(cat /tmp/check.txt)"
grep -q "valid: $(grep -c '^\[\[rule\]\]' /opt/vigil/packaging/etc/rules.toml) rules" /tmp/check.txt || fail "unexpected rule count: $(cat /tmp/check.txt)"

fake_nginx rules
sleep 6
pgrep -f "kworker/0:7\] 300" >/dev/null && fail "the disguised program still runs: $(pgrep -af kworker/0:7)"
pgrep -f "mkfifo /tmp/f" >/dev/null && fail "the FIFO reverse shell still runs: $(pgrep -af "mkfifo /tmp/f")"
json_cases >/tmp/cases.json
python3 - <<'PY' || fail "case checks failed (see output above)"
import json, sys
cases = [c for l in open("/tmp/cases.json") for c in json.loads(l)["cases"]]
rules = {r for c in cases for r in c["rules"]}
want = {"fifo_reverse_shell", "kernel_thread_masquerade", "setuid_in_temp", "server_runs_tool"}
missing = want - rules
if missing:
    sys.exit(f"missing rules {sorted(missing)}; cases: {json.dumps(cases)}")
print("rules seen:", sorted(rules))
PY
V decisions -n 50 >/tmp/dec.txt
grep -q "named pipe" /tmp/dec.txt || fail "the decision log lacks the rule title: $(tail -5 /tmp/dec.txt)"
pass
