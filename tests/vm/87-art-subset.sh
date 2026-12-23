#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 2 exit (DESIGN §22): an Atomic Red Team style subset run by a
# compromised web server, enforce mode, server profile. Every technique is
# found by its rule; the ones that run code (reverse shell, miner, disguised
# program) are contained automatically.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
trap 'stop_fake_nginx; rm -rf /tmp/art /tmp/xmrig /tmp/art-suid /etc/passwd.art /etc/cron.d/art-job /etc/ld.so.preload.art; vigil_uninstall >/dev/null 2>&1; pkill -9 -x xmrig; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
fake_nginx art
sleep 14
pgrep -f "kworker/9:9\] 300" >/dev/null && fail "the disguised program still runs"
# The miner rule freezes (a frozen process still shows in pgrep).
for m in $(pgrep -x xmrig); do quarantined "$m" || fail "the miner runs unfrozen (pid $m)"; done
json_cases >/tmp/cases.json; json_decisions >/tmp/dec.json
python3 - <<'PY' || fail "technique checks failed (see above)"
import json, sys
cases = [c for l in open("/tmp/cases.json") for c in json.loads(l)["cases"]]
rules = {r for c in cases for r in c["rules"]}
want = {
    "T1059.004 unix shell": ["server_spawns_shell", "reverse_shell_args"],
    "T1105 ingress tool transfer": ["download_pipe_shell"],
    "T1027 obfuscated payload": ["base64_pipe_shell"],
    "T1136.001 local account": ["account_change_by_server"],
    "T1098.004 SSH authorized keys": ["ssh_key_added_by_server"],
    "T1053.003 cron": ["persistence_by_server"],
    "T1574.006 dynamic linker hijack": ["ld_preload_write"],
    "T1548.001 setuid": ["setuid_in_temp"],
    "T1070.003 clear history": ["history_tampering"],
    "T1496 resource hijacking": ["crypto_miner_args"],
    "T1036.004 masquerade": ["kernel_thread_masquerade"],
}
bad = []
for t, ids in want.items():
    hit = [i for i in ids if i in rules]
    print(f"{'ok ' if hit == ids else 'MISS'} {t}: {', '.join(ids)}")
    if hit != ids:
        bad.append(t)
recs = [json.loads(l)["record"] for l in open("/tmp/dec.json")]
done = [r for r in recs if r["kind"] == "action_result" and r.get("error") is None]
print("actions completed:", len(done))
if bad:
    sys.exit(f"techniques not found: {bad}")
if len(done) < 3:
    sys.exit("fewer than three containment actions completed")
PY
pass
