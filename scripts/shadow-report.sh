#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Shadow-week report: what Vigil would have done, per day and rule, the
# cases behind it, alarms, memory/CPU, and the decision-chain check.
#   sudo scripts/shadow-report.sh [--since DAYS]   (default 7)
set -uo pipefail
DAYS=7
[[ ${1:-} == --since ]] && DAYS=${2:?--since needs a number of days}
[[ $EUID -eq 0 ]] || { echo "run as root (sudo)"; exit 1; }
V=$(command -v vigil || echo /usr/local/bin/vigil)
[[ -x $V ]] || { echo "vigil is not installed"; exit 1; }

echo "== kernel features"
"$V" doctor
echo
echo "== status"
"$V" status
echo
echo "== listening ports (class: expected / local-only / unexpected / forbidden)"
"$V" ports
echo
echo "== decision chain"
"$V" decisions verify
echo
echo "== decisions in the last $DAYS days"
"$V" decisions -n 1000000 --json | DAYS=$DAYS python3 -c '
import collections, json, os, sys, time
from datetime import datetime
since = time.time() - int(os.environ["DAYS"]) * 86400
per_day = collections.Counter()
per_rule = collections.Counter()
alarms = collections.Counter()
would = acted = at_start = 0
for line in sys.stdin:
    r = json.loads(line)["record"]
    t = datetime.fromisoformat(r["time"].replace("Z", "+00:00")).timestamp()
    if t < since:
        continue
    if r["kind"] == "alarm":
        alarms[r.get("alarm", "?")] += 1
        continue
    if r["kind"] != "decision":
        continue
    if r["summary"]["en"].startswith("Already running when Vigil started"):
        at_start += 1
    per_day[r["time"][:10]] += 1
    for s in r["signals"]:
        per_rule[s["id"]] += 1
    if any(p["action"] != "notify" for p in r["arbiter"]["approved"]):
        if r["arbiter"]["shadow"]:
            would += 1
        else:
            acted += 1
print("per day:")
for d, n in sorted(per_day.items()):
    print(f"  {d}  {n}")
print("per rule:")
for r, n in per_rule.most_common():
    print(f"  {n:5}  {r}")
print(f"decisions about processes already running at start: {at_start}")
print("alarms:")
for a, n in alarms.most_common():
    print(f"  {n:5}  {a}")
print(f"decisions that would have acted (shadow): {would}")
print(f"decisions that acted (enforce): {acted}")
'
echo
echo "== cases"
"$V" cases
for id in $("$V" cases --json | python3 -c 'import json,sys; [print(c["id"]) for l in sys.stdin for c in json.loads(l)["cases"]]' | tail -50); do
    echo
    "$V" case "$id"
done
echo
echo "== service restarts in the last $DAYS days"
journalctl --since "-${DAYS}d" -u vigil-sensor -u vigil-core -u vigil-responder --no-pager -o cat 2>/dev/null \
    | grep -cE "^Started vigil-" || true
