#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Enforce mode: decoys push one rule over its limit, so the last ones are
# held instead of frozen. The owner sees them, approves one, and it is frozen;
# undo releases it like any other action.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
trap 'vigil_uninstall >/dev/null 2>&1; systemctl kill -s KILL vigil-decoys 2>/dev/null; pkill -9 -f time.sleep.3001; systemctl reset-failed vigil-decoys 2>/dev/null; rm -f /root/decoys.sh' EXIT
# This rule only freezes: the processes stay alive to be approved.
systemctl kill -s KILL vigil-decoys 2>/dev/null; systemctl reset-failed vigil-decoys 2>/dev/null
# From a file: on systemd-run's own command line the rule would find it there.
cat >/root/decoys.sh <<'SH'
for i in $(seq 40); do python3 -c "import time; time.sleep(3001)" -o stratum+tcp://127.0.0.1:$i & done
wait
SH
systemd-run --quiet --unit vigil-decoys bash /root/decoys.sh
held_of() { V actions 2>/dev/null | awk '$3 == "held" && /freeze/ {print $1; exit}'; }
held_ready() { [[ -n "$(held_of)" ]]; }
wait_until 20 held_ready || fail "nothing is held: $(V actions | tail -5)"
V status | grep "held actions" || fail "status does not name the held actions"
id=$(held_of)
pid=$(V actions | awk -v id="$id" '$1 == id' | grep -oE 'pid [0-9]+' | awk '{print $2}')
[[ -n "$pid" ]] || fail "no pid in: $(V actions | grep "$id")"
quarantined "$pid" && fail "pid $pid is frozen already"
V approve "$id" || fail "approve"
wait_until 5 quarantined "$pid" || fail "pid $pid not frozen after the approval: $(V actions | grep "$id")"
wait_until 5 eval "V actions | grep '$id' | grep -q active" || fail "not active: $(V actions | grep "$id")"
V decisions -n 200 --json >/tmp/dec.json
grep -q '"kind":"approval"' /tmp/dec.json || fail "the approval is not in the log"
V undo "$id" || fail "undo"
sleep 1
quarantined "$pid" && fail "pid $pid still frozen after undo"
pass
