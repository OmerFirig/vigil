#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# kill -9 of the sensor releases every deny and detaches every program.
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
[[ -x "$S" ]] || fail "missing $S"
rm -f /root/victim /root/hl /root/moved /root/copy
cp /usr/bin/true /root/victim
before=$(bpftool prog show | grep -c "name vigil_")
start_bg deny "$S" deny-exec /root/victim; pid=$BG_PID
wait_for_log /tmp/deny.err "denying" 10 || fail "sensor did not start"
/root/victim 2>/dev/null && fail "victim not denied"
(( $(bpftool prog show | grep -c "name vigil_") > before )) || fail "programs not visible while running"
kill -9 "$pid"; wait "$pid" 2>/dev/null
for _ in $(seq 20); do /root/victim 2>/dev/null && break; sleep 0.1; done
/root/victim || fail "deny survived kill -9"
# Programs are freed asynchronously (RCU); allow up to 10 s.
for _ in $(seq 100); do (( $(bpftool prog show | grep -c "name vigil_") == before )) && break; sleep 0.1; done
(( $(bpftool prog show | grep -c "name vigil_") == before )) || fail "programs still loaded after kill -9: $(bpftool prog show | grep "name vigil_")"
pass
