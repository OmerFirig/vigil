#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Nobody can make Vigil late: many findings at once, and somebody who may
# look asking for the whole log again and again. Vigil still answers, still
# judges in time and loses nothing.
source "$(dirname "$0")/lib.sh"
vigil_install shadow server
trap 'for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done; vigil_uninstall >/dev/null 2>&1; rm -f /tmp/vt-busy-*; userdel -rf vtlook 2>/dev/null' EXIT
getent group vigil-view >/dev/null || fail "no group vigil-view"
useradd -m -G vigil-view vtlook 2>/dev/null
# A log worth reading: each service that runs a program from /tmp is a case.
fill() { local i; for ((i = $1; i < $2; i++)); do systemd-run -q --collect --unit=vt-busy-$i sh -c "cp /usr/bin/true /tmp/vt-busy-$i; /tmp/vt-busy-$i; rm -f /tmp/vt-busy-$i"; done; }
last() { V --json status | python3 -c 'import json,sys; print(json.loads(sys.stdin.readline())["status"]["last_seq"])'; }
before=$(last)
fill 0 60
sleep 3
(( $(last) - before >= 20 )) || fail "the load makes no records: $before to $(last)"
start_bg fill fill 60 100000
for n in 1 2 3 4; do
    start_bg look$n setpriv --reuid=vtlook --regid=vtlook --init-groups bash -c "while :; do '$BIN_DIR/vigil' decisions -n 50000 >/dev/null 2>&1; done"
done
slow=0 worst=0
for _ in $(seq 20); do
    s=${EPOCHREALTIME/[.,]/}
    timeout 20 "$BIN_DIR/vigil" status >/dev/null || fail "no answer under load"
    ms=$(((${EPOCHREALTIME/[.,]/} - s) / 1000))
    (( ms > worst )) && worst=$ms
    (( ms > 1500 )) && slow=$((slow + 1))
    sleep 0.5
done
state=$(V --json status | python3 -c 'import json,sys; s=json.loads(sys.stdin.readline())["status"]; print(s["lag_ms"], s["drops_critical"], s["last_seq"])')
read -r lag lost seq <<<"$state"
echo "slowest answer $worst ms, lag $lag ms, lost $lost, $seq records"
(( slow <= 1 )) || fail "$slow of 20 answers took more than 1.5 s (slowest $worst ms)"
(( lag < 1500 )) || fail "$lag ms late"
(( lost == 0 )) || fail "$lost events lost"
# And it still sees what matters.
systemd-run -q --collect --unit=vt-late bash -c 'exec -a [kworker/0:1] sleep 20'
told() { json_cases | grep -q kernel_thread_masquerade; }
wait_until 5 told || fail "a disguised program was not told in time"
systemctl stop vt-late 2>/dev/null
pass
