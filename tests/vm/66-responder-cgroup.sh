#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Quarantine cgroup: freeze stops a forking tree, thaw restores the original
# cgroups, kill leaves nothing, thaw-all keeps listed cases, and a key with a
# wrong start time (PID reuse) moves nothing.
source "$(dirname "$0")/lib.sh"
T="$BIN_DIR/vigil-responder-test"
[[ -x "$T" ]] || fail "missing $T"
BASE=/sys/fs/cgroup/vigil-test/quarantine
rm -rf /tmp/vigil-rt
cleanup() { "$T" "$BASE" thaw-all >/dev/null 2>&1; rmdir "$BASE" /sys/fs/cgroup/vigil-test 2>/dev/null; }
trap 'cleanup; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT

loop() { bash -c 'while :; do sleep 0.05; done' & BG_PIDS+=($!); LAST=$!; }
forker() { bash -c 'bash -c "while :; do sleep 0.05; done" & while :; do sleep 0.05; done' & BG_PIDS+=($!); LAST=$!; }
cg() { cut -d: -f3 "/proc/$1/cgroup"; }
nprocs() { wc -l <"$BASE/$1/cgroup.procs"; }

loop; L=$LAST; forker; P=$LAST; sleep 0.3
ORIG=$(cg "$L")
"$T" "$BASE" freeze 7 "$L" "$P" >/tmp/f.out || fail "freeze: $(cat /tmp/f.out)"
grep -q '^frozen 1' "$BASE/7/cgroup.events" || fail "case 7 not frozen"
grep -qx "$L" "$BASE/7/cgroup.procs" || fail "L not moved"
grep -qx "$P" "$BASE/7/cgroup.procs" || fail "P not moved"
n1=$(nprocs 7); sleep 1; n2=$(nprocs 7)
(( n1 >= 3 )) || fail "the forked child of P was not moved ($n1 procs)"
[[ $n1 == "$n2" ]] || fail "processes still forking while frozen: $n1 -> $n2"
"$T" "$BASE" thaw 7 || fail "thaw"
[[ "$(cg "$L")" == "$ORIG" ]] || fail "L not back in $ORIG: $(cg "$L")"
[[ ! -d "$BASE/7" ]] || fail "case dir not removed"
runs() { # the loop keeps starting new sleep children
    local seen="" i
    for ((i = 0; i < 30; i++)); do seen+=" $(pgrep -P "$1" | tr '\n' ' ')"; sleep 0.05; done
    (( $(tr ' ' '\n' <<<"$seen" | grep -c . | tr -d ' ') > 0 )) && (( $(tr ' ' '\n' <<<"$seen" | sort -u | grep -c .) >= 2 ))
}
runs "$L" || fail "L does not run after thaw"

"$T" "$BASE" freeze 8 "$L" >/dev/null || fail "freeze 8"
"$T" "$BASE" kill 8 || fail "kill"
sleep 0.2
kill -0 "$L" 2>/dev/null && fail "L survived kill"
[[ ! -d "$BASE/8" ]] || fail "case 8 dir not removed"

loop; A=$LAST; loop; B=$LAST; sleep 0.2
ORIG_B=$(cg "$B")
"$T" "$BASE" freeze 7 "$A" >/dev/null && "$T" "$BASE" freeze 8 "$B" >/dev/null || fail "freeze A/B"
"$T" "$BASE" thaw-all 7 | grep -q 'thawed \[8\]' || fail "thaw-all did not report case 8"
[[ "$(cg "$B")" == "$ORIG_B" ]] || fail "B not restored"
grep -q '^frozen 1' "$BASE/7/cgroup.events" || fail "kept case 7 was thawed"
"$T" "$BASE" thaw 7 || fail "thaw 7"

loop; C=$LAST; sleep 0.1
ORIG_C=$(cg "$C")
out=$("$T" "$BASE" freeze-key 9 "$C" 12345) || fail "freeze-key"
[[ "$out" == "moved 0" ]] || fail "a key with a wrong start time moved a process: $out"
[[ "$(cg "$C")" == "$ORIG_C" ]] || fail "C was moved"
pass
