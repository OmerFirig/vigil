#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Every program start, fork and exit is reported, also when many start at once on one CPU
# (kernels that can preempt a tracepoint program skip the nested call).
source "$(dirname "$0")/lib.sh"

trap '[[ -z ${WAS:-} ]] || echo "$WAS" >$PRE; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do kill -9 "$p" 2>/dev/null; done' EXIT
vigil_install shadow server
# How the kernel may preempt itself matters most: under `full` it does so
# inside our programs too, so that is tried where the kernel can change it.
# PREEMPT=lazy asks for another mode.
PRE=/sys/kernel/debug/sched/preempt WAS=
if [[ -w $PRE ]]; then
    WAS=$(sed -E 's/.*\((\w+)\).*/\1/' $PRE)
    echo "${PREEMPT:-full}" >$PRE || fail "no preemption mode ${PREEMPT:-full}"
fi
misses() { python3 "$(dirname "$0")/prog_misses.py"; }
start_bg follow "$BIN_DIR/vigil" --json events --follow
sleep 1
T=$(readlink -f "$(command -v env)")
echo "skipped before:"; misses
N=8 M=150
pids=()
for w in $(seq $N); do
    taskset -c 0 bash -c 'for i in $(seq '$M'); do '"$T"' >/dev/null -u "vt98-'"$w"'-$i"; done' & pids+=($!)
done
# One that takes the CPU from the others at any moment.
chrt -f 10 taskset -c 0 bash -c 'for i in $(seq '$M'); do '"$T"' >/dev/null -u "vt98-0-$i"; read -t 0.003 <><(:); done' & pids+=($!)
wait "${pids[@]}"
sleep 3
cat >/tmp/vt98.py <<'PY'
import json, re, sys
want, pids, forked, exited, wrong, twice = int(sys.argv[1]), {}, set(), set(), 0, 0
for line in open("/tmp/follow.log", errors="replace"):
    try:
        e = json.loads(line)["event"]
    except (ValueError, KeyError):
        continue
    key = (e["process"]["pid"], e["process"]["start_time_ns"])
    if e["type"] == "exec":
        a = e["argv"]
        if a and re.fullmatch(r"vt98-\d+-\d+", a[-1]):
            pids[a[-1]] = key
            # Two programs share a CPU's buffers: each path is its own.
            wrong += len(a) != 3 or e["argv_truncated"] or e["process"]["comm"] != e["image"]["path"].rsplit("/", 1)[-1][:15]
    elif e["type"] == "fork":
        child = (e["child"]["pid"], e["child"]["start_time_ns"])
        twice += child in forked
        forked.add(child)
    elif e["type"] == "exit":
        twice += key in exited
        exited.add(key)
got = set(pids.values())
print(f"{want} programs: {len(pids)} execs, {len(got & forked)} forks, {len(got & exited)} exits, {wrong} wrong, {twice} reported twice")
sys.exit(not (len(pids) == len(got & exited) == len(got & forked) == want and wrong == twice == 0))
PY
rc=0; python3 /tmp/vt98.py $(((N + 1) * M)) || rc=1
echo "kernel $(uname -r), skipped after:"; misses
V status | grep -i drops
[[ -z $WAS ]] || echo "preemption: $(cat $PRE)"
(( rc == 0 )) || fail "program starts, forks or exits are missing"

# What follows argv in memory is the environment: it must stay there.
VT98_TOKEN=geheim98 "$T" -u vt98-env true
printf '#!/bin/sh -e\nexit 0\n' >/tmp/vt98.script; chmod 755 /tmp/vt98.script
VT98_TOKEN=geheim98 /tmp/vt98.script "" "two words"
VT98_TOKEN=geheim98 "$T" -u vt98-long "$(printf 'x%.0s' $(seq 3000))" 2>/dev/null
sleep 1.5
python3 - <<'PY' || fail "arguments are wrong"
import json
ev = []
for l in open("/tmp/follow.log", errors="replace"):
    # Not with grep: its own arguments would be in the log.
    assert "geheim98" not in l, "the environment reached an event: " + l
    try:
        e = json.loads(l)["event"]
    except (ValueError, KeyError):
        continue
    if e["type"] == "exec":
        ev.append((e["argv"], e["argv_truncated"], (e.get("interpreter") or {}).get("path", ""), e["image"]["path"]))
script = [e for e in ev if e[3] == "/tmp/vt98.script"]
long = [e for e in ev if "vt98-long" in e[0]]
print(script, [(len(e[0]), len(e[0][-1]), e[1]) for e in long])
assert len(script) == 1 and script[0][0] == ["/bin/sh", "-e", "/tmp/vt98.script", "", "two words"] and script[0][2]
assert long and long[0][1] and long[0][0][-1].strip("x") == ""
PY

# A fork that fails is freed as a copy of its parent: the parent lives on.
cat >/tmp/vt98f.py <<'PY'
import ctypes, os, time
libc = ctypes.CDLL(None, use_errno=True)
os.setgid(65534); os.setuid(65534)
for _ in range(5):
    r = libc.syscall(56, 0x40000000 | 17, 0, 0, 0, 0)  # clone(CLONE_NEWNET | SIGCHLD)
    if r == 0:
        os._exit(0)
    assert r == -1, "clone worked: this tests nothing"
print("ready", os.getpid(), flush=True)
time.sleep(60)
PY
start_bg failfork python3 /tmp/vt98f.py
wait_until 5 grep -q ready /tmp/failfork.log || fail "no failing fork: $(cat /tmp/failfork.err)"
sleep 1.5
python3 - "$BG_PID" <<'PY' || fail "a live process was reported as ended"
import json, sys
for l in open("/tmp/follow.log", errors="replace"):
    try:
        e = json.loads(l)["event"]
    except (ValueError, KeyError):
        continue
    assert not (e["type"] == "exit" and e["process"]["pid"] == int(sys.argv[1])), l
PY
rm -f /tmp/vt98.py /tmp/vt98.script /tmp/vt98f.py
