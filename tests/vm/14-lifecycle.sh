#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Processes that existed before the sensor appear as snapshot events with the
# same identity the kernel uses later; new processes produce fork, exec and
# exit events; new threads produce no fork event.
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
[[ -x "$S" ]] || fail "missing $S"

sleep 300 &
SLEEP_PID=$!
BG_PIDS+=("$SLEEP_PID")
SLEEP_TICKS=$(awk '{print $22}' "/proc/$SLEEP_PID/stat")

start_bg mon "$S" monitor --exit-after 5 --snapshot; pid=$BG_PID
wait_for_log /tmp/mon.err "monitoring" 10 || fail "sensor did not start: $(cat /tmp/mon.err)"
sh -c 'sleep 0.1' &
CHILD=$!
wait "$CHILD"
python3 -c 'import threading;t=threading.Thread(target=lambda:0);t.start();t.join()'
wait "$pid" || fail "sensor exited with error: $(cat /tmp/mon.err)"

SHELL_PID=$$ SLEEP_PID=$SLEEP_PID SLEEP_TICKS=$SLEEP_TICKS CHILD=$CHILD CLK=$(getconf CLK_TCK) \
SLEEP_PATH=$(readlink -f "$(command -v sleep)") python3 - <<'PY' || fail "event checks failed"
import json, os, sys
env = os.environ
events = [json.loads(l) for l in open("/tmp/mon.log") if l.strip()]
def fail(msg):
    print(msg, file=sys.stderr); sys.exit(1)
snaps = [e for e in events if e["type"] == "snapshot" and e["process"]["pid"] == int(env["SLEEP_PID"])]
if not snaps:
    fail("no snapshot for the sleep process")
s = snaps[0]
if s["image"]["path"] != env["SLEEP_PATH"]:
    fail(f"snapshot path {s['image']['path']} != {env['SLEEP_PATH']}")
tick_ns = 10**9 // int(env["CLK"])
if s["process"]["start_time_ns"] // tick_ns != int(env["SLEEP_TICKS"]):
    fail(f"start time {s['process']['start_time_ns']} does not match /proc ticks {env['SLEEP_TICKS']}")
if s["parent"]["pid"] != int(env["SHELL_PID"]) or s["argv"] != ["sleep", "300"]:
    fail(f"snapshot parent/argv wrong: {s}")
first_stream = next(i for i, e in enumerate(events) if e["type"] != "snapshot")
if any(e["type"] == "snapshot" for e in events[first_stream:]):
    fail("snapshot events must come before streamed events")
child = int(env["CHILD"])
forks = [e for e in events if e["type"] == "fork" and e["child"]["pid"] == child]
if len(forks) != 1 or forks[0]["process"]["pid"] != int(env["SHELL_PID"]):
    fail(f"fork of child: {forks}")
key = forks[0]["child"]
execs = [e for e in events if e["type"] == "exec" and e["process"]["pid"] == child]
exits = [e for e in events if e["type"] == "exit" and e["process"]["pid"] == child]
if not execs or execs[0]["process"]["start_time_ns"] != key["start_time_ns"]:
    fail(f"exec of child missing or with another key: {execs} vs {key}")
if len(exits) != 1 or exits[0]["process"]["start_time_ns"] != key["start_time_ns"] or exits[0]["exit_code"] != 0:
    fail(f"exit of child: {exits}")
py = [e for e in events if e["type"] == "exec" and e["argv"][:1] == ["python3"]]
if not py:
    fail("python exec missing")
py_pid = py[0]["process"]["pid"]
if any(e["type"] == "fork" and e["process"]["pid"] == py_pid for e in events):
    fail("thread creation reported as fork")
PY
pass
