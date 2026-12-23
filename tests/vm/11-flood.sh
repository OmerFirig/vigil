#!/usr/bin/env bash
# 20 000 execs must not crash the sensor; lost events are counted.
# SPDX-License-Identifier: Apache-2.0
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
[[ -x "$S" ]] || fail "missing $S"

start_bg flood "$S" monitor --exit-after 120; pid=$BG_PID
wait_for_log /tmp/flood.err "monitoring" 10 || fail "sensor did not start"
kill -STOP "$pid"                      # nobody drains the ring buffer: it must overflow
for i in $(seq 20000); do /bin/true; done
kill -CONT "$pid"
kill -0 "$pid" 2>/dev/null || fail "sensor died during flood: $(tail -3 /tmp/flood.err)"
sleep 6                                # let it drain and print a drops line
kill -TERM "$pid"; wait "$pid" || fail "sensor exit status non-zero"
grep -q "drops total=" /tmp/flood.err || fail "no drops line"
n=$(grep -c '"type":"exec"' /tmp/flood.log)
echo "exec events: $n, $(grep 'drops total=' /tmp/flood.err | tail -1)"
drops=$(grep 'drops total=' /tmp/flood.err | tail -1 | sed 's/.*=//')
(( n >= 1000 )) || fail "too few exec events: $n"
(( drops > 0 )) || fail "ring buffer never overflowed; drop counting untested"
(( n + drops >= 20000 )) || fail "events lost without being counted: $n + $drops < 20000"
pass
