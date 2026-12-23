#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exec gate: denies listed hashes on every filesystem, fails open on deadline
# and when killed.
source "$(dirname "$0")/lib.sh"
G="$BIN_DIR/vigil-execgate"
[[ -x "$G" ]] || fail "missing $G"

cp /usr/bin/true /root/evil && printf 'x' >>/root/evil      # still runs, different hash
mkdir -p /mnt/x && mount -t tmpfs tmpfs /mnt/x               # exec-capable tmpfs, mounted before the gate
sha256sum /root/evil | cut -d' ' -f1 >/root/deny.list
denied() { "$1" 2>/dev/null; [[ $? -eq 126 ]]; }

start_gate() {
    start_bg gate "$G" --deny-list /root/deny.list "$@"; GPID=$BG_PID
    wait_for_log /tmp/gate.err "watching" 10 || fail "gate did not start: $(cat /tmp/gate.err)"
}
stop_gate() { kill -TERM "$GPID" 2>/dev/null; wait "$GPID" 2>/dev/null; }

# deny + other filesystems
start_gate
denied /root/evil || fail "evil on ext4 not denied"
/usr/bin/true || fail "/usr/bin/true should run"
cp /root/evil /mnt/x/evil && denied /mnt/x/evil || fail "evil on tmpfs not denied"
cp /root/evil /tmp/evil && denied /tmp/evil || fail "evil in /tmp not denied"
wait_for_log /tmp/gate.err "deny path=/root/evil" 3 || fail "no deny log line"
stop_gate

# deadline: scans take 1 s, deadline 200 ms. The system's own programs are
# not scanned: a copy of id is.
cp /usr/bin/id /root/vtid
start_gate --scan-delay-ms 1000
# $EPOCHREALTIME is a bash builtin (no exec). One exec of a dynamic binary
# waits twice: once for the binary, once for its ELF interpreter (ld.so).
t0=${EPOCHREALTIME/./}; /root/vtid >/dev/null || fail "id failed"; t1=${EPOCHREALTIME/./}
ms=$(( (t1 - t0) / 1000 ))
echo "id with slow scanner took ${ms} ms"
(( ms < 600 )) || fail "deadline not enforced: ${ms} ms"
wait_for_log /tmp/gate.err "deadline_allow path=/root/vtid" 3 || fail "no deadline_allow log"
stop_gate

# death: kill -9 while an exec waits. While the gate runs every exec is gated,
# so waiting uses bash builtins only (read -t on a FIFO), never sleep(1).
rm -f /tmp/id.done; mkfifo /tmp/never
nap() { read -r -t "$1" <>/tmp/never; }
start_gate --scan-delay-ms 5000 --deadline-ms 10000
( /root/vtid >/dev/null; echo done >/tmp/id.done ) &
nap 0.3
[[ -f /tmp/id.done ]] && fail "exec did not wait for the gate"
kill -9 "$GPID"; wait "$GPID" 2>/dev/null
for _ in $(seq 10); do [[ -f /tmp/id.done ]] && break; sleep 0.1; done
[[ -f /tmp/id.done ]] || fail "exec still blocked 1 s after kill -9"
pass
