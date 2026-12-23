#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# A process whose command line lies in memory that never answers must not stop
# the sensor when it (re)starts, nor hide the other processes' arguments.
source "$(dirname "$0")/lib.sh"

M=/mnt/vt99
trap 'for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p"; kill -9 "$p" 2>/dev/null; done; umount -l $M 2>/dev/null; vigil_uninstall >/dev/null 2>&1' EXIT
modprobe fuse 2>/dev/null
vigil_install shadow server
start_bg plain sleep 98.765
start_bg silent python3 "$(dirname "$0")/fixtures/silent-argv.py" $M
wait_until 5 grep -q ready /tmp/silent.log || fail "no silent process: $(cat /tmp/silent.err)"
pid=$(awk '/ready/ {print $2}' /tmp/silent.log)
systemctl restart vigil-sensor || fail "the sensor did not start"
sleep 3
started() { /usr/bin/env vt99=$RANDOM true; V --json events -n 60 | grep -a '"exec"' | grep -aq 'vt99='; }
wait_until 8 started || fail "the sensor is stuck: $(cat /proc/"$(systemctl show -p MainPID --value vigil-sensor)"/stack | head -8)"
V --json events -n 5000 >/tmp/vt99.json
grep -a '"snapshot"' /tmp/vt99.json | grep -a "\"pid\":$pid," | tail -1 | grep -q . || fail "the silent process is missing from the snapshot"
grep -a '"snapshot"' /tmp/vt99.json | grep -aq '"98.765"' || fail "an ordinary process lost its arguments"
rm -f /tmp/vt99.json
