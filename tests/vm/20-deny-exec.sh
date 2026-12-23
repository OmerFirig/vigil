#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# deny-exec blocks one inode: also through hardlinks and renames, not copies.
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
[[ -x "$S" ]] || fail "missing $S"
rm -f /root/victim /root/hl /root/moved /root/copy
cp /usr/bin/true /root/victim
start_bg deny "$S" deny-exec /root/victim; pid=$BG_PID
wait_for_log /tmp/deny.err "denying" 10 || fail "sensor did not start: $(cat /tmp/deny.err)"

/root/victim 2>/tmp/v.err; rc=$?
[[ $rc -eq 126 ]] && grep -q "Permission denied" /tmp/v.err || fail "victim not denied (rc=$rc)"
ln /root/victim /root/hl
/root/hl 2>/dev/null && fail "hardlink not denied"
mv /root/victim /root/moved
/root/moved 2>/dev/null && fail "renamed file not denied"
chmod 0700 /root/moved
/root/moved 2>/dev/null && fail "chmod escaped the deny"
cp /root/moved /root/copy
/root/copy || fail "copy should run (new inode)"
/usr/bin/true || fail "/usr/bin/true should run"
sleep 0.5
kill -TERM "$pid"; wait "$pid" || fail "sensor exit status"
grep -q '"verdict":"denied"' /tmp/deny.log || fail "no denied exec event"
pass
