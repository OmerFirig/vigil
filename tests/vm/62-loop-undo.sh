#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# A server runs a payload from /tmp: frozen and denied; `vigil undo --case`
# thaws it and allows the file again.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
trap 'stop_fake_nginx; rm -f /tmp/payload-link; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
rm -f /tmp/payload /tmp/payload-link && cp "$(readlink -f "$(command -v sleep)")" /tmp/payload
# A hard link keeps the inode reachable after the quarantine takes the name.
ln /tmp/payload /tmp/payload-link
fake_nginx payload
wait_until 5 pgrep -x payload >/dev/null || fail "payload did not start"
P=$(pgrep -x payload)
wait_until 5 quarantined "$P" || fail "payload not quarantined: $(cat /proc/$P/cgroup)"
# The freeze comes first; the exec deny follows through the sensor.
denied() { ! /tmp/payload-link 0 2>/tmp/deny.err; }
wait_until 5 denied || fail "payload exec not denied"
grep -q "Permission denied" /tmp/deny.err || fail "wrong error: $(cat /tmp/deny.err)"
CASE=$(json_cases | python3 -c 'import json,sys; print(json.loads(sys.stdin.readline())["cases"][0]["id"])')
V undo --case "$CASE" >/dev/null || fail "undo failed"
wait_until 5 bash -c "! grep -q /quarantine/ /proc/$P/cgroup" || fail "payload still quarantined after undo"
grep -q "fake-nginx.service" "/proc/$P/cgroup" || fail "payload not back in its service cgroup: $(cat /proc/$P/cgroup)"
wait_until 5 /tmp/payload 0 || fail "exec still denied (or the file not restored) after undo"
/tmp/payload-link 0 || fail "the inode is still denied after undo"
pass
