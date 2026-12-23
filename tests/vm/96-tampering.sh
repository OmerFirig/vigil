#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3E, enforce mode, server profile: a program in a private file view
# that sets core_pattern is frozen, a service that does is only named; a
# change to Vigil's settings is named; start files changed while Vigil was
# off are named after the start, those changed live are not named again.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
CP=/proc/sys/kernel/core_pattern
old=$(cat $CP)
mkdir -p /etc/cron.d
rm -f /etc/cron.d/vigil-t*
vigil_install enforce server
cleanup() {
    echo "$old" >$CP
    rm -f /etc/cron.d/vigil-t* /etc/vigil/rules.d/zz-note
    vigil_uninstall >/dev/null 2>&1
    for p in "${BG_PIDS[@]}"; do kill -9 "$p" 2>/dev/null; done
}
trap cleanup EXIT
sleep 3 # the first walk of the watch list and the first list of start files
has() { json_cases >/tmp/cases.json; grep -q "\"$1\"" /tmp/cases.json; }
run() { systemd-run --quiet --wait --collect -p WorkingDirectory=/ python3 -c "$1"; }

run "open('$CP').read()"
sleep 1
has kernel_helper_changed && fail "reading core_pattern was reported"
run "open('$CP','w').write('core.%p')"
wait_until 5 has kernel_helper_changed || fail "a service set core_pattern unseen"
has container_changes_kernel_helper && fail "a plain service was taken for a container"

run "open('/etc/vigil/rules.d/zz-note','w').write('x')"
wait_until 5 has vigil_files_changed || fail "a change to Vigil's settings was not seen"

cat >/root/escape.py <<PY
import time
open("$CP", "w").write("|/tmp/x")
time.sleep(120)
PY
start_bg escape unshare -m python3 /root/escape.py
wait_until 5 has container_changes_kernel_helper || fail "the escape was not seen: $(V events -n 200 --json | grep file_access | tail -3)"
wait_until 5 quarantined "$BG_PID" || fail "the escape still runs: $(cat "/proc/$BG_PID/cgroup")"

alarmed() { json_decisions >/tmp/dec.json; grep -a '"changed_while_off"' /tmp/dec.json >/tmp/off.json; }
run "open('/etc/cron.d/vigil-t-live','w').write('# x\n')"
sleep 1
systemctl stop vigil-responder vigil-core vigil-sensor
echo '# y' >/etc/cron.d/vigil-t-off
systemctl start vigil-sensor vigil-core vigil-responder
wait_until 20 alarmed || fail "the change made while Vigil was off was not reported"
grep -q "added /etc/cron.d/vigil-t-off" /tmp/off.json || fail "wrong text: $(cat /tmp/off.json)"
grep -q "vigil-t-live" /tmp/off.json && fail "a change seen live was reported again"
systemctl restart vigil-core
sleep 4
alarmed; (( $(wc -l </tmp/off.json) == 1 )) || fail "reported twice: $(cat /tmp/off.json)"
pass
