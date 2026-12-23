#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3X: a program that is no package manager writes to accounts, units,
# certificates or the system's programs, reads the password hashes, or makes
# a file that runs as root. The tools made for that say nothing.
source "$(dirname "$0")/lib.sh"
H=/home/vtsys
trap 'vigil_uninstall >/dev/null 2>&1; userdel -rf vtsys 2>/dev/null; userdel -f vtother 2>/dev/null; rm -f /etc/firefox/policies/policies.json /opt/vtroot* /var/tmp/vtroot /usr/bin/vtnew /usr/lib/systemd/system/vtnew.service; sed -i /vt-host/d /etc/hosts' EXIT
useradd -m vtsys; mkdir -p $H/.local/bin; chown -R vtsys: $H/.local
mkdir -p /etc/firefox/policies
vigil_install enforce server
sleep 4
said() { json_decisions | python3 -c '
import json, sys
print(" ".join(sorted({s["id"] for l in sys.stdin for s in json.loads(l)["record"].get("signals") or []})))'; }
# A transient unit has no terminal above it.
run() { systemd-run --quiet --wait --collect -p User="${2:-root}" python3 -c "$1"; }

# Quiet first: the tools made for it, and reading what everybody reads.
systemd-run --quiet --wait --collect bash -c 'useradd -M vtother; echo vtother:Abc-12345-x | chpasswd; usermod -c x vtother; systemctl daemon-reload' 
run "open('/etc/passwd').read(); open('/etc/hosts').read(); open('/usr/bin/env','rb').read()"
sleep 1.5; got=$(said); [[ -z ${got//account_tool_by_service/} ]] || fail "ordinary work was reported: $got"
[[ $got == *account_tool_by_service* ]] || fail "a service that made an account is not seen"

expect() { # expect <rule> <python> [user]
    run "$2" "${3:-root}"; heard() { [[ " $(said) " == *" $1 "* ]]; }
    wait_until 8 heard "$1" || fail "$1 was silent: $(said)"
}
expect accounts_changed "open('/etc/passwd','a').write('')"
expect password_hashes_read "open('/etc/shadow').read()"
expect system_program_changed "open('/usr/bin/vtnew','w').write('x')"
expect system_start_changed "open('/usr/lib/systemd/system/vtnew.service','w').write('x')"
expect network_trust_changed "open('/etc/hosts','a').write('192.0.2.1 vt-host\n')"
expect command_shadowed "open('$H/.local/bin/sudo','w').write('x')" vtsys
expect browser_settings_forced "open('/etc/firefox/policies/policies.json','w').write('{}')"
expect root_program_made "import os,shutil; shutil.copy('/bin/true','/opt/vtroot'); os.chmod('/opt/vtroot',0o4755)"
json_decisions | grep root_program_made | grep -q '/opt/vtroot' || fail "the file is not named"
f=$(json_decisions | grep -c '"kind":"decision".*root_program_made')
run "import os; os.umask(0); os.close(os.open('/opt/vtroot2', os.O_CREAT|os.O_WRONLY, 0o4755))"
more() { (($(json_decisions | grep '"kind":"decision"' | grep -c root_program_made) > f)); }; wait_until 8 more || fail "a file created as setuid is not seen"
if command -v setcap >/dev/null; then
    cp /bin/true /opt/vtroot3; systemd-run --quiet --wait --collect setcap cap_setuid+ep /opt/vtroot3
    caps() { [[ $(json_decisions | grep root_program_made) == */opt/vtroot3* ]]; }; wait_until 8 caps || fail "capabilities are not seen, or the file is not named"
fi
# In a temporary directory it is stopped at once (server profile).
start_bg maker systemd-run --quiet --wait --collect python3 -c "import os,shutil,time; shutil.copy('/bin/true','/var/tmp/vtroot'); os.chmod('/var/tmp/vtroot',0o4755); time.sleep(60)"
held() { p=$(pgrep -f 'shutil.copy.*/var/tmp/vtroot' | tail -1); [[ -n $p ]] && for q in $(pgrep -f 'shutil.copy.*/var/tmp/vtroot'); do quarantined "$q" && return 0; done; return 1; }
wait_until 10 held || fail "the program that made it still runs"
# After a password change the new file is watched too.
echo vtother:Xyz-98765-q | chpasswd; sleep 2
n=$(json_decisions | grep '"kind":"decision"' | grep -c password_hashes_read)
run "open('/etc/shadow').read(); 1"
again() { (($(json_decisions | grep '"kind":"decision"' | grep -c password_hashes_read) > n)); }; wait_until 8 again || fail "the new /etc/shadow is not watched"
pass "system files changed by programs that have no business there are told"
