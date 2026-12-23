#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# `vigil audit` finds weak settings, and what it prints as the fix fixes them.
source "$(dirname "$0")/lib.sh"
C=/etc/ssh/sshd_config.d
trap 'rm -f $C/00-vt.conf $C/1[01]-hardening.conf /etc/sysctl.d/60-hardening.conf /etc/sudoers.d/vt; sysctl -q kernel.yama.ptrace_scope=1; userdel -rf vtaudit 2>/dev/null; systemctl reload ssh sshd 2>/dev/null' EXIT
state() { V --json audit | python3 -c 'import json,sys
print({c["id"]: c["state"] for c in json.load(sys.stdin)["checks"]}.get(sys.argv[1]))' "$1"; }
is() { local s; s=$(state "$1"); [[ $s == "$2" ]] || fail "$1 is $s, not $2"; }
fix() { V --json audit | python3 -c 'import json,sys
print([c["fix"][0].splitlines()[-1] for c in json.load(sys.stdin)["checks"] if c["id"] == sys.argv[1]][0])' "$1"; }
command -v sudo >/dev/null || sudo() { "$@"; }
export -f sudo 2>/dev/null

grep -qE '^ *Include .*sshd_config.d' /etc/ssh/sshd_config || { echo "no sshd_config.d here"; }
mkdir -p $C
sysctl -q kernel.yama.ptrace_scope=0 || fail "sysctl"
useradd -m vtaudit; passwd -d vtaudit >/dev/null
echo 'vtaudit ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/vt
is ptrace weak; is empty_password weak; is sudo_nopasswd weak; is symlinks good; is vigil_runs weak
bash -c "$(fix ptrace)" >/dev/null 2>&1; is ptrace good
passwd -l vtaudit >/dev/null; rm /etc/sudoers.d/vt
is empty_password good
s=$(state ssh_password)
[[ $s == weak || $s == good ]] || fail "sshd's settings were not read: $s"
if [[ $s == weak ]]; then
    bash -c "$(fix ssh_password)" >/dev/null 2>&1 || fail "the fix does not run: $(fix ssh_password)"
    [[ $(state ssh_password) == good ]] || { sshd -T | grep -i passwordauth; ls $C; fail "SSH still accepts passwords after the fix"; }
fi
# Keys that lie open are found, and neither this look nor a scan of the home
# is taken for the theft of them.
H=/home/vtaudit; mkdir -p $H/.ssh $H/.mozilla/firefox/a.default; ssh-keygen -q -t ed25519 -N '' -f $H/.ssh/id_ed25519; echo '{}' >$H/.mozilla/firefox/a.default/logins.json
chown -R vtaudit: $H; is ssh_key_open weak
trap 'vigil_uninstall >/dev/null 2>&1; rm -f $C/00-vt.conf $C/1[01]-hardening.conf /etc/sysctl.d/60-hardening.conf; userdel -rf vtaudit 2>/dev/null' EXIT
vigil_install enforce server; sleep 4
V audit >/dev/null; systemd-run --quiet --wait --collect "$BIN_DIR/vigil" scan $H || fail "the scan did not finish: $(V decisions -n 5)"
sleep 1.5; [[ $(V cases) == "no cases" ]] || fail "Vigil suspects itself: $(V cases; V case 1)"
runuser -u nobody -- "$BIN_DIR/vigil" audit | grep -q "Not looked at" || fail "a user sees unread settings as good"
pass
