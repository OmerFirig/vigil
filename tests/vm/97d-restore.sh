#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3J: changes of start and login files are kept and taken back.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
H=/home/vtkeep
cp -a /etc/ssh/sshd_config /root/vt-sshd_config
useradd -m vtkeep && mkdir -p $H/.config/autostart $H/.ssh && echo "ssh-ed25519 AAAA mine" >$H/.ssh/authorized_keys
echo "alias a=b" >$H/.bashrc; chown -R vtkeep: $H; chmod 600 $H/.ssh/authorized_keys
cleanup() {
    trap - EXIT
    cp -a /root/vt-sshd_config /etc/ssh/sshd_config; rm -f /root/vt-sshd_config /etc/profile.d/vt-bad.sh
    rm -f /etc/systemd/system/vt-bad.service /etc/systemd/system/multi-user.target.wants/vt-bad.service
    vigil_uninstall >/dev/null 2>&1
    userdel -rf vtkeep 2>/dev/null; rm -rf /tmp/vt-other
}
trap cleanup EXIT
vigil_install shadow server
trap cleanup EXIT
systemctl is-active --quiet vigil-keep.timer || fail "the timer does not run"
# The first look happened during the installation, inside the sandbox.
[[ -s /var/lib/vigil-keep/index.json ]] || fail "nothing learned: $(journalctl -u vigil-keep -n 10 --no-pager)"
grep -q 'authorized_keys' /var/lib/vigil-keep/index.json || fail "homes were not read"
[[ $(stat -c %a /var/lib/vigil-keep/objects) == 700 ]] || fail "contents are readable by others"

# An intruder settles in.
echo "true" >/etc/profile.d/vt-bad.sh
echo "PermitRootLogin yes" >>/etc/ssh/sshd_config
echo "ssh-ed25519 BBBB theirs" >>$H/.ssh/authorized_keys
printf '[Service]\nExecStart=/tmp/x\n' >/etc/systemd/system/vt-bad.service
ln -s /etc/systemd/system/vt-bad.service /etc/systemd/system/multi-user.target.wants/vt-bad.service
printf 'Exec=/tmp/x\n' >$H/.config/autostart/x.desktop; chown vtkeep: $H/.config/autostart/x.desktop
rm $H/.bashrc
systemctl start vigil-keep.service || fail "vigil-keep: $(journalctl -u vigil-keep -n 10 --no-pager)"
list=$(runuser -u nobody -- "$BIN_DIR/vigil" changes 2>&1) && fail "nobody may read the list: $list"
list=$(V changes)
for f in profile.d/vt-bad.sh ssh/sshd_config .ssh/authorized_keys system/vt-bad.service wants/vt-bad.service autostart/x.desktop .bashrc; do
    grep -q "$f\$" <<<"$list" || fail "$f is missing: $list"
done
id() { awk -v f="$1" 'index($0, f) { n = $1 } END { print n }' <<<"$list"; }
shown=$(V changes "$(id .ssh/authorized_keys)")
grep -q '^+ ssh-ed25519 BBBB theirs' <<<"$shown" && ! grep -q AAAA <<<"$shown" || fail "wrong difference: $shown"
for f in profile.d/vt-bad.sh ssh/sshd_config .ssh/authorized_keys wants/vt-bad.service system/vt-bad.service autostart/x.desktop .bashrc; do
    V restore "$(id "$f")" >/dev/null || fail "restore of $f failed"
done
cmp -s /etc/ssh/sshd_config /root/vt-sshd_config || fail "sshd_config is not as before"
[[ $(<$H/.ssh/authorized_keys) == "ssh-ed25519 AAAA mine" && $(stat -c '%U %a' $H/.ssh/authorized_keys) == "vtkeep 600" ]] || fail "authorized_keys: $(ls -l $H/.ssh)"
[[ $(<$H/.bashrc) == "alias a=b" && $(stat -c %U $H/.bashrc) == vtkeep ]] || fail "a removed file did not come back"
for f in /etc/profile.d/vt-bad.sh /etc/systemd/system/vt-bad.service /etc/systemd/system/multi-user.target.wants/vt-bad.service $H/.config/autostart/x.desktop; do
    [[ ! -e $f && ! -L $f ]] || fail "$f is still there"
done
# With SELinux the files must keep a type that sshd may read.
if command -v matchpathcon >/dev/null; then
    [[ $(stat -c %C /etc/ssh/sshd_config | cut -d: -f3) == "$(matchpathcon -n /etc/ssh/sshd_config | cut -d: -f3)" ]] || fail "SELinux: $(ls -Z /etc/ssh/sshd_config)"
    [[ $(stat -c %C $H/.ssh/authorized_keys | cut -d: -f3) == ssh_home_t ]] || fail "SELinux: $(ls -Z $H/.ssh)"
fi
# The user makes the directory a link: root does not follow it.
echo mine >$H/.config/autostart/y.desktop; systemctl start vigil-keep.service; list=$(V changes)
mkdir /tmp/vt-other; echo keep >/tmp/vt-other/y.desktop
mv $H/.config/autostart $H/old; ln -s /tmp/vt-other $H/.config/autostart
V restore "$(id autostart/y.desktop)" --force >/dev/null 2>&1 && fail "followed a link"
[[ -e /tmp/vt-other/y.desktop ]] || fail "a file elsewhere was removed"
s=$(V tui --dump changes)
grep -q "/etc/" <<<"$s" && grep -qE "^ .*[+-] ?[^ ]" <<<"$s" || fail "the terminal app does not show the changes: $s"
pass
