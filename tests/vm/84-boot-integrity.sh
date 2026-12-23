#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Boot-chain integrity (phase 2F): a unit planted to start at boot and a
# changed bootloader setting raise one boot_changed alarm; `vigil boot`
# lists them; `vigil boot accept` makes the chain the baseline again.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
grub=""
for g in /etc/default/grub /etc/kernel/cmdline; do [[ -f $g ]] && { grub=$g; break; }; done
[[ -n $grub ]] && cp "$grub" /tmp/vt-grub.bak
trap '[[ -n $grub ]] && cp /tmp/vt-grub.bak "$grub"; rm -f /etc/systemd/system/vt-evil.service /etc/systemd/system/multi-user.target.wants/vt-evil.service; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
unchanged() { local o; o=$(V boot) && grep -q "unchanged" <<<"$o"; }
wait_until 15 unchanged || fail "no baseline: $(V boot)"
printf '[Service]\nExecStart=/var/tmp/.x/helper\n[Install]\nWantedBy=multi-user.target\n' >/etc/systemd/system/vt-evil.service
ln -s /etc/systemd/system/vt-evil.service /etc/systemd/system/multi-user.target.wants/vt-evil.service
[[ -n $grub ]] && echo "# vigil test" >>"$grub"
# A new subscription rescans at once (otherwise every 10 minutes).
systemctl restart vigil-sensor
changed() { local o; o=$(V boot) && grep -q "added /etc/systemd/system/vt-evil.service" <<<"$o"; }
wait_until 20 changed || fail "the planted unit was not seen: $(V boot)"
out=$(V boot)
grep -q "multi-user.target.wants/vt-evil.service" <<<"$out" || fail "the wants link is missing: $out"
[[ -z $grub ]] || grep -q "changed $grub" <<<"$out" || fail "$grub change missing: $out"
alarmed() { json_decisions | grep -q '"alarm":"boot_changed"'; }
wait_until 5 alarmed || fail "no boot_changed alarm: $(V decisions -n 5)"
[[ $(json_decisions | grep -c '"alarm":"boot_changed"') -eq 1 ]] || fail "the change alarmed more than once"
V boot accept >/dev/null || fail "accept failed"
unchanged || fail "still changed after accept: $(V boot)"
json_decisions | grep -q '"kind":"boot"' || fail "accept not logged"
# An upgrade of Vigil's own units is logged, not alarmed about; the same
# change by someone else is an alarm.
u=/etc/systemd/system/vigil-snapshot.service
echo "# new version" >>$u
sed -i "\\|  $u\$|d" /etc/vigil/.shipped/units.sha256
sha256sum $u >>/etc/vigil/.shipped/units.sha256
systemctl restart vigil-sensor
own() { local o; o=$(json_decisions | grep '"installed"'); grep -q "$u" <<<"$o"; }
wait_until 20 own || fail "the upgrade was not logged: $(V boot)"
unchanged || fail "Vigil's own upgrade counts as a change: $(V boot)"
echo "ExecStartPre=/var/tmp/.x/helper" >>$u
systemctl restart vigil-sensor
foreign() { local o; o=$(V boot); grep -q "changed $u" <<<"$o"; }
wait_until 20 foreign || fail "a foreign change to Vigil's unit was not seen: $(V boot)"
pass
