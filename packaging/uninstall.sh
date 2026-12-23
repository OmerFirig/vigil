#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Removes Vigil's services. Stopping the responder thaws quarantined
# processes; stopping the sensor releases every kernel deny.
#
#   sudo packaging/uninstall.sh [--purge]   (--purge also deletes /etc/vigil,
#                                            /var/lib/vigil and the vigil user)
set -euo pipefail
PURGE=0
[[ ${1:-} == --purge ]] && PURGE=1
[[ $EUID -eq 0 ]] || { echo "uninstall: run as root (sudo)" >&2; exit 1; }
# On its own: an older install has no timer, and one missing unit makes
# systemctl refuse the whole list.
systemctl disable --now vigil-snapshot.timer 2>/dev/null || true
systemctl disable --now vigil-scan-files.timer 2>/dev/null || true
systemctl disable --now vigil-execgate.service 2>/dev/null || true
systemctl disable --now vigil-scan.service 2>/dev/null || true
systemctl disable --now vigil-logins.service 2>/dev/null || true
systemctl disable --now vigil-keep.timer 2>/dev/null || true
systemctl disable --now vigil-alerts.service 2>/dev/null || true
systemctl disable --now vigil-keyboards.service 2>/dev/null || true
systemctl disable --now vigil-core.service vigil-responder.service vigil-sensor.service 2>/dev/null || true
rm -f /etc/systemd/system/vigil-execgate.service /etc/systemd/system/vigil-keyboards.service /etc/systemd/system/vigil-alerts.service /etc/systemd/system/vigil-keep.service /etc/systemd/system/vigil-keep.timer /etc/systemd/system/vigil-logins.service /etc/systemd/system/vigil-scan.service /etc/systemd/system/vigil-scan-files.service /etc/systemd/system/vigil-scan-files.timer /etc/systemd/system/vigil-snapshot.service /etc/systemd/system/vigil-snapshot.timer /etc/systemd/system/vigil-core.service /etc/systemd/system/vigil-responder.service \
      /etc/systemd/system/vigil-sensor.service /etc/systemd/system/vigil-thaw.service \
      /etc/systemd/system/vigil.slice /etc/tmpfiles.d/vigil.conf /etc/systemd/user/vigil-notify.service
systemctl daemon-reload
rm -rf /run/vigil
for b in vigil-sensor vigil-core vigil-responder vigil-execgate vigil vigil-gui; do rm -f "/usr/local/bin/$b"; done
rm -f /usr/share/bash-completion/completions/vigil /usr/local/share/zsh/site-functions/_vigil /usr/share/fish/vendor_completions.d/vigil.fish
rm -f /usr/share/polkit-1/actions/org.vigil.manage.policy /usr/share/applications/vigil-gui.desktop
if [[ $PURGE == 1 ]]; then
    rm -rf /etc/vigil /var/lib/vigil /var/lib/vigil-responder /var/lib/vigil-scan /var/lib/vigil-logins /var/lib/vigil-keep /var/lib/vigil-keyboards /var/lib/vigil-alerts /var/lib/private/vigil-alerts /var/log/vigil-assessment.json
    id vigil >/dev/null 2>&1 && userdel vigil
    getent group vigil-view >/dev/null && groupdel vigil-view
fi
for d in /home/.vigil-snapshots /.vigil-snapshots; do
    [[ -d $d ]] && echo "Snapshots are kept in $d; delete them with: btrfs subvolume delete $d/*"
done
echo "Vigil removed."
