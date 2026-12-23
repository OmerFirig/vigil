#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Server profile, enforce mode: an administrator's everyday work at a root
# shell (packages, services, users, cron, backups, downloads, scripts, a web
# server answering requests) is never acted on. Notifications are allowed
# only for the listed rules; any action is a false positive.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
trap 'stop_fake_nginx; userdel -r opsuser 2>/dev/null; crontab -r 2>/dev/null; rm -f /etc/cron.d/vt-backup; rm -rf /var/backups/vt /opt/vt-tool /tmp/vt-*; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT

# Packages and services.
{ command -v dpkg >/dev/null && dpkg -l | head -3; command -v rpm >/dev/null && rpm -qa | head -3; command -v pacman >/dev/null && pacman -Q | head -3; } >/dev/null 2>&1
systemctl restart systemd-journald
systemctl status systemd-journald --no-pager >/dev/null
journalctl -n 20 --no-pager >/dev/null
# Users, groups and cron by hand.
useradd -m opsuser && usermod -aG adm opsuser 2>/dev/null; passwd -l opsuser >/dev/null 2>&1
mkdir -p /home/opsuser/.ssh && ssh-keygen -q -t ed25519 -N "" -f /tmp/vt-key && cp /tmp/vt-key.pub /home/opsuser/.ssh/authorized_keys
echo "17 3 * * * root /usr/bin/true" >/etc/cron.d/vt-backup; command -v crontab >/dev/null && { (crontab -l 2>/dev/null; echo "17 3 * * * /usr/bin/true") | crontab -; }
# Backups and archives.
mkdir -p /var/backups/vt && tar -czf /var/backups/vt/etc.tgz -C / etc 2>/dev/null; tar -tzf /var/backups/vt/etc.tgz | head -1 >/dev/null
cp -a /etc/hostname /var/backups/vt/ && sha256sum /var/backups/vt/etc.tgz >/dev/null
# A downloaded tool, unpacked and run from /opt and /tmp by the admin.
mkdir -p /opt/vt-tool && cp /usr/bin/true /opt/vt-tool/tool && /opt/vt-tool/tool
cp /usr/bin/true /tmp/vt-installer && chmod +x /tmp/vt-installer && /tmp/vt-installer
# Scripts and one-liners.
printf '#!/bin/sh\necho maintenance\n' >/tmp/vt-maint.sh && sh /tmp/vt-maint.sh >/dev/null && bash -c 'for i in 1 2 3; do echo $i; done' >/dev/null
python3 -c 'import json, os; print(json.dumps(dict(os.environ))[:10])' >/dev/null
awk 'BEGIN { print 1 + 1 }' >/dev/null; sed -n 1p /etc/os-release >/dev/null
# Network checks an admin runs.
getent hosts localhost >/dev/null; python3 -c 'import socket; socket.create_connection(("127.0.0.1", 22), 2).close()' 2>/dev/null || true
command -v ss >/dev/null && ss -ltnp >/dev/null
# A web server doing its normal work (requests, no shells).
fake_nginx serve
sleep 1
for i in 1 2 3; do python3 -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:8080/", timeout=2).read()' 2>/dev/null || true; done
stop_fake_nginx
sleep 2
cases=$(json_cases)
python3 - "$cases" <<'PY' || fail "false positives: $cases"
import json, sys
cases = json.loads(sys.argv[1])["cases"]
allowed = {"unexpected_listener"}
bad = [c for c in cases if c["actions"] or set(c["rules"]) - allowed]
if bad:
    sys.exit(f"cases with actions or unexpected rules: {bad}")
print("cases:", cases)
PY
[[ -z "$(V actions | grep -v '^no actions')" ]] || fail "actions were taken: $(V actions)"
pass
