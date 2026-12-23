#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# A system service in a systemd sandbox (PrivateTmp, ProtectSystem: its own
# mount namespace) is trusted by path: a DHCP client opening a packet socket
# is not reported (NetworkManager on a test host, 2026-12-09). The same
# program started outside a system service is.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install shadow desktop
trap 'rm -f /usr/sbin/dhcpd /opt/pkt.py; systemctl stop vt-dhcp.service 2>/dev/null; systemctl reset-failed vt-dhcp.service 2>/dev/null; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
[[ -e /usr/sbin/dhcpd ]] && fail "/usr/sbin/dhcpd exists in this image"
cp "$(readlink -f "$(command -v python3)")" /usr/sbin/dhcpd
cat >/opt/pkt.py <<'PY'
import socket, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0)
time.sleep(2)
PY
systemd-run --quiet --wait --unit vt-dhcp -p PrivateTmp=yes -p ProtectSystem=yes /usr/sbin/dhcpd /opt/pkt.py || fail "service run failed"
sleep 1
json_decisions | grep -q portless_listener && fail "a sandboxed system service at an allowed path was reported: $(V decisions -n 5)"
# Outside a system service (here: below the test's shell, in its own mount
# namespace) the same path earns nothing.
unshare -m /usr/sbin/dhcpd /opt/pkt.py || fail "unshared run failed"
reported() { json_decisions | grep -q portless_listener; }
wait_until 5 reported || fail "the same program outside a service was not reported"
pass
