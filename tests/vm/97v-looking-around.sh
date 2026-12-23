#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3W: an intruder in a service looks for other machines, asks the cloud
# for keys, starts a program through its loader and schedules a job.
source "$(dirname "$0")/lib.sh"
trap 'vigil_uninstall >/dev/null 2>&1; userdel -rf vtlook 2>/dev/null; rm -rf /opt/vtlook /tmp/vtprog; ip addr del 169.254.169.254/32 dev lo 2>/dev/null; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p"; kill -9 "$p"; done 2>/dev/null' EXIT
useradd -m vtlook; mkdir -p /opt/vtlook; netns_client
ip addr add 169.254.169.254/32 dev lo; start_bg cloud python3 -m http.server 80 --bind 169.254.169.254 --directory /opt/vtlook
vigil_install shadow server
said() { json_decisions | python3 -c '
import json, sys
print(" ".join(sorted({s["id"] for l in sys.stdin for s in json.loads(l)["record"].get("signals") or []})))'; }
svc() { systemd-run --quiet --wait --collect -p User=vtlook "$@"; }
expect() { heard() { [[ " $(said) " == *" $1 "* ]]; }; wait_until 8 heard "$1" || fail "$1 was silent: $(said)"; }
cat >/opt/vtlook/look.py <<'P'
import socket, sys
for i in range(1, int(sys.argv[1])):
    s = socket.socket(); s.settimeout(0.003)
    try: s.connect((f"10.99.0.{i}", 22))
    except OSError: pass
P
svc python3 /opt/vtlook/look.py 40; sleep 1.5
[[ " $(said) " != *network_sweep* ]] || fail "forty machines are no sweep"
svc python3 /opt/vtlook/look.py 120; expect network_sweep
curl -s -m 2 http://169.254.169.254/ >/dev/null; sleep 1.5
[[ " $(said) " != *cloud_keys_asked* ]] || fail "a person who asks the cloud was reported"
svc curl -s -m 2 http://169.254.169.254/ >/dev/null; expect cloud_keys_asked
cp /bin/true /tmp/vtprog; ld=$(ls /lib64/ld-linux-x86-64.so.2 /lib/ld-linux-x86-64.so.2 2>/dev/null | head -1)
svc sh -c "$ld /tmp/vtprog"; expect exec_from_tmp_by_service
[[ " $(said) " != *start_added_by_service* ]] || fail "nobody scheduled anything yet"
systemd-run --quiet --wait --collect sh -c "systemctl enable systemd-timesyncd.service || systemctl enable chronyd.service; true"
expect start_added_by_service
# A tunnel the administrator made a service is started by systemd itself.
T="-o BatchMode=yes -o ConnectTimeout=1 -o StrictHostKeyChecking=no x@10.99.0.2"
svc ssh -N -R 2222:localhost:22 $T; svc sh -c "ssh $T ls -R /srv; true"; sleep 1.5
[[ " $(said) " != *tunnel_by_service* ]] || fail "an administrator's tunnel, or a remote ls -R, was reported"
svc sh -c "ssh -N -R 2222:localhost:22 $T; true"; expect tunnel_by_service
pass "looking around, asking for keys, scheduling and tunnels are told"
