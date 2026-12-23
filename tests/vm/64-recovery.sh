#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Recovery: a responder crash keeps an open case frozen; panic-off undoes
# everything; stopping the responder thaws; a sensor restart keeps denies;
# vigil.disable=1 starts nothing.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
trap 'stop_fake_nginx; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
attack() { # a fresh file (new inode) each time: earlier denies stay in force
    rm -f /tmp/payload /tmp/payload-link && cp "$(readlink -f "$(command -v sleep)")" /tmp/payload
    ln /tmp/payload /tmp/payload-link   # the inode stays reachable after the quarantine
    fake_nginx payload
    wait_until 5 pgrep -x payload >/dev/null || fail "payload did not start"
    P=$(pgrep -x payload | tail -1)
    # On failure the log keeps what core and the responder saw.
    wait_until 5 quarantined "$P" || { V status; V decisions -n 12; journalctl -u vigil-core -u vigil-responder --no-pager | tail -25; fail "payload not quarantined"; }
}

# 1. Responder crash: the case is still open, so the payload stays frozen.
attack
kill_unit -9 vigil-responder
sleep 4
systemctl is-active --quiet vigil-responder || fail "responder was not restarted"
quarantined "$P" || fail "a responder crash thawed an open case"

# 1b. Another crash by signal: still frozen (OnFailure must not thaw on a
#     crash that systemd restarts).
kill_unit -SEGV vigil-responder
sleep 6
systemctl is-active --quiet vigil-responder || fail "responder not restarted after SIGSEGV"
quarantined "$P" || fail "a crash that systemd restarted thawed an open case"

# 2. panic-off: thawed, deny removed, shadow mode.
V panic-off >/dev/null || fail "panic-off failed"
wait_until 5 bash -c "! grep -q /quarantine/ /proc/$P/cgroup" || fail "panic-off did not thaw"
wait_until 5 /tmp/payload-link 0 || fail "panic-off did not remove the deny"
V status | grep -q "mode: shadow" || fail "panic-off did not switch to shadow"

# 3. Stopping the responder thaws.
V mode enforce >/dev/null
stop_fake_nginx
attack
systemctl stop vigil-responder
quarantined "$P" && fail "stopping the responder left the payload frozen"
systemctl start vigil-responder
sleep 2

# 4. Sensor restart: the responder re-applies the deny.
stop_fake_nginx
attack
/tmp/payload-link 0 2>/dev/null && fail "deny missing before the sensor restart"
old_sensor=$(systemctl show -p MainPID --value vigil-sensor)
kill_unit -9 vigil-sensor
t0=$EPOCHREALTIME
# The new sensor: active with another MainPID (the old one may still be dying).
new_sensor() { local p; p=$(systemctl show -p MainPID --value vigil-sensor); [[ $p != 0 && $p != "$old_sensor" ]] && systemctl is-active --quiet vigil-sensor; }
wait_until 10 new_sensor || fail "sensor was not restarted"
# Denies are released while the sensor is down (by design); the responder
# applies them again once the new sensor serves.
wait_until 15 bash -c '! /tmp/payload-link 0 2>/dev/null' || fail "deny lost after a sensor restart"
echo "deny back $(python3 -c "print(round($EPOCHREALTIME - $t0, 2))") s after the sensor was killed"
# Core must see the new sensor before the next attack: a program started in
# the sensor's load window is only seen in the start-up snapshot (notify).
core_sees_sensor() { local st p; p=$(systemctl show -p MainPID --value vigil-sensor); st=$(V status) && grep -qE "^vigil-sensor +$p " <<<"$st"; }
wait_until 15 core_sees_sensor || fail "core did not reconnect to the new sensor"
sleep 2

# 4b. systemd gives up restarting the responder: everything is released.
stop_fake_nginx
attack
# Kill every new responder until systemd stops restarting it (default limit:
# 5 starts in 10 s). Between restarts MainPID is 0 and nothing is killed.
for _ in $(seq 100); do
    [[ $(systemctl show -p ActiveState --value vigil-responder) == failed ]] && break
    kill_unit -9 vigil-responder 2>/dev/null
    sleep 0.25
done
wait_until 15 bash -c "systemctl show -p ActiveState --value vigil-responder | grep -qx failed" || fail "responder did not reach the start limit"
wait_until 15 bash -c "! grep -q /quarantine/ /proc/$P/cgroup" || fail "a responder that systemd gave up on left processes frozen"
systemctl reset-failed vigil-responder; systemctl start vigil-responder; sleep 2

# 5. Boot switch: every daemon exits 0 without doing anything.
echo "quiet vigil.disable=1" >/tmp/cmdline
for d in vigil-sensor vigil-core vigil-responder; do
    case $d in
        vigil-sensor) out=$("$BIN_DIR/$d" --cmdline-path /tmp/cmdline serve --socket /tmp/x.sock 2>&1) ;;
        *) out=$("$BIN_DIR/$d" --cmdline-path /tmp/cmdline 2>&1) ;;
    esac
    [[ $? -eq 0 && "$out" == *"disabled by vigil.disable=1"* ]] || fail "$d ignored vigil.disable=1: $out"
done
pass
