#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Packaging: install starts three units in shadow mode, core survives a
# sensor restart, the core unit is sandboxed, uninstall leaves nothing.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
out=$(setpriv --reuid=65534 --regid=65534 --clear-groups "$BIN_DIR/vigil" doctor 2>&1) || fail "doctor failed in the VM: $out"
grep -q "^ok   bpf_lsm" <<<"$out" || fail "doctor does not see the BPF LSM: $out"
vigil_install shadow server
for u in vigil-sensor vigil-responder vigil-core; do
    systemctl is-active --quiet "$u" || fail "$u not active: $(journalctl -u "$u" -n 20 --no-pager)"
done
V status >/tmp/status.txt || fail "vigil status failed"
grep -q "mode: shadow" /tmp/status.txt || fail "not in shadow mode: $(cat /tmp/status.txt)"
sleep 2; V status >/tmp/status.txt
for p in vigil-core vigil-sensor vigil-responder; do
    grep -q "^$p " /tmp/status.txt || fail "$p missing from status: $(cat /tmp/status.txt)"
done
out=$(setpriv --reuid=65534 --regid=65534 --clear-groups "$BIN_DIR/vigil" status 2>&1)
grep -q "vigil-view" <<<"$out" || fail "non-root status not refused: $out"

exposure=$(systemd-analyze security vigil-core.service 2>/dev/null | grep "Overall exposure level" | grep -oE '[0-9]+\.[0-9]+' | head -1)
echo "vigil-core exposure: $exposure"
awk -v e="$exposure" 'BEGIN { exit !(e != "" && e <= 5.0) }' || fail "vigil-core exposure $exposure > 5.0"
systemd-analyze verify /etc/systemd/system/vigil-core.service /etc/systemd/system/vigil-sensor.service \
    /etc/systemd/system/vigil-responder.service 2>&1 | grep -iE "error|unknown" && fail "unit files do not verify"

systemctl restart vigil-sensor
sensor_listed() { local st; st=$(V status) && grep -q "^vigil-sensor " <<<"$st"; }
sleep 1
for _ in $(seq 50); do sensor_listed && break; sleep 0.2; done
sensor_listed || fail "core did not reconnect to the restarted sensor"
log=$(journalctl -u vigil-core --no-pager); grep -q "sensor connected" <<<"$log" || fail "no reconnect log"

# A reinstall would restart the responder and release containment: refused
# while actions are active, unless --force.
mkdir -p /var/lib/vigil-responder/undo && echo '{}' >/var/lib/vigil-responder/undo/a-test.json
out=$(bash /opt/vigil/packaging/install.sh --bin-dir "$BIN_DIR" --in-place --profile server 2>&1) && fail "reinstall with active actions was not refused"
grep -q "active" <<<"$out" || fail "unclear refusal: $out"
rm -f /var/lib/vigil-responder/undo/a-test.json
# Shipped config files: an unedited one is updated on reinstall, an edited
# one is kept and the new version written next to it (.new).
echo "# from an older release" >>/etc/vigil/watch.toml && cp /etc/vigil/watch.toml /etc/vigil/.shipped/watch.toml
echo "# the owner's edit" >>/etc/vigil/ports.toml
# Reinstall with an explicit mode wins over a runtime switch (state.json),
# whatever the spacing of the mode line.
V mode enforce >/dev/null || fail "mode enforce"
sed -i 's/^mode = .*/  mode="enforce"/' /etc/vigil/vigil.toml
bash /opt/vigil/packaging/install.sh --bin-dir "$BIN_DIR" --in-place --mode shadow --profile server >/tmp/reinstall.log 2>&1 || fail "reinstall: $(tail -5 /tmp/reinstall.log)"
for _ in $(seq 50); do st=$(V status 2>/dev/null) && grep -q "^vigil-sensor " <<<"$st" && break; sleep 0.2; done
V status | grep -q "mode: shadow" || fail "reinstall with --mode shadow came up in: $(V status | head -1)"
cmp -s /etc/vigil/watch.toml /opt/vigil/packaging/etc/watch.toml || fail "an unedited watch.toml was not updated"
[[ -e /etc/vigil/watch.toml.old ]] || fail "no watch.toml.old"
grep -q "the owner's edit" /etc/vigil/ports.toml || fail "an edited ports.toml was replaced"
cmp -s /etc/vigil/ports.toml.new /opt/vigil/packaging/etc/ports.toml || fail "no ports.toml.new next to the edited file"
systemctl show -p OnFailure --value vigil-responder | grep -q vigil-thaw.service || fail "OnFailure thaw unit missing"
vigil_uninstall >/tmp/uninstall.log 2>&1 || fail "uninstall failed: $(cat /tmp/uninstall.log)"
for _ in $(seq 25); do pgrep -x "vigil-(sensor|core|responder)" >/dev/null || break; sleep 0.2; done
left=$(pgrep -a -x "vigil-(sensor|core|responder)") && fail "vigil processes left after uninstall: $left"
[[ ! -e /run/vigil ]] || fail "/run/vigil left behind"
pass
