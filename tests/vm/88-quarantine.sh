#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# File quarantine (phase 2G), enforce mode, server profile: a payload a
# server runs from /tmp is frozen, denied and taken out of /tmp into the
# responder's root-only store; undo puts it back with its mode.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
trap 'stop_fake_nginx; rm -f /etc/vt-payload3 /tmp/vt-d; rm -rf /tmp/vt-d.old; for u in vt-ptmp vt-c1; do systemctl stop $u.service 2>/dev/null; systemctl reset-failed $u.service 2>/dev/null; done; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
rm -f /tmp/payload && cp "$(readlink -f "$(command -v sleep)")" /tmp/payload && chmod 0751 /tmp/payload
sum=$(sha256sum /tmp/payload | cut -d' ' -f1)
fake_nginx payload
wait_until 5 pgrep -x payload >/dev/null || fail "payload did not start"
gone() { [[ ! -e /tmp/payload ]]; }
wait_until 5 gone || fail "the payload was not taken out of /tmp: $(V actions)"
grep -q "quarantine /tmp/payload" <<<"$(V actions)" || fail "the action list lacks the quarantine: $(V actions)"
stored=$(ls /var/lib/vigil-responder/quarantine/ | head -1)
[[ -n $stored ]] || fail "nothing in the quarantine store"
f=/var/lib/vigil-responder/quarantine/$stored
[[ $(stat -c '%a %U' "$f") == "400 root" ]] || fail "store file: $(stat -c '%a %U' "$f")"
[[ $(stat -c '%a' /var/lib/vigil-responder/quarantine) == 700 ]] || fail "store directory is not 0700"
[[ $(sha256sum "$f" | cut -d' ' -f1) == "$sum" ]] || fail "the stored copy differs"
CASE=$(json_cases | python3 -c 'import json,sys; print([c["id"] for l in sys.stdin for c in json.loads(l)["cases"] if "exec_from_tmp_by_service" in c["rules"]][0])')
out=$(V undo --case "$CASE" 2>&1) || fail "undo failed: $out"
back() { [[ -f /tmp/payload ]]; }
wait_until 5 back || fail "undo did not put the payload back"
[[ $(stat -c '%a' /tmp/payload) == 751 ]] || fail "mode not restored: $(stat -c '%a' /tmp/payload)"
[[ $(sha256sum /tmp/payload | cut -d' ' -f1) == "$sum" ]] || fail "restored content differs"
wait_until 5 /tmp/payload 0 || fail "the restored payload cannot run"
[[ -z "$(ls /var/lib/vigil-responder/quarantine/)" ]] || fail "the store still holds the file after undo"
stop_fake_nginx

# A service with PrivateTmp sees its own /tmp: the path is resolved in its
# mount namespace (review I2).
systemd-run --quiet --unit vt-ptmp -p PrivateTmp=yes /bin/sh -c 'cp "$(readlink -f "$(command -v sleep)")" /tmp/payload2 && exec /tmp/payload2 300' \
    || fail "could not start the PrivateTmp service"
hostpath() { ls -d /tmp/systemd-private-*-vt-ptmp.service-*/tmp 2>/dev/null | head -1; }
taken2() { local d; d=$(hostpath); [[ -n $d && ! -e $d/payload2 ]] && grep -q "quarantine /tmp/payload2" <<<"$(V actions)"; }
wait_until 10 taken2 || fail "the PrivateTmp payload was not quarantined: $(V actions); $(ls -la "$(hostpath)"); $(journalctl -u vigil-responder --no-pager -n 8 2>&1); $(getenforce 2>/dev/null); $(V --json decisions -n 80 2>&1 | grep -i -E "error|quarant" | grep -v "\"error\":null" | tail -4 | cut -c1-700)"
systemctl stop vt-ptmp.service 2>/dev/null; systemctl reset-failed vt-ptmp.service 2>/dev/null

# A symlinked directory on the way is never followed (review C1): a
# payload under /tmp/vt-d/, then /tmp/vt-d replaced by a link to /etc, then
# undo: nothing may be written into /etc.
rm -rf /tmp/vt-d /tmp/vt-d.old && mkdir /tmp/vt-d && cp "$(readlink -f "$(command -v sleep)")" /tmp/vt-d/vt-payload3
# Through a shell: SELinux (Fedora) refuses systemd a direct exec of a /tmp
# file (status 203/EXEC); the shell's exec is what Vigil judges.
systemd-run --quiet --unit vt-c1 /bin/sh -c 'exec /tmp/vt-d/vt-payload3 300' || fail "could not start vt-c1"
taken3() { [[ ! -e /tmp/vt-d/vt-payload3 ]]; }
wait_until 10 taken3 || fail "vt-payload3 was not quarantined: $(V actions); $(systemctl status vt-c1.service --no-pager 2>&1 | head -12); $(V decisions -n 6 2>&1 | tail -6)"
mv /tmp/vt-d /tmp/vt-d.old && ln -s /etc /tmp/vt-d
C3=$(json_cases | python3 -c 'import json,sys; print([c["id"] for l in sys.stdin for c in json.loads(l)["cases"] if "exec_from_tmp_by_service" in c["rules"]][-1])')
V undo --case "$C3" >/dev/null 2>&1
[[ -e /etc/vt-payload3 ]] && { rm -f /etc/vt-payload3; fail "the restore wrote through a symlinked directory into /etc"; }
rm -f /tmp/vt-d; systemctl stop vt-c1.service 2>/dev/null; systemctl reset-failed vt-c1.service 2>/dev/null
pass
