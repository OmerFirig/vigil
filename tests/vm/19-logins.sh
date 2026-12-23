#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3H: a client on a public address guesses passwords at a real sshd.
# Vigil keeps the address out for a while, an established session goes on,
# undo lets it in again, and a login after many failures raises an alarm.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
D=/tmp/vt-ssh
cleanup() {
    trap - EXIT
    [[ -s $D/pid ]] && kill "$(cat $D/pid)" 2>/dev/null
    userdel -rf vtlogin 2>/dev/null
    rm -rf "$D"
    netns_cleanup
    vigil_uninstall >/dev/null 2>&1
    for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done
}
trap cleanup EXIT
rm -rf /var/lib/vigil-logins
netns_client
R=203.0.113.9
ip addr add 203.0.113.1/24 dev vhost0 && ip -n vclient addr add $R/24 dev vcl0 || fail "could not add the public stand-in address"

mkdir -p "$D" /run/sshd && chmod 755 "$D"
useradd -m -s /bin/bash vtlogin && echo 'vtlogin:right-one' | chpasswd || fail "could not make the test user"
ssh-keygen -q -t ed25519 -N '' -f "$D/host" && ssh-keygen -q -t ed25519 -N '' -f "$D/key" || fail "ssh-keygen"
cp "$D/key.pub" "$D/authorized"
cat >"$D/conf" <<E2
Port 2299
HostKey $D/host
PidFile $D/pid
PasswordAuthentication yes
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
AuthorizedKeysFile $D/authorized
MaxAuthTries 6
E2
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
# Newer versions slow such clients down themselves; the test is about Vigil.
echo "PerSourcePenalties no" >>"$D/conf"
"$SSHD" -t -f "$D/conf" 2>/dev/null || sed -i '/PerSourcePenalties/d' "$D/conf"
"$SSHD" -f "$D/conf" || fail "sshd did not start"
# After sshd: a port opened later would be closed on a server.
vigil_install enforce server
trap cleanup EXIT
systemctl is-active --quiet vigil-logins || fail "vigil-logins does not run: $(journalctl -u vigil-logins -n 20 --no-pager)"
printf '#!/bin/sh\necho "$VT_PASS"\n' >"$D/ask" && chmod 755 "$D/ask"
OPTS=(-p 2299 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 -o LogLevel=ERROR)
login() { # <password>
    VT_PASS=$1 SSH_ASKPASS=$D/ask SSH_ASKPASS_REQUIRE=force DISPLAY=x timeout 15 ip netns exec vclient \
        ssh "${OPTS[@]}" -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=3 vtlogin@203.0.113.1 true </dev/null 2>/dev/null
}
reach_from() { ip netns exec vclient python3 -c "
import socket
s = socket.socket(); s.settimeout(2); s.bind(('$1', 0)); s.connect(('203.0.113.1', 2299))" 2>/dev/null; }
reach() { reach_from "$R"; }
reach || fail "sshd is not reachable before the test"

# Six wrong passwords, then the right one: allowed, but worth an alarm.
login wrong; login wrong
login right-one || fail "the right password was refused: $(journalctl -t sshd -t sshd-session -n 10 --no-pager)"
alarmed() { json_decisions | grep -q '"login_after_failures"'; }
wait_until 10 alarmed || fail "no alarm for the login after failures: $(journalctl -u vigil-logins -n 5 --no-pager; journalctl -t sshd -t sshd-session -n 20 --no-pager)"
# That login made the address a known one: guesses from it only warn.
for _ in 1 2 3 4; do login wrong; done
warned() { json_decisions | grep -q '"login_brute_force"'; }
wait_until 10 warned || fail "no warning about a known address: $(V decisions -n 5)"
reach || fail "a known address was kept out"

# A stranger, with a connection of its own that is open the whole time.
R2=203.0.113.77
ip -n vclient addr add $R2/24 dev vcl0
OPTS+=(-b "$R2")
start_bg open ip netns exec vclient python3 -c "
import socket, time
s = socket.socket(); s.bind(('$R2', 0)); s.connect(('203.0.113.1', 2299)); print('up', flush=True); time.sleep(300)"
wait_for_log /tmp/open.log up 5 || fail "no open connection"
reach2() { reach_from "$R2"; }
closed2() { ! reach2; }
reach2 || fail "the second address cannot connect"
for _ in 1 2 3 4; do login wrong; done
wait_until 10 closed2 || fail "the guessing address still gets in: $(V decisions -n 5; journalctl -u vigil-logins -n 5 --no-pager)"
reach || fail "another address was blocked too"
json_decisions | grep '"login_block"' | grep -q "$R2" || fail "no login_block record: $(V decisions -n 5)"
# This host can still talk to it.
start_bg srv ip netns exec vclient python3 -c "
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('$R2', 4444)); s.listen(8)
while True: s.accept()"
sleep 1
python3 -c "import socket; socket.create_connection(('$R2', 4444), timeout=3)" || fail "answers of the kept-out address do not come in"
id=$(json_decisions | grep '"login_block"' | grep -oE '"l-[0-9]+-0"' | tail -1 | tr -d '"')
[[ $id == l-* ]] || fail "no action id: $id"
V undo "$id" >/dev/null || fail "undo failed"
wait_until 10 reach2 || fail "still kept out after undo"

# A forged line by a user changes nothing.
runuser -u nobody -- bash -c 'for i in $(seq 15); do logger -t sshd "Failed password for root from 198.51.100.5 port $i ssh2"; done'
sleep 2
json_decisions | grep -q 198.51.100.5 && fail "a forged log line was believed"
pass
