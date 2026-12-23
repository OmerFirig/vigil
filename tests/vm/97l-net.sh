#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# `vigil net`: who talks to where, and the owner's block of one program,
# through every daemon: in shadow mode, after restarts and after an upgrade.
. "$(dirname "$0")/lib.sh"
P=/usr/local/bin/vt-client
cleanup_net() { rm -f $P /usr/local/bin/vt-loader; vigil_uninstall; }
trap cleanup_net EXIT
vigil_install shadow desktop
real=$(readlink -f "$(command -v curl)"); cp "$real" $P
me=$(ip -4 route get 10.0.2.2 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
start_bg web python3 -m http.server 7003
wait_until 10 curl -s -o /dev/null "http://127.0.0.1:7003/" || fail "no web server"
try() { "$P" -s -m 3 -o /dev/null "http://$1:7003/"; }
try "$me" || fail "the client does not work"
shown() { [[ $(V net) == *"$P"*"$me tcp/7003"* ]]; }
wait_until 5 shown || fail "not in the list: $(V net)"
V net block $P >/dev/null || fail "block refused"
off() { ! try "$me"; }
wait_until 5 off || fail "not kept off: $(V actions)"
try 127.0.0.1 || fail "the machine itself is out of reach"
curl -s -m 3 -o /dev/null "http://$me:7003/" || fail "another program is kept off too"
sh -c "exec $P -s -m 3 -o /dev/null http://$me:7003/" && fail "through a shell"
[[ $(V net) == *"$P  [kept off the network]"* && $(V actions) == *"keep $P off the network"* ]] || fail "not shown: $(V net); $(V actions)"
V net block $P >/dev/null 2>&1 && fail "blocked twice"
V net block /usr/lib/systemd/systemd >/dev/null 2>&1 && fail "systemd blocked"
su nobody -s /bin/sh -c "$BIN_DIR/vigil net allow $P" >/dev/null 2>&1 && fail "anyone may allow"
for u in vigil-sensor vigil-core vigil-responder; do
    systemctl restart $u
    wait_until 20 off || fail "back on the network after a restart of $u"
    wait_until 20 sh -c "'$BIN_DIR/vigil' net | grep -q 'kept off'" || fail "forgotten after a restart of $u: $(V net)"
done
# An upgrade writes another file.
cp "$real" $P.new; mv $P.new $P
"$P" --version >/dev/null; wait_until 5 off || fail "the new version is on the network"
V net allow $P >/dev/null || fail "allow refused"
on() { try "$me"; }
wait_until 5 on || fail "still kept off: $(V actions)"
[[ $(V net) != *"kept off"* ]] || fail "still shown: $(V net)"
V net block $P >/dev/null; wait_until 5 off || fail "second block"
V panic-off >/dev/null; wait_until 5 on || fail "panic-off does not lift it"
# A blocked program cannot free itself by naming another as /proc/self/exe.
Y=/usr/local/bin/vt-loader; py=$(readlink -f "$(command -v python3)")
cp "$(readlink -f /lib64/ld-linux-x86-64.so.2)" $Y; chmod 755 $Y
as_other() { "$Y" "$py" "$(dirname "$0")/fixtures/disguise.py" "$real" "import socket; socket.create_connection(('$me', 7003), 3); print('connected')" 2>&1; }
got=$(as_other); [[ $got == *"exe is $real"*connected* ]] || fail "the disguise does not work: $got"
V net block $Y >/dev/null || fail "block of $Y refused"
y_off() { ! "$Y" "$py" -c "import socket; socket.create_connection(('$me', 7003), 3)" 2>/dev/null; }
wait_until 5 y_off || fail "$Y not kept off"
got=$(as_other); [[ $got == *"exe is $real"* && $got != *connected* ]] || fail "disguised, it is on the network: $got"
V net allow $Y >/dev/null; rm -f $Y
out=$(V tui --dump network) || fail "no network page: $out"
grep -q "/" <<<"$out" && grep -qi "network" <<<"$out" || fail "the page is empty: $out"
pass
