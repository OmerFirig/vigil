#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3AB: a listed program does not start even once (vigil-execgate), and
# the machine never depends on the gate.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
D=/root/vt-gate; M=/mnt/vtgate
cleanup() {
    trap - EXIT
    systemctl kill -s KILL vigil-execgate 2>/dev/null
    systemctl disable --now vigil-execgate 2>/dev/null
    umount $M 2>/dev/null; rm -rf $D $M /tmp/vt-ran /tmp/never
    vigil_uninstall >/dev/null 2>&1
}
trap cleanup EXIT
mkdir -p $D $M; rm -f /tmp/never; mkfifo /tmp/never
# Without a program: while the gate hangs, not even sleep starts.
nap() { read -r -t "$1" <>/tmp/never; }
vigil_install enforce server
systemctl is-active --quiet vigil-execgate && fail "the gate runs without being asked for"
bad() { printf '#!/bin/bash\necho ran >>/tmp/vt-ran\n# %s\n' "$1" >"$2"; chmod 755 "$2"; }
bad $RANDOM$RANDOM $D/bad
cp "$(command -v sleep)" $D/elf; printf 'x%s' $RANDOM >>$D/elf
for f in $D/bad $D/elf; do printf '%s test malware\n' "$(sha256sum <$f | cut -d' ' -f1)" >>/etc/vigil/hashes.txt; done
systemctl start vigil-execgate || fail "the gate does not start: $(journalctl -u vigil-execgate -n 20 --no-pager)"
gate_log() { journalctl -u vigil-execgate -o cat --no-pager; }
/usr/bin/true && ls / >/dev/null || fail "ordinary programs do not start"

never() { rm -f /tmp/vt-ran; "$@" >/dev/null 2>&1; [[ ! -e /tmp/vt-ran ]] || fail "it ran: $* ($(gate_log | tail -5))"; }
never $D/bad
$D/elf 0.01 2>/dev/null; [[ $? == 126 ]] || fail "the program ran: $(gate_log | tail -5)"
told() { json_decisions | grep '"file_deny"' | grep -qF "$1"; }
wait_until 5 told $D/bad || fail "not told: $(V decisions -n 5; gate_log | tail -5)"
V decisions -n 5 | grep "about to start" || fail "not said how: $(V decisions -n 5)"
# A program known to be clean that becomes something else.
bad other $D/turns; $D/turns; [[ -e /tmp/vt-ran ]] || fail "a clean script did not run"
$D/turns; cat $D/bad >$D/turns; never $D/turns
# A file system mounted later.
mount -t tmpfs tmpfs $M; nap 0.5; cp $D/bad $M/x; never $M/x
# Another file under a system program's name, in a view of its own.
never unshare -m bash -c "mount --bind $D/bad /usr/bin/id && /usr/bin/id"
/usr/bin/id >/dev/null || fail "id itself was refused"

# Undone: refused again, until the owner allows the file.
id=$(V actions | grep '^l-.*active' | head -1 | cut -d' ' -f1); V undo "$id" >/dev/null; nap 1
never $D/bad
"$BIN_DIR/vigil" signatures allow $D/bad >/dev/null || fail "cannot be allowed"
for a in $(V actions | grep '^l-.*active' | cut -d' ' -f1); do V undo "$a" >/dev/null; done; nap 1.5
rm -f /tmp/vt-ran; $D/bad; [[ -e /tmp/vt-ran ]] || fail "allowed, and still refused: $(gate_log | tail -5)"

# Shadow mode and a stopped core: everything starts.
V mode shadow >/dev/null; $D/elf 0.01 || fail "refused in shadow mode"
V mode enforce >/dev/null; systemctl stop vigil-core
$D/elf 0.01 || fail "refused without core"
systemctl start vigil-core

# What it costs, once a program is known.
t() { local a=${EPOCHREALTIME/./} i; for ((i = 0; i < 300; i++)); do /usr/bin/true; done; echo $(((${EPOCHREALTIME/./} - a) / 300)); }
t >/dev/null; with=$(t); systemctl stop vigil-execgate; without=$(t); systemctl start vigil-execgate
echo "one start: $with us with the gate, $without us without"
(( with < without + 400 )) || fail "too slow"

# A gate that hangs is ended by its watchdog. systemd cannot do it: it waits
# for the programs it starts itself, as here.
systemctl show -p MainPID --value vigil-execgate >$D/pid; read -r P <$D/pid
cp /usr/bin/true $D/fresh
systemd-run -q --on-active=1 --unit=vt-stuck /usr/bin/true
a=${EPOCHREALTIME/./}; kill -STOP "$P"; nap 1.5; $D/fresh || fail "a program was refused by a gate that hangs"
s=$(((${EPOCHREALTIME/./} - a) / 1000000)); echo "a gate that hangs: programs start again after $s s"
(( s < 10 )) || fail "the machine stood still for $s s"
back() { systemctl is-active --quiet vigil-execgate; }
wait_until 15 back || fail "the gate did not come back"
pass "a listed program does not start even once"
