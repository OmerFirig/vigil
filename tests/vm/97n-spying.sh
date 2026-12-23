#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3S: a program that reads the keyboard or opens the camera is told;
# reading a mouse, listing the devices and the system's own readers are not.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
D=/var/lib/vt-spy; mkdir -p $D # /tmp may be nodev
KBD= OTHER=
for e in /sys/class/input/event*; do
    n=/dev/input/$(basename "$e")
    # Enter, A, Z and the space bar.
    if python3 -c "import sys; w=int((open('$e/device/capabilities/key').read().split() or ['0'])[-1],16); m=1<<28|1<<30|1<<44|1<<57; sys.exit(w&m!=m)"; then KBD=$n; else OTHER=$n; fi
done
[[ -n $KBD && -n $OTHER ]] || fail "no keyboard here: $(cat /sys/class/input/event*/device/name)"
trap 'pkill -9 -u vtspy; vigil_uninstall >/dev/null 2>&1; userdel -r vtspy >/dev/null 2>&1; rm -rf $D' EXIT
useradd -m -G input vtspy
vigil_install enforce desktop
sleep 1
seen() { json_cases | grep -q "$1"; }
as() { runuser -u vtspy -- "$@"; }
ls -l /dev/input >/dev/null
as python3 -c "open('$OTHER','rb').close()" || fail "$OTHER cannot be opened"
udevadm info --query=all --name="$KBD" >/dev/null
systemctl restart systemd-logind
sleep 2
seen keyboard_read && fail "told without a reason: $(V cases)"
start_bg logger runuser -u vtspy -- python3 -c "import time; f=open('$KBD','rb'); time.sleep(303)"
wait_until 6 seen keyboard_read || fail "the keylogger was not found: $(V cases)"
P=$(pgrep -u vtspy -f 'time.sleep\(303\)' | head -1)
[[ -n $P ]] && ! quarantined "$P" || fail "it must go on: a frozen key remapper takes the keyboard with it"
json_decisions | grep -q "$KBD" || fail "the device is not named"
# A copy of the device under another name is the same keyboard.
mknod $D/x c "$((16#$(stat -c %t "$KBD")))" "$((16#$(stat -c %T "$KBD")))"
n() { json_decisions | grep -c keyboard_read; }
before=$(n); python3 -c "open('$D/x','rb').close()"
more() { (($(n) > before)); }
wait_until 6 more || fail "a copy of the device hides it"
# No camera in a VM: the attempt to open one counts.
mknod $D/video0 c 81 0; python3 -c "open('$D/video0','rb')" 2>/dev/null
wait_until 6 seen camera_opened || fail "the camera was not seen: $(V cases)"
V audit | grep -qi "input group" || fail "the audit does not know the input group"
pass
