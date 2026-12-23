#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Root without systemd cannot freeze, kill or starve Vigil through its cgroup,
# limits or priority, nor thaw what Vigil froze. A daemon moved away and
# frozen is told and started again.
source "$(dirname "$0")/lib.sh"
trap 'vigil_uninstall; systemctl kill -s KILL vt-pay 2>/dev/null; rm -f /tmp/vt-pay' EXIT
vigil_install enforce server
export LC_ALL=C
pid_of() { systemctl show -p MainPID --value "$1"; }
C=/sys/fs/cgroup/vigil.slice
said() { local j; j=$(journalctl -u vigil-sensor --no-pager) && grep -q "protecting pid $1\$" <<<"$j"; }
protected() { said "$(pid_of vigil-core)" && said "$(pid_of vigil-responder)"; }
wait_until 15 protected || fail "the daemons are not protected"
# systemd still starts them while the sensor guards their cgroups (systemd 255
# sends a program of its own ahead).
systemctl restart vigil-responder vigil-core || fail "restart failed"
wait_until 15 protected || fail "not protected after a restart"
wait_until 15 test -e $C/vigil-scan.service/memory.max || fail "the scanner did not come back"
for f in $C/cgroup.freeze $C/cgroup.kill $C/cpu.max $C/vigil-core.service/cgroup.freeze $C/vigil-sensor.service/cgroup.kill $C/vigil-responder.service/cgroup.procs $C/vigil-scan.service/memory.max; do
    [[ -e $f ]] || fail "no $f"
    (echo 1 >"$f") 2>/dev/null && fail "$f can be written"
done
mkdir -p /tmp/cg2 && mount -t cgroup2 none /tmp/cg2
(echo 1 >/tmp/cg2/vigil.slice/cgroup.freeze) 2>/dev/null && fail "through another mount"
umount /tmp/cg2
cat $C/cgroup.procs $C/vigil-core.service/cgroup.freeze >/dev/null || fail "reading is refused"
core=$(pid_of vigil-core)
prlimit --pid "$core" --cpu=1:1 2>/dev/null && fail "limits can be changed"
prlimit --pid "$core" >/dev/null || fail "limits cannot be read"
renice -n 19 -p "$core" >/dev/null 2>&1 && fail "renice"
chrt -i -p 0 "$core" 2>/dev/null && fail "chrt"
ionice -c 3 -p "$core" 2>/dev/null && fail "ionice"
[[ $(pid_of vigil-core) == "$core" ]] || fail "core was restarted"
# Nor a root service that names systemd's own helper as its /proc/self/exe.
if [[ -e /usr/lib/systemd/systemd-executor ]]; then
    install -m 644 "$(dirname "$0")/fixtures/disguise.py" /run/vt-disguise.py
    # Through a shell: Fedora's SELinux refuses systemd a direct exec of ld.so,
    # and a descriptor of a file in /tmp (hence the cat).
    echo "exec /lib64/ld-linux-x86-64.so.2 $(readlink -f "$(command -v python3)") /run/vt-disguise.py /usr/lib/systemd/systemd-executor \"open('$C/cpu.max', 'w').write('max'); print('written')\"" >/run/vt-disguise.sh
    systemd-run -q --wait --pipe sh /run/vt-disguise.sh 2>&1 | cat >/tmp/vt-disguise.log
    rm -f /run/vt-disguise.py /run/vt-disguise.sh
    grep -q "exe is /usr/lib/systemd/systemd-executor" /tmp/vt-disguise.log || fail "no disguise: $(cat /tmp/vt-disguise.log)"
    grep -q written /tmp/vt-disguise.log && fail "a service disguised as systemd's helper writes Vigil's limits"
fi
told() { json_decisions | grep vigil_tamper | grep -q "control file of Vigil"; }
wait_until 5 told || fail "not told: $(V decisions -n 5)"
# Other cgroups are none of Vigil's business.
mkdir -p /sys/fs/cgroup/vt-other && echo 1 >/sys/fs/cgroup/vt-other/cgroup.freeze || fail "another cgroup is refused"
echo 0 >/sys/fs/cgroup/vt-other/cgroup.freeze

# What Vigil froze stays frozen.
cp /bin/sleep /tmp/vt-pay
systemd-run -q --unit=vt-pay --property=Type=exec sh -c 'exec /tmp/vt-pay 300' || true
frozen() { compgen -G "$C/vigil-responder.service/quarantine/*/cgroup.freeze" >/dev/null; }
wait_until 10 frozen || fail "the payload was not frozen: $(V decisions -n 3)"
f=$(compgen -G "$C/vigil-responder.service/quarantine/*/cgroup.freeze" | head -1)
(echo 0 >"$f") 2>/dev/null && fail "anyone can thaw a payload"
V panic-off >/dev/null; gone() { ! frozen; }
wait_until 10 gone || fail "Vigil cannot thaw it either: $(for q in "$C"/vigil-responder.service/quarantine/*/; do echo "$q frozen=$(cat "$q/cgroup.freeze") pids=$(tr '\n' ' ' <"$q/cgroup.procs")"; done; V status | head -3; V actions; V decisions -n 6; journalctl -u vigil-responder -u vigil-core --no-pager -o short-precise | tail -15)"
systemctl stop vt-pay 2>/dev/null

# Systemd still does what it must: limits, stop (which thaws), start.
systemctl set-property --runtime vigil-core.service CPUWeight=90 || fail "systemd is refused"
# The way that no hook can refuse: another cgroup, frozen there. (Where the
# cpuset controller looks at every move, as on Linux 6.1, that is refused too.)
sensor=$(pid_of vigil-sensor)
if (echo "$sensor" >/sys/fs/cgroup/vt-other/cgroup.procs) 2>/dev/null; then
    moved() { json_decisions | grep vigil_tamper | grep -q "moving pid $sensor out"; }
    wait_until 5 moved || fail "the move was not told"
    echo 1 >/sys/fs/cgroup/vt-other/cgroup.freeze
    silent() { json_decisions | grep -q sensor_silent; }
    wait_until 60 silent || fail "nobody noticed that the sensor is silent"
    back() { local p; p=$(pid_of vigil-sensor); [[ $p =~ ^[1-9] && $p != "$sensor" ]]; }
    wait_until 60 back || fail "the frozen sensor was not started again"
    alive() { V events -n 50 --json | grep -q '"type":"exec"' && [[ $(V status) == *sensor* ]]; }
    wait_until 20 alive || fail "no events after the restart"
else
    echo 'the move is refused here'
fi
systemctl stop vigil-sensor vigil-core vigil-responder || fail "systemctl stop failed"
refused=$(journalctl -b --no-pager -u 'vigil-*' | grep 219/CGROUP | head -3); [[ -z $refused ]] || fail "systemd was refused: $refused"
systemctl reset-failed; rmdir /sys/fs/cgroup/vt-other 2>/dev/null
pass
