#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Does a daemon grow for ever? Everything that is remembered by name gets a
# new name all the time: programs, services, containers' cgroups, addresses,
# DNS names, files, cases. Prints the memory of each daemon every minute.
#   soak-memory.sh [minutes]
source "$(dirname "$0")/lib.sh"
MIN=${1:-15}
chmod 755 /opt/vigil /opt/vigil/bin
netns_client
# The made-up addresses must not leave the VM: QEMU's user network runs in the
# thread that also serves the disk, and thousands of connections stop both.
ip route add blackhole 10.99.0.0/16
vigil_install enforce server --scan-before-start
sleep 10
cat >/tmp/net.py <<'P'
import os, random, socket, struct, time
n = 0
def dns(name):
    q = struct.pack(">HHHHHH", n & 0xffff, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\1\0\1"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(q, ("10.99.0.2", 53)); s.close()
while True:
    n += 1
    dns(f"h{n}.d{n % 5000}.example.com")
    s = socket.socket(); s.setblocking(False)
    try: s.connect((f"10.99.{n // 250 % 250}.{n % 250 + 1}", 1000 + n % 50000))
    except OSError: pass
    s.close()
    if n % 50 == 0:
        l = socket.create_server(("127.0.0.1", 20000 + n % 20000)); l.close()
    time.sleep(0.003)
P
start_bg net python3 /tmp/net.py
files() { local i=0; mkdir -p /root/vtm; while :; do i=$((i + 1)); cp /usr/bin/true "/root/vtm/p$i"; "/root/vtm/p$i"; echo x >/tmp/f$i; chmod 600 /tmp/f$i; rm -f "/root/vtm/p$i" /tmp/f$i; sleep 0.02; done; }
units() { local i=0; while :; do i=$((i + 1)); systemd-run -q --collect --wait --unit=vtm-$i sh -c "cp /usr/bin/true /tmp/b$i; /tmp/b$i; rm -f /tmp/b$i" 2>/dev/null; sleep 0.3; done; }
starts() { local i=0; while :; do i=$((i + 1)); echo "# $i" >/etc/cron.d/vtm-$i; rm -f /etc/cron.d/vtm-$i; sleep 0.2; done; }
start_bg files files; start_bg units units; start_bg starts starts
rss() { local p; p=$(systemctl show -p MainPID --value "$1"); [[ $p == 0 ]] && echo - || awk '/^VmRSS/{print $2}' /proc/$p/status; }
health() { V --json status 2>/dev/null | python3 -c 'import json, sys
s = json.loads(sys.stdin.readline() or "{}").get("status") or {}
print("lag", s.get("lag_ms"), "ms, lost", s.get("drops"), s.get("drops_critical"), ", cases", s.get("open_cases"), ",", int(s.get("events_per_sec", -1)), "events/s")'; }
printf 'min   sensor   core responder    scan   gate  slice    log (MiB)\n'
for ((m = 0; m <= MIN; m++)); do
    s=$EPOCHREALTIME; h=$(health); e=$EPOCHREALTIME
    printf '%3d %8s %6s %7s %9s %6s %6s %6s   %s, answered in %d ms\n' $m "$(rss vigil-sensor)" "$(rss vigil-core)" "$(rss vigil-responder)" "$(rss vigil-scan)" "$(rss vigil-execgate)" \
        $(($(</sys/fs/cgroup/vigil.slice/memory.current) >> 20)) "$(du -sm /var/lib/vigil | cut -f1)" "$h" $(((${e/[.,]/} - ${s/[.,]/}) / 1000))
    sleep 60
done
echo "Vigil had to wait for its processor share: $(awk '/^nr_periods/{p=$2} /^nr_throttled/{t=$2} END{print t" of "p" periods"}' /sys/fs/cgroup/vigil.slice/cpu.stat)"
echo "starts let through because the gate was late: $(journalctl -u vigil-execgate --no-pager | grep -c deadline_allow)"
systemctl show -p NRestarts vigil-core vigil-sensor vigil-responder vigil-scan vigil-execgate | grep -v "^$" | tr '\n' ' '; echo
V actions | awk '{print $3}' | sort | uniq -c
