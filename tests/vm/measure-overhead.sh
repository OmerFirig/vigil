#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# What Vigil costs: the same work without and with it, taking turns, and the
# memory and processor time of its services. Not part of the suite:
#   vm/up.sh <vm>, copy bin/ tests/ packaging/ to /opt/vigil, run as root.
source "$(dirname "$0")/lib.sh"
cat >/tmp/work.py <<'P'
import os, socket, statistics, sys, time
def spawn(n):
    for _ in range(n): os.waitpid(os.posix_spawn("/bin/true", ["true"], {}), 0)
def files(n):
    for _ in range(n): os.close(os.open("/etc/hostname", os.O_RDONLY))
def write(n):
    for i in range(n):
        fd = os.open("/tmp/vt-w", os.O_CREAT | os.O_WRONLY, 0o600); os.write(fd, b"x"); os.close(fd); os.unlink("/tmp/vt-w")
def connect(n):
    l = socket.create_server(("127.0.0.1", 0)); a = l.getsockname()
    for _ in range(n):
        c = socket.create_connection(a); l.accept()[0].close(); c.close()
def udp(n):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for _ in range(n): s.sendto(b"x" * 100, ("127.0.0.1", 9999))
for name, f, n in (("spawn", spawn, 300), ("open", files, 20000), ("write", write, 5000), ("connect", connect, 1000), ("udp", udp, 20000)):
    best = []
    for _ in range(5):
        t = time.perf_counter(); f(n); best.append((time.perf_counter() - t) / n * 1e6)
    print(name, round(statistics.median(best), 2))
P
work() { python3 /tmp/work.py | sed "s/^/$1 /"; }
rm -f /tmp/res
for turn in 1 2 3; do
    work off >>/tmp/res
    vigil_install enforce server >/dev/null; sleep 5
    work on >>/tmp/res
    if [[ $turn == 3 ]]; then
        echo "idle for 60 s"
        cpu() { awk '/usage_usec/{print $2}' /sys/fs/cgroup/vigil.slice/cpu.stat; }
        sleep 20; a=$(cpu); sleep 60; b=$(cpu)
        echo "cpu idle: $(((b - a) / 6000)) hundredths of a percent of one CPU (with one look for hidden things)"
        for u in sensor core responder scan logins keyboards; do
            p=$(systemctl show -p MainPID --value vigil-$u)
            [[ $p != 0 ]] && echo "rss $u: $(awk '/VmRSS/{print $2}' /proc/$p/status) kB"
        done
        echo "slice memory: $(($(cat /sys/fs/cgroup/vigil.slice/memory.current) >> 20)) MiB"
    fi
    vigil_uninstall >/dev/null 2>&1; sleep 2
done
python3 - <<'P'
import collections, statistics
r = collections.defaultdict(list)
for l in open("/tmp/res"):
    s, n, v = l.split(); r[n, s].append(float(v))
for n in ("spawn", "open", "write", "connect", "udp"):
    off, on = (statistics.median(r[n, s]) for s in ("off", "on"))
    print(f"{n:8} {off:9.2f} us -> {on:9.2f} us  (+{on - off:.2f} us, {100 * (on / off - 1):+.0f} %)")
P
