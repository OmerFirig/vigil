#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Not part of the suite (about 8 minutes): what ordinary system calls cost with
# Vigil and without it, taken in turns, and what its services use for that.
# Copy bin/ tests/ packaging/ to /opt/vigil in a VM and run it there as root:
# measure-overhead.sh [shadow|enforce] [rounds, 0: only the services]
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
mode=${1:-shadow} rounds=${2:-5}
cat >/root/bench.py <<'PY'
import json, os, socket, statistics, sys, time

L = socket.socket(); L.bind(("127.0.0.1", 0)); L.listen(64)
F = "/root/bench.file"
open(F, "wb").write(b"x" * 4096)
fd = os.open(F, os.O_RDONLY)

def opened():
    os.close(os.open(F, os.O_RDONLY))
def created():
    os.close(os.open(F + ".new", os.O_CREAT | os.O_WRONLY, 0o600)); os.unlink(F + ".new")
def renamed():
    os.rename(F, F + "2"); os.rename(F + "2", F)
U = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
def sent():
    U.sendto(b"x" * 100, ("127.0.0.1", 9999))
def forked():
    p = os.fork()
    if p == 0:
        os._exit(0)
    os.waitpid(p, 0)
def started():
    os.waitpid(os.posix_spawn("/usr/bin/true", ["true"], {}), 0)
def connected():
    c = socket.create_connection(L.getsockname()); s, _ = L.accept(); c.close(); s.close()

# name, function, calls in a batch: about a millisecond, so that a pause of the
# machine spoils one batch and not the median.
CASES = [("read 4 KiB", lambda: os.pread(fd, 4096, 0), 500), ("stat", lambda: os.stat(F), 400),
         ("open and close", opened, 200), ("create and delete", created, 40), ("rename twice", renamed, 40),
         ("UDP packet to itself", sent, 100), ("TCP connection to itself", connected, 20), ("fork, exit, wait", forked, 5), ("start /usr/bin/true", started, 3)]
out = {}
for name, f, n in CASES:
    t = []
    for _ in range(150):
        a = time.perf_counter_ns()
        for _ in range(n):
            f()
        t.append((time.perf_counter_ns() - a) / n)
    out[name] = statistics.median(t)
print(json.dumps(out))
PY
used() { awk '/^usage_usec/ {print $2}' /sys/fs/cgroup/vigil.slice/cpu.stat; }
units=(vigil-sensor vigil-core vigil-responder)
vigil_install "$mode" server
trap 'vigil_uninstall >/dev/null 2>&1' EXIT
sleep 10
: >/root/on; : >/root/off
for ((i = 0; i < rounds; i++)); do
    systemctl start "${units[@]}"; sleep 8
    python3 /root/bench.py >>/root/on || fail "bench"
    systemctl stop "${units[@]}"; sleep 3
    python3 /root/bench.py >>/root/off || fail "bench"
done
((rounds)) && python3 - <<'PY'
import json, statistics
on, off = ([json.loads(l) for l in open("/root/" + f)] for f in ("on", "off"))
print(f"{'one call, microseconds':28}{'without':>10}{'with':>10}{'more':>8}   lowest and highest round")
for k in on[0]:
    a, b = ([r[k] / 1000 for r in x] for x in (off, on))
    print(f"{k:28}{statistics.median(a):10.2f}{statistics.median(b):10.2f}{statistics.median(b) - statistics.median(a):8.2f}"
          f"   {min(a):.2f}-{max(a):.2f}, {min(b):.2f}-{max(b):.2f}")
PY
systemctl start "${units[@]}"; sleep 150 # after a start the scanner looks at what runs already
a=$(used); sleep 60; b=$(used); idle=$(((b - a) / 60))
echo "services at rest: $idle us of processor time a second"
each() { for d in /sys/fs/cgroup/vigil.slice/*.service; do echo "$(basename "$d" .service) $(awk '/^usage_usec/ {print $2}' "$d/cpu.stat")"; done; }
n=2000; each >/root/before; a=$(used); s=$EPOCHSECONDS
for ((i = 0; i < n; i++)); do /usr/bin/true; done
sleep 5; b=$(used)
echo "services for one started program: $(((b - a - idle * (EPOCHSECONDS - s)) / n)) us"
each | awk -v n=$n 'NR == FNR {b[$1] = $2; next} $2 - b[$1] > n {printf "  %s: %.0f us, rest included\n", $1, ($2 - b[$1]) / n}' /root/before -
for u in "${units[@]}"; do echo "$u: $(($(systemctl show -p MemoryCurrent --value "$u") / 1048576)) MiB"; done
zgrep -hs "PARAVIRT_TIME_ACCOUNTING=y" /proc/config.gz "/boot/config-$(uname -r)" >/dev/null ||
    echo "this kernel does not count stolen time: the services' times are too high if the host limits the VM"
echo "kernel $(uname -r), mode $mode, $rounds rounds"
V status | head -12
pass
