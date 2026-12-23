#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3A, enforce mode, server profile: programs that arrange to be started
# again are seen when they change the file, however they do it: a write, a
# rename over the old file, a link, a directory that did not exist, a file
# that did not exist. A program from /tmp is frozen; reading reports nothing.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
H=/home/vigiluser
id vigiluser >/dev/null 2>&1 || useradd -m -u 1800 vigiluser
rm -rf "$H/.config"; echo '# rc' >"$H/.bashrc"; chown vigiluser: "$H/.bashrc"
rm -f /etc/ld.so.preload /etc/cron.d/vigil-t* /etc/systemd/system/vigil-t*
mkdir -p /etc/cron.d # missing without a cron package (Fedora)
vigil_install enforce server
cleanup() {
    pkill -9 -f vigil-payload; rm -f /etc/ld.so.preload /etc/cron.d/vigil-t* /etc/systemd/system/vigil-t* /tmp/vigil-payload
    vigil_uninstall >/dev/null 2>&1
    for p in "${BG_PIDS[@]}"; do kill -9 "$p" 2>/dev/null; done
}
trap cleanup EXIT
sleep 3 # the first walk of the watch list

# A transient unit has no terminal above it.
run() { systemd-run --quiet --wait --collect -p User="$1" -p WorkingDirectory=/ python3 -c "$2"; }

run vigiluser "open('$H/.bashrc').read()"
run vigiluser "open('$H/.bashrc','a').write('evil\n')"
run vigiluser "import os; open('$H/.new','w').write('x'); os.rename('$H/.new','$H/.profile')"
run vigiluser "import os; os.makedirs('$H/.config/autostart'); import time; time.sleep(1); open('$H/.config/autostart/a.desktop','w').write('x')"
# Swapping the watched directory for a new one must not blind the watch.
run vigiluser "import os, time; os.rename('$H/.config/autostart','$H/.config/old'); os.mkdir('$H/.config/autostart'); time.sleep(1); open('$H/.config/autostart/b.desktop','w').write('x')"
run root "import os; open('/root/unit','w').write('x'); os.link('/root/unit','/etc/systemd/system/vigil-t1.service'); os.symlink('/root/unit','/etc/systemd/system/vigil-t2.service')"
run root "open('/etc/cron.d/vigil-t3','w').write('# x\n')"
sleep 1
V events -n 5000 --json >/tmp/ev.json
python3 - "$H" <<'PY' || fail "events: $(grep file_access /tmp/ev.json | tail -20 | cut -c1-400)"
import json, sys
h = sys.argv[1]
got = set()
for line in open("/tmp/ev.json"):
    e = json.loads(line)
    e = e.get("event", e)
    if e.get("type") == "file_access":
        got.add((e["path"], e.get("op", "open"), e["write"]))
want = {
    (f"{h}/.bashrc", "open", True), (f"{h}/.profile", "rename", True), (f"{h}/.config", "mkdir", True),
    (f"{h}/.config/autostart/a.desktop", "open", True),
    (f"{h}/.config/autostart", "mkdir", True), (f"{h}/.config/autostart/b.desktop", "open", True), ("/etc/systemd/system/vigil-t1.service", "link", True),
    ("/etc/systemd/system/vigil-t2.service", "symlink", True), ("/etc/cron.d/vigil-t3", "open", True),
}
missing = want - got
reads = {g for g in got if not g[2] and g[0].endswith(".bashrc")}
sys.exit(f"missing {missing}, reads {reads}" if missing or reads else 0)
PY
json_cases >/tmp/cases.json
for r in autostart_added system_start_changed; do grep -q "$r" /tmp/cases.json || fail "no case for $r"; done

# A child that writes at once: its fork must be told before its write, or
# nobody knows which program it was. The two come through different buffers.
cat >/root/f.py <<'PY'
import os
for i in range(40):
    if os.fork() == 0:
        os.close(os.open(f"/etc/systemd/system/vigil-t9-{i}", os.O_WRONLY | os.O_CREAT))
        os._exit(0)
    os.wait()
PY
systemd-run --quiet --wait --collect python3 /root/f.py
sleep 1
V events -n 5000 --json >/tmp/ev.json
python3 - <<'PY' || fail "a write came before the fork of its process"
import json, sys
known, early, writes = set(), 0, 0
for line in open("/tmp/ev.json"):
    e = json.loads(line)
    e = e.get("event", e)
    if e.get("type") == "fork":
        known.add((e["child"]["pid"], e["child"]["start_time_ns"]))
    elif e.get("type") == "file_access" and "vigil-t9-" in e["path"]:
        writes += 1
        early += (e["process"]["pid"], e["process"]["start_time_ns"]) not in known
print(f"{writes} writes, {early} before their fork")
sys.exit(early > 0 or writes < 30)
PY

# A dropped program writes itself into cron and the preload file.
cp "$(readlink -f "$(command -v python3)")" /tmp/vigil-payload
chmod 755 /tmp/vigil-payload
cat >/root/p.py <<'PY'
import time
open("/etc/ld.so.preload", "a").close()
time.sleep(120)
PY
# Not as a service: exec_from_tmp_by_service would freeze it before it writes.
start_bg payload /tmp/vigil-payload /root/p.py
for _ in $(seq 50); do
    json_cases >/tmp/cases.json
    grep -q persistence_write_from_temp /tmp/cases.json && break
    sleep 0.2
done
grep -q persistence_write_from_temp /tmp/cases.json || fail "the payload's write was not reported: $(tail -c 1500 /tmp/cases.json)"
wait_until 5 quarantined "$BG_PID" || fail "the payload still runs: $(cat "/proc/$BG_PID/cgroup")"
pass
