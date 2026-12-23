#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# io_uring does the work of system calls without making them, which blinds
# tools that watch system calls. Vigil watches what the kernel does: opening
# a key, writing authorized_keys, connecting and a DNS query are seen, from
# the program itself, from the kernel's workers and from its polling thread.
source "$(dirname "$0")/lib.sh"
sysctl -qw kernel.io_uring_disabled=0 2>/dev/null
id vtring >/dev/null 2>&1 || useradd -m vtring
H=$(getent passwd vtring | cut -d: -f6)
install -d -o vtring -m 700 "$H/.ssh"
install -o vtring -m 600 /dev/null "$H/.ssh/id_ed25519"; echo key >"$H/.ssh/id_ed25519"
chmod 755 /opt/vigil /opt/vigil/bin; chmod -R a+rX /opt/vigil/tests
vigil_install shadow server
trap 'pkill -9 -u vtring; vigil_uninstall >/dev/null 2>&1; userdel -r vtring 2>/dev/null' EXIT
sleep 2
for how in plain worker poll; do
    start_bg ring-$how setpriv --reuid=vtring --regid=vtring --clear-groups python3 /opt/vigil/tests/vm/fixtures/uring.py $how "$H/.ssh/id_ed25519" "$H/.ssh/authorized_keys" 127.0.0.1 9 $how.example.org
    echo "$how $BG_PID" >>/tmp/rings
    done_() { [[ $(wc -l </tmp/ring-$how.log) == 4 ]]; }
    wait_until 10 done_ || fail "$how: $(cat /tmp/ring-$how.log /tmp/ring-$how.err)"
done
sleep 2
V events -n 5000 --json >/tmp/ev.json
python3 - <<'P' || fail "io_uring hides work: $(cat /tmp/ring-*.log)"
import json
evs = [json.loads(l)["event"] for l in open("/tmp/ev.json") if l.strip()]
bad = False
for l in open("/tmp/rings"):
    how, pid = l.split()
    mine = [e for e in evs if e["process"]["pid"] == int(pid)]
    got = {"key": any(e["type"] == "file_access" and e["path"].endswith("id_ed25519") for e in mine),
           "authorized_keys": any(e["type"] == "file_access" and e["path"].endswith("authorized_keys") and e.get("write") for e in mine),
           "connect": any(e["type"] == "connect" and e["port"] == 9 for e in mine),
           "dns": any(e["type"] == "dns" and e["name"] == how + ".example.org" for e in mine)}
    print(how, got)
    bad |= not all(got.values())
raise SystemExit(bad)
P
pass
