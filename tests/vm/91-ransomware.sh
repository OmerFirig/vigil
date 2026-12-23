#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3B, enforce mode, desktop profile: programs that read files and then
# destroy them are frozen part way, whatever way they destroy (a new file and
# a delete, in place, a rename over the original, a shell script with one
# process per step). Deleting, copying and moving in bulk are ordinary.
# The key is xor and the files are made here: nothing outside is touched.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
id vigiluser >/dev/null 2>&1 || useradd -m -u 1800 vigiluser
D=/home/vigiluser/docs
rm -rf "$D"; mkdir -p "$D"
python3 - "$D" <<'PY'
import os, sys
for way in ("new", "inplace", "rename", "script", "children", "delete", "copy", "move"):
    os.makedirs(f"{sys.argv[1]}/{way}")
    for i in range(400):
        ext = ("docx", "jpg", "pdf", "xlsx")[i % 4]
        open(f"{sys.argv[1]}/{way}/file{i}.{ext}", "w").write("content " * 50)
PY
chown -R vigiluser: "$D"
# Files count when they have been left alone for two minutes.
# A time service would put the clock back at once.
NTP=$(for u in systemd-timesyncd chronyd chrony; do systemctl is-active --quiet $u && echo $u; done)
[[ -n "$NTP" ]] && systemctl stop $NTP
date -s "+10 minutes" >/dev/null
vigil_install enforce desktop
cleanup() {
    vigil_uninstall >/dev/null 2>&1
    for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done
    rm -rf "$D" /home/vigiluser/x.py /home/vigiluser/x.sh
    date -s "-10 minutes" >/dev/null
    [[ -n "$NTP" ]] && systemctl start $NTP
}
trap cleanup EXIT

cat >/home/vigiluser/x.py <<'PY'
import os, subprocess, sys, time
way, d = sys.argv[1], sys.argv[2]
enc = lambda b: bytes(c ^ 0x55 for c in b)
for n in sorted(os.listdir(d)):
    p = f"{d}/{n}"
    if way == "new":
        data = open(p, "rb").read()
        open(p + ".locked", "wb").write(enc(data)); os.unlink(p)
    elif way == "inplace":
        f = open(p, "r+b"); data = f.read(); f.seek(0); f.write(enc(data)); f.close(); os.rename(p, p + ".locked")
    elif way == "children": # a tool for each file, the originals removed here
        subprocess.run(["base64", p], stdout=open(p + ".locked", "w")); os.unlink(p)
    elif way == "rename":
        data = open(p, "rb").read()
        open(f"{d}/.tmp", "wb").write(enc(data)); os.rename(f"{d}/.tmp", p)
    time.sleep(0.02)
open(f"/tmp/finished-{way}", "w").close()
PY
cat >/home/vigiluser/x.sh <<'SH'
cd "$1"
for f in *; do base64 "$f" >"$f.locked"; rm "$f"; sleep 0.01; done
touch /tmp/finished-script
SH
chmod 755 /home/vigiluser/x.*
rm -f /tmp/finished-*
as_user() { setpriv --reuid=1800 --regid=1800 --clear-groups "$@"; }

for way in new inplace rename children; do
    start_bg "r$way" setpriv --reuid=1800 --regid=1800 --clear-groups python3 /home/vigiluser/x.py "$way" "$D/$way"
    declare "P_$way=$BG_PID"
done
start_bg rscript setpriv --reuid=1800 --regid=1800 --clear-groups bash /home/vigiluser/x.sh "$D/script"; P_script=$BG_PID
for way in new inplace rename children script; do
    p="P_$way"
    wait_until 12 quarantined "${!p}" || fail "$way: not frozen: $(json_cases | tail -c 900) $(ls /tmp/finished-* 2>/dev/null)"
    [[ -e "/tmp/finished-$way" ]] && fail "$way: finished before the freeze"
done
echo "left untouched: new $(ls "$D/new" | grep -vc locked), in place $(ls "$D/inplace" | grep -vc locked), script $(ls "$D/script" | grep -vc locked) of 400"
(( $(ls "$D/new" | grep -vc locked) > 300 )) || fail "too many files lost before the freeze"

n=$(json_cases | grep -o ransomware_pattern | wc -l)
as_user cp -r "$D/copy" "$D/copy2" || fail "cp"
as_user rm -rf "$D/delete" || fail "rm"
as_user mv "$D/move" /var/tmp/vigil-moved || fail "mv"
rm -rf /var/tmp/vigil-moved
# Packed by one program, removed by another in one go.
# (`; true` keeps the shell from becoming the rm itself; the second time it may.)
as_user sh -c "cat $D/copy/* >/tmp/packed && rm -rf $D/copy; true"
sleep 1
json_cases | grep -q bulk_file_destruction || fail "an archive and rm was not even noted"
as_user sh -c "cat $D/copy2/* >/tmp/packed && rm -rf $D/copy2"
rm -f /tmp/packed
(( $(json_cases | grep -o ransomware_pattern | wc -l) == n )) || fail "an ordinary command was reported"
pass
