#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# File scanner, enforce mode, server profile: a program, a script given to an
# interpreter, a preloaded library and a file on the disk that match a
# signature or a YARA rule are reported and nothing is stopped; a file whose
# hash is on the list is contained; harmless ones are not named.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
D=/opt/vt-scan
rm -rf $D && mkdir -p $D/disk
trap 'rm -rf $D; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do kill -9 "$p" 2>/dev/null; done' EXIT
# Runs before Vigil is there.
mkdir -p $D/early && cp "$(readlink -f "$(command -v sleep)")" $D/early/sleep && printf 'LOLNOGTFO..UDP Flooding %%s' >>$D/early/sleep
start_bg early $D/early/sleep 600
vigil_install enforce server
wait_until 15 systemctl is-active --quiet vigil-scan || fail "vigil-scan: $(journalctl -u vigil-scan -n 5 --no-pager)"
sleep 1
sleep_bin=$(readlink -f "$(command -v sleep)")
MARK='LOLNOGTFO..UDP Flooding %s'
# On Arch and newer Ubuntu `sleep` is one program with many names.
named() { mkdir -p "$D/$1"; cp "$sleep_bin" "$D/$1/sleep"; }
seen() { json_cases >/tmp/cases.json; for c in $(python3 -c 'import json
for l in open("/tmp/cases.json"):
    for c in json.loads(l)["cases"]:
        if "malware_signature" in c["rules"]: print(c["id"])'); do V case "$c"; done >/tmp/hits.txt; grep -qF "$1" /tmp/hits.txt; }

wait_until 20 seen "$D/early/sleep" || fail "a program that already ran was not reported: $(journalctl -u vigil-scan -n 5 --no-pager)"
named good; start_bg good $D/good/sleep 60
named evil; printf '%s' "$MARK" >>$D/evil/sleep; start_bg evil $D/evil/sleep 1200
wait_until 8 seen "$D/evil/sleep" || fail "the program was not reported: $(cat /tmp/hits.txt); $(journalctl -u vigil-scan -n 5 --no-pager)"

# No "#!" line, a relative name, an option before it.
# In two parts, so that this script itself does not match.
printf '# lin%s PEASS%s\nimport time\ntime.sleep(60)\n' peas -ng >$D/tool.py
(cd $D && exec python3 -W ignore tool.py) & BG_PIDS+=($!)
wait_until 8 seen "$D/tool.py" || fail "the script was not reported: $(cat /tmp/hits.txt)"

# A library of the system, copied and marked.
lib=$(ldconfig -p | awk '/libz\.so\.1 .*x86-64/{print $NF; exit}')
[[ -n $lib ]] || fail "no library to copy"
cp "$(readlink -f "$lib")" $D/evil.so && printf '%s' "$MARK" >>$D/evil.so
LD_PRELOAD=$D/evil.so start_bg preload "$sleep_bin" 60
wait_until 8 seen "$D/evil.so" || fail "the library was not reported: $(cat /tmp/hits.txt)"
seen "$D/good/sleep" && fail "a harmless program was reported"

# A YARA rule of the owner, for a program and for a script inside an archive.
mkdir -p /etc/vigil/yara
printf 'rule own_rule { meta: description = "Own rule" strings: $a = { 6f 77 6e 2d ?? 61 72 6b } condition: $a }\nrule unusable { condition: pe.is_dll() }\n' >/etc/vigil/yara/own.yar
out=$(V signatures) || fail "signatures: $out"
grep -q "your rule unusable is not used" <<<"$out" || fail "a rule that cannot be used was not named: $out"
systemctl restart vigil-scan
named yara; printf 'own-mark' >>$D/yara/sleep; start_bg yara $D/yara/sleep 60
wait_until 15 seen "$D/yara/sleep" || fail "the YARA rule did not match: $(journalctl -u vigil-scan -n 5 --no-pager)"
grep -q "yara:own_rule" /tmp/hits.txt || fail "the rule is not named: $(cat /tmp/hits.txt)"
mkdir -p $D/pack && printf 'own-mark' >$D/pack/inner && tar -C $D/pack -czf $D/pack.tgz inner && rm -r $D/pack
out=$(V scan $D/pack.tgz 2>&1); [[ $? == 2 ]] && grep -q "in inner" <<<"$out" || fail "nothing found in the archive: $out"
rm $D/pack.tgz

# The owner allows one exact file: silent from then on.
named fine; printf '%s.' "$MARK" >>$D/fine/sleep
V signatures allow $D/fine/sleep >/dev/null || fail "allow failed"
V scan $D/fine >/dev/null || fail "an allowed file still matches"
V signatures allow $D/good/sleep >/dev/null 2>&1 && fail "a file that matches nothing was added to the list"

# A rush of starts, longer than the queue: what still runs is found after it.
named rush; printf '%s!!' "$MARK" >>$D/rush/sleep
for w in 1 2 3 4; do (for ((i = 0; i < 1500; i++)); do /usr/bin/env true; done) & BG_PIDS+=($!); done
sleep 1; start_bg rush $D/rush/sleep 120
wait_until 60 seen "$D/rush/sleep" || fail "missed in a rush: $(journalctl -u vigil-scan -n 8 --no-pager)"
caught_up() { local j; j=$(journalctl -u vigil-scan --no-pager -o cat); grep -q "after a rush" <<<"$j"; }
wait_until 60 caught_up || fail "no second look after a rush: $(journalctl -u vigil-scan -n 8 --no-pager)"

# On the disk, never run.
cp $D/evil/sleep $D/disk/x && printf 'paths = ["%s"]\n' $D/disk >/etc/vigil/scan.toml
systemctl cat vigil-scan-files.service >/dev/null || fail "no scheduled scan"
# A file of the very second a scan starts is read again by the next one.
sleep 2
systemctl start vigil-scan-files.service || fail "scheduled scan: $(journalctl -u vigil-scan-files -n 8 --no-pager)"
log=$(V --json decisions -n 200)
grep -q '"alarm":"malware_files"' <<<"$log" && grep -q "$D/disk/x" <<<"$log" || fail "no alarm: $(journalctl -u vigil-scan-files -n 8 --no-pager)"
systemctl start vigil-scan-files.service || fail "the second scan failed: an unchanged file was reported again"
grep -q "^" /var/lib/vigil-scan/last-scan || fail "the scan left no mark"

acts=$(V actions)
grep -qE "freeze|kill|deny|quarantine" <<<"$acts" && fail "a match of a pattern must only notify: $acts"
kill -0 "$(pgrep -f "^$D/evil/sleep")" || fail "the program is gone"

# A file whose hash is on the list: frozen, new starts refused, undoable.
named listed; printf 'listed-%s' $RANDOM$RANDOM >>$D/listed/sleep
printf '%s test malware\n' "$(sha256sum <$D/listed/sleep | cut -d" " -f1)" >>/etc/vigil/hashes.txt
systemctl restart vigil-scan; sleep 4
start_bg listed $D/listed/sleep 600; listed=$BG_PID
frozen() { local cg; cg=$(cut -d: -f3 /proc/$listed/cgroup) && grep -q "frozen 1" "/sys/fs/cgroup$cg/cgroup.events"; }
wait_until 15 frozen || fail "a program with a listed hash was not frozen: $(V actions); $(journalctl -u vigil-scan -n 5 --no-pager)"
refused() { ! timeout 2 $D/listed/sleep 0.1 2>/dev/null; }
wait_until 5 refused || fail "a program with a listed hash starts again"
json_cases >/tmp/cases.json
id=$(python3 -c 'import json
for l in open("/tmp/cases.json"):
    for c in json.loads(l)["cases"]:
        if "known_malware" in c["rules"]: print(c["id"])' | head -1)
[[ -n $id ]] || fail "no case known_malware: $(cat /tmp/cases.json)"
V undo --case "$id" >/dev/null || fail "undo failed"
thawed() { ! frozen && $D/listed/sleep 0.1; }
wait_until 10 thawed || fail "undo did not release the program"
out=$(V scan $D/evil 2>&1); [[ $? == 2 ]] || fail "vigil scan by hand: $out"
printf '[[feed]]\nname = "a"\nurl = "http://example.org/x"\n' >/etc/vigil/feeds.toml
out=$(V signatures update 2>&1) && fail "a list without https was accepted: $out"
pass
