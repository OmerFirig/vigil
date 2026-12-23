#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Things that hide, and system programs that are not their package's: found
# by `vigil assess` and by vigil-scan.service on its own. A clean system has
# neither.
source "$(dirname "$0")/lib.sh"
vigil_install enforce server
P=$(command -v tac); C=/tmp/vt-tac
cleanup() { trap - EXIT; umount "/proc/$H" 2>/dev/null; [[ -s $C ]] && { cp -p "$C" "$P"; rm -f "$C"; }; rm -f /usr/bin/vt-root; rm -rf /etc/systemd/system/vigil-scan.service.d; vigil_uninstall >/dev/null 2>&1; }
trap cleanup EXIT
s=$EPOCHREALTIME
out=$(V assess --json); e=$EPOCHREALTIME
echo "whole assessment: $(((${e/./} - ${s/./}) / 1000)) ms"
for id in hidden_process proc_overmount hidden_module listing_hooked system_program_changed setuid_added setuid_stranger; do
    grep -q "\"$id\"" <<<"$out" && fail "$id on a clean system: $out"
done
start_bg hider sleep 600; H=$BG_PID
mkdir -p /tmp/vt-empty; mount --bind /tmp/vt-empty "/proc/$H" || fail "cannot mount over a process"
cp -p "$P" "$C"; echo >>"$P"
cp "$C" /usr/bin/vt-root; chmod 4755 /usr/bin/vt-root
out=$(V assess --json)
for id in proc_overmount system_program_changed setuid_stranger; do
    grep -q "\"$id\"" <<<"$out" || fail "$id not found: $out"
done
# A process list with one left out, as a rootkit shows it.
out=$(unshare -m bash -c '
    mkdir -p /tmp/vt-proc; mount --rbind /proc /tmp/vt-proc; mount -t tmpfs none /proc
    for p in /tmp/vt-proc/*; do ln -s "$p" /proc/; done
    rm "/proc/$1"; "$2" assess --quick --json' _ "$H" "$BIN_DIR/vigil")
grep -q "\"evidence\":\"pid $H " <<<"$out" || fail "the process left out of the list was not found: $out"
# The desktop app's check-up asks for both at once.
V --json audit | python3 -c 'import json,sys; v = json.load(sys.stdin); sys.exit(not (v["checks"] and any(s["id"] == "system_program_changed" for s in v["signs"])))' || fail "the check-up has no signs"
# The service finds them by itself.
mkdir -p /etc/systemd/system/vigil-scan.service.d
printf '[Service]\nEnvironment=VIGIL_SIGNS_SECONDS=2\n' >/etc/systemd/system/vigil-scan.service.d/vt.conf
systemctl daemon-reload; systemctl restart vigil-scan
told() { json_decisions | grep '"alarm"' | grep -q "\"$1\""; }
wait_until 20 told proc_overmount || fail "the service did not tell of the mount: $(journalctl -u vigil-scan -n 5 --no-pager)"
wait_until 120 told system_program_changed || fail "the service did not tell of the program: $(journalctl -u vigil-scan -n 5 --no-pager)"
wait_until 10 told setuid_stranger || fail "the service did not tell of the setuid program"
json_decisions | grep '"system_program_changed"' | grep -q "tac" || fail "which program?"
n=$(json_decisions | grep -c '"system_program_changed"')
systemctl restart vigil-scan; sleep 20
((n == 1 && $(json_decisions | grep -c '"system_program_changed"') == 1)) || fail "told more than once"
pass
