#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Self-protection (spec 2C): root cannot kill, stop or ptrace the Vigil
# daemons from a shell; systemd still stops and restarts them; the attempt
# is reported and never acted on; reads of /proc keep working.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
export LC_ALL=C
pid_of() { systemctl show -p MainPID --value "$1"; }
sensor=$(pid_of vigil-sensor); core=$(pid_of vigil-core); responder=$(pid_of vigil-responder)
# The sensor logs every pid it protects (the PROTECT map itself refuses
# outsiders since phase 2E).
in_map() { local j; j=$(journalctl -u vigil-sensor --no-pager) && grep -q "protecting pid $1\$" <<<"$j"; }
protected_now() { local p; p=$(pid_of vigil-core); [[ $p =~ ^[1-9] ]] && in_map "$p"; }
wait_until 10 protected_now || fail "core never became protected"
# The responder connects to the sensor on its own schedule (1 s retries).
responder_protected() { in_map "$(pid_of vigil-responder)"; }
wait_until 10 responder_protected || fail "the responder never became protected"
for sig in KILL TERM STOP INT HUP USR1; do
    for p in "$sensor" "$core" "$responder"; do
        out=$(kill -s "$sig" "$p" 2>&1) && fail "kill -$sig $p succeeded"
        grep -q "Operation not permitted" <<<"$out" || fail "kill -$sig $p: $out"
    done
done
for p in "$sensor" "$core" "$responder"; do kill -0 "$p" || fail "pid $p is gone"; done
kill -0 "$sensor" 2>/dev/null || fail "existence checks (signal 0) must pass"
pkill -9 -x vigil-sensor 2>/dev/null; kill -0 "$sensor" || fail "pkill killed the sensor"
if command -v strace >/dev/null; then
    out=$(timeout 3 strace -p "$responder" 2>&1); grep -q "Operation not permitted" <<<"$out" || fail "strace attached: $out"
fi
ls "/proc/$core/fd" >/dev/null || fail "reading /proc/<pid>/fd was refused"
cat "/proc/$sensor/status" >/dev/null || fail "reading /proc/<pid>/status was refused"
# The attempts are reported (notify only) and nothing was acted on.
tampered() { json_decisions | grep -q vigil_tamper; }
wait_until 5 tampered || fail "no vigil_tamper decision"
[[ -z "$(V actions | grep -v '^no actions')" ]] || fail "self-protection findings caused actions: $(V actions)"
# systemd (PID 1) still restarts and stops them; the new core is protected.
systemctl restart vigil-core
wait_until 10 protected_now || fail "the restarted core is not protected"
[[ $(pid_of vigil-core) != "$core" ]] || fail "core did not restart"
kill_unit -9 vigil-responder || fail "systemctl kill was refused"
back() { [[ $(pid_of vigil-responder) =~ ^[1-9] && $(pid_of vigil-responder) != "$responder" ]]; }
wait_until 10 back || fail "responder did not come back"
systemctl stop vigil-sensor vigil-core vigil-responder || fail "systemctl stop failed"
pass
