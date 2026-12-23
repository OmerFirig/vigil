#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Measures which capability sets let each daemon start as an unprivileged user.
# Passes when the measurement completes; the table is the result (ADR 0002).
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"; G="$BIN_DIR/vigil-execgate"
[[ -x "$S" && -x "$G" ]] || fail "missing binaries"
chmod 755 /opt/vigil /opt/vigil/bin
printf '%064d\n' 0 >/tmp/deny.list && chmod 644 /tmp/deny.list

as_nobody() { # <caps csv, may be empty> <cmd...>
    local caps="$1"; shift
    local set="-all"; [[ -n "$caps" ]] && set="-all,$(sed 's/\([a-z_]*\)/+\1/g' <<<"$caps")"
    setpriv --reuid=65534 --regid=65534 --clear-groups \
        --inh-caps="$set" --ambient-caps="$set" --bounding-set="$set" -- "$@"
}

echo "kernel $(uname -r)" | tee /tmp/caps.txt
for caps in "" "bpf" "perfmon" "bpf,perfmon" "bpf,perfmon,mac_admin" "bpf,perfmon,sys_resource,mac_admin" "sys_admin" "sys_admin,mac_admin"; do
    out=$(as_nobody "$caps" "$S" monitor --exit-after 1 2>&1); rc=$?
    if [[ $rc -eq 0 ]] && grep -q monitoring <<<"$out"; then r=ok; else r="fail: $(grep -m1 -iE 'error|denied|permitted' <<<"$out" | cut -c1-110)"; fi
    echo "sensor   [${caps:-none}] $r" | tee -a /tmp/caps.txt
done
for caps in "sys_admin" "dac_read_search" ""; do
    out=$(timeout 2 bash -c "$(declare -f as_nobody); as_nobody '$caps' '$G' --deny-list /tmp/deny.list" 2>&1)
    if grep -q watching <<<"$out"; then r=ok; else r="fail: $(grep -m1 -iE 'error|denied|permitted' <<<"$out" | cut -c1-110)"; fi
    echo "execgate [${caps:-none}] $r" | tee -a /tmp/caps.txt
done
# Enforcement with the minimal set, not just loading.
rm -f /tmp/victim; cp /usr/bin/true /tmp/victim; chmod 755 /tmp/victim
start_bg capdeny as_nobody "bpf,perfmon" "$S" deny-exec /tmp/victim; dpid=$BG_PID
if wait_for_log /tmp/capdeny.err "denying" 10 && ! /tmp/victim 2>/dev/null; then r=ok; else r="fail: $(head -c 200 /tmp/capdeny.err)"; fi
pkill -TERM -P "$dpid" 2>/dev/null; kill -TERM "$dpid" 2>/dev/null; wait "$dpid" 2>/dev/null
echo "sensor   [bpf,perfmon] deny-exec enforced: $r" | tee -a /tmp/caps.txt
# The process snapshot (sleepable task iterator) with the minimal set.
out=$(as_nobody "bpf,perfmon" "$S" monitor --exit-after 1 --snapshot 2>&1)
if grep -q '"type":"snapshot"' <<<"$out"; then r=ok; else r="fail: $(grep -m1 -iE 'error|denied|permitted' <<<"$out" | cut -c1-110)"; fi
echo "sensor   [bpf,perfmon] snapshot: $r" | tee -a /tmp/caps.txt
[[ $r == ok ]] || fail "snapshot needs more than CAP_BPF + CAP_PERFMON: $r"
grep -q '^sensor   \[none\] fail' /tmp/caps.txt || fail "negative control: sensor started without capabilities"
grep -q '^sensor' /tmp/caps.txt && grep -q '^execgate' /tmp/caps.txt || fail "measurement incomplete"
pass
