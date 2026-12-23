#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Self-protection of Vigil's BPF objects (phase 2E): root cannot open
# Vigil's maps for writing (to delete denies or protections) or its links
# (to detach the LSM programs); read-only inspection still works; denies
# stay in force; the attempts are reported.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
# Capture first: with pipefail, `journalctl | grep -q` fails when grep exits early.
on() { local j; j=$(journalctl -u vigil-sensor --no-pager) && grep -q "self-protection on" <<<"$j"; }
wait_until 10 on || fail "self-protection did not start: $(journalctl -u vigil-sensor --no-pager | tail -5)"
out=$(python3 /opt/vigil/tests/vm/fixtures/bpf_probe.py) || fail "probe failed: $out"
echo "$out"
python3 - "$out" <<'PY' || fail "BPF objects are not protected: $out"
import json, sys
r = json.loads(sys.argv[1])
names = set(r["map_rw_eperm"])
for want in ("PROTECT", "DENY_EXEC", "DENY_BIND", "OWN"):
    if want not in names:
        sys.exit(f"{want} could be opened for writing")
if r["map_ro_eperm"]:
    sys.exit("read-only map access was refused")
if r["link_eperm"] < 10:
    sys.exit(f"only {r['link_eperm']} links refused")
PY
# bpftool's write commands fail too (it opens maps read-write).
if command -v bpftool >/dev/null; then
    out=$(bpftool map update name PROTECT key 1 0 0 0 value 1 2>&1) && fail "bpftool updated PROTECT: $out"
fi
# The deny path still works afterwards: core and the sensor are untouched.
V status >/dev/null || fail "core unreachable"
tampered() { json_decisions | grep -q "BPF object"; }
wait_until 5 tampered || fail "the attempts were not reported: $(V decisions -n 5)"
pass
