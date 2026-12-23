#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runtime profile switch: `vigil profile server` takes effect at once, is
# logged, survives a core restart, and an explicit `install.sh --profile`
# wins over it on reinstall.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install shadow desktop
profile() { V status --json | python3 -c 'import json,sys; print(json.loads(sys.stdin.readline())["status"]["profile"])'; }
[[ $(profile) == desktop ]] || fail "installed profile: $(profile)"
out=$(setpriv --reuid=65534 --regid=65534 --clear-groups "$BIN_DIR/vigil" profile server 2>&1) && fail "non-root switched the profile"
V profile server >/dev/null || fail "switch failed"
[[ $(profile) == server ]] || fail "switch not applied: $(profile)"
grep -q '"kind":"profile_change"' <<<"$(json_decisions)" || fail "switch not logged"
systemctl restart vigil-core
up() { V status >/dev/null 2>&1; }
wait_until 10 up || fail "core did not come back"
[[ $(profile) == server ]] || fail "switch lost on restart: $(profile)"
grep -q "server" <<<"$(V tui --dump control)" || fail "control tab does not show the profile"
# A reinstall with --mode only keeps the runtime profile (review M8).
bash /opt/vigil/packaging/install.sh --bin-dir "$BIN_DIR" --in-place --mode shadow >/tmp/reinstall.log 2>&1 || fail "reinstall failed: $(tail -3 /tmp/reinstall.log)"
[[ $(profile) == server ]] || fail "--mode lost the runtime profile: $(profile)"
bash /opt/vigil/packaging/install.sh --bin-dir "$BIN_DIR" --in-place --profile desktop >/tmp/reinstall.log 2>&1 || fail "reinstall failed: $(tail -3 /tmp/reinstall.log)"
[[ $(profile) == desktop ]] || fail "--profile did not win on reinstall: $(profile)"
pass
