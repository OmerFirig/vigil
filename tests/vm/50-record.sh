#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# monitor --record writes a private directory with a 0600 salt and zstd files.
# Content (pseudonymised home paths) is checked on the host from the artifacts.
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
[[ -x "$S" ]] || fail "missing $S"
id alice >/dev/null 2>&1 || useradd -m alice
cp /usr/bin/true /home/alice/t && chown alice /home/alice/t
rec=/opt/vigil/artifacts/rec; rm -rf "$rec"
start_bg rec "$S" monitor --record "$rec" --exit-after 4; pid=$BG_PID
wait_for_log /tmp/rec.err "monitoring" 10 || fail "sensor did not start"
su alice -c /home/alice/t || fail "alice could not run her binary"
wait "$pid" || fail "sensor exit status: $(cat /tmp/rec.err)"
grep -q '"/home/alice/t"' /tmp/rec.log || fail "live stdout should show the real path"
[[ "$(stat -c %a "$rec")" == 700 ]] || fail "record dir not 0700"
[[ "$(stat -c %a "$rec/salt")" == 600 ]] || fail "salt not 0600"
ls "$rec"/events-*.jsonl.zst >/dev/null 2>&1 || fail "no recording files"
chmod -R a+rX /opt/vigil/artifacts   # so the host side can read the copy
pass
