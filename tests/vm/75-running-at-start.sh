#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 1G: a reverse shell that was already running below a web server
# when Vigil is installed is reported after install, and only reported
# (enforce mode does not kill what it finds at start).
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
trap 'stop_fake_nginx; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
rm -f /tmp/listener.json
start_bg listener python3 /opt/vigil/tests/vm/fixtures/listener.py
wait_until 5 test -e /tmp/listener.json || fail "listener did not start"
fake_nginx revshell
wait_until 5 pgrep -f "/dev/tcp/127.0.0.1/4444" >/dev/null || fail "the reverse shell did not start"
S=$(pgrep -f "/dev/tcp/127.0.0.1/4444" | head -1)
vigil_install enforce server
trap 'stop_fake_nginx; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
found() { json_cases | grep -q reverse_shell_args; }
wait_until 10 found || fail "the running reverse shell was not reported: $(V cases)"
kill -0 "$S" 2>/dev/null || fail "the reverse shell found at start was killed"
quarantined "$S" && fail "the reverse shell found at start was frozen"
json_decisions | grep -q "running at start" || fail "the decision does not say the process was running at start"
pass
