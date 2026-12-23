#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Usage: vm/down.sh — stop the running VM (snapshot changes are discarded).
source "$(dirname "$0")/common.sh"
[[ -f "$PID_FILE" ]] || exit 0
pid="$(cat "$PID_FILE")"
"$VM_DIR/ssh.sh" poweroff >/dev/null 2>&1 || true
for _ in $(seq 30); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
kill "$pid" 2>/dev/null || true
rm -f "$PID_FILE"
