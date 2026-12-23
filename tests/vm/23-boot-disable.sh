#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# vigil.disable=1 on the kernel command line: exit 0, load nothing.
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
[[ -x "$S" ]] || fail "missing $S"
printf 'quiet vigil.disable=1\n' >/tmp/cmdline
before=$(bpftool prog show | grep -c "name vigil_")
timeout 2 "$S" --cmdline-path /tmp/cmdline monitor 2>/tmp/dis.err; rc=$?
[[ $rc -eq 0 ]] || fail "exit status $rc: $(cat /tmp/dis.err)"
grep -q "disabled by vigil.disable=1" /tmp/dis.err || fail "no disable message"
(( $(bpftool prog show | grep -c "name vigil_") == before )) || fail "programs were loaded"
pass
