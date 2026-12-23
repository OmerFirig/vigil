#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# `vigil tui --dump <tab>` renders what Vigil saw and decided.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install shadow server
trap 'stop_fake_nginx; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
fake_nginx revshell
has_case() { local c; c=$(json_cases) && grep -q reverse_shell_args <<<"$c"; }
wait_until 10 has_case || fail "no case"
out=$(V tui --dump cases) || fail "tui --dump failed: $out"
grep -q "reverse_shell_args" <<<"$out" || fail "case missing in TUI: $out"
grep -q "SHADOW" <<<"$out" || fail "mode missing: $out"
out=$(V tui --dump overview)
for d in vigil-core vigil-sensor vigil-responder; do grep -q "$d" <<<"$out" || fail "$d missing: $out"; done
out=$(V tui --dump decisions --tr)
grep -q "Bir sunucu süreci kabuk başlattı" <<<"$out" || fail "Turkish summaries missing: $out"
out=$(setpriv --reuid=65534 --regid=65534 --clear-groups "$BIN_DIR/vigil" tui --dump overview 2>&1)
grep -q "vigil-view" <<<"$out" || fail "non-root not refused: $out"
pass
