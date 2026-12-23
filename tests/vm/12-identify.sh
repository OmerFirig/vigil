#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# identify returns the kernel's file key: stable, shared by hardlinks, ctime changes on write.
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
[[ -x "$S" ]] || fail "missing $S"
mkdir -p /mnt/t && mount -t tmpfs tmpfs /mnt/t || fail "tmpfs mount"

key() { "$S" identify "$1" || fail "identify $1 failed"; }
field() { python3 -c "import json,sys;print(json.loads(sys.argv[1])[sys.argv[2]])" "$1" "$2"; }

for dir in /mnt/t /root; do
    f="$dir/f"; rm -f "$f" "$dir/hl"; echo hello >"$f"
    a=$(key "$f"); b=$(key "$f")
    [[ "$a" == "$b" ]] || fail "$dir: identify not stable: $a vs $b"
    [[ "$(field "$a" ino)" == "$(stat -c %i "$f")" ]] || fail "$dir: ino mismatch"
    ln "$f" "$dir/hl"; h=$(key "$dir/hl")
    for k in dev ino generation; do
        [[ "$(field "$a" $k)" == "$(field "$h" $k)" ]] || fail "$dir: hardlink $k differs"
    done
    sleep 0.1; echo more >>"$f"; c=$(key "$f")
    [[ "$(field "$a" ino)" == "$(field "$c" ino)" ]] || fail "$dir: ino changed on write"
    [[ "$(field "$a" ctime_sec).$(field "$a" ctime_nsec)" != "$(field "$c" ctime_sec).$(field "$c" ctime_nsec)" ]] \
        || fail "$dir: ctime did not change on write"
    for k in "$a" "$c"; do (( $(field "$k" ctime_nsec) < 1000000000 )) || fail "$dir: ctime_nsec out of range (flag bits?): $k"; done
    echo "$dir ok: $a"
done
pass
