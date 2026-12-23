#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# An exec deny also holds when the file is run through the dynamic loader
# (ld.so /path) or loaded as a library (LD_PRELOAD): executable mappings
# of a denied inode are refused (lsm/mmap_file).
source "$(dirname "$0")/lib.sh"
export LC_ALL=C
S="$BIN_DIR/vigil-sensor"
[[ -x "$S" ]] || fail "missing $S"
LDSO=/lib64/ld-linux-x86-64.so.2
[[ -e $LDSO ]] || fail "no $LDSO"
LIBC=$(ldd /usr/bin/true | awk '/libc\.so/{print $3}')
[[ -f $LIBC ]] || fail "no libc found: $(ldd /usr/bin/true)"
rm -f /root/victim /root/libvictim.so
cp /usr/bin/true /root/victim
cp "$LIBC" /root/libvictim.so
start_bg deny "$S" deny-exec /root/victim /root/libvictim.so; pid=$BG_PID
wait_for_log /tmp/deny.err "denying exec of /root/libvictim.so" 10 || fail "sensor did not start: $(cat /tmp/deny.err)"

/root/victim 2>/dev/null && fail "victim not denied"
$LDSO /root/victim 2>/tmp/ld.err && fail "ld.so ran the denied file"
grep -q "failed to map segment" /tmp/ld.err || fail "ld.so failed for another reason: $(cat /tmp/ld.err)"
echo "ld.so: $(head -1 /tmp/ld.err)"
LD_PRELOAD=/root/libvictim.so /usr/bin/true 2>/tmp/pre.err
grep -q "libvictim.so" /tmp/pre.err || fail "the denied library was loaded: $(cat /tmp/pre.err)"
echo "preload: $(head -1 /tmp/pre.err)"
out=$(python3 -c 'import ctypes; ctypes.CDLL("/root/libvictim.so")' 2>&1) && fail "dlopen loaded the denied library"
grep -q "libvictim.so" <<<"$out" || fail "dlopen failed for another reason: $out"
$LDSO /usr/bin/true || fail "ld.so must still run other programs"
sleep 0.5
kill -TERM "$pid"; wait "$pid" || fail "sensor exit status"
grep -q '"type":"map_denied"' /tmp/deny.log || fail "no map_denied event: $(grep -c . /tmp/deny.log) events"
pass
