#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3B, shadow mode: loading a kernel module from its own directory is
# silent; the same module from /root, and one handed over from memory, are
# reported with where they came from.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
M=dummy
modinfo "$M" >/dev/null 2>&1 || fail "this image has no $M module: install linux-modules-extra or the like"
modprobe -r "$M" 2>/dev/null
vigil_install shadow server
trap 'modprobe -r "$M" 2>/dev/null; rm -f /root/evil.ko /root/evil.ko.packed; vigil_uninstall >/dev/null 2>&1' EXIT
modprobe "$M" || fail "modprobe"
modprobe -r "$M"
sleep 1
json_cases | grep -q module_from_unusual_place && fail "a normal module load was reported: $(json_cases)"
f=$(modinfo -n "$M")
case "$f" in
    *.xz) xz -dc "$f" >/root/evil.ko ;;
    *.zst) zstd -dcq "$f" >/root/evil.ko ;;
    *) cp "$f" /root/evil.ko ;;
esac
insmod /root/evil.ko || fail "insmod"
modprobe -r "$M"
python3 - <<'PY' || fail "init_module"
import ctypes
b = open("/root/evil.ko", "rb").read()
libc = ctypes.CDLL(None, use_errno=True)
if libc.syscall(175, b, ctypes.c_ulong(len(b)), b"") != 0:
    raise OSError(ctypes.get_errno(), "init_module")
PY
# A compressed file handed to the kernel as it is (kernel 5.17 and newer, if
# built for it): an id of its own since 6.x.
want=2
modprobe -r "$M" # still there from init_module
if [[ $f != *.ko ]] && grep -qs CONFIG_MODULE_DECOMPRESS=y "/boot/config-$(uname -r)" <(zcat /proc/config.gz 2>/dev/null); then
    cp "$f" /root/evil.ko.packed
    python3 -c '
import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
raise SystemExit(0 if libc.syscall(313, os.open("/root/evil.ko.packed", os.O_RDONLY), b"", 4) == 0 else 1)' || fail "the kernel refused the compressed module"
    want=3
fi
modprobe -r "$M" 2>/dev/null
sleep 1
V events -n 3000 --json >/tmp/ev.json
grep '"type":"module_load"' /tmp/ev.json | tail -3 | cut -c1-300
grep '"type":"module_load"' /tmp/ev.json | grep -q '/root/evil.ko' || fail "no event names /root/evil.ko"
n=$(json_cases | grep -o module_from_unusual_place | wc -l)
echo "loads outside the module directories: $want"
[[ $want == 3 ]] && { grep -q /root/evil.ko.packed /tmp/ev.json || fail "the compressed module was not seen"; }
(( n >= 2 )) || fail "expected two cases, got $n: $(json_cases)"
pass
