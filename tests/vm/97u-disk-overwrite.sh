#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3Y: a program that writes to a mounted disk directly is frozen; the
# tools made for disks, and disks nobody uses, are left alone.
source "$(dirname "$0")/lib.sh"
trap 'vigil_uninstall >/dev/null 2>&1; umount /mnt/vtdisk 2>/dev/null; losetup -D; rm -rf /var/tmp/vtdisk* /mnt/vtdisk; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p"; kill -9 "$p"; done 2>/dev/null' EXIT
truncate -s 32M /var/tmp/vtdisk1 /var/tmp/vtdisk2
used=$(losetup -f --show /var/tmp/vtdisk1); mkfs.ext4 -q "$used"; mkdir -p /mnt/vtdisk; mount "$used" /mnt/vtdisk
free=$(losetup -f --show /var/tmp/vtdisk2)
vigil_install enforce desktop
said() { json_decisions | grep '"kind":"decision"' | grep -c '"disk_overwritten"'; }
systemd-run -q --wait --collect mkfs.ext4 -q "$free"
systemd-run -q --wait --collect python3 -c "open('$free','r+b').write(b'x'*4096)"
systemd-run -q --wait --collect python3 -c "open('$used','rb').read(4096)"
systemd-run -q --wait --collect tune2fs -L vt "$used"
root=$(findmnt -no SOURCE / | sed 's/\[.*//'); systemd-run -q --wait --collect fsck -n "$root" >/dev/null 2>&1
sleep 2; (($(said) == 0)) || fail "ordinary work on disks was reported: $(json_decisions | grep disk_over | tail -1 | cut -c1-500)"
systemd-run -q --collect --unit=vtwipe python3 -c "import time; f=open('$used','r+b',0); time.sleep(3); f.write(b'gone'*8192); time.sleep(60)"
held() { local p; p=$(systemctl show -p MainPID --value vtwipe); ((p > 0)) && quarantined "$p"; }
wait_until 5 held || fail "a program writing to a mounted disk still runs ($(said) reports)"
sleep 3; head -c 32768 "$used" | grep -qa 'gonegone' && fail "it could write after all"
[[ $(json_decisions | grep disk_overwritten) == *"$used"* ]] || fail "the disk is not named"
pass "a program that writes to a disk in use is frozen"
