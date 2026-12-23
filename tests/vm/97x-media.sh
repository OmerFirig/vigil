#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3AA: what is plugged in or opened as a disk image is scanned when it
# is mounted, and can be taken out again.
source "$(dirname "$0")/lib.sh"
M="/run/media/vt/MY STICK"
cleanup() {
    trap - EXIT
    umount "$M" 2>/dev/null; umount /srv/vtdisk 2>/dev/null; rm -rf /root/vt-media /run/media/vt /srv/vtdisk
    vigil_uninstall >/dev/null 2>&1
}
vigil_install enforce desktop
trap cleanup EXIT
mkdir -p /root/vt-media "$M" /srv/vtdisk; cd /root/vt-media || exit 1
cp "$(command -v sleep)" bad; printf 'listed-%s' $RANDOM$RANDOM >>bad
printf '%s test malware\n' "$(sha256sum <bad | cut -d' ' -f1)" >>/etc/vigil/hashes.txt
systemctl restart vigil-scan
log() { journalctl -u vigil-scan -o cat --no-pager -n 30; }
ready() { grep -q "media are scanned" <<<"$(log)"; }
wait_until 15 ready || fail "media are not watched: $(log)"
for n in 1 2; do
    truncate -s 40M $n.img; mkfs.ext4 -q $n.img; mount -o loop $n.img /srv/vtdisk
    mkdir -p /srv/vtdisk/tools; tar -C /root/vt-media -czf /srv/vtdisk/tools/kit.tar.gz bad; seq 1000 >/srv/vtdisk/notes.txt
    [[ $n == 1 ]] || cp bad /srv/vtdisk/setup
    umount /srv/vtdisk
done
# A disk of this machine, mounted by its administrator, is not a stick.
mount -o loop 1.img /srv/vtdisk; sleep 3
grep -q "/srv/vtdisk" <<<"$(log)" && fail "an ordinary mount was scanned"
umount /srv/vtdisk
mount -o loop 2.img "$M"
looked() { grep -qF "on $M: 2 files looked at, 2 matched" <<<"$(log)"; }
wait_until 15 looked || fail "the stick was not scanned: $(log)"
alarmed() { local r; r=$(json_decisions); grep '"malware_arrived"' <<<"$r" | grep -qF "MY STICK/setup"; }
wait_until 5 alarmed || fail "no alarm: $(V decisions -n 8)"
sleep 1.5
umount "$M" || fail "the stick cannot be taken out"
sleep 0.5
mount -o loop 2.img "$M"
again() { local n; n=$(log | grep -cF "on $M:"); (( n == 2 )); }
wait_until 15 again || fail "not scanned when it was plugged in again: $(log)"
pass "a stick is scanned when it is mounted"
