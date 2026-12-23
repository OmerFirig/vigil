#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3I: files are looked at when they arrive. One whose hash is listed
# cannot be started, although nobody ever ran it; other matches are reported.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
D=/tmp/vt-arr; W=/var/www/vt/up; H=/home/vtarr
cleanup() {
    trap - EXIT
    umount /mnt/vtfs 2>/dev/null; rm -f /tmp/vtfs.img
    vigil_uninstall >/dev/null 2>&1
    userdel -rf vtarr 2>/dev/null
    rm -rf $D /var/www/vt /tmp/vt-new
}
# The scanner names a file as the kernel does, on every file system there is.
same() {
    local a b
    a=$("$BIN_DIR/vigil-sensor" identify "$1") && b=$(V file-key "$1") || fail "$1: no key"
    [[ $a == "$b" ]] || fail "$1 ($(stat -fc %T "$1")): kernel $a, scanner $b"
    echo "$(stat -fc %T "$1"): same key"
}
mkdir -p $D /mnt/vtfs; echo x >/dev/shm/vt-key; echo x >/root/vt-key; echo x >$D/k
same /dev/shm/vt-key; same /root/vt-key; same $D/k; rm -f /dev/shm/vt-key /root/vt-key
for fs in btrfs xfs ext4; do
    command -v mkfs.$fs >/dev/null || continue
    rm -f /tmp/vtfs.img; truncate -s 400M /tmp/vtfs.img
    mkfs.$fs -q /tmp/vtfs.img >/dev/null 2>&1 && mount -o loop /tmp/vtfs.img /mnt/vtfs 2>/dev/null || continue
    echo x >/mnt/vtfs/k; same /mnt/vtfs/k
    if [[ $fs == btrfs ]]; then
        btrfs -q subvolume create /mnt/vtfs/sub 2>/dev/null || btrfs subvolume create /mnt/vtfs/sub >/dev/null
        echo x >/mnt/vtfs/sub/k; same /mnt/vtfs/sub/k
    fi
    umount /mnt/vtfs
done
rm -f /tmp/vtfs.img

useradd -m vtarr; mkdir -p $H/.config $H/İndirilenler $W
echo 'XDG_DOWNLOAD_DIR="$HOME/İndirilenler"' >$H/.config/user-dirs.dirs; chown -R vtarr: $H
vigil_install enforce server
trap cleanup EXIT
# Built outside the watched places.
mkdir -p /root/vt-src; cp "$(command -v sleep)" /root/vt-src/bad; printf 'listed-%s' $RANDOM$RANDOM >>/root/vt-src/bad
printf '%s test malware\n' "$(sha256sum </root/vt-src/bad | cut -d" " -f1)" >>/etc/vigil/hashes.txt
systemctl restart vigil-scan
ready() { local j; j=$(journalctl -u vigil-scan -n 5 -o cat --no-pager); grep -q "new files are scanned in" <<<"$j"; }
wait_until 10 ready || fail "the scanner does not watch: $(journalctl -u vigil-scan -n 5 --no-pager)"
sleep 1

records() { json_decisions | grep '"file_deny"'; }
arrived() { local r; r=$(records); grep -qF "$1" <<<"$r"; }
refused() { local e; e=$("$1" 0.01 2>&1); [[ $? == 126 && $e == *"ermission denied"* ]]; }
# Copied, downloaded under another name first, and into a new directory.
cp /root/vt-src/bad $D/a
cp /root/vt-src/bad $H/x.part && mv $H/x.part $H/İndirilenler/x
n=0
mkdir -p $W/new/deep && cp /root/vt-src/bad $W/new/deep/b
for f in $D/a $H/İndirilenler/x $W/new/deep/b; do
    wait_until 10 arrived "$f" || fail "$f was not noticed: $(V decisions -n 8; journalctl -u vigil-scan -n 5 --no-pager)"
    # The record is written before the responder acts.
    active() { local n; n=$(V actions | grep -c "^l-.*active"); (( n >= $1 )); }
    wait_until 5 active $((++n)) || fail "$f: no active deny: $(V actions)"
    refused "$f" || fail "$f still starts: $(V decisions -n 8)"
done
alarmed() { local r; r=$(json_decisions); grep -q '"malware_arrived"' <<<"$r"; }
wait_until 5 alarmed || fail "no alarm: $(V decisions -n 8)"
# A program like any other is left alone.
cp "$(command -v sleep)" $D/good; sleep 2; $D/good 0.01 || fail "an ordinary program was refused"
json_cases >/tmp/cases.json; grep -q known_malware /tmp/cases.json && fail "nothing ran, but there is a case: $(cat /tmp/cases.json)"
id=$(records | grep -F "$D/a" | grep -oE '"l-[0-9]+-0"' | head -1 | tr -d '"')
# Still listed, it would be frozen while it runs: the owner accepts it first.
V signatures allow $D/a >/dev/null || fail "allow failed"
wait_until 10 ready || fail "the scanner did not come back"
V undo "$id" >/dev/null || fail "undo failed"
works() { $D/a 0.01 2>/dev/null; }
wait_until 5 works || fail "still refused after undo"
rm -rf /root/vt-src
pass
