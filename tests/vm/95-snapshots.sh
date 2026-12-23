#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3D: a btrfs snapshot brings back what a program destroyed. Nothing is
# overwritten, snapshots cannot be changed, expired ones go, and a path that
# is not a btrfs subvolume is refused. Needs no running Vigil.
source "$(dirname "$0")/lib.sh"
M=/mnt/vigil-snap
modprobe btrfs 2>/dev/null
grep -q btrfs /proc/filesystems || { echo "no btrfs in this kernel"; pass; }
python3 -c 'import lzma,sys; open("/root/snap.img","wb").write(lzma.open(sys.argv[1]).read())' "$(dirname "$0")/fixtures/btrfs.img.xz" || fail "fixture"
mkdir -p "$M"; mount -o loop /root/snap.img "$M" || fail "mount"
trap 'umount -l "$M"; rm -f /root/snap.img /root/snap.toml' EXIT
chown root: "$M"; chmod 755 "$M"
snap() { "$BIN_DIR/vigil" snapshots --config /root/snap.toml "$@"; }
printf 'paths = ["/etc"]\n' >/root/snap.toml
snap take && fail "/etc is no subvolume of btrfs"
printf 'paths = ["%s"]\nhourly = 1\ndaily = 1\nmin_free_percent = 0\n' "$M" >/root/snap.toml

id vigiluser >/dev/null 2>&1 || useradd -m -u 1800 vigiluser
install -d -o vigiluser "$M/u/docs"
ln -s /etc "$M/u/link"
echo "precious" >"$M/u/docs/a.txt"; chown -R vigiluser: "$M/u"; chmod 640 "$M/u/docs/a.txt"
snap take || fail "take"
name=$(snap | tail -1 | tr -d ' ')
S="$M/.vigil-snapshots/$name"
[[ -f "$S/u/docs/a.txt" ]] || fail "nothing in the snapshot"
echo x >"$S/u/docs/a.txt" 2>/dev/null && fail "a snapshot can be written"
setpriv --reuid=1800 --regid=1800 --clear-groups ls "$S" >/dev/null 2>&1 && fail "a user can enter the snapshots"

echo "encrypted" >"$M/u/docs/a.txt"
out=$(snap restore "$M/u/docs") || fail "restore"
R=${out#restored into }
[[ $(cat "$R/docs/a.txt") == precious ]] || fail "wrong content in $R"
[[ $(stat -c '%U %a' "$R/docs/a.txt") == "vigiluser 640" ]] || fail "owner or mode: $(stat -c '%U %a' "$R/docs/a.txt")"
[[ $(stat -c '%U %a' "$R") == "vigiluser 700" ]] || fail "others may enter the restored copy: $(stat -c '%U %a' "$R")"
[[ $(cat "$M/u/docs/a.txt") == encrypted ]] || fail "the restore wrote over the present file"
snap restore /etc/passwd && fail "a path outside the subvolume"
snap restore "$M/u/../../etc" && fail "a path with .."
snap restore "$M/u/link/passwd" && fail "a symlink in the snapshot was followed"

sleep 1.1
snap take || fail "second take"
n=$(snap | grep -c '^  ')
(( n == 1 )) || fail "expected one kept snapshot, got $n: $(snap)"
pass
