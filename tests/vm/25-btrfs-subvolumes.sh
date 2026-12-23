#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# btrfs snapshots copy inode numbers and generations: a deny holds in the
# subvolume it was made for and nowhere else. The file system comes from a
# fixture (Debian has no mkfs.btrfs installed).
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
M=/mnt/vigil-btrfs
modprobe btrfs 2>/dev/null
grep -q btrfs /proc/filesystems || { echo "no btrfs in this kernel"; pass; }
python3 -c 'import lzma,sys; open("/root/btrfs.img","wb").write(lzma.open(sys.argv[1]).read())' "$(dirname "$0")/fixtures/btrfs.img.xz" || fail "fixture"
mkdir -p "$M"; mount -o loop /root/btrfs.img "$M" || fail "mount"
trap 'kill -9 "${BG_PIDS[@]}" 2>/dev/null; sleep 0.3; umount -l "$M"; rm -f /root/btrfs.img' EXIT

# subvol <path>: create one; subvol <path> <source>: snapshot source.
subvol() {
    python3 - "$@" <<'PY'
import fcntl, os, struct, sys
path, src = sys.argv[1], (sys.argv[2:] or [None])[0]
parent = os.open(os.path.dirname(path), os.O_RDONLY)
name = os.path.basename(path).encode()
# struct btrfs_ioctl_vol_args { __s64 fd; char name[4088]; }
if src is None:
    fcntl.ioctl(parent, 0x5000940E, bytearray(struct.pack("q4088s", 0, name)), True)
else:
    fcntl.ioctl(parent, 0x50009401, bytearray(struct.pack("q4088s", os.open(src, os.O_RDONLY), name)), True)
PY
}
subvol "$M/live" || fail "subvolume"
cp /usr/bin/true "$M/live/tool"; sync
subvol "$M/snap" "$M/live" || fail "snapshot"
[[ "$(stat -c %i "$M/live/tool")" == "$(stat -c %i "$M/snap/tool")" ]] || fail "the snapshot has another inode number: the test proves nothing"

"$S" identify "$M/live/tool" >/tmp/id.live || fail "identify live"
"$S" identify "$M/snap/tool" >/tmp/id.snap || fail "identify snapshot"
grep -q subvol /tmp/id.live || fail "no subvolume in the key: $(cat /tmp/id.live)"
cmp -s /tmp/id.live /tmp/id.snap && fail "both files have one key: $(cat /tmp/id.live)"

start_bg deny "$S" deny-exec "$M/live/tool"; pid=$BG_PID
wait_for_log /tmp/deny.err "denying" 10 || fail "sensor did not start: $(cat /tmp/deny.err)"
"$M/live/tool" 2>/dev/null && fail "the denied file ran"
"$M/snap/tool" || fail "the snapshot's copy was denied too"
kill -TERM "$pid"; wait "$pid"
pass
