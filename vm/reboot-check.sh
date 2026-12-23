#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Usage: vm/reboot-check.sh <name> — install Vigil (shadow, server) in a
# disposable VM, reboot it, and check that the three daemons came up before
# network-pre.target with no ordering cycle (early start, DESIGN §22).
source "$(dirname "$0")/common.sh"
name="${1:?usage: vm/reboot-check.sh <debian12|debian13|ubuntu2404|fedora45|arch>}"
stage="$IMG_DIR/stage-reboot"
rm -rf "$stage" && mkdir -p "$stage/bin"
(cd "$ROOT" && cargo build -q --release --target x86_64-unknown-linux-musl)
find "$ROOT/target/x86_64-unknown-linux-musl/release" -maxdepth 1 -type f -name 'vigil*' -perm -u+x -exec cp {} "$stage/bin/" \;
cp -r "$ROOT/packaging" "$stage/packaging"
"$VM_DIR/up.sh" "$name"
trap '"$VM_DIR/down.sh"' EXIT
tar -C "$stage" -cf - . | "$VM_DIR/ssh.sh" 'mkdir -p /opt/vigil && tar --no-same-owner -C /opt/vigil -xf - && chown root:root /opt/vigil && chmod go-w /opt/vigil'
"$VM_DIR/ssh.sh" 'bash /opt/vigil/packaging/install.sh --bin-dir /opt/vigil/bin --in-place --mode shadow --profile server --scan-before-start >/tmp/install.log 2>&1' \
    || { echo "FAIL install"; exit 1; }
"$VM_DIR/ssh.sh" 'systemctl reboot' >/dev/null 2>&1 || true
sleep 10
for _ in $(seq 120); do
    # shellcheck disable=SC2046
    ssh $(ssh_args) root@127.0.0.1 true 2>/dev/null && break
    sleep 1
done
"$VM_DIR/ssh.sh" 'bash -s' <<'CHECK'
set -u
fail() { echo "FAIL $*"; exit 1; }
for _ in $(seq 60); do systemctl is-active --quiet vigil-core && systemctl is-active --quiet vigil-execgate && break; sleep 1; done
for u in vigil-sensor vigil-core vigil-responder vigil-execgate; do systemctl is-active --quiet "$u" || fail "$u is not active after reboot"; done
mono() { systemctl show -p ActiveEnterTimestampMonotonic --value "$1"; }
s=$(mono vigil-sensor); n=$(mono network-pre.target)
[[ $s -gt 0 && $n -gt 0 ]] || fail "timestamps missing (sensor $s, network-pre $n)"
(( s <= n )) || fail "vigil-sensor became active after network-pre.target ($s > $n)"
# Type=notify: active means every program is attached.
[[ $(systemctl show -p Type --value vigil-sensor) == notify ]] || fail "vigil-sensor is not Type=notify"
# No ordering cycle with cloud-init's network units, even where cloud-init
# runs (review I5): the units have no default dependencies.
for u in vigil-sensor vigil-core vigil-responder; do
    a=$(systemctl show -p After --value "$u")
    grep -qw sysinit.target <<<"$a" && fail "$u is ordered after sysinit.target: $a"
done
systemd-analyze verify default.target 2>&1 | grep -i "cycle" && fail "systemd-analyze reports an ordering cycle"
j=$(journalctl -b --no-pager)
grep -qi "ordering cycle" <<<"$j" && fail "ordering cycle: $(grep -i 'ordering cycle' <<<"$j" | head -3)"
three() { st=$(/opt/vigil/bin/vigil status 2>/dev/null) && [[ $(grep -cE '^vigil-(core|sensor|responder) ' <<<"$st") -eq 3 ]]; }
for _ in $(seq 60); do three && break; sleep 0.5; done
three || fail "status after 30 s: $st"
echo "PASS reboot (sensor active at ${s} us, network-pre at ${n} us)"
CHECK
