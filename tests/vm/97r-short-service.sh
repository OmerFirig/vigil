#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# A service that ends within a millisecond takes its cgroup with it. Vigil
# still has to know that it was a service.
source "$(dirname "$0")/lib.sh"
vigil_install shadow desktop
sleep 2
N=25
for i in $(seq $N); do cp /bin/true /var/tmp/vt-short-$i; done
# Through a shell: Fedora's SELinux refuses systemd a file from /var/tmp.
for i in $(seq $N); do systemd-run -q --wait --unit=vt-short-$i sh -c "exec /var/tmp/vt-short-$i"; done
rm -f /var/tmp/vt-short-*
count() { json_decisions | grep -o '/var/tmp/vt-short-[0-9]*' | sort -u | wc -l; }
all() { (($(count) == N)); }
wait_until 10 all || fail "only $(count) of $N short services were recognised"
# systemd-udevd runs in a cgroup below its own (DelegateSubgroup=).
if [[ -e /dev/input/event0 ]]; then
    systemctl restart systemd-udevd; udevadm trigger; sleep 3
    ! json_decisions | grep -q keyboard_read || fail "udevd was taken for a keylogger"
fi
pass
