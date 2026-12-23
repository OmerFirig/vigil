#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Usage: vm/up.sh <name> — boot a disposable VM (-snapshot) and wait for SSH.
source "$(dirname "$0")/common.sh"
name="${1:?usage: vm/up.sh <debian12|debian13|ubuntu2404|fedora45|arch>}"
[[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null && { echo "a VM is already running" >&2; exit 1; }
# shellcheck disable=SC2046
qemu-system-x86_64 $(qemu_base_args "$name") -snapshot \
    -serial "file:$IMG_DIR/$name-serial.log" -pidfile "$PID_FILE" -daemonize
for _ in $(seq 120); do
    # shellcheck disable=SC2046
    ssh $(ssh_args) root@127.0.0.1 true 2>/dev/null && { echo "$name up"; exit 0; }
    sleep 1
done
echo "VM did not answer SSH within 120 s (see $IMG_DIR/$name-serial.log)" >&2
exit 1
