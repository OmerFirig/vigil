#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The VM must run a kernel with BPF LSM active.
source "$(dirname "$0")/lib.sh"
LSM_FILE="${LSM_FILE:-/sys/kernel/security/lsm}"
echo "kernel: $(uname -r)"
echo "lsm: $(cat "$LSM_FILE")"
tr ',' '\n' <"$LSM_FILE" | grep -qx bpf || fail "bpf LSM not active"
pass
