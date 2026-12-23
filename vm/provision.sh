#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Usage: vm/provision.sh <name> — one-time setup of the base image (packages, BPF LSM, SSH key).
# The base image is modified only here; test runs use -snapshot.
source "$(dirname "$0")/common.sh"
name="${1:?usage: vm/provision.sh <debian12|debian13|ubuntu2404|fedora45|arch>}"
img="$(image_path "$name")"
[[ -f "$img" ]] || "$VM_DIR/fetch.sh" "$name"
[[ -f "$KEY" ]] || ssh-keygen -q -t ed25519 -N "" -C vigil-test -f "$KEY"

seed="$IMG_DIR/seed-$name"
mkdir -p "$seed"
cp "$VM_DIR/cloud-init/meta-data" "$seed/meta-data"
tmpl="$VM_DIR/cloud-init/user-data-$(image_family "$name").tmpl"
sed "s|__PUBKEY__|$(cat "$KEY.pub")|" "$tmpl" >"$seed/user-data"

python3 -m http.server "$SEED_PORT" --bind 127.0.0.1 --directory "$seed" >/dev/null 2>&1 &
http_pid=$!
trap 'kill $http_pid 2>/dev/null || true' EXIT

echo "provisioning $name (cloud-init, then poweroff; up to 15 min)..."
# shellcheck disable=SC2046
timeout 900 qemu-system-x86_64 $(qemu_base_args "$name") \
    -smbios "type=1,serial=ds=nocloud-net;s=http://10.0.2.2:${SEED_PORT}/" \
    -serial "file:$IMG_DIR/$name-provision.log"
echo "provisioned $name (log: $IMG_DIR/$name-provision.log)"
