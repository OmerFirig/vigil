#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Shared settings for the test VM scripts.
set -euo pipefail

VM_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$VM_DIR/.." && pwd)"
IMG_DIR="$VM_DIR/images"
KEY="$IMG_DIR/id_ed25519"
SSH_PORT="${SSH_PORT:-2222}"
SEED_PORT="${SEED_PORT:-8765}"
# Two VMs at once: give the second another SSH_PORT.
PID_FILE="$IMG_DIR/vm$([[ $SSH_PORT == 2222 ]] || echo "-$SSH_PORT").pid"
mkdir -p "$IMG_DIR"

VM_NAMES="debian12 debian13 ubuntu2404 fedora45 arch"

image_url() {
    case "$1" in
        debian12) echo "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-generic-amd64.qcow2" ;;
        debian13) echo "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2" ;;
        ubuntu2404) echo "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img" ;;
        fedora45) echo "https://download.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2" ;;
        arch) echo "https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2" ;;
        *) echo "unknown VM name: $1 (use one of: $VM_NAMES)" >&2; return 1 ;;
    esac
}

# cloud-init template per distribution family (package names, bootloader).
image_family() {
    case "$1" in
        debian*|ubuntu*) echo deb ;;
        fedora*) echo fedora ;;
        arch) echo arch ;;
        *) return 1 ;;
    esac
}

image_path() { echo "$IMG_DIR/$1.qcow2"; }

# Arch's sshd waits for time-sync.target, so for an NTP answer that some
# networks never give. A drop-in passed as a systemd credential (systemd 256
# and later; older ones ignore it) ends that wait at once.
NO_TIME_WAIT="$(printf '[Service]\nExecStart=\nExecStart=/usr/bin/true\n' | base64 -w0)"

qemu_base_args() {
    echo -enable-kvm -cpu host -m "${VIGIL_VM_MEM:-2048}" -smp "${VIGIL_VM_CPUS:-2}" \
        -drive "file=$(image_path "$1"),if=virtio,format=qcow2" \
        -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
        -smbios "type=11,value=io.systemd.credential.binary:systemd.unit-dropin.systemd-time-wait-sync.service=$NO_TIME_WAIT" \
        -display none
}

ssh_args() {
    echo -i "$KEY" -p "$SSH_PORT" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5
}
