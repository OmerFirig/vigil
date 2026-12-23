#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Usage: vm/fetch.sh <debian12|debian13|ubuntu2404|fedora45|arch> — download the distribution's cloud image.
source "$(dirname "$0")/common.sh"
name="${1:?usage: vm/fetch.sh <debian12|debian13|ubuntu2404|fedora45|arch>}"
url="$(image_url "$name")"
out="$(image_path "$name")"
curl -fsSL --retry 3 -o "$out.part" "$url"
mv "$out.part" "$out"
qemu-img resize "$out" 8G >/dev/null
echo "fetched $out"
