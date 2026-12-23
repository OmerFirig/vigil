#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Usage: vm/run-tests.sh <name> [pattern...] — build, boot a disposable VM, run the tests of tests/vm whose name contains one of the patterns (default: all) as root.
source "$(dirname "$0")/common.sh"
name="${1:?usage: vm/run-tests.sh <debian12|debian13|ubuntu2404|fedora45|arch> [pattern...]}"
shift
patterns=("$@")
wanted() {
    local p
    (( ${#patterns[@]} == 0 )) && return 0
    for p in "${patterns[@]}"; do [[ "$1" == *"$p"* ]] && return 0; done
    return 1
}

stage="$IMG_DIR/stage-$name"
rm -rf "$stage" && mkdir -p "$stage/bin" "$stage/tests"
if compgen -G "$ROOT/crates/*/Cargo.toml" >/dev/null; then
    (cd "$ROOT" && cargo build -q --release --target x86_64-unknown-linux-musl)
    find "$ROOT/target/x86_64-unknown-linux-musl/release" -maxdepth 1 -type f -name 'vigil-*' -perm -u+x \
        -exec cp {} "$stage/bin/" \;
    cp "$ROOT/target/x86_64-unknown-linux-musl/release/vigil" "$stage/bin/"
fi
cp -r "$ROOT/tests/vm" "$stage/tests/"
cp -r "$ROOT/packaging" "$stage/packaging"

"$VM_DIR/up.sh" "$name"
trap '"$VM_DIR/down.sh"' EXIT
tar -C "$stage" -cf - . | "$VM_DIR/ssh.sh" 'mkdir -p /opt/vigil && tar --no-same-owner -C /opt/vigil -xf - && chown root:root /opt/vigil && chmod go-w /opt/vigil'
# Package timers (Ubuntu's unattended-upgrades) can upgrade and re-execute
# systemd in the middle of a test; this VM is disposable.
"$VM_DIR/ssh.sh" 'systemctl stop apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service dnf-makecache.timer 2>/dev/null; true'

logs="$IMG_DIR/test-logs/$name"
mkdir -p "$logs"
failed=0
ran=0
for t in "$ROOT"/tests/vm/[0-9]*.sh; do
    base="$(basename "$t")"
    wanted "$base" || continue
    ran=$((ran + 1))
    # A test that Vigil froze would wait for ever.
    if timeout -k 5 900 "$VM_DIR/ssh.sh" "cd /opt/vigil && BIN_DIR=/opt/vigil/bin bash tests/vm/$base" >"$logs/$base.log" 2>&1; then
        echo "PASS $base"
    else
        rc=$?
        (( rc == 124 )) && timeout 60 "$VM_DIR/ssh.sh" '/opt/vigil/bin/vigil actions; /opt/vigil/bin/vigil panic-off' >>"$logs/$base.log" 2>&1
        # A test killed outright leaves Vigil installed: keep its last decisions.
        "$VM_DIR/ssh.sh" 'command -v systemctl >/dev/null && systemctl is-active --quiet vigil-core && /opt/vigil/bin/vigil decisions -n 15' \
            >>"$logs/$base.log" 2>&1 || true
        echo "FAIL $base (exit $rc, log: $logs/$base.log)"; tail -5 "$logs/$base.log" | sed 's/^/    /'
        failed=1
    fi
done
# Tests may leave files in /opt/vigil/artifacts/; bring them back for host-side checks.
rm -rf "$logs/artifacts" && mkdir -p "$logs/artifacts"
"$VM_DIR/ssh.sh" 'test -d /opt/vigil/artifacts && tar -C /opt/vigil/artifacts -cf - . || true' | tar -C "$logs/artifacts" -xf - 2>/dev/null || true
if (( ran == 0 )); then
    echo "no test matches: ${patterns[*]}" >&2
    exit 1
fi
exit "$failed"
