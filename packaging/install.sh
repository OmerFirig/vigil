#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Installs Vigil as systemd services. Starts in shadow mode (decides and
# logs, never acts) unless --mode enforce is given.
#
#   sudo packaging/install.sh [--profile desktop|server] [--mode shadow|enforce]
#                             [--bin-dir DIR] [--in-place] [--force] [--viewer USER]
#                             [--update-config] [--gui [--gui-bin PATH]] [--snapshots] [--scan-files]
#                             [--scan-before-start]
#
# --scan-before-start makes every start of a program wait until its file was
# compared with the malware lists (at most 0.2 s, once per file).
# --scan-files turns on a daily low-priority scan of changed programs in /home,
# /tmp and the other directories of /etc/vigil/scan.toml.
# --snapshots turns on hourly read-only btrfs snapshots of /home (or the paths
# in /etc/vigil/snapshots.toml), from which destroyed files can be restored.
# --gui also installs the desktop app (vigil-gui, built with
# `cargo build --release -p vigil-gui`), its polkit action and menu entry.
#
# --viewer USER (default: the user who ran sudo) may read Vigil's status and
# cases without root and get desktop notifications (group vigil-view).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
BIN_SRC="$here/../target/x86_64-unknown-linux-musl/release"
PROFILE=desktop
PROFILE_GIVEN=0
RUNTIME_PROFILE=""
MODE=shadow
MODE_GIVEN=0
IN_PLACE=0
FORCE=0
UPDATE_CONFIG=0
GUI=0
SNAPSHOTS=0
SCAN_FILES=0
GATE=0
GUI_BIN="$here/../target/release/vigil-gui"
VIEWER=${SUDO_USER:-}
die() { echo "install: $*" >&2; exit 1; }
while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin-dir) BIN_SRC=$2; shift 2 ;;
        --profile) PROFILE=$2; PROFILE_GIVEN=1; shift 2 ;;
        --mode) MODE=$2; MODE_GIVEN=1; shift 2 ;;
        --in-place) IN_PLACE=1; shift ;;
        --force) FORCE=1; shift ;;
        --viewer) VIEWER=$2; shift 2 ;;
        --update-config) UPDATE_CONFIG=1; shift ;;
        --gui) GUI=1; shift ;;
        --snapshots) SNAPSHOTS=1; shift ;;
        --scan-files) SCAN_FILES=1; shift ;;
        --scan-before-start) GATE=1; shift ;;
        --gui-bin) GUI_BIN=$2; shift 2 ;;
        *) die "unknown option $1" ;;
    esac
done
[[ $EUID -eq 0 ]] || die "run as root (sudo)"
[[ -d /run/systemd/system ]] || die "systemd is required for now (other init systems come later)"
[[ -f /sys/fs/cgroup/cgroup.controllers ]] || die "cgroup v2 is required"
[[ $PROFILE == desktop || $PROFILE == server ]] || die "--profile must be desktop or server"
[[ $MODE == shadow || $MODE == enforce ]] || die "--mode must be shadow or enforce"
if [[ $GUI == 1 ]]; then
    # The app runs only a root-owned vigil from /usr/local/bin or /usr/bin.
    [[ $IN_PLACE == 0 ]] || die "--gui needs the binaries installed to /usr/local/bin: leave out --in-place"
    [[ -x $GUI_BIN ]] || die "--gui: missing $GUI_BIN (build with: cargo build --release -p vigil-gui)"
    [[ -x /usr/bin/pkexec ]] || echo "install: warning: /usr/bin/pkexec is missing; the app can show but not change anything (install polkit)" >&2
fi
BIN_SRC=$(cd "$BIN_SRC" && pwd)
for b in vigil-sensor vigil-core vigil-responder vigil-execgate vigil; do
    [[ -x "$BIN_SRC/$b" ]] || die "missing $BIN_SRC/$b (build with: cargo build --release --target x86_64-unknown-linux-musl)"
done

echo "Checking kernel features:"
"$BIN_SRC/vigil" doctor || die "this kernel lacks a feature Vigil requires (see FAIL above)"

# Check the configuration the new binaries will run with (shipped rules.toml,
# the owner's other files and rules.d) before anything is replaced.
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
[[ -d /etc/vigil ]] && cp -a /etc/vigil/. "$stage/"
cp "$here/etc/rules.toml" "$stage/rules.toml"
"$BIN_SRC/vigil-core" --check-config --etc "$stage" || die "the configuration is invalid (see above); fix /etc/vigil and run the installer again"

# Restarting the responder releases every freeze and port block. Do not do
# that silently in the middle of an incident.
if compgen -G "/var/lib/vigil-responder/undo/*.json" >/dev/null && [[ $FORCE == 0 ]]; then
    die "Vigil has active actions (frozen processes or closed ports); a reinstall restarts it and releases them. Undo them (sudo vigil cases / undo) or pass --force."
fi

# The root responder runs from BIN: with --in-place every directory up to
# it and every binary must be root's and writable by nobody else, or the
# user who owns a build tree becomes root at the next restart (audit M-4).
root_only() {
    local p=$1
    while :; do
        [[ $(stat -Lc '%u' "$p") == 0 ]] || return 1
        (( 8#$(stat -Lc '%a' "$p") & 8#022 )) && return 1
        [[ $p == / ]] && return 0
        p=$(dirname "$p")
    done
}
if [[ $IN_PLACE == 1 ]]; then
    for b in vigil-sensor vigil-core vigil-responder vigil-execgate vigil; do
        root_only "$BIN_SRC/$b" || die "--in-place: $BIN_SRC/$b or a directory above it is not root's or is writable by others; install without --in-place (copies to /usr/local/bin)"
    done
    BIN=$BIN_SRC
else
    BIN=/usr/local/bin
    for b in vigil-sensor vigil-core vigil-responder vigil-execgate vigil; do install -m 0755 "$BIN_SRC/$b" "$BIN/$b"; done
fi
# `vigil <Tab>`: a shell that is not there does not mind.
while read -r shell file; do
    install -d -m 0755 "${file%/*}"
    "$BIN/vigil" completions "$shell" >"$file" && chmod 0644 "$file" || true
done <<'EOF'
bash /usr/share/bash-completion/completions/vigil
zsh /usr/local/share/zsh/site-functions/_vigil
fish /usr/share/fish/vendor_completions.d/vigil.fish
EOF
if [[ $GUI == 1 ]]; then
    install -m 0755 "$GUI_BIN" "$BIN/vigil-gui"
    install -d -m 0755 /usr/share/polkit-1/actions /usr/share/applications
    sed "s|@VIGIL_BIN@|$BIN/vigil|g" "$here/polkit/org.vigil.manage.policy.in" >/usr/share/polkit-1/actions/org.vigil.manage.policy
    chmod 0644 /usr/share/polkit-1/actions/org.vigil.manage.policy
    install -m 0644 "$here/desktop/vigil-gui.desktop" /usr/share/applications/vigil-gui.desktop
fi

if ! id vigil >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /var/lib/vigil --shell "$(command -v nologin || echo /bin/false)" vigil
fi
CORE_UID=$(id -u vigil)
getent group vigil-view >/dev/null || groupadd --system vigil-view
usermod -aG vigil-view vigil
if [[ -n $VIEWER && $VIEWER != root ]]; then
    if id "$VIEWER" >/dev/null 2>&1; then
        usermod -aG vigil-view "$VIEWER"
    else
        echo "install: no user $VIEWER; skipping --viewer" >&2
        VIEWER=
    fi
fi

install -d -m 0755 /etc/vigil
if [[ ! -e /etc/vigil/vigil.toml ]]; then
    sed -e "s/^mode = .*/mode = \"$MODE\"/" -e "s/^profile = .*/profile = \"$PROFILE\"/" "$here/etc/vigil.toml" >/etc/vigil/vigil.toml
fi
# An explicit --mode wins over an existing configuration and over a mode
# switched at runtime (state.json), so `install.sh --mode shadow` is safe.
if [[ $MODE_GIVEN == 1 ]]; then
    if grep -Eq '^[[:space:]]*mode[[:space:]]*=' /etc/vigil/vigil.toml; then
        sed -Ei "s/^[[:space:]]*mode[[:space:]]*=.*/mode = \"$MODE\"/" /etc/vigil/vigil.toml
    else
        printf 'mode = "%s"\n%s\n' "$MODE" "$(cat /etc/vigil/vigil.toml)" >/etc/vigil/vigil.toml
    fi
    grep -qx "mode = \"$MODE\"" /etc/vigil/vigil.toml || die "could not set mode in /etc/vigil/vigil.toml"
    # The runtime state goes so the new mode holds from the first second;
    # a profile switched at runtime is read first and set again after start
    # (review M8).
    if [[ $PROFILE_GIVEN == 0 ]]; then
        RUNTIME_PROFILE=$("$BIN/vigil" status --json 2>/dev/null | sed -n 's/.*"profile":"\(desktop\|server\)".*/\1/p' | head -1)
    fi
    rm -f /var/lib/vigil/state.json
fi
# rules.toml belongs to Vigil and is replaced; local rules live in rules.d.
if [[ -e /etc/vigil/rules.toml ]] && ! cmp -s "$here/etc/rules.toml" /etc/vigil/rules.toml; then
    cp /etc/vigil/rules.toml "/etc/vigil/rules.toml.old"
    echo "Replaced /etc/vigil/rules.toml (previous copy: rules.toml.old; put local rules in /etc/vigil/rules.d/)."
fi
install -m 0644 "$here/etc/rules.toml" /etc/vigil/rules.toml
# The rules name Vigil's own programs, which read what thieves read.
[[ $BIN == /usr/local/bin ]] || sed -i "s|\"/usr/local/bin/vigil\(\*\?\)\"|&, \"$BIN/vigil\1\"|" /etc/vigil/rules.toml
install -m 0644 "$here/etc/signatures.toml" /etc/vigil/signatures.toml
# The owner's own list: never replaced.
[[ -e /etc/vigil/hashes.txt ]] || install -m 0644 "$here/etc/hashes.txt" /etc/vigil/hashes.txt
# It holds tokens: root's alone, never replaced.
[[ -e /etc/vigil/alerts.toml ]] || install -m 0600 "$here/etc/alerts.toml" /etc/vigil/alerts.toml
install -d -m 0755 /etc/vigil/rules.d
install -m 0644 "$here/etc/rules.d/README" /etc/vigil/rules.d/README
# protected.toml, ports.toml, watch.toml, snapshots.toml, feeds.toml and scan.toml are the owner's to edit. A file
# still equal to the copy shipped last time (/etc/vigil/.shipped) was never
# edited and is updated (previous copy: <file>.old); an edited one is kept and
# the new version is written next to it as <file>.new. --update-config
# replaces them all (previous copies: <file>.old).
install -d -m 0755 /etc/vigil/.shipped
for f in protected.toml ports.toml watch.toml snapshots.toml feeds.toml scan.toml; do
    new="$here/etc/$f" cur="/etc/vigil/$f" ref="/etc/vigil/.shipped/$f"
    if [[ ! -e $cur ]]; then
        install -m 0644 "$new" "$cur"
    elif ! cmp -s "$new" "$cur"; then
        if [[ $UPDATE_CONFIG -eq 1 ]] || { [[ -e $ref ]] && cmp -s "$ref" "$cur"; }; then
            cp "$cur" "$cur.old" && install -m 0644 "$new" "$cur"
            echo "Updated $cur (previous copy: $f.old)."
        else
            install -m 0644 "$new" "$cur.new"
            echo "Kept your $cur; the new version is $cur.new (merge it, or reinstall with --update-config)."
        fi
    fi
    install -m 0644 "$new" "$ref"
done
install -d -o vigil -g vigil -m 0700 /var/lib/vigil
install -m 0644 "$here/tmpfiles/vigil.conf" /etc/tmpfiles.d/vigil.conf
systemd-tmpfiles --create /etc/tmpfiles.d/vigil.conf

install -m 0644 "$here/systemd/vigil.slice" /etc/systemd/system/vigil.slice
install -d -m 0755 /etc/systemd/user
sed -e "s|@BIN@|$BIN|g" "$here/systemd/vigil-notify.service" >/etc/systemd/user/vigil-notify.service
for u in vigil-sensor vigil-responder vigil-core vigil-thaw vigil-snapshot vigil-scan vigil-scan-files vigil-logins vigil-keep vigil-alerts vigil-keyboards vigil-execgate; do
    sed -e "s|@BIN@|$BIN|g" -e "s|@CORE_UID@|$CORE_UID|g" "$here/systemd/$u.service" >"/etc/systemd/system/$u.service"
done
install -m 0644 "$here/systemd/vigil-snapshot.timer" /etc/systemd/system/vigil-snapshot.timer
install -m 0644 "$here/systemd/vigil-scan-files.timer" /etc/systemd/system/vigil-scan-files.timer
install -m 0644 "$here/systemd/vigil-keep.timer" /etc/systemd/system/vigil-keep.timer
# Core takes exactly these files into the boot baseline without an alarm.
sha256sum /etc/systemd/system/vigil.slice /etc/systemd/system/vigil-{sensor,responder,core,thaw,snapshot,scan,scan-files,logins,keep,alerts,keyboards,execgate}.service \
    /etc/systemd/system/vigil-{snapshot,scan-files,keep}.timer >/etc/vigil/.shipped/units.sha256
chmod 0644 /etc/vigil/.shipped/units.sha256
systemctl daemon-reload
systemctl enable vigil-sensor.service vigil-responder.service vigil-core.service
# restart, not start: a reinstall must run the new binaries and configuration
systemctl restart vigil-sensor.service vigil-responder.service vigil-core.service

# Ready when core reports all three daemons (sensor programs loaded, responder linked).
ready() { "$BIN/vigil" status 2>/dev/null | grep -c -E '^vigil-(core|sensor|responder) ' | grep -qx 3; }
for _ in $(seq 75); do ready && break; sleep 0.2; done
ready || die "Vigil did not become ready: journalctl -u vigil-sensor -u vigil-core -u vigil-responder"
# Vigil works without the scanner and the login guard: a failure here only warns.
systemctl enable vigil-scan.service && systemctl restart vigil-scan.service || echo "install: warning: vigil-scan did not start: journalctl -u vigil-scan" >&2
systemctl enable vigil-logins.service && systemctl restart vigil-logins.service || echo "install: warning: vigil-logins did not start: journalctl -u vigil-logins" >&2
systemctl enable --now vigil-keep.timer && systemctl start vigil-keep.service || echo "install: warning: vigil-keep did not start: journalctl -u vigil-keep" >&2
systemctl enable vigil-keyboards.service && systemctl restart vigil-keyboards.service || echo "install: warning: vigil-keyboards did not start: journalctl -u vigil-keyboards" >&2
# Ends at once while alerts.toml names no target.
systemctl enable vigil-alerts.service && systemctl restart vigil-alerts.service || echo "install: warning: vigil-alerts did not start: journalctl -u vigil-alerts" >&2
# An explicit --profile wins over an existing configuration and over a
# profile switched at runtime; core records the switch itself (root never
# writes into /var/lib/vigil, which the vigil user owns).
if [[ $PROFILE_GIVEN == 0 && -n $RUNTIME_PROFILE ]]; then
    "$BIN/vigil" profile "$RUNTIME_PROFILE" >/dev/null || echo "warning: could not keep the runtime profile $RUNTIME_PROFILE" >&2
fi
if [[ $PROFILE_GIVEN == 1 ]]; then
    sed -Ei "s/^[[:space:]]*profile[[:space:]]*=.*/profile = \"$PROFILE\"/" /etc/vigil/vigil.toml
    "$BIN/vigil" profile "$PROFILE" >/dev/null || die "could not set the profile to $PROFILE"
fi
if [[ $SCAN_FILES == 1 ]]; then systemctl enable --now vigil-scan-files.timer; fi
# Once turned on it stays on; a reinstall only gives it the new program.
if [[ $GATE == 1 ]]; then systemctl enable vigil-execgate.service; fi
if systemctl is-enabled --quiet vigil-execgate.service; then
    systemctl restart vigil-execgate.service || echo "install: warning: vigil-execgate did not start: journalctl -u vigil-execgate" >&2
fi
if [[ $SNAPSHOTS == 1 ]]; then
    if "$BIN/vigil" snapshots take; then
        systemctl enable --now vigil-snapshot.timer
    else
        echo "install: warning: no snapshots (see above); edit /etc/vigil/snapshots.toml, then: systemctl enable --now vigil-snapshot.timer" >&2
    fi
fi
echo "Vigil installed ($PROFILE profile, $MODE mode). Binaries: $BIN"
# Signs of a compromise from before the install (report only, spec 2B).
echo "Checking for signs of an earlier compromise (vigil assess):"
# --quick: vigil-scan compares system programs with their packages later.
# Saved in root-owned /var/log through a new file and a rename: never write
# as root into /var/lib/vigil, which the vigil user owns (a planted symlink
# there would redirect the write; review I1).
assess_tmp=$(mktemp /var/log/.vigil-assess.XXXXXX)
"$BIN/vigil" assess --quick --json >"$assess_tmp" 2>/dev/null || true
chmod 0600 "$assess_tmp" && mv -f "$assess_tmp" /var/log/vigil-assessment.json
"$BIN/vigil" assess --quick || echo "Review the findings above: sudo vigil assess (saved in /var/log/vigil-assessment.json)"
if [[ -n $VIEWER ]]; then
    echo "$VIEWER may now read Vigil without sudo (vigil status, vigil cases) after logging out and in."
    echo "Desktop notifications, as $VIEWER:  systemctl --user enable --now vigil-notify"
fi
"$BIN/vigil" status || true
