#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 1F end to end, enforce mode, desktop profile: an infostealer reading
# a user's browser cookies and keyring is frozen; the browser itself and
# ssh-keygen are not; one report per process and file; listing a watched
# directory is not an access; the user reads cases and gets notifications
# through the view socket without root.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
U=vtest
H=/home/$U
id $U >/dev/null 2>&1 || useradd -m -u 2000 -s /bin/bash $U
PROFILE_DIR=$H/.mozilla/firefox/a.default
mkdir -p "$PROFILE_DIR" "$H/.ssh" "$H/.local/share/keyrings"
echo cookies >"$PROFILE_DIR/cookies.sqlite"
echo keyring >"$H/.local/share/keyrings/login.keyring"
rm -f "$H/.ssh/id_ed25519"* && ssh-keygen -q -t ed25519 -N "" -f "$H/.ssh/id_ed25519"
chown -R $U:$U "$H" && chmod 700 "$H/.ssh" && chmod 600 "$PROFILE_DIR/cookies.sqlite"
# C1: a user's symbolic link must not make Vigil watch system files.
mkdir -p /opt/vtsys && echo sys >/opt/vtsys/f && ln -sfn /opt/vtsys "$H/.password-store"
# A stand-in browser at Firefox's path (python reads the profile twice).
mkdir -p /usr/lib/firefox && cp "$(readlink -f "$(command -v python3)")" /usr/lib/firefox/firefox

trap 'rm -rf /usr/lib/firefox /opt/vtsys; vigil_uninstall >/dev/null 2>&1; userdel -r $U >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
bash /opt/vigil/packaging/install.sh --bin-dir "$BIN_DIR" --in-place --mode enforce --profile desktop --viewer $U >/tmp/install.log 2>&1 \
    || fail "install failed: $(tail -5 /tmp/install.log)"
id -nG $U | grep -qw vigil-view || fail "$U is not in vigil-view"
# The sensor's watch thread walks the homes after core connects.
watched() { V status 2>/dev/null | grep -qE "^watched files: [1-9]"; }
wait_until 15 watched || fail "nothing watched: $(V status 2>&1 | head -12)"

as_user() { runuser -u $U -- "$@"; }

# The browser: reads its cookies twice, nothing happens, one event.
as_user /usr/lib/firefox/firefox -c "open('$PROFILE_DIR/cookies.sqlite').read(); open('$PROFILE_DIR/cookies.sqlite').read()" \
    || fail "the browser stand-in failed"
as_user ssh-keygen -y -f "$H/.ssh/id_ed25519" >/dev/null || fail "ssh-keygen failed"
as_user ls "$H/.local/share/keyrings" >/dev/null

# The notifier as the user (no desktop in the VM: it prints to stderr).
start_bg notify runuser -u $U -- /opt/vigil/bin/vigil notify
sleep 1

# The infostealer.
start_bg thief runuser -u $U -- python3 -c "import time
for f in ('$PROFILE_DIR/cookies.sqlite', '$H/.local/share/keyrings/login.keyring'):
    try: open(f).read()
    except PermissionError: pass
time.sleep(300)"
wait_until 5 pgrep -u $U -f "time.sleep\(300\)" >/dev/null || fail "thief did not start"
P=$(pgrep -u $U -f "time.sleep\(300\)" | head -1)
wait_until 5 quarantined "$P" || fail "the infostealer was not frozen: $(V decisions -n 10)"
wait_until 5 grep -q "Vigil: high" /tmp/notify.err || fail "no notification: $(cat /tmp/notify.err)"

# I3: a hard link out of the watched directory keeps the inode.
as_user ln "$H/.local/share/keyrings/login.keyring" "$H/hl"
start_bg thief2 runuser -u $U -- python3 -c "import time
try: open('$H/hl').read()
except PermissionError: pass
time.sleep(300)"
wait_until 5 pgrep -u $U -f "open\('$H/hl'\)" >/dev/null || fail "thief2 did not start"
P2=$(pgrep -u $U -f "open\('$H/hl'\)" | head -1)
wait_until 5 quarantined "$P2" || fail "reading a hard link of the keyring was not caught: $(V decisions -n 10)"
cat /opt/vtsys/f >/dev/null

# 3R: a script that has `cat` read the secret is stopped, though `cat` is long
# gone. What it started before that is not: it could be the whole session.
rm -f $H/sent
cat >$H/steal.sh <<X
#!/bin/bash
python3 -c 'import time; time.sleep(301)' &
sleep 1.5
data=\$(cat "$PROFILE_DIR/cookies.sqlite")
sleep 0.6
echo "\$data" >$H/sent
sleep 302
X
chmod 755 $H/steal.sh
start_bg script runuser -u $U -- $H/steal.sh
script_found() { S=$(pgrep -u $U -f "^/bin/bash $H/steal.sh" | head -1); [[ -n $S ]] && quarantined "$S"; }
wait_until 8 script_found || fail "the script was not frozen: $(V decisions -n 10)"
sleep 1
[[ ! -e $H/sent ]] || fail "the script went on"
O=$(pgrep -u $U -f "time.sleep\(301\)" | head -1)
[[ -n $O ]] || fail "the older program is gone"
quarantined "$O" && fail "a program from before was frozen too"

as_user /opt/vigil/bin/vigil cases >/tmp/ucases.txt 2>&1 || fail "user cannot read cases: $(cat /tmp/ucases.txt)"
grep -q browser_secrets_read /tmp/ucases.txt || fail "cases lack browser_secrets_read: $(cat /tmp/ucases.txt)"
out=$(as_user /opt/vigil/bin/vigil panic-off 2>&1) && fail "a viewer could panic-off"
[[ $out == *"root required"* ]] || fail "unexpected panic-off reply: $out"

V events -n 2000 --json >/tmp/ev.json
python3 - "$P" <<'PY' || fail "event checks failed"
import json, sys
thief = int(sys.argv[1])
evs = [json.loads(l)["event"] for l in open("/tmp/ev.json") if l.strip()]
fa = [e for e in evs if e["type"] == "file_access"]
browser = [e for e in fa if e["process"]["comm"] == "firefox"]
if len(browser) != 1:
    sys.exit(f"want one browser access (deduplicated), got {browser}")
if not any(e["process"]["pid"] == thief and e["class"] == "keyrings" and e["path"].endswith("/keyrings/login.keyring") for e in fa):
    sys.exit(f"no keyring access by the thief: {fa}")
if any(".password-store" in e["path"] or "vtsys" in e["path"] for e in fa):
    sys.exit(f"a symlinked system directory was watched: {fa}")
if any(e["path"].endswith("/keyrings") for e in fa):
    sys.exit("listing the watched directory was reported")
if not any(e["class"] == "ssh_keys" and e["process"]["comm"] == "ssh-keygen" for e in fa):
    sys.exit(f"ssh-keygen's key read missing: {fa}")
PY
json_cases >/tmp/cases.json
python3 - <<'PY' || fail "case checks failed"
import json, sys
rules = {r for l in open("/tmp/cases.json") for c in json.loads(l)["cases"] for r in c["rules"]}
if not {"browser_secrets_read", "keyring_read"} <= rules:
    sys.exit(f"rules: {rules}")
if "ssh_key_read" in rules:
    sys.exit("ssh-keygen was reported")
PY
pass
