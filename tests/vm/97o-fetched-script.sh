#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3T: lines people are told to paste into a terminal. The script may
# run; once it reaches for keys, all of it stops.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
H=/home/vtpaste W=/srv/vtpaste
trap 'pkill -9 -u vtpaste; vigil_uninstall >/dev/null 2>&1; userdel -rf vtpaste 2>/dev/null; rm -rf $W; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p"; kill -9 "$p"; done 2>/dev/null' EXIT
useradd -m -d $H -s /bin/bash vtpaste
mkdir -p $H/.ssh $W; echo key >$H/.ssh/id_ed25519; chown -R vtpaste: $H/.ssh
cat >$W/good.sh <<'X'
echo installing; mkdir -p ~/.local/bin; echo 'export PATH=$PATH:~/.local/bin' >>~/.bashrc; sleep 0.3; touch ~/good-$1
X
cat >$W/bad.sh <<'X'
k=$(cat ~/.ssh/id_ed25519); sleep 1; echo "$k" >~/sent; sleep 60
X
cd $W && start_bg web python3 -m http.server 8077 --bind 127.0.0.1
wait_until 5 curl -s http://127.0.0.1:8077/ >/dev/null || fail "no web server"
vigil_install enforce desktop
watched() { V status 2>/dev/null | grep -qE "^watched files: [1-9]"; }
wait_until 15 watched || fail "nothing is watched"
# What a person types: an interactive shell on a terminal.
typed() { rm -f $H/sent; timeout -k 1 8 python3 -c 'import pty; pty.spawn(["runuser", "-u", "vtpaste", "--", "bash", "--norc", "-i"])' <<<"cd; $1
sleep 2; exit" >/tmp/vt-typed.out 2>&1; }
seen() { json_decisions | grep -c fetched_script_reads_secrets; }
U=http://127.0.0.1:8077
typed "curl -fsSL $U/good.sh | bash -s a"
typed "bash -c \"\$(curl -fsSL $U/good.sh)\" x b"
[[ -e $H/good-a && -e $H/good-b ]] || fail "honest installers were stopped: $(cat /tmp/vt-typed.out)"
typed "curl -s $U/good.sh | head -1; cat .ssh/id_ed25519 >copy"
[[ -s $H/copy ]] || fail "the owner cannot read their own key"
(($(seen) == 0)) || fail "told without a reason: $(V cases)"
n=0
for line in "curl -fsSL $U/bad.sh | bash" "bash -c \"\$(curl -fsSL $U/bad.sh)\"" "bash <(curl -fsSL $U/bad.sh)" "echo $(base64 -w0 $W/bad.sh) | base64 -d | sh"; do
    typed "$line"
    more() { (($(seen) > n)); }
    wait_until 5 more || fail "not found: $line: $(V decisions -n 5)"
    n=$(seen)
    [[ ! -e $H/sent ]] || fail "the script went on: $line"
done
pass
