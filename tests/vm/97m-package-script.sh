#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3R: what a package's install script does is judged harder than the
# same thing done by the installer, or by its owner.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
H=/home/vtpkg
cleanup_pkg() { pkill -9 -u vtpkg 2>/dev/null; vigil_uninstall; userdel -rf vtpkg 2>/dev/null; rm -rf /usr/local/bin/npm; }
trap cleanup_pkg EXIT
useradd -m -d $H -s /bin/bash vtpkg
mkdir -p $H/.aws $H/.ssh $H/app
echo secret >$H/.aws/credentials; echo "//registry/:_authToken=x" >$H/.npmrc; echo key >$H/.ssh/id_ed25519; echo 'export A=1' >$H/.bashrc; : >$H/.ssh/authorized_keys
chown -R vtpkg: $H
# An installer that runs what the package says, as npm does.
printf '#!/bin/bash\nread -r _ <~/.npmrc\n/bin/sh -c "$(<package.json)"\necho installed\n' >/usr/local/bin/npm; chmod 755 /usr/local/bin/npm
vigil_install enforce desktop
watched() { [[ $(V status --json | python3 -c 'import json,sys; print(json.loads(sys.stdin.readline())["status"]["watched_files"])') -ge 5 ]]; }
wait_until 20 watched || fail "nothing is watched: $(V status)"
as() { runuser -u vtpkg -- bash -c "cd ~/app && $1"; }
seen() { json_cases | grep -q "$1"; }
package() { printf '%s\n' "$1" >$H/app/package.json; as "timeout 6 npm install x" >/tmp/vt-pkg.out 2>&1; }
package 'echo building; cat ~/.npmrc >/dev/null; mkdir -p build'
grep -q installed /tmp/vt-pkg.out || fail "an honest package was stopped: $(cat /tmp/vt-pkg.out)"
as "cat ~/.aws/credentials" >/dev/null || fail "the owner cannot read their own file"
seen package_script && fail "told without a reason: $(V cases)"
package 'cat ~/.aws/credentials; sleep 1; touch ~/app/sent'
wait_until 5 seen package_script_reads_secrets || fail "not found: $(V cases)"
[[ ! -e $H/app/sent ]] || fail "the script went on"
package 'echo "ssh-ed25519 AAAA evil" >>~/.ssh/authorized_keys; sleep 1; touch ~/app/sent2'
wait_until 5 seen package_script_opens_login || fail "the login was not found: $(V cases)"
[[ ! -e $H/app/sent2 ]] || fail "the script went on after the key"
package 'echo "evil &" >>~/.bashrc'
wait_until 5 seen package_script_persists || fail "the start file was not found: $(V cases)"
# The same inside a container's cgroup: the case says which container. Not
# with runuser: on Arch its PAM session moves the program to another cgroup.
C=/sys/fs/cgroup/system.slice/docker-3f2a1b4c5d6e$(printf '0%.0s' {1..52}).scope
mkdir $C || fail "no cgroup"; printf '%s\n' 'cat ~/.aws/credentials' >$H/app/package.json
bash -c "echo \$\$ >$C/cgroup.procs || touch /tmp/vt-nocg; exec env HOME=$H setpriv --reuid=vtpkg --regid=vtpkg --init-groups bash -c 'cd ~/app && timeout 4 npm install x'" >/dev/null 2>&1
named() { json_decisions | grep -q '"container": *"docker 3f2a1b4c5d6e"'; }
wait_until 5 named || fail "the container is not named: $(ls -di $C /tmp/vt-nocg 2>&1; json_decisions | grep '"kind":"decision"' | tail -1 | cut -c1-1500)"
V panic-off >/dev/null; pkill -9 -u vtpkg; sleep 0.5; rmdir $C
pass
