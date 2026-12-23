#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Settings from the desktop app (vigil settings apply), enforce mode: a rule
# set to notify only stops acting without a core restart; a bad change
# leaves the rules as they were; back to default acts again. Then
# install.sh --gui installs the polkit action for the installed vigil.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
trap 'stop_fake_nginx; vigil_uninstall >/dev/null 2>&1; rm -f /usr/local/bin/vigil-gui; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
core_pid() { systemctl show -p MainPID --value vigil-core.service; }
state_of() { V rules | awk -v r="$1" '$1 == r { print $2 }'; }
shell_alive() { pgrep -f "/dev/tcp/127.0.0.1/4444" >/dev/null; }
# A listener keeps the reverse shell alive until Vigil stops it.
listen() { pkill -f fixtures/listener.py; rm -f /tmp/listener.json; start_bg listener python3 /opt/vigil/tests/vm/fixtures/listener.py; wait_until 5 test -e /tmp/listener.json || fail "listener did not start"; }
pid=$(core_pid)

# server_runs_tool too: Fedora's profile scripts run find and cat in the
# reverse shell (`bash -i`).
out=$(V settings apply rule:server_spawns_shell=notify_only rule:reverse_shell_args=notify_only rule:server_runs_tool=notify_only rule:network_shell=notify_only 2>&1) || fail "apply failed: $out"
[[ $(core_pid) == "$pid" ]] || fail "core restarted"
[[ $(state_of server_spawns_shell) == notify_only ]] || fail "not notify only: $(V rules | head -5)"
[[ $(stat -c '%a %U' /etc/vigil/rules.d/90-gui.toml) == "644 root" ]] || fail "90-gui.toml: $(stat -c '%a %U' /etc/vigil/rules.d/90-gui.toml)"
listen
fake_nginx revshell
sleep 3
shell_alive || fail "a notify-only rule still acted: $(V actions)"
grep -q "freeze" <<<"$(V actions)" && fail "something was frozen: $(V actions)"
stop_fake_nginx; pkill -f "/dev/tcp/127.0.0.1/4444"

out=$(echo '{"rules":{"no_such_rule":"off"}}' | V settings apply 2>&1) && fail "an unknown rule was accepted: $out"
[[ $(state_of server_spawns_shell) == notify_only ]] || fail "a bad change touched the rules"
out=$(echo '{"rulez":{}}' | V settings apply 2>&1) && fail "an unknown field was accepted: $out"

out=$(echo '{"rules":{"server_spawns_shell":"default","reverse_shell_args":"default","server_runs_tool":"default","network_shell":"default"}}' | V settings apply 2>&1) || fail "apply failed: $out"
[[ ! -e /etc/vigil/rules.d/90-gui.toml ]] || fail "all defaults should remove the file"
listen
fake_nginx revshell
acted() { grep -q -E "freeze|kill" <<<"$(V actions)"; }
wait_until 8 acted || fail "back to default, Vigil did not act: $(V actions)"
sleep 1
shell_alive && fail "the shell is still running: $(V actions)"
stop_fake_nginx
vigil_uninstall >/dev/null 2>&1

# install.sh --gui: the polkit action names the installed vigil; --in-place
# is refused (the app only trusts vigil in /usr/local/bin or /usr/bin).
out=$(bash /opt/vigil/packaging/install.sh --bin-dir "$BIN_DIR" --in-place --gui --gui-bin /usr/bin/true 2>&1) && fail "--gui with --in-place was accepted"
grep -q -- "--gui" <<<"$out" || fail "no reason given: $out"
bash /opt/vigil/packaging/install.sh --bin-dir "$BIN_DIR" --gui --gui-bin /usr/bin/true >/tmp/install-gui.log 2>&1 || fail "install --gui failed: $(tail -5 /tmp/install-gui.log)"
pol=/usr/share/polkit-1/actions/org.vigil.manage.policy
grep -q '<annotate key="org.freedesktop.policykit.exec.path">/usr/local/bin/vigil</annotate>' "$pol" || fail "policy: $(cat $pol)"
grep -q '<allow_active>auth_admin</allow_active>' "$pol" || fail "policy does not ask for the admin password"
python3 -c 'import sys, xml.dom.minidom; xml.dom.minidom.parse(sys.argv[1])' "$pol" || fail "policy is not valid XML"
grep -q keyboards /usr/share/fish/vendor_completions.d/vigil.fish && bash -n /usr/share/bash-completion/completions/vigil && [[ -s /usr/local/share/zsh/site-functions/_vigil ]] || fail "no completions"
[[ -x /usr/local/bin/vigil-gui && -f /usr/share/applications/vigil-gui.desktop ]] || fail "app or desktop entry missing"
bash /opt/vigil/packaging/uninstall.sh --purge >/dev/null 2>&1
[[ ! -e /usr/share/fish/vendor_completions.d/vigil.fish && ! -e $pol && ! -e /usr/local/bin/vigil-gui && ! -e /usr/share/applications/vigil-gui.desktop ]] || fail "uninstall left GUI files"
pass
