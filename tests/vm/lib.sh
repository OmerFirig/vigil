#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Helpers for scripts that run inside the test VM as root.
set -uo pipefail

# `grep -q` ends at the first match; the program before it in the pipe then
# dies of SIGPIPE, and with pipefail a match counts as none. This one reads
# to the end.
grep() {
    local a q='' args=()
    for a; do
        if [[ $a =~ ^-[a-zA-Z]*q[a-zA-Z]*$ ]]; then q=1; a=${a//q/}; [[ $a == - ]] && continue; fi
        args+=("$a")
    done
    if [[ $q ]]; then
        command grep "${args[@]}" | cat >/dev/null
        return "${PIPESTATUS[0]}"
    fi
    command grep "$@"
}

BIN_DIR="${BIN_DIR:-/opt/vigil/bin}"

# Every process started with start_bg is killed when the test exits, even on
# failure, so one failing test cannot leave denies behind for the next one.
BG_PIDS=()
trap 'for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT

pass() { echo "PASS"; exit 0; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# start_bg <name> <cmd...>: run cmd in the background (stdout /tmp/<name>.log,
# stderr /tmp/<name>.err) and set BG_PID. Call it directly, not in $(...),
# so the process stays a child of this shell and `wait` works.
start_bg() {
    local name="$1"; shift
    # Empty the logs here, not in the child: wait_for_log must never read
    # an earlier test's lines before the new process opened its files.
    : >"/tmp/${name}.log"
    : >"/tmp/${name}.err"
    "$@" >>"/tmp/${name}.log" 2>>"/tmp/${name}.err" &
    BG_PID=$!
    BG_PIDS+=("$BG_PID")
}

# wait_for_log <file> <regex> <secs>: wait until regex appears in file.
wait_for_log() {
    local file="$1" re="$2" secs="$3" i
    for ((i = 0; i < secs * 10; i++)); do
        grep -qE -- "$re" "$file" 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

# vigil_install <shadow|enforce> <desktop|server>: install the staged build as
# systemd services (binaries used in place); uninstalled again on exit.
vigil_install() {
    trap 'vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
    bash /opt/vigil/packaging/install.sh --bin-dir "$BIN_DIR" --in-place --mode "$1" --profile "$2" "${@:3}" >/tmp/install.log 2>&1 \
        || fail "install failed: $(tail -5 /tmp/install.log)"
}

vigil_uninstall() {
    bash /opt/vigil/packaging/uninstall.sh --purge
}

V() { "$BIN_DIR/vigil" "$@"; }

# kill_unit <signal> <unit>: signal the unit's main process. A unit between
# restarts reports MainPID 0, and `kill -9 0` would kill this test's own
# process group (an empty log and no cleanup), so 0 is skipped.
# Sent through PID 1: Vigil's self-protection refuses signals from anyone else.
kill_unit() {
    local pid
    pid=$(systemctl show -p MainPID --value "$2")
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
    systemctl kill --kill-whom=main --signal="${1#-}" "$2" 2>/dev/null || systemctl kill --kill-who=main --signal="${1#-}" "$2"
}

# fake_nginx <mode>: run tests/vm/fixtures/fake-server.py as /usr/sbin/nginx
# in the system service fake-nginx.service (see the fixture for modes).
fake_nginx() {
    cp "$(readlink -f "$(command -v python3)")" /usr/sbin/nginx
    # A payload frozen when its unit stopped comes back to the unit's cgroup
    # at the thaw (uninstall) and keeps systemd from forgetting the unit.
    echo 1 2>/dev/null >/sys/fs/cgroup/system.slice/fake-nginx.service/cgroup.kill
    systemctl stop fake-nginx.service 2>/dev/null; systemctl reset-failed fake-nginx.service 2>/dev/null
    # systemd forgets the unit of an earlier test a moment after its stop.
    local i
    for i in 1 2 3 4 5; do
        systemd-run --quiet --unit fake-nginx /usr/sbin/nginx /opt/vigil/tests/vm/fixtures/fake-server.py "$1" && return
        # A unit that failed only after the reset above stays loaded.
        systemctl show -p ActiveState,SubState,Result fake-nginx.service | tr '\n' ' '
        sleep 1
        systemctl stop fake-nginx.service 2>/dev/null; systemctl reset-failed fake-nginx.service 2>/dev/null
    done
    fail "could not start fake nginx: $(systemctl status fake-nginx.service --no-pager 2>&1 | head -20)"
}

stop_fake_nginx() {
    # An interactive shell in it ignores SIGTERM: systemd would wait 90 s.
    echo 1 2>/dev/null >/sys/fs/cgroup/system.slice/fake-nginx.service/cgroup.kill
    systemctl stop fake-nginx.service 2>/dev/null
    systemctl reset-failed fake-nginx.service 2>/dev/null
    rm -f /usr/sbin/nginx
}

# json_cases / json_decisions: the CLI's --json output, one object per line.
json_cases() { V cases --json; }
json_decisions() { V decisions -n 200 --json; }

# quarantined <pid>: the process sits in a Vigil quarantine cgroup.
quarantined() { grep -q "/quarantine/" "/proc/$1/cgroup" 2>/dev/null; }

# wait_until <secs> <cmd...>: retry cmd every 0.1 s.
wait_until() {
    local secs="$1" i; shift
    for ((i = 0; i < secs * 10; i++)); do "$@" && return 0; sleep 0.1; done
    return 1
}

# netns_client: a network namespace "vclient" wired to the host by a veth
# pair (host 10.99.0.1, client 10.99.0.2), so test traffic reaches the host
# on a real (non-loopback) interface. netns_cleanup removes it.
netns_client() {
    netns_cleanup
    ip netns add vclient && ip link add vhost0 type veth peer name vcl0 && ip link set vcl0 netns vclient \
        && ip addr add 10.99.0.1/24 dev vhost0 && ip link set vhost0 up \
        && ip -n vclient addr add 10.99.0.2/24 dev vcl0 && ip -n vclient link set vcl0 up && ip -n vclient link set lo up \
        || fail "could not create the client network namespace"
}

netns_cleanup() {
    ip netns del vclient 2>/dev/null
    ip link del vhost0 2>/dev/null
    true
}

# from_net <port>: a TCP echo round trip from the client namespace.
from_net() {
    ip netns exec vclient python3 -c "import socket; s=socket.socket(); s.settimeout(1); s.connect(('10.99.0.1', $1)); s.sendall(b'x'); assert s.recv(1) == b'x'" 2>/dev/null
}

# from_lo <port>: the same over loopback.
from_lo() {
    python3 -c "import socket; s=socket.create_connection(('127.0.0.1', $1), timeout=1); s.sendall(b'x'); assert s.recv(1) == b'x'" 2>/dev/null
}
