#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3Z: a system program that loads a library from /tmp in a service is
# reported, and stopped below a web server. The program itself lying in /tmp,
# system libraries and a user's terminal say nothing.
source "$(dirname "$0")/lib.sh"
trap 'vigil_uninstall >/dev/null 2>&1; rm -rf /var/tmp/vtlib' EXIT
mkdir -p /var/tmp/vtlib/deep/er
lib=$(ldconfig -p | awk '/libresolv\.so\.2 .*(x86-64|64bit)/ {print $NF; exit}'); [[ -n $lib ]] || lib=$(find /usr/lib* -name 'libresolv.so.2' | head -1)
cp "$(readlink -f "$lib")" /var/tmp/vtlib/deep/er/x.so
cp "$(readlink -f /usr/bin/sleep)" /var/tmp/vtlib/prog
vigil_install enforce server
sleep 2
count() { json_decisions | grep '"kind":"decision"' | grep -c "\"$1\"" || true; }
systemd-run --quiet --wait --collect sleep 0.1
systemd-run --quiet --wait --collect sh -c "exec env LD_PRELOAD=/usr/lib/none.so sleep 0.1" 2>/dev/null
sleep 1
(($(count temp_library_in_service) == 0)) || fail "ordinary services are reported"
systemd-run --quiet --wait --collect sh -c 'LD_PRELOAD=/var/tmp/vtlib/deep/er/x.so sleep 0.3'
one() { (($(count temp_library_in_service) >= 1)); }
wait_until 6 one || fail "the library is not seen"
json_decisions | grep temp_library_in_service | grep -q '/var/tmp/vtlib/deep/er/x.so' || fail "the library is not named"
# With a private /tmp.
n=$(count temp_library_in_service)
systemd-run --quiet --wait --collect -p PrivateTmp=yes sh -c "cp /var/tmp/vtlib/deep/er/x.so /tmp/y.so 2>/dev/null || cp $(readlink -f "$lib") /tmp/y.so; LD_PRELOAD=/tmp/y.so sleep 0.3"
two() { (($(count temp_library_in_service) > n)); }
wait_until 6 two || fail "a private /tmp hides it"
# Below a web server it is stopped.
mkdir -p /run/systemd/system
printf '[Service]\nExecStart=/bin/sh -c "LD_PRELOAD=/var/tmp/vtlib/deep/er/x.so sleep 61; true"\n' >/run/systemd/system/php8.9-fpm.service
systemctl daemon-reload; systemctl start php8.9-fpm.service
held() { p=$(pgrep -fx 'sleep 61'); [[ -n $p ]] && quarantined "$p"; }
wait_until 8 held || fail "below a server it still runs: $(count temp_library_in_server)"
systemctl kill -s KILL php8.9-fpm.service 2>/dev/null; rm -f /run/systemd/system/php8.9-fpm.service; systemctl daemon-reload
pass "libraries from temporary directories are told"
