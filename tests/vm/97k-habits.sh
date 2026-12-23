#!/usr/bin/env bash
# What a service usually does is learned; the first new thing after a quiet
# week (here: a week of 4-second days) is told once. Notify only.
. "$(dirname "$0")/lib.sh"
mkdir -p /etc/systemd/system/vigil-core.service.d
printf '[Service]\nEnvironment=VIGIL_HABITS_DAY_SECONDS=4\n' >/etc/systemd/system/vigil-core.service.d/vt.conf
cat >/usr/local/bin/vt-worker <<'S'
#!/bin/bash
while :; do
    while read -r -t 1 line; do $line >/dev/null 2>&1; done <>/run/vt-worker.fifo
    /usr/bin/true
done
S
chmod 755 /usr/local/bin/vt-worker; rm -f /run/vt-worker.fifo; mkfifo /run/vt-worker.fifo
cleanup_habits() { systemctl stop vt-worker 2>/dev/null; rm -rf /usr/local/bin/vt-worker /run/vt-worker.fifo /etc/systemd/system/vt-worker.service /etc/systemd/system/vigil-core.service.d; systemctl daemon-reload; vigil_uninstall; }
trap cleanup_habits EXIT
printf '[Service]\nExecStart=/usr/local/bin/vt-worker\n' >/etc/systemd/system/vt-worker.service
systemctl daemon-reload
vigil_install enforce server
systemctl start vt-worker
echo "id -u" >/run/vt-worker.fifo
settled() { V --json habits vt-worker | python3 -c 'import json,sys; s = json.load(sys.stdin)["services"]; sys.exit(not (s and s[0]["programs_days_left"] == 0 and s[0]["connections_days_left"] == 0))'; }
wait_until 90 settled || fail "never settled: $(V habits vt-worker)"
[[ $(V habits vt-worker) == *"/usr/bin/id"* ]] || fail "id was not learned: $(V habits vt-worker)"
told() { json_decisions | python3 -c '
import json, sys
n = 0
for l in sys.stdin:
    for s in json.loads(l)["record"].get("signals", []):
        e = s.get("evidence", {})
        n += s["id"] == sys.argv[1] and (sys.argv[2] in e["new"] or sys.argv[2] == e["service"])
print(n)' "$1" "$2"; }
[[ $(told service_new_program vt-worker.service) == 0 ]] || fail "told while learning"
echo "id -g" >/run/vt-worker.fifo
echo "curl -s -m 2 http://10.0.2.2:9/" >/run/vt-worker.fifo
new() { (( $(told service_new_program curl) >= 1 && $(told service_new_connection "local network tcp 9") >= 1 )); }
wait_until 10 new || fail "the new things were not told: $(V habits vt-worker); $(json_decisions | tail -3)"
n=$(told service_new_program curl)
echo "curl -s -m 2 http://10.0.2.2:9/" >/run/vt-worker.fifo; sleep 3
[[ $(told service_new_program curl) == "$n" && $(told service_new_program /usr/bin/id) == 0 ]] || fail "told twice, or about something known"
[[ $(systemctl show -p MainPID --value vt-worker) != 0 && $(V actions) != *active* ]] || fail "acted on it: $(V actions)"
# It is still known after a restart of core.
systemctl restart vigil-core
known() { [[ $(V habits vt-worker 2>/dev/null) == *curl* ]]; }
wait_until 15 known || fail "forgotten after a restart: $(V habits)"
V habits vt-worker --forget >/dev/null || fail "cannot forget"
pass
