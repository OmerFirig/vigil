#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# A rule match on a protected executable is rejected by the arbiter.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce server
trap 'stop_fake_nginx; vigil_uninstall >/dev/null 2>&1; for p in "${BG_PIDS[@]}"; do pkill -9 -P "$p" 2>/dev/null; kill -9 "$p" 2>/dev/null; done' EXIT
echo 'paths = ["/tmp/payload"]' >/etc/vigil/protected.toml
systemctl restart vigil-core
wait_until 10 V status >/dev/null || fail "core did not come back"
rm -f /tmp/payload && cp "$(readlink -f "$(command -v sleep)")" /tmp/payload
fake_nginx payload
wait_until 5 pgrep -x payload >/dev/null || fail "payload did not start"
P=$(pgrep -x payload)
sleep 2
quarantined "$P" && fail "protected process was quarantined"
/tmp/payload 0 || fail "protected executable was denied"
json_decisions >/tmp/decisions.json
python3 - <<'PY' || fail "decision checks failed"
import json, sys
recs = [json.loads(l)["record"] for l in open("/tmp/decisions.json")]
# Only the payload's decisions: port decisions may appear in the same log.
dec = [r for r in recs if r["kind"] == "decision" and any(s["id"] == "exec_from_tmp_by_service" for s in r["signals"])]
if not dec: sys.exit("no decision")
rej = [x["check"] for d in dec for x in d["arbiter"]["rejected"]]
if not rej or any(c != "not_protected" for c in rej): sys.exit(f"rejections: {rej}")
if any(d["arbiter"]["approved"] for d in dec): sys.exit("something was approved")
PY
pass
