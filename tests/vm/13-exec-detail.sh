#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exec events carry the kernel-resolved path, fileless flags, the script's
# interpreter, bounded argv and the parent's process key.
source "$(dirname "$0")/lib.sh"
S="$BIN_DIR/vigil-sensor"
[[ -x "$S" ]] || fail "missing $S"

start_bg mon "$S" monitor --exit-after 10; pid=$BG_PID
wait_for_log /tmp/mon.err "monitoring" 10 || fail "sensor did not start: $(cat /tmp/mon.err)"

cd /tmp || fail "cd /tmp"
rm -f rel-true && cp /usr/bin/true ./rel-true && ./rel-true
/bin/sh -c 'exit 0' 'arg with space' $'esc\x1b[31m'
long=$(head -c 3000 /dev/zero | tr '\0' x)
/bin/true "$long"
printf '#!/bin/sh\nexit 0\n' >/tmp/s.sh && chmod +x /tmp/s.sh && /tmp/s.sh
python3 -c 'import os;fd=os.memfd_create("x");os.write(fd,open("/usr/bin/true","rb").read());os.execv(f"/proc/self/fd/{fd}",["x"])'
python3 -c 'import os,shutil;shutil.copy("/usr/bin/true","/tmp/del");fd=os.open("/tmp/del",os.O_RDONLY);os.unlink("/tmp/del");os.execv(f"/proc/self/fd/{fd}",["del"])'
# A bind mount in a private mount namespace makes /usr/bin/true look like /tmp/bm.
rm -f /tmp/bm && touch /tmp/bm
unshare -Urm sh -c 'mount --bind /usr/bin/true /tmp/bm && /tmp/bm' || fail "userns bind-mount exec"
# A systemd service sandbox (PrivateTmp, ProtectSystem) is flagged as a
# sandbox (initial user namespace, PID 1's root); core trusts it only in a
# system service. Root's own mount namespace with a chroot is not a sandbox.
cp /usr/bin/true /opt/sb-true
systemd-run --quiet --wait -p PrivateTmp=yes -p ProtectSystem=yes /opt/sb-true || fail "sandboxed service did not run"
rm -f /opt/sb-true
rm -rf /tmp/cr && mkdir -p /tmp/cr/usr && ln -s usr/bin /tmp/cr/bin && ln -s usr/lib /tmp/cr/lib && ln -s usr/lib64 /tmp/cr/lib64
unshare -m sh -c 'mount --bind /usr /tmp/cr/usr && chroot /tmp/cr /usr/bin/true crmark' || fail "chroot exec"
# A script whose interpreter does not exist fails after bprm_check; later
# execs must not inherit its image (stale PENDING_EXEC entry).
printf '#!/bin/sh\r\nexit 0\n' >/tmp/crlf.sh && chmod +x /tmp/crlf.sh
for _ in $(seq 30); do /tmp/crlf.sh 2>/dev/null; /usr/bin/true; done
wait "$pid" || fail "sensor exited with error: $(cat /tmp/mon.err)"

SHELL_PID=$$ python3 - <<'PY' || fail "event checks failed"
import json, os, sys
events = [json.loads(l) for l in open("/tmp/mon.log") if l.strip()]
execs = [e for e in events if e["type"] == "exec"]
shell = int(os.environ["SHELL_PID"])
def has(pred, what):
    if not any(pred(e) for e in execs):
        print("missing", what, file=sys.stderr)
        for e in execs[-12:]:
            print(json.dumps(e), file=sys.stderr)
        sys.exit(1)
assert all(e["schema"] == "vigil.event/2" for e in events), "schema version"
has(lambda e: e["image"]["path"] == "/tmp/rel-true" and e["filename"] == "./rel-true", "resolved relative path")
has(lambda e: e["argv"] == ["/bin/sh", "-c", "exit 0", "arg with space", "esc\x1b[31m"]
    and not e["argv_truncated"] and e["parent"]["pid"] == shell and e["parent"]["start_time_ns"] > 0,
    "argv and parent of /bin/sh")
has(lambda e: e["argv"][:1] == ["/bin/true"] and e["argv_truncated"]
    and sum(len(a.encode()) + 1 for a in e["argv"]) <= 1025, "truncated argv")
has(lambda e: e["image"]["path"] == "/tmp/s.sh" and e["interpreter"] is not None
    and e["interpreter"]["path"].endswith(("/sh", "/dash", "/bash")), "script with interpreter")
has(lambda e: e["image"]["flags"]["memfd"] and e["image"]["flags"]["unlinked"], "memfd exec")
has(lambda e: e["image"]["flags"]["unlinked"] and not e["image"]["flags"]["memfd"]
    and e["image"]["path"].endswith("/del"), "deleted binary exec")
has(lambda e: e["image"]["path"] == "/tmp/bm" and e["image"]["flags"]["other_mnt_ns"], "exec from a private mount namespace flagged")
has(lambda e: e["image"]["path"] == "/tmp/rel-true" and not e["image"]["flags"]["other_mnt_ns"], "ordinary exec not flagged")
has(lambda e: e["image"]["path"] == "/opt/sb-true" and e["image"]["flags"]["other_mnt_ns"] and e["image"]["flags"].get("sandbox"), "systemd sandbox flagged as a sandbox")
has(lambda e: "crmark" in e["argv"] and e["image"]["flags"]["other_mnt_ns"] and not e["image"]["flags"].get("sandbox"), "chroot in a private mount namespace is no sandbox")
has(lambda e: e["image"]["path"] == "/tmp/bm" and not e["image"]["flags"].get("sandbox"), "user-namespace bind mount is no sandbox")
bad = [e for e in execs if e["argv"][:1] == ["/usr/bin/true"] and "crmark" not in e["argv"] and (e["image"]["path"] != "/usr/bin/true" or e["interpreter"] is not None)]
if bad:
    print("execs of /usr/bin/true with a stale image:", json.dumps(bad[0]), file=sys.stderr); sys.exit(1)
PY
pass
