#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 3C. Part 1, monitor mode: every ordinary way to become root (service,
# setuid program, seteuid back and forth, a user namespace) is silent; a
# thread whose recorded user is not the one it has is reported at its next
# exec. A real exploit is not run: the test changes Vigil's record instead,
# which leaves the same mismatch. Part 2, enforce mode: reading a key agent's
# memory and loading BPF from a temporary directory freeze the program.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
id vigiluser >/dev/null 2>&1 || useradd -m -u 1800 vigiluser
W=/root/kernel-attacks
rm -rf "$W"; mkdir -p "$W"

start_bg mon "$BIN_DIR/vigil-sensor" monitor --exit-after 40
wait_for_log /tmp/mon.err "monitoring" 10 || fail "sensor did not start: $(cat /tmp/mon.err)"
systemd-run --quiet --wait --uid=1800 /bin/true || fail "service"
# A setuid program that runs another one as root.
cp "$(readlink -f "$(command -v python3)")" "$W/setuid-py"; chmod 4755 "$W/setuid-py"; chmod 755 "$W"; mkdir -p /opt/vigil/suid
install -m 4755 "$W/setuid-py" /opt/vigil/suid/py
setpriv --reuid=1800 --regid=1800 --clear-groups /opt/vigil/suid/py -c 'import os
assert os.geteuid() == 0
os.system("/bin/true"); os.setuid(0); os.system("/bin/true")' || fail "the setuid helper did not become root"
rm -rf /opt/vigil/suid
setpriv --reuid=1800 --regid=1800 --clear-groups bash -c 'mount >/dev/null 2>&1; passwd -S >/dev/null 2>&1; unshare -Ur /bin/true 2>/dev/null; true'
python3 -c '
import os
os.seteuid(1800); os.seteuid(0)
os.system("/bin/true")
import threading
threading.Thread(target=lambda: os.system("/bin/true")).start()'
sleep 0.5
grep -q '"type":"privilege_jump"' /tmp/mon.log && fail "an ordinary change of user was reported: $(grep privilege_jump /tmp/mon.log | head -3)"

cat >"$W/jump.py" <<'PY'
# Finds the map CREDS and records user 1800 for this thread, then runs a
# program: what remains after an exploit wrote uid 0 over uid 1800.
import ctypes, os, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
def bpf(cmd, attr):
    b = ctypes.create_string_buffer(attr, 128)
    r = libc.syscall(321, cmd, b, 128)
    if r < 0: raise OSError(ctypes.get_errno(), f"bpf {cmd}")
    return r, b
start = int(open("/proc/self/stat").read().rsplit(")", 1)[1].split()[19])
i, fd = 0, None
while True:
    try: _, b = bpf(12, struct.pack("II", i, 0))        # MAP_GET_NEXT_ID
    except OSError: break
    i = struct.unpack_from("II", b)[1]
    f, _ = bpf(14, struct.pack("III", i, 0, 0))         # MAP_GET_FD_BY_ID
    info = ctypes.create_string_buffer(256)
    bpf(15, struct.pack("IIQ", f, 256, ctypes.addressof(info)))
    if info.raw[24:40].split(b"\0")[0] == b"CREDS": fd = f; break
    os.close(f)
assert fd is not None, "no map CREDS"
key = ctypes.create_string_buffer(16)
nxt = ctypes.create_string_buffer(16)
prev, n = 0, 0
while n < 70000:
    try: bpf(4, struct.pack("IIQQ", fd, 0, prev, ctypes.addressof(nxt)))  # MAP_GET_NEXT_KEY
    except OSError: break
    n += 1
    key.raw = nxt.raw; prev = ctypes.addressof(key)
    if struct.unpack_from("QI", key)[1] == os.getpid():
        v = ctypes.c_uint32(1800)
        bpf(2, struct.pack("IIQQQ", fd, 0, ctypes.addressof(key), ctypes.addressof(v), 0))
        if len(sys.argv) > 1: os.setuid(0)   # as most exploits do
        os.execv("/bin/true", ["true"])
raise SystemExit("own entry not found")
PY
python3 "$W/jump.py" || fail "the map could not be prepared"
wait_until 3 grep -q '"type":"privilege_jump","from_uid":1800' /tmp/mon.log || fail "the jump was not reported: $(tail -3 /tmp/mon.log)"
(( $(grep -c '"type":"privilege_jump"' /tmp/mon.log) == 1 )) || fail "reported more than once"
python3 "$W/jump.py" setuid || fail "the map could not be prepared"
sleep 1
(( $(grep -c '"type":"privilege_jump"' /tmp/mon.log) == 2 )) || fail "setuid(0) covered the jump"
kill "$BG_PID"; wait "$BG_PID" 2>/dev/null

vigil_install enforce server
trap 'pkill -x ssh-agent; rm -rf "$W" /tmp/bpfload /tmp/vigil-py; vigil_uninstall >/dev/null 2>&1' EXIT
ssh-agent -a "$W/agent" >/dev/null || fail "ssh-agent"
A=$(pgrep -nx ssh-agent)
# gdb and strace are not on every image; reading /proc/<pid>/mem is the same check.
cat >"$W/dump.py" <<'PY'
import sys, time
open(f"/proc/{sys.argv[1]}/maps").read()
m = open(f"/proc/{sys.argv[1]}/mem", "rb")
time.sleep(30)
PY
start_bg dump python3 "$W/dump.py" "$A"
wait_until 8 quarantined "$BG_PID" || fail "the reader of ssh-agent's memory was not frozen: $(json_cases | tail -c 600)"
cp "$(readlink -f "$(command -v python3)")" /tmp/vigil-py
cat >"$W/load.py" <<'PY'
import ctypes, struct, time
libc = ctypes.CDLL(None, use_errno=True)
code = ctypes.create_string_buffer(struct.pack("<BBhi", 0xb7, 0, 0, 0) + struct.pack("<BBhi", 0x95, 0, 0, 0), 16)
lic = ctypes.create_string_buffer(b"GPL")
attr = ctypes.create_string_buffer(struct.pack("<IIQQIIQII16s", 1, 2, ctypes.addressof(code), ctypes.addressof(lic), 0, 0, 0, 0, 0, b"hook"), 128)
assert libc.syscall(321, 5, attr, 128) >= 0, ctypes.get_errno()
time.sleep(30)
PY
start_bg load /tmp/vigil-py "$W/load.py"
wait_until 8 quarantined "$BG_PID" || fail "the BPF loader was not frozen: $(json_cases | tail -c 600)"
json_cases | grep -q memory_of_secret_holder || fail "memory_of_secret_holder"
json_cases | grep -q bpf_from_user_directory || fail "bpf_from_user_directory"
json_cases | grep -q kernel_privilege_jump && fail "a privilege jump was reported in normal operation"
pass
