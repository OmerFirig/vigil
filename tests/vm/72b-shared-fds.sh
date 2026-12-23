#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Who gets a saved secret, not only who is stopped afterwards (question of an
# outside reviewer, 2026-12-23). A child opens the file for its
# parent: through a shared descriptor table (CLONE_FILES), a descriptor sent
# over a socket, or a plain pipe. The kernel must refuse the open itself, to
# everybody but the programs the rule names.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
U=vtest; H=/home/$U
id $U >/dev/null 2>&1 || useradd -m -u 2000 -s /bin/bash $U
D=$H/.mozilla/firefox/a.default
S="$D/cookies.sqlite"
W=$H/.electrum/wallets/w
P=$H/.password-store/mail.gpg
mkdir -p "$D" "$(dirname "$W")" "$(dirname "$P")"
mkdir -p "$(dirname "$P")/web" # a directory in it: the sensor looks inside
for f in "$S" "$W" "$P"; do echo top-secret >"$f"; done
cat >$H/fd.py <<'PY'
import ctypes, os, signal, socket, sys, time
way, secret, out = sys.argv[1:4]
def say(name, text):
    with open(f"{out}.{name}", "w") as f:
        f.write(text)
def steal():
    try:
        return os.open(secret, os.O_RDONLY)
    except OSError as e:
        say("errno", str(e.errno))
        return os.open("/dev/null", os.O_RDONLY)
r, w = os.pipe()
a, b = socket.socketpair()
if way == "clone_files":
    # clone(CLONE_FILES | SIGCHLD): a process of its own, one descriptor table.
    pid = ctypes.CDLL(None, use_errno=True).syscall(56, 0x400 | signal.SIGCHLD, 0, 0, 0, 0)
else:
    pid = os.fork()
if pid == 0:
    fd = steal()
    if way == "pipe":
        os.write(w, os.read(fd, 100) or b"-")
    elif way == "socket":
        socket.send_fds(b, [b"x"], [fd])
    else:
        os.write(w, str(fd).encode())
    time.sleep(300)
    os._exit(0)
say("child", str(pid))
say("parent", str(os.getpid()))
if way == "socket":
    fd = socket.recv_fds(a, 1, 1)[1][0]
elif way == "clone_files":
    fd = int(os.read(r, 20))
data = os.read(r, 100) if way == "pipe" else os.pread(fd, 100, 0)
say("loot", data.decode())
time.sleep(300)
PY
# The programs that may: a browser, a wallet that is a script, a password
# manager that is a script and starts others. pass(1) begins with
# `#!/usr/bin/env bash`: two execs, and the second one is of bash.
[[ -e /usr/lib/firefox || -e /usr/bin/electrum || -e /usr/bin/pass || -e /opt/zen ]] && fail "a stand-in's place is taken"
mkdir -p /usr/lib/firefox && cp "$(readlink -f "$(command -v python3)")" /usr/lib/firefox/firefox
printf '#!%s\nimport os\nprint(open("%s").read(), flush=True)\nif os.fork() == 0:\n    print("child", open("%s").read(), flush=True)\nelse:\n    os.wait()\n' "$(readlink -f "$(command -v python3)")" "$W" "$W" >/usr/bin/electrum
printf '#!/usr/bin/env bash\ncat "%s"\nread -r line <"%s"; echo "$line"\nbash -c "cat \\"%s\\"; true"\n' "$P" "$P" "$P" >/usr/bin/pass
chmod 755 /usr/bin/electrum /usr/bin/pass
chown -R $U:$U "$H"

trap 'vigil_uninstall >/dev/null 2>&1; pkill -9 -u $U; userdel -r $U >/dev/null 2>&1; rm -rf /usr/lib/firefox /usr/bin/electrum /usr/bin/pass /opt/zen' EXIT
bash /opt/vigil/packaging/install.sh --bin-dir "$BIN_DIR" --in-place --mode enforce --profile desktop --viewer $U >/tmp/install.log 2>&1 \
    || fail "install failed: $(tail -5 /tmp/install.log)"
watched() { V status 2>/dev/null | grep -qE "^watched files: [1-9]"; }
wait_until 15 watched || fail "nothing watched"
as_user() { runuser -u $U -- "$@"; }
# One that will be frozen: it ends, and its output with it, after 3 seconds.
thief() { timeout -s KILL 3 runuser -u $U -- env LC_ALL=C "$@"; }
# The guard is held right after the walk whose status core shows.
# It may be frozen before it has said so ("head: "): no answer, ask again. One
# byte of the file is one, and the wrong one.
refused() {
    local got i
    for i in 1 2 3 4 5; do
        got=$(thief head -c 1 "$1" 2>&1)
        [[ $got == *"ermission denied"* ]] && return 0
        echo "try $i of $1: '$got'" >&2
        [[ -z $got || $got == "head:"* ]] || return 1
    done
    return 1
}
wait_until 5 refused "$W" || fail "the guard does not hold"

# Those who may, may: also a script's own process, its forks, and what the
# password manager starts.
got=$(as_user /usr/lib/firefox/firefox -c "import os; print(open('$S').read(), flush=True); os.fork() or print(open('$S').read())" 2>&1)
[[ $(grep -c top-secret <<<"$got") == 2 ]] || fail "the browser stand-in: $got"
got=$(as_user /usr/bin/electrum 2>&1)
[[ $(grep -c top-secret <<<"$got") == 2 ]] || fail "the wallet script: $got"
got=$(timeout -s KILL 5 runuser -u $U -- /usr/bin/pass 2>&1)
[[ $(grep -c top-secret <<<"$got") == 3 ]] || fail "the password manager: $got"
# env starts what PATH names: only a program from its own directory counts as
# the script, and only for the script env was started for.
mkdir -p $H/fake && printf '#!%s\nimport sys\nprint(open("%s").read())\n' "$(readlink -f "$(command -v python3)")" "$P" >$H/fake/bash && chmod 755 $H/fake/bash
got=$(thief env PATH=$H/fake:/usr/bin /usr/bin/pass 2>&1)
grep -q top-secret <<<"$got" && fail "a false bash passed for the password manager"
printf '#!/usr/bin/env bash\nread -r line <"%s"; echo "$line"\n' "$P" >$H/pass && chmod 755 $H/pass
got=$(thief $H/pass 2>&1)
grep -q top-secret <<<"$got" && fail "a script called pass passed for the password manager"

bad=""
for way in clone_files socket pipe; do
    rm -f $H/out.*
    start_bg "t_$way" runuser -u $U -- python3 $H/fd.py $way "$S" $H/out
    wait_until 5 test -s $H/out.child || fail "$way did not start: $(cat /tmp/t_$way.err)"
    C=$(cat $H/out.child)
    wait_until 6 quarantined "$C" || fail "$way: the process that tried was not frozen: $(V decisions -n 5)"
    sleep 1
    parent=free; quarantined "$(cat $H/out.parent)" && parent=frozen
    loot=$(cat $H/out.loot 2>/dev/null)
    echo "$way: errno $(cat $H/out.errno 2>/dev/null), parent $parent, parent has: '${loot}'"
    grep -q top-secret <<<"$loot" && bad+=" $way"
    [[ $way != clone_files || $parent == frozen ]] || bad+=" (the parent with the same descriptors goes on)"
done
[[ -z $bad ]] || fail "the secret or its thief got away:$bad"
# The scanner opens what a script was given as an argument, these files too:
# nobody may have it frozen that way.
quarantined "$(systemctl show -p MainPID --value vigil-scan)" && fail "Vigil froze its own scanner"

# Every open is refused, not only the first that is reported.
got=$(thief python3 -u -c "
n = 0
for _ in range(20):
    try: open('$S'); n += 1
    except PermissionError: pass
print('opened', n)" 2>&1)
[[ $got == "opened 0" ]] || fail "a second try: $got"
# Another name, another way, a disguise.
as_user ln "$S" $H/hl
refused $H/hl || fail "a hard link opened the file"
got=$(thief unshare -rm bash -c "mount --bind '$(readlink -f "$(command -v cat)")' /usr/lib/firefox/firefox && /usr/lib/firefox/firefox '$S'" 2>&1)
grep -q top-secret <<<"$got" && fail "cat mounted over the browser read the file"
got=$(thief bash -c "exec -a /usr/lib/firefox/firefox cat '$S'" 2>&1)
grep -q top-secret <<<"$got" && fail "cat called firefox read the file"
# /proc/<pid>/exe can be made to name the browser; what was executed cannot.
install -m 644 "$(dirname "$0")/fixtures/disguise.py" $H/disguise.py
got=$(thief unshare -r /lib64/ld-linux-x86-64.so.2 "$(readlink -f "$(command -v python3)")" $H/disguise.py /usr/lib/firefox/firefox "print(open('$S').read(), flush=True)" 2>&1)
grep -q "exe is /usr/lib/firefox/firefox" <<<"$got" || echo "note: no disguise on this system: $(head -c 200 <<<"$got")"
grep -q top-secret <<<"$got" && fail "a program with a false /proc/self/exe read the file"
# A file written anew and renamed into place counts at once.
thief bash -c "echo top-secret-2 >'$D/new'; mv '$D/new' '$S'; exec cat '$S'" >/tmp/anew.log 2>&1
grep -q "ermission denied" /tmp/anew.log || fail "a replaced file was open to everybody: $(cat /tmp/anew.log)"
wait_until 5 refused "$S" || fail "a replaced file is open to everybody"

# A file keeps its guard under another name and in another directory: one
# listed by its directory (a wallet), one listed by its own name, and both
# after a look at the homes that does not find them any more.
as_user mkdir -p $H/out.d $H/.electrum/wallets
since=$(python3 -c 'import time; print(time.clock_gettime_ns(time.CLOCK_BOOTTIME))')
as_user ln "$W" $H/out.d/w-link; refused $H/out.d/w-link || fail "a link to a wallet is open to everybody"
as_user bash -c "echo top-secret >$H/.electrum/wallets/w2; mv $H/.electrum/wallets/w2 $H/out.d/w2"
refused $H/out.d/w2 || fail "a wallet moved away is open to everybody"
as_user ln "$S" $H/out.d/old-cookies
as_user bash -c "echo top-secret-3 >'$D/new2'; mv '$D/new2' '$S'"
as_user mv "$H/.mozilla" $H/out.d/m
as_user mkdir -p "$D"
# A new profile is known after the next look; a refusal asks for one, at most
# every five seconds.
as_user bash -c "echo top-secret >'$D/logins.json'"
sleep 6; refused $H/out.d/w-link || fail "the link is open after 6 seconds"
wait_until 10 refused "$D/logins.json" || fail "the sensor did not look again"
for f in old-cookies m/firefox/a.default/cookies.sqlite w-link w2; do
    refused "$H/out.d/$f" || fail "$f is open to everybody after a while"
done
# The kernel's own word, also for those frozen before they could say anything.
V events -n 4000 --json >/tmp/ev72b.json
python3 - "$since" <<'PY' || fail "an open of a moved file was not refused"
import json, sys
evs = [json.loads(l)["event"] for l in open("/tmp/ev72b.json") if l.strip()]
opens = [e for e in evs if e["type"] == "file_access" and e["process"]["comm"] == "head" and e["boot_ns"] > int(sys.argv[1])]
free = [e for e in opens if not e.get("denied")]
print(f"{len(opens)} opens by head, {len(free)} not refused")
sys.exit(not opens or bool(free))
PY
got=$(thief unshare -rm bash -c "mkdir -p /tmp/ov/{u,w,m} && mount -t overlay overlay -o lowerdir=$H/.electrum/wallets,upperdir=/tmp/ov/u,workdir=/tmp/ov/w,userxattr /tmp/ov/m && exec cat /tmp/ov/m/w" 2>&1)
grep -q top-secret <<<"$got" && fail "read through an overlay"
# Who makes such a file (a backup unpacked) is no thief.
as_user bash -c "echo mine >'$D/key4.db'" || fail "creating a profile file is refused"
as_user mv $H/out.d/m/firefox/a.default/cookies.sqlite "$S"

# A browser installed a moment ago: refused at most until the next look.
mkdir -p /opt/zen && cp /usr/lib/firefox/firefox /opt/zen/zen-bin
may() { thief /opt/zen/zen-bin -c "open('$S')" >/dev/null 2>&1; }
wait_until 12 may || fail "a new browser stays shut out: $(V decisions -n 3)"

# Vigil's own look at the homes is no finding.
V events -n 4000 --json >/tmp/ev72b.json
python3 - "$(systemctl show -p MainPID --value vigil-sensor)" <<'PY' || fail "the sensor reported itself"
import json, sys
evs = [json.loads(l)["event"] for l in open("/tmp/ev72b.json") if l.strip()]
own = [e["path"] for e in evs if e["type"] == "file_access" and e["process"]["pid"] == int(sys.argv[1])]
print(f"opens reported of the sensor itself: {len(own)} {own[:3]}")
sys.exit(bool(own))
PY

V status | grep -i -A2 "mode" | head -3
V mode shadow >/dev/null || fail "mode shadow"
opens() { as_user cat "$W" >/dev/null 2>&1; }
wait_until 3 opens || fail "shadow mode still refuses"
V mode enforce >/dev/null || fail "mode enforce"
wait_until 5 refused "$W" || fail "enforce mode does not refuse again"
pass
