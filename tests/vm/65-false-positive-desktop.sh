#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Desktop profile, enforce mode: everyday work by a user raises no case,
# and the three daemons stay under 200 MB together.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
vigil_install enforce desktop
id alice >/dev/null 2>&1 || useradd -m alice
as_alice() { runuser -u alice -- bash -c "$1"; }
as_alice 'cd ~ && for i in 1 2 3; do echo $i; done | wc -l; ls -la / | sort | head -3'
as_alice 'sh -c "ls /usr/bin | wc -l"; bash -c "echo \$((6*7))"'
command -v git >/dev/null && as_alice 'cd ~ && rm -rf repo && git init -q repo && cd repo && echo x >f && git add f && git -c user.name=a -c user.email=a@b commit -qm x'
as_alice 'cd ~ && cp /usr/bin/true ./tool && ./tool && cp /usr/bin/true /tmp/alice-tool && /tmp/alice-tool'
as_alice 'cd ~ && timeout 2 python3 -m http.server 8765 --bind 127.0.0.1 >/dev/null 2>&1; true'
as_alice 'cd ~ && timeout 2 python3 -m http.server 8766 >/dev/null 2>&1; true'
as_alice 'curl -s -m 3 https://example.com >/dev/null 2>&1; python3 -c "import socket; socket.socket().connect_ex((\"1.1.1.1\", 443))"; true'
as_alice 'sh -c "sh -c \"echo nested\""; printf "#!/bin/sh\necho script\n" >~/s.sh; chmod +x ~/s.sh; ~/s.sh'
# Go-test style: binaries under /tmp binding ephemeral and loopback ports.
as_alice 'mkdir -p /tmp/go-build42/b001 && cp "$(readlink -f "$(command -v python3)")" /tmp/go-build42/b001/srv.test && /tmp/go-build42/b001/srv.test -c "import socket; s=socket.socket(); s.bind((\"0.0.0.0\",0)); t=socket.socket(); t.bind((\"127.0.0.1\",8767))"'
as_alice 'cp "$(readlink -f "$(command -v python3)")" /tmp/tool-py && /tmp/tool-py -c "import socket; s=socket.socket(); s.bind((\"127.0.0.1\",0)); s.listen()"'
# Cargo style: a build script and a test binary under target/.
as_alice 'mkdir -p ~/proj/target/debug/build/x && cp /usr/bin/true ~/proj/target/debug/build/x/build-script-build && ~/proj/target/debug/build/x/build-script-build && cp "$(readlink -f "$(command -v python3)")" ~/proj/target/debug/app && ~/proj/target/debug/app -c "import socket; socket.socket().bind((\"0.0.0.0\",8768))"'
# An ephemeral bind must keep working for everyone afterwards.
python3 -c 'import socket; socket.socket().bind(("127.0.0.1", 0))' || fail "ephemeral binds are broken"
sleep 2
cases=$(json_cases)
# A new port open to the network is reported (notify only) on a desktop;
# anything else, or any action, is a false positive.
python3 -c 'import json,sys; c=json.loads(sys.argv[1])["cases"]; bad=[x for x in c if x["actions"] or set(x["rules"]) - {"unexpected_listener"}]; sys.exit(1 if bad else 0)' "$cases" || fail "false positives: $cases"
st=$(V status --json)
python3 -c 'import json,sys; s=json.loads(sys.argv[1])["status"]; t=sum(p["rss_kb"] for p in s["processes"]); print("total rss kB", t); sys.exit(0 if len(s["processes"])==3 and t < 200*1024 else 1)' "$st" \
    || fail "status/memory check failed: $st"
pass
