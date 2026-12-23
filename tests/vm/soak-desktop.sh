#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Not part of the suite (needs the network and about 5 minutes): ordinary
# desktop work under Vigil in enforce mode, desktop profile, on the Arch VM.
# Nothing may be frozen; read the cases it prints and ask of each whether an
# owner would want to see it.
#   vm/up.sh arch; push the build as vm/run-tests.sh does; then in the VM:
#   BIN_DIR=/opt/vigil/bin bash /opt/vigil/tests/vm/soak-desktop.sh
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
id vigiluser >/dev/null 2>&1 || useradd -m -u 1800 vigiluser
U=/home/vigiluser
pacman -Sy --noconfirm >/dev/null 2>&1
vigil_install enforce desktop --scan-before-start
trap 'vigil_uninstall >/dev/null 2>&1' EXIT
sleep 3
step() { echo "== $1"; shift; "$@" >/tmp/step.log 2>&1 && echo ok || { echo "rc=$?"; tail -3 /tmp/step.log | cut -c1-200; }; }
# As a desktop user: no terminal above, like a graphical program.
u() { timeout 100 systemd-run --quiet --wait --collect --pipe --uid=1800 -p WorkingDirectory=$U -E HOME=$U bash -c "$1"; }
step pacman pacman -S --noconfirm --needed imagemagick p7zip zip unzip git gcc make nodejs npm pnpm yarn python-pip uv rust llvm-libs ruby ruby-rdoc rsync podman gdb strace ffmpeg libreoffice-still fakeroot debugedit gnupg pass pwgen 
# What a package's scripts must not touch, and ordinary ones do not.
install -d -o vigiluser -g vigiluser $U/.aws $U/.ssh $U/.docker $U/.cargo
echo '[default]' >$U/.aws/credentials; echo key >$U/.ssh/id_ed25519; echo '{}' >$U/.docker/config.json; echo 'loglevel=warn' >$U/.npmrc; : >$U/.cargo/credentials.toml
chown -R vigiluser: $U/.aws $U/.ssh $U/.docker $U/.cargo $U/.npmrc
step photos u 'rm -rf pics docs docs2 a.zip b.7z; mkdir -p pics docs; for i in $(seq 90); do magick -size 64x64 xc:red pics/$i.png; magick -size 32x32 xc:blue pics/$i.jpg; done; for i in $(seq 40); do head -c 4000 /dev/urandom >docs/$i.docx; head -c 4000 /dev/urandom >docs/$i.pdf; head -c 4000 /dev/urandom >docs/$i.xlsx; done'
# The owners of saved secrets: the kernel refuses these files to others. In a
# store that exists only since a moment, and in one Vigil has looked at.
secrets() { u 'export GNUPGHOME=$HOME/.gnupg; set -e
    gpg --batch --quiet --passphrase "" --quick-gen-key "soak'$1' <soak'$1'@example.org>" default default never
    echo hi | gpg --batch --quiet --default-key soak'$1'@example.org --clearsign | gpg --batch --quiet --verify
    pass init soak'$1'@example.org; pass git init; pass generate -n web/mail'$1' 12; pass show web/mail'$1'; pass ls
    pass git log --oneline; pass cp web/mail'$1' web/copy'$1'; pass rm -f web/copy'$1'; gpg --batch --armor --export-secret-keys >/dev/null; gpgconf --kill all'; }
step secrets-new secrets 1
sleep 62
step secrets-known secrets 2
# A backup of them unpacked again, by programs that made the files.
step secrets-restore u 'mkdir -p ~/.electrum/wallets && printf x | tee ~/.electrum/wallets/w >/dev/null'
# Old enough to count as the user's own files.
sleep 125
step mogrify u 'mogrify -resize 50% pics/*.png pics/*.jpg'
step sed-in-place u 'mkdir -p src; for i in $(seq 60); do echo a >src/$i.c; done; sed -i s/a/b/ src/*.c'
step archive-move u 'zip -qr a.zip docs && rm -r docs && unzip -q a.zip'
step 7z u '7z a b.7z docs pics && rm -rf pics2'
step rsync u 'rsync -a --remove-source-files docs/ docs2/'
step libreoffice u 'cd docs2; echo hello >t.txt; soffice --headless --convert-to pdf t.txt'
step git-build u 'rm -rf zl; git clone -q --depth 1 https://github.com/madler/zlib zl; cd zl && ./configure && make -j4 && make test'
step npm u 'mkdir -p n && cd n && npm init -y && npm install esbuild electron-to-chromium sharp'
step npm-native u 'mkdir -p n2 && cd n2 && npm init -y >/dev/null && npm install electron core-js husky bcrypt sqlite3 node-gyp protobufjs cypress'
step pnpm u 'mkdir -p n3 && cd n3 && echo "{\"name\":\"a\"}" >package.json && pnpm add --allow-build=esbuild esbuild left-pad'
step yarn u 'mkdir -p n4 && cd n4 && echo "{\"name\":\"a\",\"dependencies\":{\"esbuild\":\"*\",\"core-js\":\"3\"}}" >package.json && yarn'
step cargo u 'cargo init -q --name t c1; cd c1 && cargo add -q ring libsqlite3-sys --features libsqlite3-sys/bundled && cargo build -q && printf "/// \`\`\`\n/// assert_eq!(c1::f(), 1);\n/// \`\`\`\npub fn f() -> i32 { 1 }\n" >src/lib.rs && sed -i s/^name.*/name=\"c1\"/ Cargo.toml && cargo test -q --doc && cargo install -q --root $PWD/r hexyl'
step uv u 'uv venv -q w && uv pip install -q -p w/bin/python requests && cd w && uv pip install -q -p bin/python --no-binary markupsafe markupsafe'
step pip-source u 'v3=$PWD/v3; python -m venv v3 && v3/bin/pip install -q --no-binary :all: markupsafe && v3/bin/pip install -q --no-binary contourpy contourpy'
step gem u 'gem install --user-install --no-document json bigdecimal'
step typed bash -c 'rm -rf /home/vigiluser/copy; su - vigiluser -c "script -qec \"bash -i\" /dev/null" <<<"cp -r docs2 copy && rm -r docs2; exit"'
step tar u 'tar czf p.tgz pics && rm -r pics'
step pip u 'python -m venv v && v/bin/pip install -q numpy requests && v/bin/python -c "import numpy"'
step gdb u 'sleep 60 & gdb -batch -p $! -ex bt; strace -e trace=none true'
step podman podman run --rm --privileged docker.io/library/alpine sh -c 'apk add -q curl; echo hi'
grep -q vigiluser /etc/subuid || usermod --add-subuids 200000-265535 --add-subgids 200000-265535 vigiluser
loginctl enable-linger vigiluser; sleep 1
step rootless u 'export XDG_RUNTIME_DIR=/run/user/1800; podman run --rm docker.io/library/alpine sh -c "apk add -q curl; echo hi" && printf "FROM docker.io/library/alpine\nRUN apk add -q jq\n" | podman build -t r -'
step podman-build bash -c 'printf "FROM docker.io/library/alpine\nRUN apk add -q python3\n" | podman build -t t -'
step binfmt podman run --rm --privileged docker.io/tonistiigi/binfmt --install arm64
step sysctl sysctl --system
step coredump bash -c 'sh -c "kill -SEGV \$\$"; coredumpctl list | tail -1'
step update pacman -S --noconfirm bash coreutils sudo openssh pam
step makepkg u 'mkdir -p p && cd p && printf "pkgname=t\npkgver=1\npkgrel=1\narch=(any)\npackage(){ install -Dm644 /etc/hostname \$pkgdir/usr/share/t; }\n" >PKGBUILD && makepkg -f'
sleep 3
echo "== actions"; V actions
echo "== cases"; V cases | head -60
for c in $(V cases | awk '$1 ~ /^[0-9]+$/ {print $1}'); do echo "--- case $c"; V case $c | cut -c1-330; done
echo "== gate"; systemctl show -p NRestarts -p ActiveState vigil-execgate; journalctl -u vigil-execgate -o cat --no-pager | sort | uniq -c | sort -rn | head -20
(( $(systemctl show -p NRestarts --value vigil-execgate) == 0 )) || fail "the gate ended by itself"
echo "== alarms"; V decisions -n 400 | grep -i alarm | tail -10
no=$(V events -n 4000 --json | grep '"type":"file_access"' | grep '"denied":true' | cut -c1-600); [[ -z $no ]] || fail "an owner of a secret was refused"
grep -qE "freeze|kill" <<<"$(V actions)" && fail "something was stopped"; pass
