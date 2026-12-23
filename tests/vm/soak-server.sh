#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Not part of the suite (needs the network and about 8 minutes): ordinary
# server work under Vigil in enforce mode, server profile, on the debian13 VM.
# Nothing may be frozen, killed, denied or quarantined. See soak-desktop.sh.
source "$(dirname "$0")/lib.sh"
chmod 755 /opt/vigil /opt/vigil/bin
export DEBIAN_FRONTEND=noninteractive
id vigiluser >/dev/null 2>&1 || useradd -m -u 1800 -s /bin/bash vigiluser
apt-get update -qq
# Installed first: Vigil learns the open ports when it starts.
step() { echo "== $1"; shift; "$@" >/tmp/step.log 2>&1 && echo ok || { echo "rc=$?"; tail -3 /tmp/step.log | cut -c1-200; }; }
sh_() { timeout 240 bash -c "$1"; }
# As cron and systemd timers do it: no terminal above.
job() { timeout 240 systemd-run --quiet --wait --collect --pipe -p WorkingDirectory=/root bash -c "$1"; }
step web apt-get install -y -qq nginx php-fpm php-cli apache2-utils curl
step databases apt-get install -y -qq postgresql redis-server mariadb-server
vigil_install enforce server --scan-before-start
trap 'vigil_uninstall >/dev/null 2>&1' EXIT
sleep 3
step tools apt-get install -y -qq docker.io certbot logrotate rsync fail2ban unattended-upgrades cron borgbackup git build-essential nodejs npm python3-venv dkms linux-headers-cloud-amd64
step php sh_ 'echo "<?php echo shell_exec(\"date\"); mail(\"a@b\",\"s\",\"b\");" >/var/www/html/i.php; systemctl restart nginx; curl -s localhost/ >/dev/null'
step php-fpm sh_ 's=$(ls /run/php/php*-fpm.sock | head -1); apt-get install -y -qq libfcgi-bin; SCRIPT_FILENAME=/var/www/html/i.php REQUEST_METHOD=GET cgi-fcgi -bind -connect $s'
step postgres sh_ 'su - postgres -c "createdb t; pg_dump t >/tmp/t.sql; psql -c \"copy (select 1) to program '"'cat >/dev/null'"'\" t; dropdb t"'
step pg-maintenance job 'pg_dropcluster --stop 17 main; pg_createcluster 17 main --start'
step mariadb job 'mariadb-check --all-databases; mariadb-dump --all-databases >/root/all.sql'
step redis job 'redis-cli set a b; redis-cli bgsave; systemctl restart redis-server'
step logrotate job 'logrotate -f /etc/logrotate.conf'
step health job 'exec 3<>/dev/tcp/127.0.0.1/80; printf "GET / HTTP/1.0\r\n\r\n" >&3; head -1 <&3; until : >/dev/tcp/localhost/5432; do sleep 1; done'
step health-container sh_ 'systemctl start docker; docker run --rm --network host debian:13-slim bash -c "exec 3<>/dev/tcp/localhost/80; echo -e \"GET / HTTP/1.0\n\" >&3; cat <&3 | grep -q HTTP"'
step unattended job 'unattended-upgrade --dry-run'
step apt-daily job '/usr/lib/apt/apt.systemd.daily update; /usr/lib/apt/apt.systemd.daily install'
step certbot job 'certbot certificates; certbot renew'
step backup job 'mkdir -p /srv/d; for i in $(seq 60); do echo $i >/srv/d/$i.pdf; echo $i >/srv/d/$i.docx; echo $i >/srv/d/$i.jpg; done; chown -R 1800 /srv/d; touch -d "1 day ago" /srv/d/*; export BORG_PASSPHRASE=x; borg init -e repokey /srv/b; borg create /srv/b::1 /etc /srv/d; tar czf /srv/d.tgz /srv/d'
step docker sh_ 'docker run --rm alpine sh -c "apk add -q curl; id"; docker run -d --name web1 -p 8080:80 nginx:alpine; sleep 3; curl -s localhost:8080 >/dev/null; docker exec web1 sh -c "ls; nginx -t; nginx -s reload"'
step docker-build sh_ 'printf "FROM debian:stable-slim\nRUN apt-get update -qq && apt-get install -y -qq python3\n" | docker build -q -t t -'
step docker-db sh_ 'docker run -d --name db1 -e POSTGRES_PASSWORD=x postgres:alpine; sleep 8; docker exec db1 psql -U postgres -c "select 1"; docker stop db1 web1; docker rm db1 web1'
step docker-host sh_ 'docker run --rm --pid=host --net=host -v /:/host:ro alpine ps; docker run --rm --cap-add NET_ADMIN alpine sh -c "ip link"'
step node-app sh_ 'mkdir -p /srv/n; cd /srv/n; npm init -y >/dev/null; npm install express; printf "require(\"express\")().get(\"/\",(q,r)=>require(\"child_process\").exec(\"git --version\",(e,o)=>r.send(o))).listen(3000)" >a.js; systemd-run --unit=napp -p WorkingDirectory=/srv/n -p User=1800 node a.js; sleep 2; curl -s localhost:3000; systemctl stop napp'
step python-app sh_ 'python3 -m venv /srv/v; /srv/v/bin/pip install -q gunicorn flask; printf "import subprocess\nfrom flask import Flask\na=Flask(__name__)\n@a.get(\"/\")\ndef i(): return subprocess.check_output([\"uname\"])\n" >/srv/v/w.py; systemd-run --unit=gapp -p WorkingDirectory=/srv/v -p User=1800 /srv/v/bin/gunicorn -b 127.0.0.1:3001 w:a; sleep 3; curl -s localhost:3001; systemctl stop gapp'
step dkms sh_ 'apt-get install -y -qq dkms wireguard-tools; modprobe wireguard; modprobe -r wireguard; mkdir -p /srv/w; wg genkey >/srv/w/k'
step git-server sh_ 'su - vigiluser -c "git init -q --bare r.git; git clone -q r.git w; cd w; git config user.email a@b; git config user.name a; echo a >a; git add a; git commit -qm a; git push -q"'
step fail2ban job 'systemctl restart fail2ban; sleep 2; fail2ban-client status sshd; fail2ban-client set sshd banip 203.0.113.9; fail2ban-client set sshd unbanip 203.0.113.9'
step sysctl-users job 'sysctl --system; useradd -m tmpu; echo tmpu:x | chpasswd; userdel -r tmpu; visudo -c'
step cron sh_ 'echo "* * * * * root /usr/bin/find /var/log -name x; curl -s http://localhost/ >/dev/null" >/etc/cron.d/x; systemctl restart cron; sleep 62; rm /etc/cron.d/x'
step upgrade apt-get install -y -qq --reinstall openssh-server systemd sudo bash
step sshd systemctl restart ssh
sleep 3
echo "== actions"; V actions
echo "== cases"; V cases | head -60
for c in $(V cases | awk '$1 ~ /^[0-9]+$/ {print $1}'); do echo "--- case $c"; V case $c | cut -c1-330; done
echo "== gate"; systemctl show -p NRestarts -p ActiveState vigil-execgate; journalctl -u vigil-execgate -o cat --no-pager | sort | uniq -c | sort -rn | head -20
(( $(systemctl show -p NRestarts --value vigil-execgate) == 0 )) || fail "the gate ended by itself"
echo "== alarms"; V decisions -n 400 | grep -i alarm | tail -10
# New ports open to the network are blocked on a server until ports.toml
# allows them: that is the profile, not a mistake.
grep -qE "freeze|kill|deny|quarantine" <<<"$(V actions)" && fail "something was stopped"; pass
