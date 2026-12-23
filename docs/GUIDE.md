# Vigil: user guide

[Türkçe](GUIDE.tr.md) · [README](../README.md) · [Threat model](THREAT_MODEL.md)

The responses below are those of **enforce mode**. In shadow mode, the
default, Vigil only writes down what it would have done.

## What Vigil reacts to

Legend: 🧊 frozen · 💀 killed · ⛔ denied/blocked · 🔔 reported (notification) · 🖥️/🖧 behaviour differs on desktops/servers

### Server compromise and remote control

| Scenario | Example | Response |
|---|---|---|
| Web shell / web server spawns a shell | `nginx` → `sh -c …` | 🧊💀 (tier-1 servers), 🔔 (app servers) |
| Reverse shell | `bash -i >& /dev/tcp/*****/4444`, `nc -e`, `ncat`, FIFO + `nc`, `openssl s_client` piped into a shell, `awk` `/inet/tcp/` | 🧊💀 |
| Download piped into a shell | `curl … \| sh`, `wget -O- … \| bash` | 🧊 |
| Base64 / obfuscated payloads | `echo … \| base64 -d \| sh` below a server | 🧊 |
| A shell below a server connects out | `bash` → public IP | 🧊 |
| Privilege escalation from a server | `sudo`, `su`, `pkexec`, `doas` below a web server | 🧊 |
| Persistence from a server | new user, SSH `authorized_keys`, cron, systemd units, shell start files | 🧊 |
| TTY upgrade of a shell | `python -c 'pty.spawn(…)'`, `script -c` | 🧊 |
| Recon tools run by a server | interpreters, downloaders, netcat, scanners below `nginx`/`apache`/… | 🧊 |
| Container escape | `nsenter -t 1` from a container | 🧊 |
| Passwords guessed over SSH | 10 failures of one address in 10 minutes | ⛔ the address is kept out for an hour, then longer (never your own network or an address you logged in from) 🔔 |
| Web shell | a page in a web root that runs what its caller sends, also when obfuscated | 🔔 as soon as the file is written |
| A service does something new | a database that connects to the internet for the first time after a quiet week | 🔔 |

### Malicious programs

| Scenario | Example | Response |
|---|---|---|
| Programs run from temporary directories by services | `/tmp/x`, `/dev/shm/x` | 🧊⛔ (file is denied from running again; on servers taken into quarantine, undo puts it back) |
| Fileless execution | `memfd_create` + exec | 🧊💀 |
| Deleted binary still running | exec of an unlinked file | 🧊 |
| Disguised as a kernel thread | `argv[0] = "[kworker/0:1]"` | 🧊💀 |
| Running a denied file another way | `ld.so /tmp/payload`, `LD_PRELOAD`, `dlopen` | ⛔ |
| `ld.so.preload` tampering | writes to `/etc/ld.so.preload` | 🧊 |
| Kernel module from a temp dir | `insmod /tmp/rk.ko` | 🧊 🖧 / 🔔 🖥️ |
| Ransomware | a program reads your documents and then overwrites, deletes or replaces them, file after file | 🧊 after about 20 files (btrfs snapshots bring those back) |
| Persistence | autostart entries, shell start files, systemd units, cron, `authorized_keys`, `sudoers` changed by a program you did not start | 🧊 from `/tmp` or a server / 🔔 |
| Kernel exploit | a process becomes root without any system call that gives root | 🧊 |
| Kernel module or BPF program from an unusual place | `insmod /root/rk.ko`, `init_module` from memory, a BPF loader in `/tmp` or a home | 🧊 🖧 / 🔔 🖥️ |
| Container escape through the kernel | a container writes `core_pattern`, `modprobe`, `release_agent` or `uevent_helper` | 🧊 (any other unusual program: 🔔) |
| Tampering with Vigil | `/etc/vigil` or its programs changed by something else; start and login files changed while Vigil was off | 🧊 from `/tmp` or a server / 🔔 |
| setuid files in temp/home | `chmod u+s /tmp/x` | 🧊 🖧 / 🔔 🖥️ |
| pkexec-style empty argv | setuid program with `argc == 0` | 🧊 |
| Already running when Vigil starts | a reverse shell started before install | 🔔 (judged once, never auto-contained) |
| Known malware | a file whose SHA-256 is on a list, also inside zip, tar, .deb and .rpm archives | 🧊⛔ when it runs, ⛔ when it arrives in the download or a temporary directory; matches of patterns and YARA rules: 🔔 |
| Sticks, cards, disk images | listed malware on a USB stick or in an `.iso`, scanned when it is mounted | 🔔 (🧊⛔ when it runs) |
| Malicious packages | an install script of npm, pip, cargo, gem or composer reads your keys, or changes who may log in | 🧊 the whole script; downloads and autostart entries: 🔔 |
| Hidden code on the command line | `python3 -c "exec(b64decode(…))"`, the same with Perl, PHP and Node | 🔔 (second signal) |
| A library from `/tmp` | `LD_PRELOAD=/tmp/x.so` under PHP, which runs commands although `disable_functions` forbids it | 🧊 below a server / 🔔 other services |
| Disk wiping | a program writes to a disk in use past its file system | 🧊 |
| A browser taken over | forced extensions and settings: `policies/managed`, `user.js` | 🔔 (second signal) |
| "Paste this into your terminal" | `curl … \| bash`, `bash -c "$(curl …)"`, `… \| base64 -d \| sh` | the script may run; 🧊 when it reads keys, passwords or browser data |
| Keyloggers and cameras | a program reads `/dev/input` or opens the camera and is not known for it | 🔔 |
| A USB stick that types | a keyboard that was not here before | 🔔 (`new_keyboard = "hold"`: switched off until you allow it) |
| Rootkits | hidden processes and kernel modules, hooked kernel functions, changed system programs | 🔔 |

### Credential theft (infostealers) — desktop shield

| Scenario | Watched files | Response |
|---|---|---|
| A non-browser reads browser cookies or saved passwords | Firefox (also XDG `~/.config/mozilla`), LibreWolf, Waterfox, Zen, Floorp, Chrome, Chromium, Brave, Vivaldi, Edge, Opera, Helium; wallet extensions | ⛔🧊 |
| The memory of a browser, key agent, password manager or login program | `/proc/<pid>/mem`, `process_vm_readv`, a debugger nobody started in a terminal | 🧊 |
| SSH private keys read by something other than SSH | `~/.ssh/id_*`, `*.pem` | ⛔🧊 🖧 / 🔔 🖥️ |
| Keyrings and password stores | GNOME Keyring, KWallet, GnuPG private keys, `pass` | ⛔🧊 |
| Cryptocurrency wallets | Electrum, Bitcoin Core, Exodus, Ethereum keystore | ⛔🧊 |
| Cloud and developer tokens | AWS, gcloud, Azure, kube, Docker, git credentials, `gh`, `.netrc`, `.npmrc`, PyPI, Cargo, rclone | 🔔 |
| Copy/sync tools reading secrets outside backups | `rsync`, `rclone`, `syncthing` | 🔔 |

⛔ In enforce mode the kernel refuses the open itself, so the program reads nothing; then it is frozen. Which programs may read is written in the rule (`trusted_exe` lists in `rules.toml`); add your own to the list of the same name in `rules.d/`, or allow one program with `sudo vigil exceptions add`. A refusal is not possible for programs that were running before Vigil started. What this does not cover: [threat model](THREAT_MODEL.md).

The kernel reports only the **first** open of a watched file per process, and the watch list is built safely: symbolic links planted in a home directory are never followed.

### Network

| Scenario | Example | Response |
|---|---|---|
| New port open to the network | a backdoor listening on `0.0.0.0:31337` | 🔔 🖥️ / ⛔ closed 🖧 |
| Database exposed to the network | Redis, PostgreSQL, MySQL, MongoDB, Elasticsearch, … | ⛔ closed |
| Portless backdoors | raw/packet sockets, BPF filters on packet sockets | 🔔 |
| Netcat listener | `nc -l` not below a terminal | 🧊 🖧 / 🔔 🖥️ |
| Listener from a temp dir | `/tmp/x` binds a port | ⛔🧊 |
| Tunnel services | ngrok, Cloudflare tunnels, localhost.run, … (TLS SNI) | 🔔 |
| A service opens a way in | `ssh -R`, `chisel`, `frpc` started inside a service | 🔔 (second signal) |
| Looking around from a service | a sweep of the local network, cloud keys (`169.254.169.254`), `find -perm -4000`, `sudo -l` | 🔔 (second signal) |
| Exfiltration services | Telegram bot API, transfer.sh, file drops, paste sites | 🔔 |
| Mining pools | DNS lookups or TLS to known pools; `stratum+tcp://` arguments | 🧊 🖧 / 🔔 🖥️ |
| Connection floods / scans | more than ~200 connects/s from one process | 🔔 |
| Block the attacker's address | remote end of a shell or temp binary that connects out from a server (one hour; resolvers, gateways, your SSH session and listed hosts are never blocked) | ⛔ 🖧 |
| Data inside DNS names | a DNS tunnel (`iodine`, `dnscat2`) | 🔔 (second signal) |
| A program you do not want online | `sudo vigil net block PROGRAM` | ⛔ with everything it starts, also in shadow mode |

### Covering tracks and blinding the defender

| Scenario | Example | Response |
|---|---|---|
| History and log tampering | clearing shell history, `wtmp`, `btmp`, `lastlog`, auth logs | 🔔 (second signal) |
| Defense evasion | flushing the firewall, `setenforce 0`, stopping `auditd` or Vigil | 🔔 (second signal) |
| Tampering with the boot chain | a backdoored initramfs, `vigil.disable=1` or a changed `lsm=` on the kernel command line, a unit planted to start at boot | 🔔 alarm until you accept it |
| Killing or injecting into Vigil | `kill -9`, `pkill vigil`, `kill -STOP`, `strace -p`, `gdb -p` on a Vigil daemon; `bpftool map update/delete` on Vigil's maps, detaching its programs; freezing, killing or starving it through its cgroup, `prlimit` or `renice` | ⛔ refused in the kernel (systemd can still stop it) 🔔 |
| Flooding Vigil with events | connect/bind/socket-filter floods to hide an exec | security events use a reserved kernel ring buffer; noisy processes are rate-limited in the kernel; losses raise alarms |
| Filling the disk | log growth | log budget, compression, reserved space; alarm on a full disk |

"Second signal" means: weak on its own (often an admin at work), but together with any other finding the case becomes critical and is contained.

## Daily use

| Command | What it does |
|---|---|
| `vigil status` | mode, memory/CPU of the daemons, lost events, lag, watched files |
| `vigil tui --tr` | live terminal view with 12 pages: overview, events (search, pause), cases, decisions, ports, actions (undo one), exceptions (add, remove), control (mode, panic-off), warm-up report, changed start files (take one back), check-up, network (keep a program offline); `?` shows every key |
| `vigil actions` | every action Vigil took and whether it can still be undone |
| `vigil exceptions` / `sudo vigil exceptions add --case <id> --rule <rule>` | silence one rule for one program (from a case it is pinned to that file; shells and interpreters are refused) |
| `vigil scan <path>` | look for known malware (SHA-256 list, byte signatures); `vigil-scan.service` does the same for every program that runs, scripts given to interpreters and loaded libraries, and notifies. Daily low-priority scan of the disk: `install.sh --scan-files`. Listed files do not start even once: `install.sh --scan-before-start` (every start of a program waits for the check, 0.2 s at most, once per file). Own hashes: `/etc/vigil/hashes.txt` |
| `vigil signatures` / `sudo vigil signatures update` | lists of known malware (ESET, Florian Roth): source and age; download them now. `sudo vigil signatures allow <file>`: this exact file is fine, never report it. `vigil-notify` asks once a day (Yes/No, then the administrator password); nothing from this machine is sent. Sources: `/etc/vigil/feeds.toml` |
| `vigil net` / `sudo vigil net block <program>` / `allow` | which program talks to where; keep one off the network, or let it back |
| `sudo vigil changes [<id>]` / `sudo vigil restore <id>` | what changed in files that start programs or decide who may log in; put the earlier version back |
| `sudo vigil audit` | weak settings of this machine and how to fix them |
| `vigil habits` | what each system service usually runs and connects to |
| `vigil keyboards` / `sudo vigil keyboards allow <id>` | attached keyboards; switch a held one on |
| `vigil <Tab>` | shell completion, installed for bash, zsh and fish |
| `sudo vigil alerts --test` | send alarms to your phone or chat (ntfy, Slack, Discord, Telegram, webhook, mail): targets in `/etc/vigil/alerts.toml` |
| `sudo vigil decisions verify <seq:hash>` | is this record, named in an alert you received, still in the log unchanged? |
| `sudo vigil assess` | look for signs that the machine was compromised before Vigil was installed |
| `vigil boot` / `sudo vigil boot accept` | what the next boot runs (kernel, initramfs, bootloader, command line, boot units) compared with the accepted baseline; accept after a kernel update |
| `vigil report` | warm-up report: what Vigil decided in the last 7 days, likely false positives with the exception command, and whether it looks ready for enforce mode |
| `vigil cases` / `vigil case <id>` | grouped findings and what was done |
| `vigil decisions --tr` | the decision log with Turkish summaries |
| `vigil case <id> --export llm` | a masked package (no user names, home paths, host name, private addresses or secrets) to paste into any LLM and ask "is this bad?" |
| `vigil ports` | who listens where and how Vigil classifies it |
| `sudo vigil undo --case <id>` | undo everything Vigil did for a case |
| `sudo vigil approve <id>` / `--case <id>` | carry out actions Vigil held back: too many detections at once, or a program on your protected list |
| `sudo vigil snapshots` / `restore <path>` | list the btrfs snapshots; copy a file or directory out of one (nothing is overwritten) |
| `sudo vigil mode enforce` / `shadow` | switch modes |
| `sudo vigil profile desktop` / `server` | switch the profile at runtime (also `r` on the TUI Control tab) |
| `sudo vigil panic-off` | undo every action and go back to shadow mode |
| `vigil doctor` | check that the kernel has what Vigil needs, and that its services run |
| `vigil rules` | every rule with its state (default, notify only, off); a changed rule also names the file that changed it |
| `vigil-gui` | desktop app: overview, activity (undo, "this is fine for this program", "only notify"), settings (mode, profile, ceiling, each rule); every change asks for your password |

Reading commands work without `sudo` for members of `vigil-view`; anything that changes state needs root.

## Rules

Rules are TOML entries with a condition in a small language that is checked when Vigil starts (unknown fields, type errors and exemptions built on fakeable paths are rejected):

```toml
[[rule]]
id = "pipe_reverse_shell"
title = "A network client is piped into a shell (reverse shell)"
title_tr = "Bir ağ istemcisi kabuğa bağlanıyor (reverse shell)"
on = "exec"            # exec | connect | bind | listen | file_access | dns | tls
severity = "critical"
when = 'shell and argv matches "(^|[;&|(]\s*)(\S*/)?(telnet|nc|ncat|netcat|openssl\s+s_client)\s[^|;&]*\|\s*(\S*/)?(sh|bash|dash|zsh|ash)\b"'
respond = ["freeze", "kill"]
```

- Shipped rules: `/etc/vigil/rules.toml` (replaced on upgrade).
- Your rules, lists and exemptions: `/etc/vigil/rules.d/*.toml` (kept); switch a shipped rule off with `disable = ["rule_id"]`, or let it only notify with `notify_only = ["rule_id"]` (the last file wins). The desktop app writes its choices to `rules.d/90-gui.toml`.
- Check before restarting: `sudo vigil-core --check-config`.
- The language: [phase 1C design](specs/2026-12-08-phase-1c-rules-design.md).

## Configuration files

| File | Purpose |
|---|---|
| `/etc/vigil/vigil.toml` | mode, profile (desktop/server), disk budgets, `block_addr_ttl_minutes` |
| `/etc/vigil/rules.toml`, `rules.d/` | behaviour rules |
| `/etc/vigil/ports.toml` | allowed ports, database ports, programs allowed to open raw sockets, UDP client programs |
| `/etc/vigil/watch.toml` | sensitive files watched in every home directory |
| `/etc/vigil/snapshots.toml` | btrfs snapshots: which paths, how many are kept |
| `/etc/vigil/scan.toml` | which directories the scanner watches and scans daily |
| `/etc/vigil/alerts.toml` | where alarms are sent (nothing until you name a target) |
| `/etc/vigil/protected.toml` | processes and paths Vigil must never touch; `addrs`: hosts and ranges never blocked |

## Safety and undo

- **Shadow mode first.** The default install never acts; run it for a week and read `sudo scripts/shadow-report.sh` before `vigil mode enforce`.
- **Undo everything.** `vigil undo --case <id>` or `vigil panic-off`. Freezes survive restarts; kills are final and recorded.
- **Boot switch.** `vigil.disable=1` on the kernel command line: every Vigil daemon exits without doing anything.
- **Dropping the sensor releases every deny.** No eBPF program or map is pinned.
- **Vigil protects itself, systemd stays in charge.** Signals and ptrace from anyone but systemd are refused (`sudo kill` of a Vigil daemon says "Operation not permitted"); use `systemctl stop|restart vigil-*`.
- **Exceptions instead of switching rules off.** A false positive can be excepted for that one program from the TUI (`x` on a case) or with `vigil exceptions add`; every exception is logged and can be removed.
- **Protected assets.** Your session, sshd, systemd and Vigil itself are never frozen or killed; the management port (22) is never blocked; system binaries and libraries are never exec-denied.
- **Desktop profile is gentle.** On desktops, anything a person typically does by hand only notifies.

## Options, upgrade, removal

**Snapshots (btrfs, optional):** add `--snapshots` to the installer for hourly read-only snapshots of `/home`, so that files ransomware destroyed before it was frozen can be restored. They keep the space of deleted files for up to a week.

**Desktop app (optional):** `cargo build --release -p vigil-gui`, then add `--gui` to the installer. `vigil-gui` shows what Vigil did (or in shadow mode would have done), undoes it, and lets you set each rule to default, notify only or off; every change asks for your password through polkit.

At the end the installer checks for traces of an earlier compromise (`vigil assess`: preload libraries, extra root accounts, programs running from temporary directories, cron jobs and services that download code, setuid files in `/tmp`, …) and saves the result in `/var/log/vigil-assessment.json`. Nothing is changed.

**Upgrade:** pull, build, run the installer again. Configuration files you edited are kept (the new version is written next to them as `*.new`); add `--update-config` to replace them.

**Remove:** `sudo packaging/uninstall.sh` (keeps `/etc/vigil` and the decision log) or `sudo packaging/uninstall.sh --purge`.
