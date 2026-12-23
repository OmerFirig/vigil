# Phase 3W: gaps found by running known techniques

**Why.** `tests/vm/redteam.sh` runs harmless forms of about 115 ATT&CK techniques in a throw-away VM and prints which rules spoke. In the first run most of persistence, privilege and credential access was silent when a *service* did it as root. A second finding: a program that ends within a millisecond in a new service was not known as part of a service (8 of 25 on Linux 6.1).

**Names of new cgroups.** `tp_btf/cgroup_mkdir` tells id and path before anything runs in the cgroup. Core keeps the newest 4096 (ids are never used twice) and asks them before it looks at cgroupfs, where a finished unit is gone.

**What a program reads from.** Every exec record says what stdin and stdout are: `tty`, `file`, `pipe`, `device`, `local` (other sockets), `loopback`, `net`. Rule fields `stdin`, `stdout`; not usable as an exemption, because whoever starts the program chooses them.
- `network_shell` (critical, freeze and kill): a shell without a script or `-c`, or an interpreter without arguments, whose stdin is a network connection. It does not matter who set it up, so compiled implants are met too. A socket unit that runs a script is not.
- `piped_interactive_shell` (medium, second signal): `sh -i` on a pipe in a service, the shape of a shell carried through TLS.

**More files watched** (`watch.toml`):

| Class | Files | Rule |
|---|---|---|
| `system_start` (more) | generators, `modules-load.d`, `modprobe.d`, hooks of apt and pacman, logrotate, D-Bus, initramfs, `grub.d` | `system_start_changed` |
| `system_parts` | the same places below `/usr/lib` and `/run`, PAM modules, `sitecustomize.py` | `system_start_changed` |
| `system_programs` | `/usr/bin`, `/usr/sbin`, `/usr/lib`, `/usr/lib64`, `/usr/lib/systemd` | `system_program_changed` |
| `accounts` | `/etc/passwd`, `/etc/group` | `accounts_changed` |
| `password_hashes` | `/etc/shadow`, `/etc/gshadow`, SSH host keys (reads, too) | `password_hashes_read`, `accounts_changed` |
| `command_shadow` | `sudo`, `su`, `ssh`, … in `~/.local/bin`, `~/bin`, `/usr/local/bin` | `command_shadowed` |
| `browser_control` | policies and forced extensions of Chromium, Chrome, Edge, Brave, Vivaldi, Firefox; `user.js` | `browser_settings_forced` |
| `network_trust` | `/etc/hosts`, `nsswitch.conf`, the owner's CA certificates | `network_trust_changed` |

Package managers, the tools made for the job and an administrator in a terminal are left out by trusted path. `vigil changes` keeps no versions of `system_parts`, `system_programs` (every update writes there) and `password_hashes` (no more copies than needed). When a watched file is replaced by a rename the walk is repeated, so the new file is watched by its own inode.

**Files that gain root rights.** `lsm/path_chmod`, `lsm/path_mknod` and `lsm/inode_setxattr` report a file that becomes setuid root, setgid of a system group, or gets capabilities, whichever program does it (`setuid_file`, `file_capabilities`). `root_program_made` notifies; `root_program_in_temp` freezes on servers and notifies on desktops. A process with another root directory (containers, image builds) is not reported.

**`account_tool_by_service`.** `useradd`, `usermod`, `chpasswd`, … started by a service that is no package manager and no configuration tool: notify, second signal.

**Looking around and coming back** (all medium, notify, second signal).
- `network_sweep`: one port on 64 addresses of the local network, or 40 ports below 1024 of one address, within a minute. Counted for the process and its parent (a loop starts a new `nc` each time); fields `sweep.hosts`, `sweep.ports`. Monitoring systems, proxies and `nmap` are left out.
- `cloud_keys_asked`: `curl`, `wget`, `nc` or a shell in a service talks to 169.254.169.254.
- `start_added_by_service`: a service runs `crontab -`, `at` or `systemctl enable`. Those tools write the files themselves, so the file rules see nothing wrong.
- `searching_for_root`: a service looks for setuid files (`find -perm -4000`), file capabilities (`getcap -r`) or its sudo rights (`sudo -l`).
- `hidden_inline_code`: `python3 -c`, `perl -e`, `php -r`, `node -e` that run what they decode (base64, hex, zip) in the same line. Everywhere, not only in services: install scripts of bad packages do it.
- `temp_script_by_service`: a shell or interpreter of a service gets a script in `/tmp` (`curl -o /tmp/x …; sh /tmp/x`). `hidden_program`: the program's own file name begins with a dot.
- More watched directories: ifupdown, networkd-dispatcher, dhclient and ppp hooks, `rsyslog.d`, `sysctl.d`, `audit/rules.d`.
- `tunnel_by_service`: `ssh -R`, `-D` or `-w` in ssh's own options (not in the remote command), or a tunnel program (chisel, frpc, ngrok, …), started inside a service. One that systemd or autossh starts itself is the administrator's.
- `exec_from_tmp_by_service` also meets `/lib64/ld-linux-x86-64.so.2 /tmp/x`; `log_tampering` also the journal.

**All new rules but two only notify.** Unknown software may have a reason; what counts is that a second finding raises the case.

**Not covered.** `.pth` files in `site-packages` (pip writes them), `.desktop` overrides, git hooks, `~/.ssh/config`, `/etc/resolv.conf` (written by every network tool); a chroot hides a chmod.

**Tests.** `97r-short-service.sh`, `97s-network-shell.sh`, `97t-system-files.sh`, `97v-looking-around.sh`; `sweep.rs`, `network_shell.rs`, `baseline_rules.rs`.
