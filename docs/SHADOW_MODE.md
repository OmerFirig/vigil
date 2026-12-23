# A week in shadow mode

Vigil runs as three systemd services. In **shadow mode** it watches,
decides and writes every decision to its log, but never acts: nothing is
frozen, killed or denied. The week measures false alarms and resource use
before enforcement is ever switched on.

## Install (once)

```bash
cd ~/vigil
cargo build --release --target x86_64-unknown-linux-musl
vigil_bin=target/x86_64-unknown-linux-musl/release/vigil
$vigil_bin doctor                                  # every line should say ok
sudo packaging/install.sh --profile desktop        # shadow mode is the default
# Upgrading an install from before 2026-12-09: add --update-config once, so
# ports.toml, watch.toml and protected.toml get the new defaults
# (your previous copies are kept as *.old).
sudo vigil status                                    # mode: shadow, three processes
```

The installer adds you (the user who ran sudo) to the group `vigil-view`.
After logging out and in again, `vigil status`, `vigil cases` and
`vigil tui` work without sudo (read-only). Desktop notifications:

```bash
systemctl --user enable --now vigil-notify
```

What it touches: user `vigil`, group `vigil-view`, `/usr/local/bin/vigil*`,
`/etc/vigil/` (`vigil.toml`, `rules.toml`, `rules.d/`, `watch.toml`),
`/var/lib/vigil/`, `/etc/systemd/system/vigil-*.service`,
`/etc/systemd/user/vigil-notify.service`, `vigil.slice`,
`/etc/tmpfiles.d/vigil.conf`. Nothing is pinned in the kernel. The sensor
reads (never changes) the credential files listed in `watch.toml` to learn
their kernel keys.

## During the week

- Use the computer normally.
- `sudo vigil tui --tr` opens the live view (status, events, cases, decisions, ports; `q` quits).
- With `--gui`: the Vigil app (menu entry, or `vigil-gui`) lists what Vigil would have done; "only notify from now on" or "this is fine for this program" settles a false alarm before the switch to enforce mode, with your password.
- `sudo vigil ports` shows who listens where. Everything that listened at install time is the baseline; a port opened later appears as `unexpected` and is reported once (on the desktop profile Vigil never closes it by itself).
- `vigil cases` and `vigil decisions --tr` show the same from the command line.
- `vigil status` also shows lost events, lag and watch warnings; alarms appear as notifications and in the decision log.
- A case you do not understand: `vigil case <id> --export llm --tr` prints a masked package (no user names, home paths, host name, private addresses or secrets) to paste into any LLM.
- Expected in shadow mode: programs reading browser cookies, keyrings or wallets that are not their owners are reported (in enforce mode they would be frozen); processes that were already running at install are judged once.
- Rules added on 2026-12-22 act on programs a desktop really runs (bulk file changes, debuggers, containers). Two soaks in VMs were quiet, but your own programs were not among them: look at every `ransomware_pattern`, `memory_of_secret_holder` and `container_changes_kernel_helper` case before enforce mode.
- btrfs only: `--snapshots` at install keeps hourly read-only snapshots of `/home`, so files destroyed before a freeze can be restored (`sudo vigil snapshots`).
- If anything feels wrong: `sudo packaging/uninstall.sh` removes everything at
  once. At boot, the kernel parameter `vigil.disable=1` keeps Vigil off.

## After 7 days

```bash
sudo scripts/shadow-report.sh
```

Every case in the report is either a real finding or a false alarm to be
explained and fixed before enforcement. Switching to enforcement
(`sudo vigil mode enforce`) is a separate decision.

## Remove

```bash
sudo packaging/uninstall.sh          # keeps /etc/vigil and the decision log
sudo packaging/uninstall.sh --purge  # removes everything
```
