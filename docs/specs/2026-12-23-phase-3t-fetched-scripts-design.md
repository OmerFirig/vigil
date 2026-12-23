# Phase 3T: scripts straight from the network

**Why.** Pages that say "to continue, open a terminal and paste this" (ClickFix) make people run `curl … | bash` or `echo … | base64 -d | sh` themselves. `download_pipe_shell` and `base64_pipe_shell` look at services only: on a desktop the same line installs rustup, Homebrew or oh-my-zsh.

**So the line is not judged, what it does is.** The process tree marks the interpreter that runs such a script and everything it starts (`fetched`, `crates/vigil-core/src/fetched.rs`):

| Line | Told by |
|---|---|
| `curl … \| sh`, `… \| base64 -d \| sudo bash`, `wget … \| python3 -`, `bash <(curl …)` | an interpreter whose script comes through stdin or `/dev/fd/N`, started within a second of a fetcher (curl, wget, base64, openssl …) of the same line that was still running |
| `bash -c "$(curl …)"` | an interpreter with `-c` or `-e`, started within two seconds after a fetcher of the same line ended |

The mark goes on to children and survives the parent's end. It ends when the script's own interpreter turns into a plain shell (`exec zsh -l`, as oh-my-zsh does): there the owner types again.

Rule `fetched_script_reads_secrets` (critical): SSH keys, cloud tokens, browser data, keyrings or wallets read below the mark. The whole script is frozen, with the same exemptions as `package_script_reads_secrets`. That the script changes a start file is told by the existing rules (`autostart_added`), not stopped: honest installers do.

## Limits

- `eval "$(curl …)"` and `source <(curl …)` run inside the typed shell, which cannot be marked: everything typed later would be.
- `curl -o x.sh …; sh x.sh`, and downloads by an interpreter itself (`python3 -c "…urlopen…"`), are not seen as such. The file scanner looks at the first.
- A script that hands the work to a service or cron leaves the tree.
- `curl -o x …; bash -c '…'` within two seconds is marked although it runs nothing from the network. It matters only when it then reads secrets.

**Tests.** `crates/vigil-core/tests/fetched.rs`, `tests/vm/97o-fetched-script.sh` (typed on a terminal, four forms).
