# Phase 1F — Desktop shield (design)

- Date: 2026-12-08.
- Parent: DESIGN.md §8 (protection), §11 (explanations), §22 (roadmap: inserted after 1C, before the rest of 1D).

## 1. Intent

On a desktop, the likely attacks are not reverse shells but **credential theft**: an infostealer (often from a malicious package, AUR PKGBUILD, npm/pip install script, editor extension or a downloaded "tool") reads browser cookies and saved passwords, SSH keys, keyrings, wallets and cloud tokens, and sends them out. Vigil sees none of that today. And when Vigil does freeze something on a desktop, the user does not see it.

## 2. Goals

1. **Sensitive file access in the kernel.** The sensor watches a set of files and directories (by kernel file key) and reports every *first* open of a watched file by a process: `file_access` events with the class of the file.
2. **Rules on file access.** The rule language gets `on = "file_access"` with `file.path`, `file.class`, `file.write`. Baseline rules: a credential file opened by a program that does not own that class.
3. **Desktop notifications.** A per-user agent (`vigil notify`) shows a desktop notification for every new case and every action, with the one-line summary and how to undo. A read-only API socket lets it run without root.

## 3. Non-goals

- Blocking the open itself (deny at `file_open`): later, once the shadow week has measured false positives. This phase reports and freezes the process after the fact; an infostealer is frozen before it can connect out in most cases, because reading and packing take longer than the reaction (~30 ms), but not always.
- Content inspection of what is sent (network T2).
- Watching arbitrary user-chosen files (KeePass databases anywhere): the owner can add paths in config.

## 4. Decisions

### 4.1 Kernel

- New map `WATCH` (hash, 4096 entries): key = file key `(dev, ino, generation)` as the kernel sees it; value = `{class: u16, flags: u16}` with flag `DIR` (watch the directory's direct children).
- In `lsm/file_open` (already attached): when `WATCH` is non-empty, look up the opened file's key; on a miss, look up its parent directory's key with the `DIR` flag. On a hit, check `SEEN` (LRU hash, 16384 entries, key `(tgid, start_time, dev, ino)`): only the first open per process and file is reported. The event (kind `FILE_ACCESS`) carries the file key, the class, the open mode (read/write) and, for directory matches, the file's name (`d_name`, up to 247 bytes).
- Cost when nothing matches: one or two hash lookups per open.
- The hook never denies in this phase.

### 4.2 Sensor

- The sensor learns the kernel file keys of watched paths the way it does for denies (`identify`: open the path with the identify switch set). To open other users' 0600 files it needs `CAP_DAC_READ_SEARCH`. That adds no real power: `CAP_BPF` + `CAP_PERFMON` can already read kernel memory.
- Watched paths come from core (`ToSensor::Watch { entries }`): core expands the configured patterns for every home directory (`/etc/passwd` entries with uid ≥ 1000 and a home under `/home` or `/var/home`, plus `/root`), and sends path + class. The sensor resolves, fills `WATCH`, and answers with what it could not open. Core repeats this every 60 s (browsers replace files; new profiles appear).

### 4.3 Core

- `/etc/vigil/watch.toml`: classes with path patterns relative to each home (`*` within one component), and whether a pattern names a directory:
  - `browser_secrets`: Firefox/LibreWolf/Waterfox `cookies.sqlite`, `logins.json`, `key4.db`; Chromium family (Chrome, Chromium, Brave, Vivaldi, Edge, Opera) `Cookies`, `Network/Cookies`, `Login Data`, `Web Data`, `Local State`; Flatpak copies under `~/.var/app/*`.
  - `ssh_keys`: `~/.ssh/id_*` (not `*.pub`), `~/.ssh/*.pem`.
  - `keyrings`: `~/.local/share/keyrings/` (dir), `~/.local/share/kwalletd/` (dir), `~/.gnupg/private-keys-v1.d/` (dir), `~/.password-store/` (dir).
  - `wallets`: `~/.electrum/wallets/` (dir), `~/.bitcoin/wallet.dat`, `~/.config/Exodus/exodus.wallet/` (dir), `~/.ethereum/keystore/` (dir).
  - `cloud_tokens`: `~/.aws/credentials`, `~/.config/gcloud/credentials.db`, `~/.config/gcloud/application_default_credentials.json`, `~/.azure/msal_token_cache.json`, `~/.kube/config`, `~/.docker/config.json`, `~/.git-credentials`, `~/.config/gh/hosts.yml`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, `~/.cargo/credentials.toml`.
- Rule fields for `on = "file_access"`: `file.path`, `file.class`, `file.write`, plus every process field (the subject is the opener).
- Baseline rules (lists of owners per class in `rules.toml`):
  - `browser_secrets_read`: a browser secret opened by a program that is not a browser (trusted path), not a backup tool, not a root package manager → high; freeze; desktop: freeze — this is the infostealer case and freezing is undoable.
  - `ssh_key_read`: an SSH private key opened by something other than ssh, ssh-add, ssh-agent, ssh-keygen, git (its ssh), gpg-agent, backup tools → high; freeze on servers, notify on desktops (people `cat` their keys).
  - `keyring_read`, `wallet_read`: like browser secrets (owners: keyring daemons, wallet apps) → high; freeze.
  - `cloud_token_read`: the owner list is long (CLIs are Python, Go, Node) — medium, notify, second signal.
  - `credential_then_connect` is not in this phase (needs per-process state; with second signals a stolen-token read plus a reverse shell already make a critical case).

### 4.4 Notifications and the view socket

- Core opens a second socket, `/run/vigil/view.sock`, mode 0660, group `vigil-view`, that accepts only read requests (status, cases, case, decisions, ports, events follow). The admin socket keeps all requests. `install.sh --viewer USER` (default: the user who ran sudo) adds that user to `vigil-view`.
- `vigil notify` (CLI subcommand, runs as the user): follows decisions on the view socket and shows one desktop notification per decision that has findings — title "Vigil: <severity>", body = the localised summary + "Undo: sudo vigil undo <case>". It uses `notify-send` when present, otherwise prints to stderr. A systemd user unit (`vigil-notify.service`, `WantedBy=default.target`) is installed; the user enables it with `systemctl --user enable --now vigil-notify`.

## 5. Testing

- Host: watch-pattern expansion per home; class lookup; the `file_access` rule fields and the trust checks; owner lists; view socket refuses write requests; notification text (EN/TR).
- VM: a fake Firefox profile and SSH key for a test user; `python3` reading `cookies.sqlite` gets frozen (enforce, desktop); `/usr/bin/firefox` stand-in reading it does not; a second open by the same process is not reported again; `ssh-keygen -y -f` the key is quiet; `vigil notify` as the user prints a notification line (no desktop in the VM: stderr fallback).

## 6. After the final review

- The watch walk never resolves a path: one component at a time with `openat2` (no symlinks, no other mounts, beneath the home), listing through descriptors, and only objects owned by the home's user. It runs on its own thread.
- Caps: 64 objects per pattern and home, 1024 per home, 64 files per watched directory, 16384 in total; cap hits show in `vigil status`. Files inside watched directories are also watched by inode (`ln`/`mv` keep it). Entry ids are stable.
- Owners: `curl`, `wget`, `scp`, `sftp` own nothing; `rsync`, `rclone`, `syncthing`, `unison` are quiet only in system services and otherwise raise `credentials_synced` (notify, second signal); scripts a package manager runs are not the package manager. An opener whose program is unknown is only reported. 39 rules.
- `Verify` is admin-only; the view socket serves at most 8 connections.

