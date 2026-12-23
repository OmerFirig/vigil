# Phase 3R: scripts that come with a package

**Why.** Installing a package runs code its author wrote: npm's `postinstall`, `setup.py`, `build.rs`, an AUR `PKGBUILD`. Worms and stealers on npm and PyPI use that moment to read SSH keys and cloud tokens. On a desktop those reads only notified (`ssh_key_read`, `cloud_token_read`), because people and their tools read the same files.

## Rules

`package_script` (macro): something below an installer (npm, pnpm, yarn, bun, pip, uv, pipx, poetry, pdm, gem, bundle, composer with an installing verb), below makepkg, rpmbuild or dpkg-buildpackage, or a Rust build script. Installers are scripts of interpreters, so their command line tells them apart. It is used only to look closer, never to exempt. The patterns begin at the start of the command line: what follows in `bash -c "npm ci && node deploy.js"` did not come with a package.

| Rule | What | Response |
|---|---|---|
| `package_script_reads_secrets` | SSH keys, cloud tokens, browser data, keyrings, wallets | freeze |
| `package_script_opens_login` | writes `authorized_keys`, sudoers, PAM | freeze |
| `package_script_persists` | writes a shell start file, autostart, a unit | notify, second signal |
| `package_script_download` | pipes a download into a shell or interpreter | notify, second signal |

git, ssh, the cloud CLIs and browsers read their own files also from a script. `~/.npmrc`, `~/.netrc`, `~/.pypirc`, `~/.git-credentials` and cargo's token are left out: nested installers read them all the time, and `cloud_token_read` tells about them.

## Freezing what goes on

The first test showed an older hole: `data=$(cat ~/.aws/credentials)` is read by `cat`, which is gone before it can be frozen, and the script goes on with the secret.

- `with_ancestor = true` (rule key): freeze also takes the ancestor that matched, here the installer, with everything below it.
- Every rule about a file (`on = "file_access"`) that was read: the shells above the reader that run a script are frozen too, up to four, but not a shell someone types into. They travel as `scripts` in the freeze action. Of what else they started, the responder takes only children that began no earlier than the reader: a session's start script has the whole session below it. A script whose child *writes* a watched file goes on: there is no secret to carry away, and administrators' scripts do that.
- A protected process above the reader is left out of the freeze instead of preventing it, and so is a tree with something protected below it.

An older responder ignores `scripts` and freezes as before.

## Limits

- pip with a keyring helper that reads `~/.aws/credentials` (AWS CodeArtifact) is frozen: `vigil undo`, then an exception.
- `npx`, `uvx`, `npm run` and importing a package later are not installations.
- An interpreter, not a shell, that starts `cat` is not frozen with it.
- A script that hands the work to a program outside its tree (`systemd-run`, cron) is not followed.

**Tests.** `crates/vigil-core/tests/package_rules.rs`, `file_rules.rs`, `daemon.rs`; `tests/vm/97m-package-script.sh`, `72-desktop-shield.sh`; real packages in `tests/vm/soak-desktop.sh`.
