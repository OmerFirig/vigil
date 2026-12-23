# Vigil desktop app (`vigil-gui`) — design

Date: 2026-12-17.

## Intent

The owner wants to drive Vigil daily without it getting in the way. The worry is a false positive that breaks normal work. A small desktop app must make three things easy:

1. See what Vigil blocked (or, in shadow mode, would have blocked) and why.
2. Undo it, or tell Vigil "this is fine", in one click.
3. Edit what Vigil blocks: per rule off, notify only, or the shipped behaviour; plus mode, profile and ceiling.

It must also be **more secure** than today's tools, never less: a GUI is a new thing malware in the user's session can click.

## Goals

- A Rust desktop app, `vigil-gui`, English and Turkish (default from `LANG`; `tr*` → Turkish; switch in Settings).
- Screens: **Overview**, **Activity**, **Settings** (below).
- Every change goes through polkit with a password (`pkexec`), one password per change or per saved batch of settings.
- Changes take effect without restarting `vigil-core` (a restart is a blind window).

## Non-goals

- Editing rule conditions, lists or macros; ports, protected assets and watch paths (the CLI and files stay the way for those).
- Tray icon, autostart, phone approvals, TOTP or FIDO2.
- Raising a rule above its shipped behaviour (adding `kill` to a notify rule): the ceiling already covers strength, and per-rule raises can make actions that do not fit the event kind.

## Anti-goals (failure even if it works)

- The GUI process running as root, or holding any privilege.
- Any lowering of protection without a fresh password.
- Lowered protection that is not visible: Overview always shows how many rules are off or notify-only, and the mode.
- Text from events (paths, command lines, rule notes) that can spoof the screen: control and bidirectional-override characters are escaped before display.

## Approaches considered

- **A. `pkexec vigil …` for every change (chosen by the owner).** The GUI runs as the user and reads the read-only view socket. Changes run the root CLI through polkit (`auth_admin`, no keep). No new privileged daemon.
- B. A persistent root helper on D-Bus that asks polkit and grants short-lived rights. Smoother, but a new root service and a larger attack surface.
- C. The GUI running as root. Rejected: large attack surface; Wayland refuses it.

## How it is built

### Reading

- `vigil-gui` connects to `/run/vigil/view.sock` (group `vigil-view`; command lines already redacted there). It reuses the existing client code (`vigil-cli`'s client or a small shared crate; builder's call).
- It polls status, actions, decisions and cases every 2 s (or follows the decision stream; builder's call). Requests are bounded like the CLI's.
- Without access to the socket it shows one screen: what is missing (not installed, core not running, not in `vigil-view`) and the exact command to fix it.
- New view-socket request `Rules`: per rule `id`, `title`, `title_tr`, `severity`, `on`, shipped `respond`, effective state (`default` | `notify_only` | `off`), and the file that set it.

### Writing

- Policy file `org.vigil.policy` installed to `/usr/share/polkit-1/actions/`. Action `org.vigil.manage`, `auth_admin` for any, inactive and active sessions, `org.freedesktop.policykit.exec.path` = the installed `vigil` binary.
- The GUI runs `pkexec <absolute path of vigil> <subcommand> …` with arguments as a vector, never through a shell. Existing subcommands: `mode`, `undo`, `panic-off`, `exception add/remove`.
- New subcommand `vigil settings apply`: takes the change as arguments (`mode=shadow rule:x=off`, since 2026-12-22, so that the password dialog shows it) or as JSON from stdin, at most 64 KiB, `deny_unknown_fields`:
  `{ "mode"?: "shadow"|"enforce", "profile"?: "desktop"|"server", "ceiling"?: <ceiling>, "rules"?: { "<id>": "default"|"notify_only"|"off" } }`.
  It asks core for the rule list and rejects unknown ids. It writes `/etc/vigil/rules.d/90-gui.toml` (atomic rename, root-owned, 0644; the GUI owns only this file), checks the configuration, and sends core a new admin request `ReloadRules`. Mode and profile use the existing runtime requests; the ceiling gets a runtime request persisted like the profile.
- Rule language: new top-level `notify_only = ["id", …]` in `rules.d` files, checked like `disable` (unknown ids are errors). A notify-only rule keeps its findings and cases; its actions become `notify`.
- `ReloadRules`: core re-reads and checks the rule files; on any error it keeps the old rules and replies with the error. Admin socket only.
- Every change is logged in the decision log with the operation, and the user behind `pkexec` (`PKEXEC_UID`) next to uid 0.
- Protected assets and the arbiter's built-in protection stay out of reach of the GUI: a rule set to default can never act on them, whatever the settings.

### Screens

**Overview**
- The three daemons (up/down), mode (shadow / protecting) in large type, profile, ceiling, open cases, active alarms.
- "N rules off, M notify only" when not zero, linking to Settings.
- Buttons: switch mode; "Undo everything" (`panic-off`).

**Activity**
- Newest first: what was done, or in shadow mode what would have been done. Columns: time, rule title in the chosen language, program, action, state (done / undone / shadow).
- A row opens its case: the findings, the English/Turkish summary, the process chain.
- Buttons per row: "Undo" (when undoable), "This is fine for this program" (exception from the case), "Notify only from now on" (sets the rule to notify only).

**Settings**
- Language (stored in `~/.config/vigil/gui.toml`, user-owned, nothing else in it).
- Mode, profile, ceiling.
- Rules: search box; per rule title, severity, shipped behaviour and a three-way choice: shipped / notify only / off.
- Exceptions: list with hits and last hit; remove.
- "Save" collects every change into one `vigil settings apply` call: one password.

### Packaging

- Crate `crates/vigil-gui`, GPL-3.0-or-later, toolkit **iced** (pure Rust). Software rendering only if it is practical (fewer dependencies, no GPU driver in the process); builder's call.
- The GUI is a normal glibc binary, not part of the static musl build of the daemons.
- `install.sh --gui` installs `vigil-gui`, the polkit policy and a `.desktop` entry; `uninstall.sh` removes them. Without `--gui` nothing changes for servers.

## Testing

- Host (TDD): `notify_only` parsing, checking and evaluation; `ReloadRules` (good file swaps rules, bad file keeps the old ones); `Rules` view request; `settings apply` input bounds, unknown fields, unknown ids, file writing; GUI state logic (settings diff → one apply request; language switch; text escaping) as plain `update` tests without a window.
- VM: `vigil settings apply` as root sets a rule notify only, core reloads without restart, the rule's trigger then only notifies; a bad apply leaves the rules unchanged.
- Host GUI: run against a test core (no install, no root) for a visual check.

## Left to the builder

- Exact iced version and features; widget layout; polling vs following; the client reuse; how the GUI finds the `vigil` path (install records it).
- Names of new protocol fields, as long as older clients ignore them (existing version-skew tolerance).
