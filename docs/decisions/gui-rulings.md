# Desktop app (`vigil-gui`) — rulings and deferred findings

Spec: `docs/specs/2026-12-17-gui-design.md`. Executed inline 2026-12-17; one separate AI review of the whole branch, one fix pass.

## Owner decisions

- Approach A: every change runs `pkexec vigil …` with the administrator password; no root helper daemon, the GUI never runs as root.
- Toolkit iced, crate `vigil-gui`, rule file `rules.d/90-gui.toml`, `install.sh --gui`.

## Rulings made during the build

- **`vigil rules` command added** (not in the plan): VM test 89 and the owner need rule states without the GUI. Cost if unwanted: one more CLI command.
- **`settings::apply` takes a send closure** instead of a `Client`: testable without a socket; `main` wraps each request with `wrap_change`. Cost: none.
- **Task 6 before Task 5**: the VM was busy with the merge suite. Cost: none.
- **No `iced_test`**: update logic is tested in `app.rs`; screens were checked with `VIGIL_GUI_SHOT=<dir>` screenshots against `examples/demo_state` (English and Turkish). The screenshot aid stays in the binary behind the environment variable. Cost: a few lines.
- **`--gui` refuses `--in-place`**: the app only trusts a root-owned `vigil` in `/usr/local/bin` or `/usr/bin`, so development installs cannot use the GUI.
- **Review M4 re-graded Important and fixed**: an unknown id in `90-gui.toml` stopped core at start (no protection). Such ids are now skipped with a warning; every other rule file stays strict.
- **Settings travel as arguments** (decided 2026-12-22, was an owner-review item): `vigil settings apply mode=shadow rule:x=off`. The polkit dialog shows the command, so a program that gets the owner to type the password cannot hide what it asks for. JSON on stdin still works for scripts.

## Review findings fixed (each with a test that failed first)

- I1 the overview mode button followed an unsaved Settings edit and could run the opposite switch.
- I2 with core down the last state looked current: now muted, "last known", daemon states unknown, mode switch and undo-everything off.
- I3 every poll made core parse its decision-log tail on its main loop: status reports `last_seq`, the app fetches decisions only when it moved.
- I4 a rule choice that a later `rules.d` file overrides was reported as changed: `settings apply` reads the rules back and prints warnings naming the deciding file; the app shows them. M2 (core's error text lost) folded in: the app reads `vigil`'s stdout.
- M4 (see above).

## Deferred minors

All done on 2026-12-22: M1 (offered only for rules that can be set), M3 (recorded before applied), M5 (tag), M6 (the header says the file is replaced), M7 (an oversized file is an error), M8 (`fsync` of `rules.d`), M9 (program and last hit shown).

- Not judged by the reviewer: `find_vigil` refuses group-writable ancestors, so on systems where `/usr/local` is `root:staff 2775` the app reports "vigil not found" (a correct refusal; check on Debian hosts).
