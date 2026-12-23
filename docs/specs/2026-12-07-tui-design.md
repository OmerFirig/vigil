# TUI (pulled forward before 1B) — design

- Date: 2026-12-07.
- Parent: DESIGN.md §17 (TUI, ratatui). Moved forward from phase 3, to watch shadow mode on screen.

## Intent
A live terminal view of what Vigil sees and decides, with the few operator actions the CLI already has. No new core API: the TUI is a client of the same `vigil.ipc/1` socket as the CLI.

## Decisions
- Entry point: `sudo vigil tui` (subcommand of the existing `vigil` binary; root, like every CLI command).
- Libraries: `ratatui` 0.30 with its crossterm backend (pure Rust; the musl static build keeps working).
- Data: one request per connection, as today. Status every 1 s, cases every 2 s, the selected case on demand; events and decisions through two `follow` connections read by background threads.
- Screens: header (mode badge SHADOW/ENFORCE, profile, events/s, drops, total RSS, open cases) and four tabs: 1 Overview (daemons with RSS/CPU + latest decisions), 2 Events (live, newest last, filter by type), 3 Cases (list + detail of the selected case with findings, evidence and actions), 4 Decisions (summaries, English or Turkish).
- Keys: `1`–`4`/Tab switch tabs, ↑/↓ or j/k move, `f` cycle the event filter, `t` toggle Turkish, `u` undo the selected case, `m` switch mode, `p` panic-off, `q`/Esc quit. `u`, `m` and `p` ask for `y` confirmation.
- Every untrusted string goes through `escape_untrusted`.
- Testability: the app state and key handling are pure (`App::on_key(key) -> Option<ToCore>`); rendering is tested with ratatui's `TestBackend`; `vigil tui --dump <tab>` renders one frame as text for the VM test.

## Non-goals
Mouse support, editing configuration or protected assets, the warm-up report, approvals (phase 2), a GUI.

## Exit
Host unit tests for client, state and rendering; VM test 68: install in shadow mode, run the fake reverse-shell attack, `vigil tui --dump cases` shows the case and its rules.
