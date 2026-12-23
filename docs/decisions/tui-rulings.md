# TUI — rulings and deferred findings

## Rulings

- Task 1: Ruling: main.rs keeps its own streaming loop (prints replies as they arrive, also for --follow); the client serves the TUI — cost if wrong: two small connect paths.
- Task 2: Ruling: Events/Decisions tabs scroll by an offset from the newest line (scroll) and Cases keep a selection (selected); moving the case selection returns a Case request so the detail pane follows — cost if wrong: none.
- Task 3: Ruling: added events_tab_shows_filter test and Turkish UI labels (tabs, footer, prompts) — the owner reads Turkish — cost if wrong: none.
- Task 4: Ruling: vigil tui takes --tr (global flag) for Turkish from the start; decisions replayed by a reconnecting follow stream are de-duplicated by seq (test decisions_replayed_after_reconnect_are_not_duplicated) — cost if wrong: none.
- Final: Ruling: type-ahead discard when a prompt opens lives in the run loop (terminal input) and has no unit test — cost if wrong: a pasted "py" could still confirm.

## Final review

- Final: fixed I1 hung core blocks the UI — request_times_out_when_core_hangs RED->GREEN
- Final: fixed I2 footer message invisible at 80 columns — footer_message_visible_at_80_columns RED->GREEN
- Final: fixed I3 detail pane hides actions — case_actions_stay_visible_with_long_evidence RED->GREEN
- Final: fixed I4 selected case off-screen — selected_case_row_is_visible RED->GREEN
- Final: fixed (re-graded) modifiers confirm/start actions — modified_keys_never_confirm_and_ctrl_c_quits RED->GREEN

## Deferred minors

- follow channels are unbounded (App buffer is bounded).
- Client::follow thread notices a dropped receiver only on send.
- replayed events after a follow reconnect are duplicated (decisions are de-duplicated).
- case selection is an index; a refresh can move it to another case (prompt shows the id).
- after core goes away, only "(stale)" is shown instead of the banner.
- ratatui::init panics without a tty; SIGTERM leaves the terminal raw.
- every frame formats the whole event/decision buffer.
- `vigil tui --dump` exits 0 when core is unreachable.
- escape_untrusted leaves bidi controls (also in the 1A list).

## Fixed later (2026-12-08)

- `vigil tui --dump` fails when core is unreachable.
- Bidi controls are escaped (shared escape_untrusted).
