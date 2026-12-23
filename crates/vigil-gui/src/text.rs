// SPDX-License-Identifier: Apache-2.0
//! Text from events (paths, command lines, notes) is attacker-chosen:
//! control, bidirectional and invisible format characters are shown as
//! escapes so they cannot reorder or hide what the owner reads.

/// The same escaping as the `vigil` command and the TUI.
pub fn escape(s: &str) -> String {
    vigil_cli::render::escape_untrusted(s)
}
