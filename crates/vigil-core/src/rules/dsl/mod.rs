// SPDX-License-Identifier: Apache-2.0
//! The rule language (spec `2026-12-08-phase-1c-rules-design.md`): rules
//! are TOML entries whose `when` condition is parsed, type-checked against
//! the event kind and compiled once at load.
pub mod check;
pub mod eval;
pub mod module;
pub mod parse;
pub mod script;
