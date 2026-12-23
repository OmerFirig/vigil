// SPDX-License-Identifier: Apache-2.0
//! What the "Start files" and "Check-up" pages show, read from the
//! list `vigil keep` writes and from `vigil audit --json`.

use serde_json::Value;
use std::path::Path;
use vigil_cli::keep::{Change, Store, DATA};

/// One setting `vigil audit` looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// "good", "weak" or "unknown".
    pub state: String,
    /// "high", "medium" or "low".
    pub weight: String,
    /// (English, Turkish), like the two after it.
    pub title: (String, String),
    pub why: (String, String),
    pub fix: (String, String),
    pub found: String,
}

/// One finding of `vigil assess`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sign {
    pub severity: String,
    pub title: (String, String),
    pub evidence: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Checkup {
    pub score: u64,
    pub items: Vec<Item>,
    /// Signs of a break-in, worst first. None: nobody looked (it needs root).
    pub signs: Option<Vec<Sign>>,
}

impl Checkup {
    pub fn parse(v: &Value) -> Option<Checkup> {
        let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
        let two = |v: &Value| (s(&v[0]), s(&v[1]));
        let items = v["checks"].as_array()?.iter();
        let item = |c: &Value| Item { state: s(&c["state"]), weight: s(&c["weight"]), title: two(&c["title"]), why: two(&c["why"]), fix: two(&c["fix"]), found: s(&c["found"]) };
        let signs = v["signs"].as_array().map(|a| {
            let one = |x: &Value| Sign { severity: s(&x["severity"]), title: (s(&x["title_en"]), s(&x["title_tr"])), evidence: s(&x["evidence"]) };
            let mut all: Vec<Sign> = a.iter().map(one).collect();
            all.sort_by_key(|x| ["critical", "high", "medium", "low"].iter().position(|o| *o == x.severity));
            all
        });
        Some(Checkup { score: v["score"].as_u64()?, items: items.map(item).collect(), signs })
    }

    pub fn of(&self, state: &str) -> impl Iterator<Item = &Item> {
        let state = state.to_string();
        self.items.iter().filter(move |i| i.state == state)
    }
}

/// As much as a user may see, without a password.
pub fn checkup(socket: &Path) -> Checkup {
    let c = vigil_cli::audit::here(socket, false);
    Checkup::parse(&serde_json::json!({ "score": vigil_cli::audit::score(&c), "checks": c })).unwrap_or_default()
}

/// Newest first. None: not installed, or not readable.
pub fn changes() -> Option<Vec<Change>> {
    let dir = Path::new(DATA);
    // The file appears with the first change.
    dir.is_dir().then(|| Store::changes(dir).ok()).flatten().map(|mut c| {
        c.reverse();
        c
    })
}
