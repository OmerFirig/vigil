// SPDX-License-Identifier: Apache-2.0
//! Lists of SHA-256 hashes of malware: `<hash> <name>` lines, `#` comments,
//! and `!<hash>` for a file the owner allowed.

use anyhow::{bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Default, Debug)]
pub struct HashList {
    names: HashMap<String, String>,
    allowed: HashSet<String>,
}

impl HashList {
    pub fn parse(text: &str) -> Result<HashList> {
        let mut out = HashList::default();
        for (n, l) in text.lines().enumerate() {
            let l = l.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let (l, fine) = l.strip_prefix('!').map_or((l, false), |l| (l, true));
            let (h, name) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("hashes line {}: not a SHA-256 hash", n + 1);
            }
            if fine {
                out.allowed.insert(h.to_ascii_lowercase());
                continue;
            }
            let name = name.trim();
            out.names.insert(h.to_ascii_lowercase(), if name.is_empty() { "listed file".into() } else { name.to_string() });
        }
        Ok(out)
    }

    /// The downloaded lists of `data`, and the owner's `hashes.txt` of `etc`.
    pub fn text(etc: &Path, data: &Path) -> Result<String> {
        let own = etc.join("hashes.txt");
        let own = if own.exists() { std::fs::read_to_string(&own).with_context(|| format!("reading {}", own.display()))? } else { String::new() };
        Ok(downloaded(data) + &own)
    }

    pub fn allows(&self, sha256: &str) -> bool {
        self.allowed.contains(sha256)
    }

    /// The name of a listed file, unless the owner allowed it.
    pub fn name(&self, sha256: &str) -> Option<&str> {
        self.names.get(sha256).filter(|_| !self.allows(sha256)).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
}

fn downloaded(data: &Path) -> String {
    let mut out = String::new();
    for e in std::fs::read_dir(data).into_iter().flatten().flatten() {
        if e.file_name().to_string_lossy().ends_with(".txt") {
            out.push_str(&std::fs::read_to_string(e.path()).unwrap_or_default());
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_comments_and_the_owners_own_word() {
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let l = HashList::parse(&format!("# x\n\n{} Mirai\n{b}\n!{b} mine\n", a.to_uppercase())).unwrap();
        assert_eq!((l.name(&a), l.name(&b), l.allows(&b), l.len()), (Some("Mirai"), None, true, 2));
        assert_eq!(HashList::parse(&b).unwrap().name(&b), Some("listed file"));
        for bad in ["abc", &"g".repeat(64)] {
            assert!(HashList::parse(bad).is_err(), "{bad}");
        }
    }
}
