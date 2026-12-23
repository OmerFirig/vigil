// SPDX-License-Identifier: Apache-2.0
//! Path matching shared by rules.

/// Glob match for paths: `*` matches any run of characters except `/`.
pub fn path_matches(pattern: &str, path: &str) -> bool {
    fn go(p: &[u8], s: &[u8]) -> bool {
        match p.first() {
            None => s.is_empty(),
            Some(b'*') => {
                let mut i = 0;
                loop {
                    if go(&p[1..], &s[i..]) {
                        return true;
                    }
                    if i == s.len() || s[i] == b'/' {
                        return false;
                    }
                    i += 1;
                }
            }
            Some(&c) => s.first() == Some(&c) && go(&p[1..], &s[1..]),
        }
    }
    go(pattern.as_bytes(), path.as_bytes())
}

/// True when `path` matches any pattern.
pub fn any_match(patterns: &[String], path: &str) -> bool {
    patterns.iter().any(|p| path_matches(p, path))
}

/// True when `path` is inside one of `dirs`.
pub fn under_any(dirs: &[String], path: &str) -> bool {
    dirs.iter().any(|d| path.strip_prefix(d.as_str()).is_some_and(|rest| rest.starts_with('/')))
}
