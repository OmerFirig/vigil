// SPDX-License-Identifier: Apache-2.0
//! Secret redaction at storage (DESIGN §11.1, §22 1D): passwords, tokens
//! and keys in command lines are masked before anything is written to the
//! decision log or a recording. Detection uses the unredacted data in
//! memory; only what is stored is masked.
//!
//! Two layers:
//! - [`redact`] masks secrets in free text: `key=value` / `key: value`
//!   (quoted or not, JSON keys too), URL credentials, private-key blocks,
//!   well-known token shapes, `Bearer`/`Basic` credentials.
//! - [`redact_argv`] walks a command line token by token, knows which tool
//!   is running (also behind `sudo`/`env` and inside `sh -c '…'` scripts)
//!   and masks the arguments that tool takes as secrets.

pub const MASK: &str = "[REDACTED]";

/// Key names (or key suffixes) whose value is a secret.
const SECRET_KEYS: &[&str] = &[
    "password", "passwd", "passphrase", "secret", "token", "apikey", "api_key", "api-key", "access_key", "accesskey",
    "private_key", "privatekey", "auth_key", "credential", "credentials", "_pwd",
];

/// Shells whose `-c` argument is a script to scan.
const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ash", "ksh", "mksh", "fish", "busybox"];

fn secret_key(key: &str) -> bool {
    let k = key.trim_start_matches('-').to_ascii_lowercase();
    if k.is_empty() || k == "pwd" || k == "oldpwd" {
        return false;
    }
    SECRET_KEYS.iter().any(|s| k == *s || k.ends_with(s))
}

fn is_value_end(c: char) -> bool {
    c.is_whitespace() || matches!(c, '&' | ',' | ';' | ')' | '}' | '\'' | '"')
}

fn is_key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// `key=value`, `key: value`, `"key": "value"`, `key='value'`.
fn mask_key_values(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        out.push(c);
        i += 1;
        if c != '=' && c != ':' {
            continue;
        }
        // The key just before the separator, possibly quoted (JSON).
        let sep = out.len() - 1;
        let mut end = sep;
        let quoted_key = end > 0 && matches!(out[end - 1], '"' | '\'');
        if quoted_key {
            end -= 1;
        }
        let mut start = end;
        while start > 0 && is_key_char(out[start - 1]) {
            start -= 1;
        }
        let key: String = out[start..end].iter().collect();
        if !secret_key(&key) {
            continue;
        }
        // Optional spaces, then an optional opening quote.
        while i < chars.len() && chars[i] == ' ' {
            out.push(' ');
            i += 1;
        }
        let quote = chars.get(i).copied().filter(|q| matches!(q, '"' | '\''));
        if let Some(q) = quote {
            out.push(q);
            i += 1;
            let v_start = i;
            while i < chars.len() && chars[i] != q {
                i += 1;
            }
            if i > v_start {
                out.extend(MASK.chars());
            }
        } else {
            let v_start = i;
            while i < chars.len() && !is_value_end(chars[i]) {
                i += 1;
            }
            if i > v_start {
                out.extend(MASK.chars());
            }
        }
    }
    out.into_iter().collect()
}

/// `scheme://user:password@host` → `scheme://user:[REDACTED]@host` (the
/// password may contain `/`).
fn mask_url_credentials(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(p) = rest.find("://") {
        out.push_str(&rest[..p + 3]);
        rest = &rest[p + 3..];
        let end = rest.find(|c: char| c.is_whitespace() || c == '"' || c == '\'').unwrap_or(rest.len());
        let seg = &rest[..end];
        match (seg.rfind('@'), seg.find(':')) {
            (Some(at), Some(colon)) if colon < at && !seg[..colon].contains('/') => {
                out.push_str(&seg[..=colon]);
                out.push_str(MASK);
                out.push_str(&seg[at..]);
            }
            _ => out.push_str(seg),
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

fn looks_like_token(w: &str) -> bool {
    let alnum = |s: &str| s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    let after = |p: &str| w.strip_prefix(p).filter(|r| r.len() >= 16 && alnum(r)).is_some();
    (w.len() == 20 && w.starts_with("AKIA") && w[4..].chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()))
        || ["ghp_", "gho_", "ghs_", "ghu_", "ghr_", "github_pat_", "glpat-", "sk-", "xoxb-", "xoxp-", "xoxa-", "xoxs-", "npm_", "pypi-"]
            .iter()
            .any(|p| after(p))
        || (w.starts_with("eyJ") && w.matches('.').count() == 2 && w.len() >= 20)
}

/// A credential after `Bearer`/`Basic`: long and not a plain word.
fn looks_like_credential(w: &str) -> bool {
    w.len() >= 16 && w.chars().any(|c| c.is_ascii_digit() || c == '=' || c == '.' || c == '+' || c == '/')
}

/// Masks well-known token shapes and the credential after `Bearer`/`Basic`.
fn mask_tokens(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev = String::new();
    let mut word = String::new();
    let flush = |word: &mut String, prev: &mut String, out: &mut String| {
        if !word.is_empty() {
            let auth = matches!(prev.to_ascii_lowercase().as_str(), "bearer" | "basic");
            if looks_like_token(word) || (auth && looks_like_credential(word)) {
                out.push_str(MASK);
            } else {
                out.push_str(word);
            }
            *prev = std::mem::take(word);
        }
    };
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '/' | '=') {
            word.push(c);
        } else {
            flush(&mut word, &mut prev, &mut out);
            out.push(c);
        }
    }
    flush(&mut word, &mut prev, &mut out);
    out
}

fn mask_private_keys(s: &str) -> String {
    const END: &str = "PRIVATE KEY-----";
    let mut out = String::new();
    let mut rest = s;
    while let Some(b) = rest.find("-----BEGIN") {
        let Some(e) = rest[b..].find(END).map(|e| b + e) else { break };
        let tail = &rest[e + END.len()..];
        let end = tail.find("-----END").and_then(|x| tail[x..].find(END).map(|y| x + y + END.len()));
        out.push_str(&rest[..b]);
        out.push_str(MASK);
        rest = end.map_or("", |n| &tail[n..]);
    }
    out.push_str(rest);
    out
}

/// Masks secrets in free text.
pub fn redact(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    mask_tokens(&mask_key_values(&mask_url_credentials(&mask_private_keys(s))))
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// What the next token is, after a flag that takes a secret.
#[derive(Clone, Copy, PartialEq)]
enum Next {
    Plain,
    Secret,
    UserPass,
    OpensslPass,
    Script,
}

fn mask_userpass(v: &str) -> String {
    match v.split_once(':') {
        Some((u, _)) => format!("{u}:{MASK}"),
        None => redact(v),
    }
}

/// Splits a shell script into words (quotes kept inside a word, so the
/// output stays readable) and keeps separators as their own words.
fn split_script(script: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for c in script.chars() {
        match quote {
            Some(q) => {
                cur.push(c);
                if c == q {
                    quote = None;
                }
            }
            None if c == '\'' || c == '"' => {
                quote = Some(c);
                cur.push(c);
            }
            None if c.is_whitespace() => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            None if matches!(c, ';' | '|' | '&') => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
                words.push(c.to_string());
            }
            None => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn unquote(w: &str) -> &str {
    w.trim_matches(|c| c == '"' || c == '\'')
}

fn redact_words(words: &[String], depth: u8) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(words.len());
    let mut tool = "";
    let mut docker_login = false;
    let mut next = Next::Plain;
    for w in words {
        let bare = unquote(w);
        match std::mem::replace(&mut next, Next::Plain) {
            Next::Secret => {
                out.push(MASK.into());
                continue;
            }
            Next::UserPass => {
                out.push(mask_userpass(w));
                continue;
            }
            Next::OpensslPass => {
                out.push(match bare.strip_prefix("pass:") {
                    Some(_) => format!("pass:{MASK}"),
                    None => redact(w),
                });
                continue;
            }
            Next::Script => {
                out.push(if depth < 2 { redact_script(w, depth + 1) } else { redact(w) });
                continue;
            }
            Next::Plain => {}
        }
        if matches!(bare, ";" | "|" | "&") {
            tool = "";
            docker_login = false;
            out.push(w.clone());
            continue;
        }
        let name = basename(bare);
        let is_tool = matches!(
            name,
            "mysql" | "mariadb" | "mysqldump" | "mysqladmin" | "mariadb-dump" | "sshpass" | "curl" | "wget" | "lftp" | "ftp"
                | "openssl" | "docker" | "podman" | "redis-cli" | "ldapsearch" | "ldapmodify" | "ldapadd" | "ldapdelete" | "ldappasswd"
        ) || SHELLS.contains(&name);
        if is_tool && !bare.starts_with('-') {
            tool = name;
            docker_login = false;
            out.push(redact(w));
            continue;
        }
        if matches!(tool, "docker" | "podman") && bare == "login" {
            docker_login = true;
        }
        let flag = bare.starts_with('-');
        let (fl, val) = bare.split_once('=').map_or((bare, None), |(a, b)| (a, Some(b)));
        let mysql_like = matches!(tool, "mysql" | "mariadb" | "mysqldump" | "mysqladmin" | "mariadb-dump");
        let curl_like = matches!(tool, "curl" | "wget" | "lftp" | "ftp");
        if flag && val.is_none() && secret_key(fl) {
            next = Next::Secret; // --password X, --access-token X, -password X
        } else if SHELLS.contains(&tool) && bare == "-c" {
            next = Next::Script;
        } else if (mysql_like || tool == "sshpass") && bare.starts_with("-p") && bare.len() > 2 && !bare.starts_with("--") {
            out.push(format!("-p{MASK}"));
            continue;
        } else if tool == "sshpass" && bare == "-p" {
            next = Next::Secret;
        } else if curl_like && (bare == "-u" || bare == "--user") {
            next = Next::UserPass;
        } else if curl_like && bare.starts_with("-u") && bare.len() > 2 && !bare.starts_with("--") {
            out.push(format!("-u{}", mask_userpass(&bare[2..])));
            continue;
        } else if curl_like && fl == "--user" {
            out.push(format!("--user={}", mask_userpass(val.unwrap_or(""))));
            continue;
        } else if tool == "openssl" && matches!(bare, "-pass" | "-passin" | "-passout") {
            next = Next::OpensslPass;
        } else if matches!(tool, "docker" | "podman") && docker_login && matches!(bare, "-p" | "--password") {
            next = Next::Secret;
        } else if tool == "redis-cli" && bare == "-a" {
            next = Next::Secret;
        } else if tool.starts_with("ldap") && bare == "-w" {
            next = Next::Secret;
        }
        out.push(redact(w));
    }
    out
}

fn redact_script(script: &str, depth: u8) -> String {
    redact_words(&split_script(script), depth).join(" ")
}

/// Masks secrets in an argument vector (see the module docs).
pub fn redact_argv(argv: &[String]) -> Vec<String> {
    redact_words(argv, 0)
}
