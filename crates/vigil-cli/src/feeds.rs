// SPDX-License-Identifier: Apache-2.0
//! Lists of known malware: `vigil signatures` shows them, `vigil signatures
//! update` (root) downloads them. Hashes with short names and YARA rules that
//! concern this system are kept.

use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

/// Written by `vigil signatures update` only; root's.
pub const DATA: &str = "/var/lib/vigil-scan";
const CURL: &str = "/usr/bin/curl";
const MAX_DOWNLOAD: u64 = 32 << 20;
const MAX_HASHES: usize = 500_000;
const MAX_FILES: usize = 1000;
const CONNECTIONS: usize = 8;
/// `nobody`: the download has no privilege.
const NOBODY: u32 = 65534;
/// Hash of the empty file: lists contain it by mistake.
const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Feed {
    pub name: String,
    #[serde(default)]
    pub credit: String,
    url: Option<String>,
    github: Option<String>,
    branch: Option<String>,
    suffix: Option<String>,
    /// A `.tar.gz` of YARA rules: files that end in `suffix` and whose path,
    /// without the archive's own directory, begins with one of `include`.
    rules: Option<String>,
    #[serde(default)]
    include: Vec<String>,
}

impl Feed {
    /// What it holds.
    pub fn unit(&self) -> &'static str {
        if self.rules.is_some() { "rules" } else { "hashes" }
    }
}

/// Between the files of a stored rule collection: names count per file.
const FILE_MARK: &str = "//#file ";

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Feeds {
    #[serde(default)]
    pub ask: bool,
    #[serde(default)]
    pub feed: Vec<Feed>,
}

fn plain(s: &str, extra: &str) -> bool {
    !s.is_empty() && s.len() <= 200 && s.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// Safe inside a quoted curl config value.
fn check_url(u: &str) -> Result<()> {
    ensure!(u.starts_with("https://") && u.len() <= 2000 && u.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\'), "not a plain https address: {u:?}");
    Ok(())
}

pub fn parse(text: &str) -> Result<Feeds> {
    let f: Feeds = toml::from_str(text)?;
    let mut names = std::collections::HashSet::new();
    for x in &f.feed {
        ensure!(plain(&x.name, "-_") && names.insert(&x.name), "feed name {:?}: letters, digits, - and _ only, each once", x.name);
        match (&x.url, &x.github, &x.rules) {
            (Some(u), None, None) => check_url(u)?,
            (None, None, Some(u)) => {
                check_url(u)?;
                ensure!(x.suffix.as_deref().is_some_and(|s| plain(s, "-_.")), "{}: rules need a plain `suffix`", x.name);
            }
            (None, Some(g), None) => {
                ensure!(plain(g, "-_./") && !g.contains("..") && g.matches('/').count() == 1, "{}: github must be owner/repository", x.name);
                ensure!(x.branch.as_deref().is_none_or(|b| plain(b, "-_.")) && x.suffix.as_deref().is_some_and(|s| plain(s, "-_.")), "{}: github needs a plain `suffix` (and `branch`)", x.name);
            }
            _ => bail!("{}: give one of url, github and rules", x.name),
        }
    }
    Ok(f)
}

pub fn load(etc: &Path) -> Result<Feeds> {
    let p = etc.join("feeds.toml");
    parse(&std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?).with_context(|| format!("{}", p.display()))
}

/// Downloads the addresses with curl, each followed by the line `#url <url>`.
/// The addresses go through stdin: one may hold a key, and command lines are
/// readable by everyone.
fn curl(urls: &[String]) -> Result<String> {
    Ok(String::from_utf8_lossy(&curl_bytes(urls, true)?).into_owned())
}

/// `marks`: with the `#url` lines.
fn curl_bytes(urls: &[String], marks: bool) -> Result<Vec<u8>> {
    let mut cfg = String::from(if marks { "write-out = \"\\n#url %{url}\\n\"\n" } else { "" });
    for u in urls {
        check_url(u)?;
        cfg.push_str(&format!("url = \"{u}\"\n"));
    }
    let mut c = Command::new(CURL);
    // --disable comes first: no ~/.curlrc.
    c.args(["--disable", "--silent", "--show-error", "--fail", "--fail-early", "--globoff", "--location", "--max-redirs", "3"])
        .args(["--proto", "=https", "--proto-redir", "=https", "--tlsv1.2", "--connect-timeout", "15", "--max-time", "120"])
        .args(["--user-agent", "curl", "--config", "-"])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        // std also drops the supplementary groups when it changes the uid.
        c.uid(NOBODY).gid(NOBODY);
    }
    let mut child = c.spawn().with_context(|| format!("running {CURL} (install curl)"))?;
    let mut stdin = child.stdin.take().expect("piped");
    // Both pipes are drained while curl reads its configuration.
    let feed = std::thread::spawn(move || stdin.write_all(cfg.as_bytes()));
    let mut stderr = child.stderr.take().expect("piped");
    let errs = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = (&mut stderr).take(4096).read_to_end(&mut s);
        let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        String::from_utf8_lossy(&s).into_owned()
    });
    let mut out = Vec::new();
    let read = child.stdout.take().expect("piped").take(MAX_DOWNLOAD + 1).read_to_end(&mut out);
    if read.is_err() || out.len() as u64 > MAX_DOWNLOAD {
        let _ = child.kill();
        let _ = child.wait();
        bail!("the download is larger than {} MiB", MAX_DOWNLOAD >> 20);
    }
    let status = child.wait()?;
    let _ = feed.join();
    let errs = errs.join().unwrap_or_default();
    ensure!(status.success(), "download failed: {}", errs.trim());
    Ok(out)
}

/// Many small files: several downloads at a time (one after the other, 150
/// files took over a minute). Not `curl --parallel`: it may mix the outputs.
fn curl_many(urls: &[String]) -> Result<String> {
    let parts: Vec<Result<String>> = std::thread::scope(|s| {
        let running: Vec<_> = urls.chunks(urls.len().div_ceil(CONNECTIONS).max(1)).map(|c| s.spawn(move || curl(c))).collect();
        running.into_iter().map(|t| t.join().unwrap_or_else(|_| bail!("a download stopped"))).collect()
    });
    Ok(parts.into_iter().collect::<Result<Vec<_>>>()?.concat())
}

/// SHA-256 → name. Lines that do not start with a hash are ignored;
/// `#url` lines name the file the hashes above them came from.
pub fn hashes(text: &str, feed: &str, name_of: impl Fn(&str) -> String) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let mut unnamed: Vec<String> = Vec::new();
    for l in text.lines() {
        let l = l.trim();
        if let Some(u) = l.strip_prefix("#url ") {
            let n = name_of(u);
            for h in unnamed.drain(..) {
                out.entry(h).or_insert_with(|| label(&n, feed));
            }
            continue;
        }
        let end = l.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(l.len());
        let rest = &l[end..];
        if end != 64 || !(rest.is_empty() || rest.starts_with([';', ',', ':', ' ', '\t'])) || l[..64].eq_ignore_ascii_case(EMPTY) {
            continue;
        }
        let h = l[..64].to_ascii_lowercase();
        let n = rest.trim_matches(|c: char| c.is_whitespace() || ";,:".contains(c));
        if n.is_empty() {
            unnamed.push(h);
        } else {
            out.entry(h).or_insert_with(|| label(n, feed));
        }
        ensure!(out.len() + unnamed.len() <= MAX_HASHES, "more than {MAX_HASHES} hashes");
    }
    for h in unnamed {
        out.entry(h).or_insert_with(|| label("", feed));
    }
    Ok(out)
}

/// Names come from the network: one short printable ASCII line.
fn label(name: &str, feed: &str) -> String {
    let n: String = name.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).take(100).collect();
    let n = n.trim();
    format!("{} ({feed})", if n.is_empty() { "known malware" } else { n })
}

fn fetch(f: &Feed) -> Result<BTreeMap<String, String>> {
    let Some(repo) = &f.github else {
        return hashes(&curl(&[f.url.clone().expect("checked")])?, &f.name, |_| String::new());
    };
    let (branch, suffix) = (f.branch.as_deref().unwrap_or("master"), f.suffix.as_deref().expect("checked"));
    let tree = curl(&[format!("https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1")])?;
    let tree: serde_json::Value = serde_json::from_str(tree.split("\n#url ").next().unwrap_or("")).context("the file list of the repository")?;
    let base = format!("https://raw.githubusercontent.com/{repo}/{branch}/");
    let urls: Vec<String> = tree["tree"]
        .as_array()
        .context("the repository has no file list")?
        .iter()
        .filter_map(|x| x["path"].as_str())
        .filter(|p| p.ends_with(suffix) && plain(p, "-_./") && !p.contains(".."))
        .map(|p| format!("{base}{p}"))
        .collect();
    ensure!(!urls.is_empty() && urls.len() <= MAX_FILES, "{} matching files in the repository", urls.len());
    // windigo/samples.sha256 → windigo
    hashes(&curl_many(&urls)?, &f.name, |u| u.strip_prefix(&base).and_then(|p| p.rsplit_once('/')).map(|(d, _)| d.to_string()).unwrap_or_default())
}

/// The files with rules worth keeping, as one text, and how many rules.
fn collection(files: &[(String, String)]) -> Result<(String, usize)> {
    let (mut out, mut n) = (String::new(), 0);
    for (name, text) in files {
        let (rules, _) = vigil_yara::Rules::new([text.as_str()], &crate::scan::worth)?;
        if !rules.is_empty() {
            n += rules.len();
            out.push_str(&format!("{FILE_MARK}{}\n{}\n", label(name, "file"), text.replace(FILE_MARK, "// ")));
        }
    }
    Ok((out, n))
}

pub(crate) fn write(dir: &Path, name: &str, text: &str) -> Result<()> {
    let tmp = dir.join(format!(".{name}.new"));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&tmp)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    // Whatever the umask was: `vigil notify` reads it as the user.
    f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&tmp, dir.join(name))?;
    Ok(())
}

/// Downloads every list. One that fails keeps its last good copy.
/// Returns (name, hashes or error).
pub fn update(f: &Feeds, data: &Path) -> Result<Vec<(String, Result<usize>)>> {
    std::fs::create_dir_all(data).with_context(|| format!("creating {}", data.display()))?;
    std::fs::set_permissions(data, std::fs::Permissions::from_mode(0o755))?;
    let mut out = Vec::new();
    for x in &f.feed {
        if let Some(u) = &x.rules {
            let r = curl_bytes(std::slice::from_ref(u), false).and_then(|d| {
                let (text, n) = collection(&crate::archive::pick(&d, &x.include, x.suffix.as_deref().expect("checked"))?)?;
                ensure!(n > 0, "no usable rule in the archive");
                write(data, &format!("{}.yar", x.name), &format!("// {n} {}\n{text}", x.credit.replace('\n', " ")))?;
                Ok(n)
            });
            out.push((x.name.clone(), r));
            continue;
        }
        let r = fetch(x).and_then(|h| {
            ensure!(!h.is_empty(), "no SHA-256 hash in the list");
            let text: String = h.iter().map(|(h, n)| format!("{h} {n}\n")).collect();
            write(data, &format!("{}.txt", x.name), &format!("# {} {}\n{text}", h.len(), x.credit.replace('\n', " ")))?;
            Ok(h.len())
        });
        out.push((x.name.clone(), r));
    }
    // A list taken out of feeds.toml goes.
    for e in std::fs::read_dir(data)?.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        let gone = |end: &str, rules: bool| n.strip_suffix(end).is_some_and(|n| !f.feed.iter().any(|x| x.name == n && x.rules.is_some() == rules));
        if gone(".txt", false) || gone(".yar", true) {
            let _ = std::fs::remove_file(e.path());
        }
    }
    Ok(out)
}

/// The downloaded rules, one text per file they came in.
pub fn rules(data: &Path) -> Vec<String> {
    let mut files: Vec<_> = std::fs::read_dir(data).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "yar")).collect();
    files.sort();
    files.iter().flat_map(|p| std::fs::read_to_string(p).unwrap_or_default().split(FILE_MARK).skip(1).map(|t| format!("//{t}")).collect::<Vec<_>>()).collect()
}

/// (hashes or rules, age) of a downloaded list; reads its first line only.
pub fn state(data: &Path, name: &str) -> Option<(usize, Duration)> {
    use std::io::BufRead;
    let open = |end: &str| std::fs::File::open(data.join(format!("{name}.{end}")));
    let f = open("txt").or_else(|_| open("yar")).ok()?;
    let age = SystemTime::now().duration_since(f.metadata().ok()?.modified().ok()?).unwrap_or_default();
    let mut l = String::new();
    std::io::BufReader::new(f).take(1024).read_line(&mut l).ok()?;
    Some((l.strip_prefix("# ").or(l.strip_prefix("// "))?.split(' ').next()?.parse().ok()?, age))
}

const DAY: Duration = Duration::from_secs(24 * 3600);

/// Ask now? When a list is missing or a day old, once a day at most.
pub fn due(ages: &[Option<Duration>], since_asked: Option<Duration>) -> bool {
    ages.iter().any(|a| a.is_none_or(|a| a >= DAY)) && since_asked.is_none_or(|a| a >= DAY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_feeds_load_and_bad_ones_are_refused() {
        let f = parse(include_str!("../../../packaging/etc/feeds.toml")).unwrap();
        assert!(f.ask && f.feed.len() == 4);
        assert_eq!(f.feed.iter().filter(|x| x.unit() == "rules").count(), 2);
        for bad in [
            "name='a'\nurl='http://x/y'",
            "name='../a'\nurl='https://x/y'",
            "name='a'\nurl=\"https://x/\\\"\\noutput=/etc/passwd\"",
            "name='a'",
            "name='a'\ngithub='a/b/../c'\nsuffix='.txt'",
            "name='a'\nurl='https://x/y'\ngithub='a/b'\nsuffix='.txt'",
        ] {
            assert!(parse(&format!("[[feed]]\n{bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_sha256_lines_are_taken_and_names_are_cleaned() {
        let (a, b, c) = ("A".repeat(64), "b".repeat(64), "c".repeat(64));
        let text = format!("# x\n{a};Evil \u{202e}thing\n{}\n{b}\n{c}:123:{{SHA256}}php.x\n{c}ff\n{EMPTY};empty\n<html>\n#url https://h/windigo/s\n", "d".repeat(40));
        let h = hashes(&text, "f", |u| u.rsplit('/').nth(1).unwrap_or("").into()).unwrap();
        assert_eq!(h.len(), 3, "{h:?}");
        assert_eq!(h[&"a".repeat(64)], "Evil ?thing (f)");
        assert_eq!(h[&b], "windigo (f)");
        assert!(h[&c].starts_with("123:{SHA256}php.x"));
    }

    #[test]
    fn a_rule_collection_keeps_its_files_apart() {
        let d = std::env::temp_dir().join(format!("vigil-feeds-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        // The same private name in two files; one file for Windows only.
        let file = |s: &str| format!("private rule p {{ strings: $a = \"{s}\" condition: $a }}\nrule {s} {{ condition: p }}\n");
        let files = [("a.yar", file("aaaa")), ("b.yar", file("bbbb")), ("w.yar", "rule w { condition: uint16(0) == 0x5a4d }".into())].map(|(n, t)| (n.to_string(), t));
        let (text, n) = collection(&files).unwrap();
        assert!(n == 2 && !text.contains("w.yar"));
        write(&d, "x.yar", &format!("// {n} me\n{text}")).unwrap();
        assert_eq!((rules(&d).len(), state(&d, "x").unwrap().0), (2, 2));
        let s = crate::scan::Scanner::parse("", "").unwrap().with_rules(&[], &rules(&d)).unwrap();
        assert_eq!(s.scan(&b"bbbb"[..]).unwrap().matches[0].signature, "yara:bbbb");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_question_comes_once_a_day() {
        let h = |n: u64| Some(Duration::from_secs(n * 3600));
        assert!(due(&[None], None) && due(&[h(1), h(25)], h(24)));
        assert!(!due(&[h(1), h(2)], None), "fresh");
        assert!(!due(&[None], h(3)), "asked today");
        assert!(!due(&[], None), "no lists");
    }
}
