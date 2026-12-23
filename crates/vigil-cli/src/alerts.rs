// SPDX-License-Identifier: Apache-2.0
//! vigil-alerts.service: tells the owner of a machine nobody sits at. Reads
//! decisions from the view socket and sends them where alerts.toml says
//! (ntfy, Slack, Discord, Telegram, a webhook, mail). Nothing is sent
//! anywhere else. Each target remembers what it has, so an outage of the
//! network loses nothing; Vigil falling silent is an alert as well.

use crate::client::Client;
use crate::render::escape_untrusted;
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use vigil_proto::ipc::{FromCore, ToCore};

pub const FILE: &str = "/etc/vigil/alerts.toml";
/// Used when systemd gives no state directory.
const DATA: &str = "/var/lib/vigil-alerts";
const CURL: &str = "/usr/bin/curl";
const POLL: Duration = Duration::from_secs(3);
/// Between two messages to one target.
const PAUSE: Duration = Duration::from_secs(60);
const RETRY_MAX: Duration = Duration::from_secs(900);
const LINES: usize = 10;
const LINE: usize = 400;
/// Records read at once; older ones are only counted.
const RECORDS: usize = 500;
const NOBODY: u32 = 65534;

#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Ntfy,
    Slack,
    Discord,
    Telegram,
    Webhook,
    Mail,
    /// Asks for an address at intervals while Vigil is well: a service like
    /// healthchecks.io then tells when this machine falls silent.
    Ping,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub name: String,
    kind: Kind,
    #[serde(default)]
    url: String,
    /// ntfy and webhook: `Authorization: Bearer`. Telegram: the bot's token.
    #[serde(default)]
    token: String,
    /// Telegram.
    #[serde(default)]
    chat: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
    #[serde(default)]
    user: String,
    #[serde(default)]
    password: String,
    #[serde(default = "ten")]
    every_minutes: u64,
    /// Allows addresses without encryption.
    #[serde(default)]
    plain: bool,
}

fn ten() -> u64 {
    10
}

#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "snake_case")]
enum Severity {
    Low,
    Medium,
    #[default]
    High,
    Critical,
}

fn yes() -> bool {
    true
}

/// Core restarts faster than this during an update.
fn two_minutes() -> u64 {
    120
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Alerts {
    #[serde(default)]
    min_severity: Severity,
    /// Also mode, ceiling, settings and exceptions somebody changed.
    #[serde(default = "yes")]
    changes: bool,
    /// Vigil does not answer for this long: that is an alert too.
    #[serde(default = "two_minutes")]
    silent_seconds: u64,
    #[serde(default)]
    language: String,
    /// The machine's name in the messages; default: its host name.
    #[serde(default)]
    host: String,
    #[serde(default)]
    pub target: Vec<Target>,
}

/// Safe between the quotes of a curl configuration file.
fn quoted(s: &str) -> String {
    s.chars().fold(String::new(), |mut o, c| {
        match c {
            '\\' | '"' => o.extend(['\\', c]),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c.is_control() => o.push('?'),
            c => o.push(c),
        }
        o
    })
}

fn plain_line(s: &str) -> bool {
    s.len() <= 2000 && s.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}

pub fn parse(text: &str) -> Result<Alerts> {
    // An error of toml quotes the line, and a line may hold a token.
    let a: Alerts = toml::from_str(text).map_err(|e| anyhow::anyhow!("line {}: {}", text[..e.span().map_or(0, |s| s.start.min(text.len()))].matches('\n').count() + 1, e.message()))?;
    let mut names = std::collections::HashSet::new();
    for t in &a.target {
        let n = &t.name;
        ensure!(!n.is_empty() && n.len() <= 60 && n.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)) && names.insert(n), "target name {n:?}: letters, digits, - and _ only, each once");
        for (k, v) in [("url", &t.url), ("token", &t.token), ("chat", &t.chat), ("from", &t.from), ("to", &t.to), ("user", &t.user), ("password", &t.password)] {
            ensure!(plain_line(v), "{n}: {k} may hold only plain ASCII characters");
        }
        let (sure, open) = if t.kind == Kind::Mail { ("smtps://", "smtp://") } else { ("https://", "http://") };
        match t.kind {
            Kind::Telegram => {
                ensure!(t.url.is_empty(), "{n}: telegram needs no url");
                ensure!(!t.chat.is_empty() && t.token.contains(':') && t.token.chars().all(|c| c.is_ascii_alphanumeric() || ":_-".contains(c)), "{n}: telegram needs token and chat");
            }
            // smtp:// is encrypted too (STARTTLS), unless `plain`.
            _ => ensure!((t.url.starts_with(sure) || (t.url.starts_with(open) && (t.plain || t.kind == Kind::Mail))) && !t.url.contains([' ', '"', '\\']), "{n}: url must begin with {sure} (or {open} with plain = true)"),
        }
        if t.kind == Kind::Mail {
            let address = |s: &str| s.contains('@') && !s.contains([' ', '<', '>', ',']);
            ensure!(address(&t.from) && address(&t.to), "{n}: mail needs from and to, one address each");
        }
        ensure!((1..=1440).contains(&t.every_minutes), "{n}: every_minutes must be 1 to 1440");
    }
    Ok(a)
}

/// One message, before it takes the form a target wants.
#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    pub title: String,
    pub text: String,
    pub urgent: bool,
    /// For the webhook: what the text was made of.
    pub records: Vec<Value>,
}

fn severity(r: &Value) -> Severity {
    let of = |v: &Value| serde_json::from_value::<Severity>(v.clone()).unwrap_or(Severity::Low);
    r["signals"].as_array().into_iter().flatten().map(|s| of(&s["severity"])).chain([of(&r["verdict"]["severity"])]).max().unwrap_or(Severity::Low)
}

/// Is this record worth a message?
fn wanted(a: &Alerts, r: &Value) -> bool {
    match r["kind"].as_str().unwrap_or("") {
        "alarm" => true,
        "file_deny" => crate::notify::refused_start(r),
        "decision" => severity(r) >= a.min_severity || crate::notify::acted(r),
        "mode_change" | "ceiling_change" | "profile_change" | "option_change" | "exception" | "rules_reload" | "boot" => a.changes,
        _ => false,
    }
}

fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.into();
    }
    s.chars().take(max - 1).chain(['…']).collect()
}

/// Puts the records into one message; None: nothing in them for the owner.
/// `missed`: records that were not read, because there were too many.
fn message(a: &Alerts, host: &str, records: &[Value], missed: u64) -> Option<Message> {
    let tr = a.language == "tr";
    let t = |en: &'static str, tu: &'static str| if tr { tu } else { en };
    let mut lines: Vec<(String, usize)> = Vec::new();
    let mut top = Severity::Low;
    let mut used = Vec::new();
    for r in records.iter().filter(|r| wanted(a, r)) {
        let s = if r["kind"] == "decision" { severity(r) } else { Severity::High };
        top = top.max(s);
        let word = match (r["kind"].as_str().unwrap_or(""), s) {
            ("alarm" | "file_deny", _) => t("Alarm", "Alarm"),
            ("decision", Severity::Critical) => t("Critical", "Kritik"),
            ("decision", Severity::High) => t("High", "Yüksek"),
            ("decision", Severity::Medium) => t("Medium", "Orta"),
            ("decision", Severity::Low) => t("Low", "Düşük"),
            _ => t("Changed", "Değişti"),
        };
        let case = r["case_id"].as_u64().map(|c| format!(" ({} {c})", t("case", "vaka"))).unwrap_or_default();
        let text = escape_untrusted(r["summary"][if tr { "tr" } else { "en" }].as_str().unwrap_or("?"));
        let line = format!("{word}{case}: {}", cut(&text, LINE));
        match lines.iter_mut().find(|(l, _)| *l == line) {
            Some((_, n)) => *n += 1,
            None => lines.push((line, 1)),
        }
        if used.len() < 50 {
            used.push(json!({ "seq": r["seq"], "time": r["time"], "kind": r["kind"], "severity": r["verdict"]["severity"], "alarm": r["alarm"], "case_id": r["case_id"], "summary": r["summary"],
                "rules": r["signals"].as_array().into_iter().flatten().map(|s| s["id"].clone()).collect::<Vec<_>>() }));
        }
    }
    if lines.is_empty() {
        return None;
    }
    let more: usize = lines.iter().skip(LINES).map(|l| l.1).sum::<usize>() + missed as usize;
    let mut text: Vec<String> = lines.into_iter().take(LINES).map(|(l, n)| if n > 1 { format!("{l} ×{n}") } else { l }).collect();
    if more > 0 {
        text.push(format!("{} {more}", t("More:", "Diğer:")));
    }
    // Kept where this message goes, it shows later whether the log up to here
    // was written anew. A record names the hash of the one before it.
    if let Some((seq, hash)) = records.last().and_then(|r| Some((r["seq"].as_u64()?.checked_sub(1).filter(|s| *s > 0)?, r["prev_hash"].as_str()?.get(..16)?))) {
        text.push(format!("{}: sudo vigil decisions verify {seq}:{hash}", t("To check the log", "Günlüğü denetlemek için")));
    }
    text.push(t("On the machine: vigil cases, vigil case N, sudo vigil undo --case N", "Makinede: vigil cases, vigil case N, sudo vigil undo --case N").into());
    Some(Message { title: format!("Vigil: {host}"), text: text.join("\n"), urgent: top == Severity::Critical, records: used })
}

fn say(host: &str, text: &str, urgent: bool) -> Message {
    Message { title: format!("Vigil: {host}"), text: text.into(), urgent, records: Vec::new() }
}

/// Records this target heard of are gone.
fn shorter(host: &str, tr: bool, had: u64, has: u64) -> Message {
    let text = if tr {
        format!("Karar günlüğü {had} kayıttan {has} kayda düştü. Vigil'i siz sıfırlamadıysanız biri günlüğü silmiş demektir.")
    } else {
        format!("The decision log went from {had} records to {has}. If you did not reset Vigil, somebody deleted it.")
    };
    say(host, &text, true)
}

/// The curl configuration that sends `m`, and what goes to its stdin.
fn request(t: &Target, host: &str, m: &Message, date: &str) -> (String, String) {
    let mut c = String::new();
    let mut set = |k: &str, v: &str| c.push_str(&format!("{k} = \"{}\"\n", quoted(v)));
    let both = format!("{}\n{}", m.title, m.text);
    let (url, body) = match t.kind {
        Kind::Ntfy => {
            set("header", &format!("Title: {}", m.title));
            set("header", if m.urgent { "Priority: 5" } else { "Priority: 4" });
            set("header", "Tags: shield");
            // More than 4096 bytes would become an attachment.
            (t.url.clone(), cut(&m.text, 1300))
        }
        Kind::Slack => {
            // `<!channel>` in the name of a file calls nobody.
            let safe = both.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
            (t.url.clone(), json!({ "text": cut(&safe, 3500) }).to_string())
        }
        Kind::Discord => (t.url.clone(), json!({ "content": cut(&both, 1900), "allowed_mentions": { "parse": [] } }).to_string()),
        Kind::Telegram => (format!("https://api.telegram.org/bot{}/sendMessage", t.token), json!({ "chat_id": t.chat, "text": cut(&both, 4000), "disable_web_page_preview": true }).to_string()),
        Kind::Webhook => (t.url.clone(), json!({ "host": host, "title": m.title, "text": m.text, "urgent": m.urgent, "records": m.records }).to_string()),
        Kind::Ping => (t.url.clone(), String::new()),
        Kind::Mail => {
            set("mail-from", &t.from);
            set("mail-rcpt", &t.to);
            if !t.user.is_empty() {
                set("user", &format!("{}:{}", t.user, t.password));
            }
            // No line of a mail may be longer than 998 bytes; a dot alone ends it.
            let text: String = m.text.lines().map(|l| format!("{}\r\n", if l.starts_with('.') { format!(".{l}") } else { l.into() })).collect();
            let head = format!("From: Vigil <{}>\r\nTo: <{}>\r\nSubject: {}\r\nDate: {date}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\nAuto-Submitted: auto-generated\r\n\r\n", t.from, t.to, m.title);
            (t.url.clone(), head + &text)
        }
    };
    set("url", &url);
    match t.kind {
        Kind::Ping => {}
        Kind::Mail => {
            set("upload-file", "-");
            if !t.plain {
                c.push_str("ssl-reqd\n");
            }
        }
        _ => {
            if t.kind != Kind::Ntfy {
                set("header", "Content-Type: application/json");
            }
            set("data-binary", "@-");
        }
    }
    if !t.token.is_empty() && matches!(t.kind, Kind::Ntfy | Kind::Webhook) {
        c.push_str(&format!("header = \"Authorization: Bearer {}\"\n", quoted(&t.token)));
    }
    (c, body)
}

/// Runs curl. Addresses and tokens go through a file nobody else can see:
/// command lines are readable by everyone.
fn send(t: &Target, host: &str, m: &Message) -> Result<()> {
    let date = Command::new("date").args(["-R"]).env("LC_ALL", "C").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    let (config, body) = request(t, host, m, &date);
    // SAFETY: a plain system call with a C string; the descriptor is owned here.
    let fd = unsafe { libc::memfd_create(c"vigil-alerts".as_ptr(), 0) };
    ensure!(fd >= 0, "memfd: {}", std::io::Error::last_os_error());
    // SAFETY: a new descriptor.
    let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
    f.write_all(config.as_bytes())?;
    let mut c = Command::new(CURL);
    let secure = if t.plain { "=https,http,smtps,smtp" } else { "=https,smtps,smtp" };
    c.args(["--disable", "--silent", "--show-error", "--fail", "--globoff", "--connect-timeout", "10", "--max-time", "30", "--proto", secure, "--tlsv1.2", "--user-agent", "curl", "--output", "/dev/null", "--write-out", "%{response_code}"])
        .args(["--config", &format!("/proc/self/fd/{}", f.as_raw_fd())])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        std::os::unix::process::CommandExt::uid(&mut c, NOBODY);
        std::os::unix::process::CommandExt::gid(&mut c, NOBODY);
    }
    let mut child = c.spawn().with_context(|| format!("running {CURL}"))?;
    drop(f);
    // A target that does not read it answers with an error of its own.
    let _ = child.stdin.take().expect("piped").write_all(body.as_bytes());
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let e = escape_untrusted(String::from_utf8_lossy(&out.stderr).trim());
        // curl may name the address, and the address may hold the secret.
        let e = [&t.token, &t.password, &t.url].into_iter().filter(|s| !s.is_empty()).fold(e, |e, s| e.replace(s.as_str(), "…"));
        bail!("{}", cut(&e, 300));
    }
    // Not followed: the token would go along to wherever it points.
    ensure!(!out.stdout.starts_with(b"3"), "the address redirects elsewhere: use the final one");
    Ok(())
}

struct Sender {
    t: Target,
    /// The last record this target has.
    seen: u64,
    file: PathBuf,
    next: Instant,
    wait: Duration,
    /// Messages without records: core fell silent, or is back.
    notes: Vec<Message>,
}

impl Sender {
    fn keep(&self) {
        let tmp = self.file.with_extension("tmp");
        if let Err(e) = std::fs::write(&tmp, self.seen.to_string()).and_then(|()| std::fs::rename(&tmp, &self.file)) {
            eprintln!("vigil-alerts: {}: {e}", self.file.display());
        }
    }

    /// Sends and says when the next one may go.
    fn send(&mut self, host: &str, m: &Message, pause: Duration) -> bool {
        match send(&self.t, host, m) {
            Ok(()) => {
                if self.wait > Duration::ZERO {
                    eprintln!("vigil-alerts: {}: reached again", self.t.name);
                }
                (self.wait, self.next) = (Duration::ZERO, Instant::now() + pause);
                true
            }
            Err(e) => {
                if self.wait.is_zero() {
                    eprintln!("vigil-alerts: {}: {e:#}; trying again", self.t.name);
                }
                self.wait = (self.wait * 2).clamp(Duration::from_secs(15), RETRY_MAX);
                self.next = Instant::now() + self.wait;
                false
            }
        }
    }
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").map(|h| h.trim().to_string()).unwrap_or_else(|_| "?".into())
}

fn name_of(a: &Alerts) -> String {
    let h = if a.host.is_empty() { hostname() } else { a.host.clone() };
    // Goes into headers.
    cut(&h.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').collect::<String>(), 64)
}

pub fn load(file: &Path) -> Result<Alerts> {
    // The service gets the file from systemd: only root can read it.
    let given = std::env::var_os("CREDENTIALS_DIRECTORY").map(|d| PathBuf::from(d).join("alerts.toml")).filter(|p| p.exists());
    let p = given.as_deref().unwrap_or(file);
    parse(&std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?).with_context(|| format!("{}", file.display()))
}

/// Sends a test message to every target; the results, one line each.
pub fn test(a: &Alerts) -> (bool, Vec<String>) {
    let host = name_of(a);
    let m = say(&host, if a.language == "tr" { "Deneme: uyarılar buraya gelecek." } else { "Test: alerts will arrive here." }, false);
    let r: Vec<(String, Result<()>)> = a.target.iter().map(|t| (t.name.clone(), send(t, &host, &m))).collect();
    (r.iter().all(|r| r.1.is_ok()), r.into_iter().map(|(n, r)| r.map_or_else(|e| format!("{n}: {e:#}"), |()| format!("{n}: sent"))).collect())
}

/// Returns only when there is nothing to do.
pub fn run(c: &Client, a: Alerts) -> Result<()> {
    if a.target.is_empty() {
        println!("vigil-alerts: no [[target]] in {FILE}");
        return Ok(());
    }
    let host = name_of(&a);
    let tr = a.language == "tr";
    let dir = std::env::var_os("STATE_DIRECTORY").map(PathBuf::from).unwrap_or_else(|| DATA.into());
    let last_seq = || {
        c.request(&ToCore::Status).ok()?.into_iter().find_map(|m| if let FromCore::Status { status } = m { Some(status.last_seq) } else { None })
    };
    // The first start tells what comes, not what was.
    let first = loop {
        if let Some(s) = last_seq() {
            break s;
        }
        std::thread::sleep(POLL);
    };
    let mut to: Vec<Sender> = a
        .target
        .iter()
        .map(|t| {
            let file = dir.join(&t.name);
            let seen = std::fs::read_to_string(&file).ok().and_then(|s| s.trim().parse().ok());
            // A new log (a purge) begins at 1 again.
            let mut s = Sender { t: t.clone(), seen: seen.filter(|s| *s <= first).unwrap_or(first), file, next: Instant::now(), wait: Duration::ZERO, notes: Vec::new() };
            if let Some(had) = seen.filter(|had| *had > first && t.kind != Kind::Ping) {
                s.notes.push(shorter(&host, tr, had, first));
            }
            s.keep();
            s
        })
        .collect();
    println!("vigil-alerts: {} targets", to.len());
    let mut answered = Instant::now();
    let mut silent = false;
    loop {
        std::thread::sleep(POLL);
        let last = last_seq();
        let note = |to: &mut Vec<Sender>, en: &str, tu: &str, urgent| to.iter_mut().filter(|s| s.t.kind != Kind::Ping).for_each(|s| s.notes.push(say(&host, if tr { tu } else { en }, urgent)));
        match last {
            Some(_) => {
                answered = Instant::now();
                if std::mem::take(&mut silent) {
                    note(&mut to, "Vigil answers again.", "Vigil yeniden yanıt veriyor.", false);
                }
            }
            None if !silent && answered.elapsed().as_secs() >= a.silent_seconds.max(5) => {
                silent = true;
                note(&mut to, "Vigil does not answer. If you did not stop it, look at this machine now.", "Vigil yanıt vermiyor. Siz durdurmadıysanız bu makineye hemen bakın.", true);
            }
            None => {}
        }
        let mut read: Option<Vec<Value>> = None;
        for s in to.iter_mut().filter(|s| s.next <= Instant::now()) {
            if s.t.kind == Kind::Ping {
                if last.is_some() {
                    s.send(&host, &say(&host, "", false), Duration::from_secs(s.t.every_minutes * 60));
                }
                continue;
            }
            if let Some(m) = s.notes.first().cloned() {
                if s.send(&host, &m, Duration::ZERO) {
                    s.notes.remove(0);
                }
                continue;
            }
            let Some(last) = last.filter(|l| *l != s.seen) else { continue };
            if last < s.seen {
                s.notes.push(shorter(&host, tr, s.seen, last));
                s.seen = 0;
                s.keep();
                continue;
            }
            let records = read.get_or_insert_with(|| {
                let r = c.request(&ToCore::Decisions { limit: RECORDS, follow: false }).unwrap_or_default();
                r.into_iter().filter_map(|m| if let FromCore::Decision { record } = m { Some(record) } else { None }).collect()
            });
            let seq = |r: &Value| r["seq"].as_u64().unwrap_or(0);
            let new: Vec<Value> = records.iter().filter(|r| seq(r) > s.seen).cloned().collect();
            let (Some(from), Some(end)) = (new.iter().map(seq).min(), new.iter().map(seq).max()) else { continue };
            let sent = match message(&a, &host, &new, from - s.seen - 1) {
                Some(m) => s.send(&host, &m, PAUSE),
                None => true,
            };
            if sent {
                s.seen = end;
                s.keep();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(kind: &str, more: &str) -> Alerts {
        parse(&format!("[[target]]\nname = \"a\"\nkind = \"{kind}\"\n{more}\n")).unwrap()
    }

    fn decision(seq: u64, sev: &str, text: &str) -> Value {
        json!({ "kind": "decision", "seq": seq, "case_id": 7, "verdict": { "severity": sev }, "signals": [{ "id": "r", "severity": sev }], "summary": { "en": text, "tr": text } })
    }

    #[test]
    fn the_shipped_file_sends_nothing_and_its_examples_are_valid() {
        let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/etc/alerts.toml")).unwrap();
        assert!(parse(&text).unwrap().target.is_empty());
        let on: String = text.lines().map(|l| l.strip_prefix("#: ").unwrap_or(l)).map(|l| format!("{l}\n")).collect();
        assert_eq!(parse(&on).unwrap().target.len(), 7);
    }

    #[test]
    fn bad_targets_are_refused_and_secrets_are_not_shown() {
        for bad in ["kind = \"ntfy\"\nurl = \"http://x/y\"", "kind = \"ntfy\"\nurl = \"file:///etc/passwd\"", "kind = \"ntfy\"", "kind = \"telegram\"\ntoken = \"1:a\"", "kind = \"mail\"\nurl = \"smtp://m\"\nfrom = \"a@b\"\nto = \"x@y, z@y\"", "kind = \"ntfy\"\nurl = \"https://x/\\ny\"", "kind = \"ping\"\nurl = \"https://x\"\nevery_minutes = 0"] {
            assert!(parse(&format!("[[target]]\nname = \"a\"\n{bad}\n")).is_err(), "{bad}");
        }
        let e = format!("{:#}", parse("[[target]]\nname = \"a\"\nkind = \"ntfy\"\ntoken = SECRET\n").unwrap_err());
        assert!(e.contains("line 4") && !e.contains("SECRET"), "{e}");
    }

    #[test]
    fn a_message_holds_what_the_owner_asked_for() {
        let mut a = target("ntfy", "url = \"https://x/y\"");
        let mut r = vec![decision(1, "medium", "small"), json!({"kind": "alarm", "alarm": "x", "seq": 2, "summary": {"en": "lost\u{1b}[31m", "tr": "k"}}), json!({"kind": "undo", "seq": 3})];
        let m = message(&a, "web1", &r, 0).unwrap();
        assert!(m.text.starts_with("Alarm: lost\\x1b") && !m.text.contains("small") && !m.urgent, "{m:?}");
        assert_eq!(m.records.len(), 1);
        r.extend((4..30).map(|i| decision(i, "critical", &format!("n{}", i / 2))));
        let m = message(&a, "web1", &r, 5).unwrap();
        assert!(m.urgent && m.text.contains("Critical (case 7): n3 ×2") && m.text.contains("More: 13"), "{m:?}");
        assert!(!m.text.contains("verify"), "no hash, no line");
        r.last_mut().unwrap()["prev_hash"] = "ab".repeat(32).into();
        assert!(message(&a, "web1", &r, 5).unwrap().text.contains("vigil decisions verify 28:abababababababab"), "{r:?}");
        a.min_severity = Severity::Medium;
        a.language = "tr".into();
        assert!(message(&a, "web1", &r[..1], 0).unwrap().text.starts_with("Orta (vaka 7): small"));
        a.changes = false;
        assert_eq!(message(&a, "web1", &[json!({"kind": "mode_change", "seq": 1})], 0), None);
    }

    #[test]
    fn each_target_gets_its_form() {
        let m = Message { title: "Vigil: h".into(), text: "a \"b\" <!channel>\n.\nc".into(), urgent: true, records: vec![json!({"seq": 1})] };
        let make = |a: &Alerts| request(&a.target[0], "h", &m, "D");
        let (c, b) = make(&target("ntfy", "url = \"https://n/t\"\ntoken = \"tk\""));
        assert!(c.contains("header = \"Title: Vigil: h\"\n") && c.contains("Priority: 5") && c.contains("Bearer tk") && c.contains("data-binary = \"@-\"") && b.starts_with("a \"b\""), "{c}");
        let (_, b) = make(&target("slack", "url = \"https://s/t\""));
        assert!(b.contains("&lt;!channel&gt;"), "{b}");
        let (c, b) = make(&target("telegram", "token = \"1:ab\"\nchat = \"-5\""));
        assert!(c.contains("url = \"https://api.telegram.org/bot1:ab/sendMessage\"") && serde_json::from_str::<Value>(&b).unwrap()["chat_id"] == "-5", "{c}");
        let (_, b) = make(&target("webhook", "url = \"https://s/t\""));
        assert_eq!(serde_json::from_str::<Value>(&b).unwrap()["records"][0]["seq"], 1);
        let (c, b) = make(&target("mail", "url = \"smtp://m:587\"\nfrom = \"v@h\"\nto = \"me@h\"\nuser = \"u\"\npassword = \"p\\\"q\""));
        assert!(c.contains("user = \"u:p\\\"q\"") && c.contains("ssl-reqd") && b.contains("\r\n..\r\nc\r\n"), "{c}{b}");
        let (c, b) = make(&target("ping", "url = \"https://hc/x\""));
        assert!(!c.contains("data-binary") && b.is_empty());
    }
}
