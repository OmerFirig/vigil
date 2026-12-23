// SPDX-License-Identifier: Apache-2.0
//! `vigil settings apply`: the desktop app's one way to change mode,
//! profile, ceiling and per-rule behaviour. It runs as root (through
//! pkexec) and reads a small JSON document from stdin. Rule choices live in
//! one file, `rules.d/90-gui.toml`; core reads it again without a restart.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use vigil_proto::ipc::{FromCore, Mode, RuleInfo, ToCore, OPTIONS};

/// The file the desktop app owns, relative to the configuration directory.
pub const GUI_FILE: &str = "rules.d/90-gui.toml";
const GUI_NAME: &str = "90-gui.toml";
const GUI_TMP: &str = "90-gui.toml.tmp";

/// Largest settings document read from stdin.
pub const MAX_INPUT: usize = 64 * 1024;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuleChoice {
    /// The shipped behaviour (the GUI file no longer names the rule).
    Default,
    NotifyOnly,
    Off,
}

/// What the owner changed; absent fields stay as they are.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SettingsChange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ceiling: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rules: BTreeMap<String, RuleChoice>,
    /// `vigil_proto::ipc::OPTIONS`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, String>,
}

fn choice_name(c: RuleChoice) -> &'static str {
    match c {
        RuleChoice::Default => "default",
        RuleChoice::NotifyOnly => "notify_only",
        RuleChoice::Off => "off",
    }
}

/// The change as command arguments (`mode=shadow rule:x=off`), so that the
/// polkit dialog shows exactly what the password allows.
pub fn to_args(ch: &SettingsChange) -> Vec<String> {
    let one = |k: &str, v: &Option<String>| v.as_ref().map(|v| format!("{k}={v}"));
    let mut out: Vec<String> = [one("mode", &ch.mode), one("profile", &ch.profile), one("ceiling", &ch.ceiling)].into_iter().flatten().collect();
    out.extend(ch.options.iter().map(|(k, v)| format!("{k}={v}")));
    out.extend(ch.rules.iter().map(|(id, c)| format!("rule:{id}={}", choice_name(*c))));
    out
}

pub fn from_args(args: &[String]) -> Result<SettingsChange> {
    let mut ch = SettingsChange::default();
    for a in args {
        let (k, v) = a.split_once('=').with_context(|| format!("{a:?} is not KEY=VALUE"))?;
        let slot = match k {
            "mode" => &mut ch.mode,
            "profile" => &mut ch.profile,
            "ceiling" => &mut ch.ceiling,
            o if OPTIONS.contains(&o) => {
                if ch.options.insert(o.into(), v.into()).is_some() {
                    bail!("{k} is given twice");
                }
                continue;
            }
            _ => {
                let id = k.strip_prefix("rule:").with_context(|| format!("unknown setting {k:?} (mode, profile, ceiling, {} or rule:<id>)", OPTIONS.join(", ")))?;
                let c = [RuleChoice::Default, RuleChoice::NotifyOnly, RuleChoice::Off].into_iter().find(|c| choice_name(*c) == v);
                let c = c.with_context(|| format!("unknown choice {v:?} for {id} (default, notify_only or off)"))?;
                // The dialog may show only the start of a long line: a later
                // argument must not silently replace an earlier one.
                if ch.rules.insert(id.into(), c).is_some() {
                    bail!("{k} is given twice");
                }
                continue;
            }
        };
        if slot.replace(v.into()).is_some() {
            bail!("{k} is given twice");
        }
    }
    Ok(ch)
}

/// Reads at most [`MAX_INPUT`] bytes of JSON.
pub fn parse_change(r: impl Read) -> Result<SettingsChange> {
    let mut buf = Vec::new();
    r.take(MAX_INPUT as u64 + 1).read_to_end(&mut buf).context("reading the settings")?;
    if buf.len() > MAX_INPUT {
        bail!("the settings are larger than 64 KiB");
    }
    serde_json::from_slice(&buf).context("the settings are not valid")
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct GuiRules {
    #[serde(default)]
    disable: Vec<String>,
    #[serde(default)]
    notify_only: Vec<String>,
}

/// The new content of the GUI file: `current` with `change` applied. Every
/// id must be a rule core knows. An empty result means "no file".
pub fn gui_file(current: &str, known: &[RuleInfo], change: &BTreeMap<String, RuleChoice>) -> Result<String> {
    let cur: GuiRules = toml::from_str(current).with_context(|| format!("reading {GUI_FILE}"))?;
    let mut map: BTreeMap<String, RuleChoice> = BTreeMap::new();
    for id in cur.disable {
        map.insert(id, RuleChoice::Off);
    }
    for id in cur.notify_only {
        map.insert(id, RuleChoice::NotifyOnly);
    }
    for (id, c) in change {
        if !known.iter().any(|r| &r.id == id) {
            bail!("unknown rule {id:?}");
        }
        match c {
            RuleChoice::Default => map.remove(id),
            other => map.insert(id.clone(), *other),
        };
    }
    let pick = |want: RuleChoice| map.iter().filter(|(_, c)| **c == want).map(|(id, _)| format!("{id:?}")).collect::<Vec<_>>();
    let (off, notify) = (pick(RuleChoice::Off), pick(RuleChoice::NotifyOnly));
    if off.is_empty() && notify.is_empty() {
        return Ok(String::new());
    }
    let mut out = String::from("# Written by vigil-gui (vigil settings apply). \n# The next change from the app replaces this file: keep comments and own\n# rules in another file of this directory.\n");
    if !off.is_empty() {
        out.push_str(&format!("disable = [{}]\n", off.join(", ")));
    }
    if !notify.is_empty() {
        out.push_str(&format!("notify_only = [{}]\n", notify.join(", ")));
    }
    Ok(out)
}

/// "warning:" lines for each requested rule whose state after the reload
/// is not the one asked for: another rules.d file decides it (review I4).
pub fn mismatches(after: &[RuleInfo], change: &BTreeMap<String, RuleChoice>) -> Vec<String> {
    change
        .iter()
        .filter_map(|(id, c)| {
            let want = choice_name(*c);
            let r = after.iter().find(|r| &r.id == id)?;
            (r.state != want).then(|| format!("warning: rule {} is {}, not {want}: {} sets it", r.id, r.state, r.source))
        })
        .collect()
}

fn check(replies: Vec<FromCore>, what: &str) -> Result<Vec<FromCore>> {
    if let Some(FromCore::Error { message }) = replies.iter().find(|r| matches!(r, FromCore::Error { .. })) {
        bail!("{what}: {message}");
    }
    Ok(replies)
}

fn cstr(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| anyhow!("NUL in {s:?}"))
}

/// Opens a directory without following any symlink on the way.
fn open_dir(path: &Path) -> Result<File> {
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| anyhow!("NUL in {}", path.display()))?;
    // SAFETY: open_how is plain data; zero is valid for every field.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: NUL-terminated path and an open_how of the size passed.
    let fd = unsafe { libc::syscall(libc::SYS_openat2, libc::AT_FDCWD, c.as_ptr(), &how as *const libc::open_how, std::mem::size_of::<libc::open_how>()) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("opening {} (symlinks are not followed)", path.display()));
    }
    // SAFETY: a new fd owned here.
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

/// `rules.d` below `etc`, created when missing; it must belong to the
/// caller (root) and not be writable by others.
fn rules_dir(etc: &Path) -> Result<File> {
    let dir = etc.join("rules.d");
    let c = CString::new(dir.as_os_str().as_bytes())?;
    // SAFETY: NUL-terminated path.
    if unsafe { libc::mkdir(c.as_ptr(), 0o755) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(e).with_context(|| format!("creating {}", dir.display()));
        }
    }
    let d = open_dir(&dir)?;
    // SAFETY: zeroed stat is a valid out-buffer.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid fd and out-buffer.
    if unsafe { libc::fstat(d.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error()).context("fstat rules.d");
    }
    // SAFETY: geteuid has no preconditions.
    if st.st_uid != unsafe { libc::geteuid() } || st.st_mode & 0o022 != 0 {
        bail!("{} must belong to root and not be writable by others", dir.display());
    }
    Ok(d)
}

fn read_at(dir: &File, name: &str) -> Result<Option<String>> {
    let c = cstr(name)?;
    // SAFETY: valid dir fd, NUL-terminated name.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return if e.kind() == std::io::ErrorKind::NotFound { Ok(None) } else { Err(e).with_context(|| format!("reading {name}")) };
    }
    // SAFETY: a new fd owned here.
    let mut f = unsafe { File::from_raw_fd(fd) };
    let mut s = String::new();
    Read::by_ref(&mut f).take(MAX_INPUT as u64 + 1).read_to_string(&mut s)?;
    if s.len() > MAX_INPUT {
        bail!("{name} is larger than 64 KiB");
    }
    Ok(Some(s))
}

/// Replaces `name` atomically; an empty `text` removes it.
fn write_at(dir: &File, name: &str, text: &str) -> Result<()> {
    let (c, tmp) = (cstr(name)?, cstr(GUI_TMP)?);
    if text.is_empty() {
        // SAFETY: valid dir fd, NUL-terminated name.
        if unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), 0) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(e).with_context(|| format!("removing {name}"));
            }
        }
        return sync_dir(dir);
    }
    // SAFETY: valid dir fd, NUL-terminated name.
    unsafe { libc::unlinkat(dir.as_raw_fd(), tmp.as_ptr(), 0) };
    // SAFETY: valid dir fd, NUL-terminated name; O_EXCL never follows a link.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), tmp.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o644) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("creating {GUI_TMP}"));
    }
    // SAFETY: a new fd owned here.
    let mut f = unsafe { File::from_raw_fd(fd) };
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    // SAFETY: valid dir fds and NUL-terminated names.
    if unsafe { libc::renameat(dir.as_raw_fd(), tmp.as_ptr(), dir.as_raw_fd(), c.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("replacing {name}"));
    }
    sync_dir(dir)
}

/// Makes a rename or removal last through a power cut. `dir` is an O_PATH
/// descriptor, which cannot be synced itself.
fn sync_dir(dir: &File) -> Result<()> {
    // SAFETY: valid dir fd, NUL-terminated name.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c".".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("opening rules.d");
    }
    // SAFETY: a new fd owned here.
    unsafe { File::from_raw_fd(fd) }.sync_all().context("syncing rules.d")
}

/// Applies `change` in order: mode, profile, ceiling, then the rule file
/// and a reload. Stops at the first error; a failed reload puts the old
/// rule file back. Returns lines for the owner.
pub fn apply(send: &mut dyn FnMut(ToCore) -> Result<Vec<FromCore>>, etc: &Path, change: &SettingsChange) -> Result<Vec<String>> {
    let mut out = Vec::new();
    if let Some(m) = &change.mode {
        let mode = match m.as_str() {
            "shadow" => Mode::Shadow,
            "enforce" => Mode::Enforce,
            other => bail!("unknown mode {other:?} (shadow or enforce)"),
        };
        check(send(ToCore::SetMode { mode })?, "mode")?;
        out.push(format!("mode: {m}"));
    }
    if let Some(p) = &change.profile {
        check(send(ToCore::SetProfile { profile: p.clone() })?, "profile")?;
        out.push(format!("profile: {p}"));
    }
    if let Some(c) = &change.ceiling {
        check(send(ToCore::SetCeiling { ceiling: c.clone() })?, "ceiling")?;
        out.push(format!("ceiling: {c}"));
    }
    for (name, value) in &change.options {
        check(send(ToCore::SetOption { name: name.clone(), value: value.clone() })?, name)?;
        out.push(format!("{name}: {value}"));
    }
    if change.rules.is_empty() {
        return Ok(out);
    }
    let known = match check(send(ToCore::Rules)?, "rules")?.into_iter().next() {
        Some(FromCore::Rules { rules }) => rules,
        other => bail!("core sent no rule list: {other:?}"),
    };
    let dir = rules_dir(etc)?;
    let old = read_at(&dir, GUI_NAME)?;
    let new = gui_file(old.as_deref().unwrap_or(""), &known, &change.rules)?;
    write_at(&dir, GUI_NAME, &new)?;
    if let Err(e) = send(ToCore::ReloadRules).and_then(|r| check(r, "reloading the rules")) {
        write_at(&dir, GUI_NAME, old.as_deref().unwrap_or("")).context("putting the old rule file back")?;
        return Err(e);
    }
    out.push(format!("rules: {} changed, core reloaded", change.rules.len()));
    match check(send(ToCore::Rules)?, "rules")?.into_iter().next() {
        Some(FromCore::Rules { rules }) => out.extend(mismatches(&rules, &change.rules)),
        _ => out.push("warning: could not read the rules back from core".into()),
    }
    Ok(out)
}
