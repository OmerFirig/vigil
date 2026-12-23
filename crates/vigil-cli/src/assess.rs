// SPDX-License-Identifier: Apache-2.0
//! Install-time compromise assessment (`vigil assess`, spec 2B): signs that
//! the machine was compromised before Vigil started. Read-only and bounded;
//! never follows symlinks while walking directories.

use crate::render::escape_untrusted;
use regex::Regex;
use serde::Serialize;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

const MAX_PROCS: usize = 4096;
const MAX_FILE: u64 = 64 * 1024;
const MAX_ENTRIES: usize = 10_000;
const MAX_DEPTH: usize = 3;
const RECENT: Duration = Duration::from_secs(7 * 86_400);
const TEMP_DIRS: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/"];

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct AssessFinding {
    pub id: &'static str,
    pub severity: &'static str,
    pub title_en: String,
    pub title_tr: String,
    /// Where it was found (untrusted text: escape before printing).
    pub evidence: String,
}

pub(crate) fn finding(id: &'static str, severity: &'static str, en: &str, tr: &str, evidence: String) -> AssessFinding {
    AssessFinding { id, severity, title_en: en.into(), title_tr: tr.into(), evidence }
}

/// Reads at most `MAX_FILE` bytes of a regular file. Never follows a
/// symlink, never blocks on a FIFO (review M2: a user can swap a file in
/// their home for either between a check and the open).
fn read_small(p: &Path) -> Option<String> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p).ok()?;
    if !f.metadata().ok()?.file_type().is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.take(MAX_FILE).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// `rel` ("/etc/passwd") under `root`.
pub(crate) fn at(root: &Path, rel: &str) -> PathBuf {
    root.join(rel.trim_start_matches('/'))
}

/// Regular files below `dir`, at most `MAX_DEPTH` deep, symlinks never followed.
fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > MAX_DEPTH || out.len() >= MAX_ENTRIES {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        if out.len() >= MAX_ENTRIES {
            return;
        }
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            walk(&e.path(), depth + 1, out);
        } else if ft.is_file() {
            out.push(e.path());
        }
    }
}

/// True when no component of `p` below `root` is a symlink (a user's
/// `~/.config` may point anywhere).
fn no_symlinks_below(root: &Path, p: &Path) -> bool {
    let Ok(rel) = p.strip_prefix(root) else { return false };
    let mut cur = root.to_path_buf();
    for c in rel.components() {
        cur.push(c);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => return false,
            Ok(_) => {}
            Err(_) => return true, // missing: nothing to read
        }
    }
    true
}

fn files_in(dir: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    walk(dir, 0, &mut v);
    v.sort();
    v
}

/// [`files_in`] of `dir`, or nothing when a component of `dir` is a symlink.
fn files_under(root: &Path, dir: &Path) -> Vec<PathBuf> {
    if no_symlinks_below(root, dir) {
        files_in(dir)
    } else {
        Vec::new()
    }
}

fn homes(root: &Path) -> Vec<PathBuf> {
    let mut v = vec![at(root, "/root")];
    for base in ["/home", "/var/home"] {
        if let Ok(rd) = std::fs::read_dir(at(root, base)) {
            for e in rd.flatten() {
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    v.push(e.path());
                }
            }
        }
    }
    v.sort();
    v
}

pub(crate) fn shown(root: &Path, p: &Path) -> String {
    match p.strip_prefix(root) {
        Ok(r) => format!("/{}", r.display()),
        Err(_) => p.display().to_string(),
    }
}

struct Patterns {
    download_to_shell: Regex,
    base64_to_shell: Regex,
    base64_decode: Regex,
    temp_path: Regex,
    redirection: Regex,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        download_to_shell: Regex::new(r"\b(curl|wget|fetch)\b[^|;&\n]*\|\s*(\S*/)?(ba|da|z|k)?sh\b").expect("regex"),
        base64_to_shell: Regex::new(r"base64\s+(-d|--decode|-D)[^|\n]*\|\s*(\S*/)?(ba|da|z|k)?sh\b").expect("regex"),
        base64_decode: Regex::new(r"base64\s+(-d|--decode|-D)\b").expect("regex"),
        temp_path: Regex::new(r#"(^|[\s'"=;:(])(/tmp|/var/tmp|/dev/shm)/"#).expect("regex"),
        redirection: Regex::new(r"\d*(>>?|<)&?\s*\S+").expect("regex"),
    })
}

fn bad_line(line: &str, cron: bool) -> bool {
    let p = patterns();
    let l = line.trim();
    if l.is_empty() || l.starts_with('#') {
        return false;
    }
    // Output redirections name files, not programs (`> /tmp/backup.log`):
    // left out of the temp-path check only (`>& /dev/tcp/` stays a shell).
    let no_redirs = p.redirection.replace_all(l, " ");
    l.contains("/dev/tcp/")
        || l.contains("/dev/udp/")
        || p.download_to_shell.is_match(l)
        || p.base64_to_shell.is_match(l)
        || (cron && (p.base64_decode.is_match(l) || p.temp_path.is_match(&no_redirs)))
}

fn ld_preload(root: &Path, out: &mut Vec<AssessFinding>) {
    let Some(text) = read_small(&at(root, "/etc/ld.so.preload")) else { return };
    let libs: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
    if !libs.is_empty() {
        out.push(finding(
            "ld_preload",
            "high",
            "/etc/ld.so.preload loads a library into every program (a common rootkit trick)",
            "/etc/ld.so.preload her programa bir kütüphane yüklüyor (yaygın bir rootkit yöntemi)",
            format!("/etc/ld.so.preload: {}", libs.join(" ")),
        ));
    }
}

fn extra_uid0(root: &Path, out: &mut Vec<AssessFinding>) {
    let Some(text) = read_small(&at(root, "/etc/passwd")) else { return };
    for l in text.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 3 && f[2] == "0" && f[0] != "root" {
            out.push(finding(
                "extra_uid0",
                "critical",
                "An account other than root has user id 0 (full root rights)",
                "root dışında bir hesabın kullanıcı kimliği 0 (tam root yetkisi)",
                format!("/etc/passwd: {}", f[0]),
            ));
        }
    }
}

fn processes(root: &Path, out: &mut Vec<AssessFinding>) {
    let Ok(rd) = std::fs::read_dir(at(root, "/proc")) else { return };
    let mut pids: Vec<u32> = rd.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
    pids.sort_unstable();
    pids.truncate(MAX_PROCS);
    for pid in pids {
        let dir = at(root, &format!("/proc/{pid}"));
        // Kernel threads have no executable.
        let Ok(exe) = std::fs::read_link(dir.join("exe")) else { continue };
        let exe = exe.to_string_lossy().into_owned();
        let argv0 = read_small(&dir.join("cmdline")).and_then(|c| c.split('\0').next().map(String::from)).unwrap_or_default();
        let deleted = exe.strip_suffix(" (deleted)");
        let memfd = exe.starts_with("/memfd:");
        // AppImages run from their own read-only FUSE mount under /tmp.
        if exe.starts_with("/tmp/.mount_") {
            continue;
        }
        let in_temp = |p: &str| TEMP_DIRS.iter().any(|d| p.starts_with(d));
        match deleted {
            // An upgrade replaced the file of a running program (packages,
            // rustup or self-updating tools in a home).
            Some(path) if !memfd && !in_temp(path) && at(root, path).is_file() => out.push(finding(
                "upgraded_exe_running",
                "low",
                "A program still runs from a file that an upgrade replaced (restart it to use the new version)",
                "Bir program, güncellemenin değiştirdiği eski dosyasından çalışıyor (yeni sürüm için yeniden başlatın)",
                format!("pid {pid}: {exe}"),
            )),
            Some(path) if !memfd && !in_temp(path) => out.push(finding(
                "deleted_exe_running",
                "medium",
                "A program runs from a file that was deleted and not replaced",
                "Bir program silinmiş ve yerine bir şey konmamış bir dosyadan çalışıyor",
                format!("pid {pid}: {exe}"),
            )),
            _ => {}
        }
        let temp_deleted = deleted.is_some_and(in_temp);
        if memfd || temp_deleted || TEMP_DIRS.iter().any(|d| exe.starts_with(d)) {
            out.push(finding(
                "temp_exe_running",
                "high",
                "A process runs from a temporary directory, a deleted file or memory",
                "Bir süreç geçici bir dizinden, silinmiş bir dosyadan ya da bellekten çalışıyor",
                format!("pid {pid}: {exe}"),
            ));
        }
        let a = argv0.trim();
        if a.starts_with('[') && a.ends_with(']') {
            out.push(finding(
                "kthread_disguise",
                "critical",
                "A program is named like a kernel thread to hide",
                "Bir program gizlenmek için çekirdek iş parçacığı gibi adlandırılmış",
                format!("pid {pid}: {a} is {exe}"),
            ));
        }
    }
}

fn cron(root: &Path, out: &mut Vec<AssessFinding>) {
    let mut files = vec![at(root, "/etc/crontab"), at(root, "/etc/anacrontab")];
    for d in ["/etc/cron.d", "/var/spool/cron", "/var/spool/cron/crontabs"] {
        files.extend(files_under(root, &at(root, d)));
    }
    files.sort();
    files.dedup();
    for f in files {
        let Some(text) = read_small(&f) else { continue };
        for l in text.lines().filter(|l| bad_line(l, true)) {
            out.push(finding(
                "suspicious_cron",
                "high",
                "A scheduled job runs from a temporary directory, decodes or downloads code, or opens a network shell",
                "Zamanlanmış bir görev geçici dizinden çalışıyor, kod çözüyor/indiriyor ya da ağ kabuğu açıyor",
                format!("{}: {}", shown(root, &f), l.trim()),
            ));
        }
    }
}

fn units(root: &Path, out: &mut Vec<AssessFinding>) {
    let mut files = files_under(root, &at(root, "/etc/systemd/system"));
    for h in homes(root) {
        files.extend(files_under(root, &h.join(".config/systemd/user")));
    }
    for f in files {
        let Some(text) = read_small(&f) else { continue };
        for l in text.lines() {
            let t = l.trim();
            let Some((key, val)) = t.split_once('=') else { continue };
            if !key.trim().starts_with("Exec") {
                continue;
            }
            let v = val.trim_start_matches(['-', '@', '+', '!', ':']);
            // The program a unit starts, not its arguments (`rm -f /tmp/x`).
            let exe = v.split_whitespace().next().unwrap_or("");
            let temp = TEMP_DIRS.iter().any(|d| exe.starts_with(d));
            if temp || bad_line(v, false) {
                out.push(finding(
                    "suspicious_unit",
                    "high",
                    "A systemd unit starts a program from a temporary directory or pipes a download into a shell",
                    "Bir systemd birimi geçici dizinden program başlatıyor ya da indirdiğini kabuğa veriyor",
                    format!("{}: {t}", shown(root, &f)),
                ));
            }
        }
    }
}

fn shell_rc(root: &Path, out: &mut Vec<AssessFinding>) {
    let mut files = vec![at(root, "/etc/profile"), at(root, "/etc/bash.bashrc"), at(root, "/etc/bashrc"), at(root, "/etc/zsh/zshrc")];
    files.extend(files_under(root, &at(root, "/etc/profile.d")));
    for h in homes(root) {
        for n in [".bashrc", ".profile", ".bash_profile", ".bash_login", ".zshrc", ".zprofile"] {
            files.push(h.join(n));
        }
    }
    for f in files {
        // A planted symlink is not followed.
        if std::fs::symlink_metadata(&f).map(|m| !m.file_type().is_file()).unwrap_or(true) {
            continue;
        }
        let Some(text) = read_small(&f) else { continue };
        for l in text.lines().filter(|l| bad_line(l, false)) {
            out.push(finding(
                "suspicious_shell_rc",
                "high",
                "A shell start file opens a network shell or runs downloaded or decoded code",
                "Bir kabuk başlangıç dosyası ağ kabuğu açıyor ya da indirilen/çözülen kodu çalıştırıyor",
                format!("{}: {}", shown(root, &f), l.trim()),
            ));
        }
    }
}

fn temp_setuid(root: &Path, out: &mut Vec<AssessFinding>) {
    for d in TEMP_DIRS {
        for f in files_under(root, &at(root, d.trim_end_matches('/'))) {
            let Ok(m) = std::fs::symlink_metadata(&f) else { continue };
            if m.permissions().mode() & 0o6000 != 0 {
                out.push(finding(
                    "temp_setuid",
                    "high",
                    "A setuid or setgid file sits in a temporary directory",
                    "Geçici bir dizinde setuid ya da setgid bir dosya var",
                    shown(root, &f),
                ));
            }
        }
    }
}

fn authorized_keys(root: &Path, now: SystemTime, out: &mut Vec<AssessFinding>) {
    for h in homes(root) {
        for n in [".ssh/authorized_keys", ".ssh/authorized_keys2"] {
            let f = h.join(n);
            let Ok(m) = std::fs::symlink_metadata(&f) else { continue };
            let changed = SystemTime::UNIX_EPOCH + Duration::from_secs(m.mtime().max(m.ctime()).max(0) as u64);
            if now.duration_since(changed).is_ok_and(|age| age < RECENT) {
                out.push(finding(
                    "recent_authorized_keys",
                    "low",
                    "SSH authorized keys changed in the last 7 days (check that you added them)",
                    "SSH yetkili anahtarları son 7 günde değişmiş (sizin eklediğinizi kontrol edin)",
                    shown(root, &f),
                ));
            }
        }
    }
}

/// Runs every check against the system mounted at `root` ("/" normally).
pub fn assess(root: &Path, now: SystemTime) -> Vec<AssessFinding> {
    let mut out = Vec::new();
    ld_preload(root, &mut out);
    extra_uid0(root, &mut out);
    processes(root, &mut out);
    cron(root, &mut out);
    units(root, &mut out);
    shell_rc(root, &mut out);
    temp_setuid(root, &mut out);
    authorized_keys(root, now, &mut out);
    out.extend(crate::hidden::look(root));
    out
}

/// 0 nothing found, 1 only low or medium findings, 2 any high or critical.
pub fn exit_code(f: &[AssessFinding]) -> i32 {
    if f.iter().any(|x| matches!(x.severity, "high" | "critical")) {
        2
    } else if f.is_empty() {
        0
    } else {
        1
    }
}

pub fn render(f: &[AssessFinding], turkish: bool) -> String {
    if f.is_empty() {
        return if turkish { "Önceden sızıldığına dair iz bulunmadı.\n".into() } else { "No signs of an earlier compromise were found.\n".into() };
    }
    let mut out = String::new();
    let order = ["critical", "high", "medium", "low"];
    let mut sorted: Vec<&AssessFinding> = f.iter().collect();
    sorted.sort_by_key(|x| order.iter().position(|o| *o == x.severity).unwrap_or(9));
    for x in sorted {
        let title = if turkish { &x.title_tr } else { &x.title_en };
        out.push_str(&format!("[{}] {} ({})\n    {}\n", x.severity, title, x.id, escape_untrusted(&x.evidence)));
    }
    out.push_str(if turkish {
        "Bunlar yalnızca bildirilir; Vigil hiçbir şeyi değiştirmedi. Her satırı kontrol edin.\n"
    } else {
        "These are only reported; Vigil changed nothing. Check each line.\n"
    });
    out
}
