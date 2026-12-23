// SPDX-License-Identifier: Apache-2.0
//! System programs that are not what their package brought: a patched `sshd`,
//! a PAM module that takes one more password, a `ps` that leaves something
//! out. Compared with the checksums the package manager keeps (pacman, dpkg,
//! rpm). Whoever is root can change those too; most do not.

use crate::assess::{at, finding, shown, AssessFinding};
use sha2::Digest;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

/// What a package says about a file.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Owned {
    /// Hexadecimal; its length tells the algorithm.
    digest: String,
    mode: Option<u32>,
}

const BIN: [&str; 4] = ["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"];
/// Whoever changes one of these holds the machine.
const KEYS: [&str; 14] = ["sshd", "sshd-session", "sshd-auth", "login", "su", "sudo", "systemd", "ld.so", "bash", "sh", "ps", "ls", "ss", "polkitd"];
const SHOWN: usize = 25;

/// Programs and the libraries next to the loader, PAM's modules included;
/// not the many files below.
fn matters(p: &str) -> bool {
    if BIN.iter().any(|b| p.starts_with(b)) {
        return true;
    }
    let Some((dir, name)) = p.rsplit_once('/') else { return false };
    let lib = |d: &str| ["/usr/lib", "/usr/lib64", "/lib", "/lib64", "/usr/lib/systemd", "/usr/lib/ssh", "/usr/lib/openssh", "/usr/libexec/openssh"].contains(&d) || d.ends_with("-linux-gnu");
    (dir.ends_with("/security") || lib(dir)) && (name.contains(".so") || dir.ends_with("/systemd") || dir.ends_with("ssh"))
}

fn key(p: &str) -> bool {
    let name = p.rsplit('/').next().unwrap_or(p);
    KEYS.contains(&name) || p.contains("/security/pam_") || ["libc.so", "ld-linux", "libpam", "libcrypto", "liblzma", "libsystemd"].iter().any(|k| name.starts_with(k))
}

/// `\040` in a manifest is a space.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let oct = (b[i] == b'\\').then(|| s.get(i + 1..i + 4).and_then(|o| u8::from_str_radix(o, 8).ok())).flatten();
        out.push(oct.unwrap_or(b[i]));
        i += if oct.is_some() { 4 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn mtree(text: &str, into: &mut HashMap<String, Owned>) {
    let mut default = None;
    let mode = |l: &str| l.split(' ').find_map(|w| w.strip_prefix("mode=")).and_then(|m| u32::from_str_radix(m, 8).ok());
    for l in text.lines() {
        if l.starts_with("/set ") {
            default = mode(l).or(default);
        }
        let Some((p, rest)) = l.strip_prefix('.').and_then(|l| l.split_once(' ')) else { continue };
        if let Some(d) = rest.split(' ').find_map(|w| w.strip_prefix("sha256digest=")).filter(|_| matters(p)) {
            into.insert(unescape(p), Owned { digest: d.into(), mode: mode(rest).or(default) });
        }
    }
}

fn pacman(root: &Path) -> HashMap<String, Owned> {
    let mut all = HashMap::new();
    for e in std::fs::read_dir(at(root, "/var/lib/pacman/local")).into_iter().flatten().flatten() {
        let mut t = String::new();
        if std::fs::File::open(e.path().join("mtree")).is_ok_and(|f| flate2::read::GzDecoder::new(f).take(64 << 20).read_to_string(&mut t).is_ok()) {
            mtree(&t, &mut all);
        }
    }
    all
}

fn dpkg(root: &Path) -> (HashMap<String, Owned>, HashSet<String>) {
    let mut all = HashMap::new();
    let mut named = HashSet::new();
    // from, to, package: the file of any other package lies at `to`.
    let div = std::fs::read_to_string(at(root, "/var/lib/dpkg/diversions")).unwrap_or_default();
    let div: Vec<&str> = div.lines().collect();
    let div: HashMap<&str, (&str, &str)> = div.chunks(3).filter(|c| c.len() == 3).map(|c| (c[0], (c[1], c[2]))).collect();
    for e in std::fs::read_dir(at(root, "/var/lib/dpkg/info")).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some((pkg, kind)) = name.rsplit_once('.') else { continue };
        let pkg = pkg.split(':').next().unwrap_or(pkg);
        if !["md5sums", "list"].contains(&kind) {
            continue;
        }
        let Ok(t) = std::fs::read(e.path()) else { continue };
        for l in String::from_utf8_lossy(&t).lines() {
            if kind == "list" {
                if matters(l) {
                    named.insert(l.to_string());
                }
                continue;
            }
            let Some((d, p)) = l.split_once("  ") else { continue };
            let p = format!("/{p}");
            if !matters(&p) {
                continue;
            }
            let p = match div.get(p.as_str()) {
                Some((to, by)) if *by != pkg => to.to_string(),
                _ => p,
            };
            all.insert(p, Owned { digest: d.into(), mode: None });
        }
    }
    (all, named)
}

fn rpm(root: &Path) -> HashMap<String, Owned> {
    let format = "[%{FILEDIGESTS} %{FILEMODES:octal} %{FILENAMES}\\n]";
    let Ok(o) = Command::new("/usr/bin/rpm").arg("--root").arg(root).args(["-qa", "--qf", format]).env_clear().output() else { return HashMap::new() };
    let mut all = HashMap::new();
    for l in String::from_utf8_lossy(&o.stdout).lines() {
        let mut w = l.splitn(3, ' ');
        // Directories and links have no digest.
        let (Some(d), Some(m), Some(p)) = (w.next(), w.next(), w.next()) else { continue };
        if !d.is_empty() && matters(p) {
            all.insert(p.into(), Owned { digest: d.into(), mode: u32::from_str_radix(m, 8).ok() });
        }
    }
    all
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn digest<D: Digest>(f: &mut std::fs::File) -> Option<String> {
    let mut h = D::new();
    let mut buf = vec![0u8; 256 << 10];
    loop {
        match f.read(&mut buf).ok()? {
            0 => return Some(hex(&h.finalize())),
            n => h.update(&buf[..n]),
        }
    }
}

/// None: it cannot be read, or the checksum is of a kind not known here.
fn same(p: &Path, want: &str) -> Option<bool> {
    let mut f = std::fs::File::open(p).ok()?;
    let got = match want.len() {
        32 => digest::<md5::Md5>(&mut f)?,
        64 => digest::<sha2::Sha256>(&mut f)?,
        128 => digest::<sha2::Sha512>(&mut f)?,
        _ => return None,
    };
    Some(got == want)
}

/// The files to compare and, for the search for strangers, every path a
/// package names. None: no package manager that is known here.
fn manifest(root: &Path) -> Option<(HashMap<String, Owned>, HashSet<String>)> {
    let (all, mut named) = if at(root, "/var/lib/pacman/local").is_dir() {
        (pacman(root), HashSet::new())
    } else if at(root, "/var/lib/dpkg/info").is_dir() {
        dpkg(root)
    } else {
        (rpm(root), HashSet::new())
    };
    named.extend(all.keys().cloned());
    (!all.is_empty()).then_some((all, named))
}

/// `gently`: in the background, slowly.
pub fn check(root: &Path, gently: bool) -> Vec<AssessFinding> {
    let Some((all, named)) = manifest(root) else { return Vec::new() };
    let mut files: Vec<(&String, &Owned)> = all.iter().collect();
    files.sort_by_key(|f| f.0);
    // Reading waits for the disk most of the time: a few at once.
    let parts: Vec<Vec<(String, bool)>> = std::thread::scope(|s| {
        let work: Vec<_> = files
            .chunks(files.len().div_ceil(if gently { 1 } else { 4 }).max(1))
            .map(|c| {
                s.spawn(move || {
                    let mut bad = Vec::new();
                    for (p, o) in c {
                        if gently {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        let full = at(root, p);
                        if same(&full, &o.digest) == Some(false) {
                            bad.push((p.to_string(), false));
                        }
                        let special = std::fs::symlink_metadata(&full).ok().filter(|m| m.is_file()).map_or(0, |m| m.permissions().mode() & 0o6000);
                        if o.mode.is_some_and(|m| special & !m != 0) {
                            bad.push((p.to_string(), true));
                        }
                    }
                    bad
                })
            })
            .collect();
        work.into_iter().map(|w| w.join().unwrap_or_default()).collect()
    });
    let mut out = Vec::new();
    let bad: Vec<(String, bool)> = parts.into_iter().flatten().collect();
    for (p, setuid) in bad.iter().take(SHOWN) {
        out.push(if *setuid {
            finding("setuid_added", "critical", "A system program runs as root for everybody, and its package does not want that", "Bir sistem programı herkes için root olarak çalışıyor; paketi bunu istemiyor", p.clone())
        } else if key(p) {
            finding("system_program_changed", "critical", "A program that guards this machine is not the one its package brought", "Bu makineyi koruyan bir program, paketinin getirdiği program değil", p.clone())
        } else {
            finding("system_program_changed", "high", "A system program is not the one its package brought", "Bir sistem programı, paketinin getirdiği program değil", p.clone())
        });
    }
    if bad.len() > SHOWN {
        out.push(finding("system_program_changed", "high", "More system programs differ from their packages", "Daha fazla sistem programı paketinden farklı", format!("{} more", bad.len() - SHOWN)));
    }
    strangers(root, &named, &mut out);
    out
}

/// Programs in the system's directories that no package brought.
fn strangers(root: &Path, named: &HashSet<String>, out: &mut Vec<AssessFinding>) {
    let merged = |p: &str| named.contains(p) || p.strip_prefix("/usr").is_some_and(|q| named.contains(q));
    let mut found: Vec<PathBuf> = Vec::new();
    for d in ["/usr/bin", "/usr/sbin"] {
        // sbin is a link to bin on some systems.
        if std::fs::symlink_metadata(at(root, d)).is_ok_and(|m| m.is_dir()) {
            found.extend(std::fs::read_dir(at(root, d)).into_iter().flatten().flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_file())).map(|e| e.path()));
        }
    }
    found.sort();
    let other = |p: &str| p.replacen("/usr/bin/", "/usr/sbin/", 1);
    let strange: Vec<(String, bool)> = found
        .iter()
        .map(|p| (shown(root, p), std::fs::symlink_metadata(p).is_ok_and(|m| m.mode() & 0o6000 != 0)))
        .filter(|(p, _)| !merged(p) && !merged(&other(p)))
        .collect();
    for (p, _) in strange.iter().filter(|s| s.1).take(SHOWN) {
        out.push(finding("setuid_stranger", "high", "A program that runs as root for everybody belongs to no package", "Herkes için root olarak çalışan bir program hiçbir pakete ait değil", p.clone()));
    }
    let rest: Vec<&str> = strange.iter().filter(|s| !s.1).map(|s| s.0.as_str()).collect();
    if !rest.is_empty() {
        let more = if rest.len() > 10 { format!(" (+{})", rest.len() - 10) } else { String::new() };
        out.push(finding("unowned_program", "low", "Programs in the system's directories belong to no package (check that you or an installer put them there)", "Sistem dizinlerindeki bazı programlar hiçbir pakete ait değil (sizin ya da bir kurucunun koyduğunu kontrol edin)", rest.iter().take(10).copied().collect::<Vec<_>>().join(" ") + &more));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    struct Dir(PathBuf);
    impl Dir {
        fn new(n: &str) -> Dir {
            let d = std::env::temp_dir().join(format!("vigil-pkg-{n}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            Dir(d)
        }
        fn put(&self, p: &str, t: &[u8], mode: u32) {
            let f = at(&self.0, p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(&f, t).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        fn found(&self) -> Vec<(&'static str, &'static str, String)> {
            check(&self.0, false).into_iter().map(|f| (f.id, f.severity, f.evidence)).collect()
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn changed_programs_are_found_with_pacman() {
        let d = Dir::new("pacman");
        let sum = |b: &[u8]| hex(&sha2::Sha256::digest(b));
        let line = |p: &str, b: &[u8], m: &str| format!("./{p} time=1.0 {m}size=1 sha256digest={}\n", sum(b));
        let t = "#mtree\n/set type=file uid=0 gid=0 mode=644\n./usr/bin time=1.0 mode=755 type=dir\n".to_string()
            + &line("usr/bin/sshd", b"good", "mode=755 ") + &line("usr/bin/tool", b"good", "mode=755 ") + &line("usr/bin/a\\040b", b"good", "mode=755 ")
            + &line("usr/bin/sudo", b"good", "mode=4755 ") + &line("etc/conf", b"old", "") + &line("usr/lib/security/pam_unix.so", b"good", "") + &line("usr/bin/gone", b"x", "");
        let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        z.write_all(t.as_bytes()).unwrap();
        d.put("/var/lib/pacman/local/x-1/mtree", &z.finish().unwrap(), 0o644);
        for (p, m) in [("sshd", 0o755), ("tool", 0o755), ("a b", 0o755), ("sudo", 0o4755)] {
            d.put(&format!("/usr/bin/{p}"), b"good", m);
        }
        d.put("/usr/lib/security/pam_unix.so", b"good", 0o644);
        d.put("/etc/conf", b"mine", 0o644);
        assert_eq!(d.found(), []);
        d.put("/usr/bin/sshd", b"evil", 0o755);
        d.put("/usr/bin/tool", b"good", 0o4755);
        d.put("/usr/lib/security/pam_unix.so", b"evil", 0o644);
        d.put("/usr/bin/.x", b"evil", 0o4755);
        d.put("/usr/bin/new", b"x", 0o755);
        let want = [
            ("system_program_changed", "critical", "/usr/bin/sshd"),
            ("setuid_added", "critical", "/usr/bin/tool"),
            ("system_program_changed", "critical", "/usr/lib/security/pam_unix.so"),
            ("setuid_stranger", "high", "/usr/bin/.x"),
            ("unowned_program", "low", "/usr/bin/new"),
        ];
        assert_eq!(d.found(), want.map(|(a, b, c)| (a, b, c.to_string())));
    }

    #[test]
    fn diversions_and_old_paths_are_understood_with_dpkg() {
        let d = Dir::new("dpkg");
        let sum = |b: &[u8]| hex(&md5::Md5::digest(b));
        d.put("/var/lib/dpkg/info/man.md5sums", format!("{}  usr/bin/man\n{}  bin/ls\n", sum(b"theirs"), sum(b"good")).as_bytes(), 0o644);
        d.put("/var/lib/dpkg/info/man.list", b"/.\n/usr/bin/man\n/bin/ls\n/usr/bin/made\n", 0o644);
        d.put("/var/lib/dpkg/diversions", b"/usr/bin/man\n/usr/bin/man.real\nother\n", 0o644);
        d.put("/usr/bin/man", b"ours", 0o755);
        d.put("/usr/bin/man.real", b"theirs", 0o755);
        d.put("/usr/bin/ls", b"good", 0o755);
        d.put("/usr/bin/made", b"by the package's script", 0o755);
        std::os::unix::fs::symlink("usr/bin", at(&d.0, "/bin")).unwrap();
        assert_eq!(d.found(), []);
        d.put("/usr/bin/ls", b"evil", 0o755);
        assert_eq!(d.found(), [("system_program_changed", "critical", "/bin/ls".to_string())]);
    }
}
