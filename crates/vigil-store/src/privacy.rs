// SPDX-License-Identifier: Apache-2.0
//! Privacy filter for recorded training data: user names in home paths are
//! replaced by a salted pseudonym. The salt never leaves the record directory.

use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use vigil_proto::{Event, EventKind};

fn pseudonym(user: &str, salt: &[u8; 32]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(salt).expect("any key length");
    mac.update(user.as_bytes());
    let tag = mac.finalize().into_bytes();
    format!("u_{}", tag[..4].iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// Directories whose first component below them is a user name.
const USER_PREFIXES: &[&str] = &["/run/media/", "/var/home/", "/media/", "/home/"];

/// Collapses `//` and `/./` so `//home/quinn` cannot slip past the prefix match.
fn normalize(path: &str) -> String {
    let parts: Vec<&str> = path.split('/').filter(|c| !c.is_empty() && *c != ".").collect();
    format!("/{}", parts.join("/"))
}

/// A DNS name or TLS server name for recordings: a salted pseudonym that
/// keeps only the top-level domain (`n_1a2b3c4d.org`), so recordings do not
/// become a browsing history.
pub fn redact_name(name: &str, salt: &[u8; 32]) -> String {
    if name.is_empty() {
        return String::new();
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(salt).expect("any key length");
    mac.update(name.as_bytes());
    let tag = mac.finalize().into_bytes();
    let tld = name.rsplit('.').next().filter(|t| *t != name).unwrap_or("");
    let h: String = tag[..4].iter().map(|b| format!("{b:02x}")).collect();
    if tld.is_empty() { format!("n_{h}") } else { format!("n_{h}.{tld}") }
}

/// `/home/<user>/rest` (also `/var/home`, `/media`, `/run/media`) →
/// `<prefix>u_<8 hex>/rest`. Paths without a user component are returned unchanged.
pub fn redact_path(path: &str, salt: &[u8; 32]) -> String {
    if !path.starts_with('/') {
        return path.to_string();
    }
    let norm = normalize(path);
    for prefix in USER_PREFIXES {
        let Some(rest) = norm.strip_prefix(prefix) else { continue };
        let (user, tail) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if !user.is_empty() {
            return format!("{prefix}{}{tail}", pseudonym(user, salt));
        }
    }
    path.to_string()
}

/// Pseudonymises user components of home paths anywhere inside `text`
/// (e.g. `--out=/home/bob/x`), not only when the whole text is a path.
pub fn redact_embedded(text: &str, salt: &[u8; 32]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    'scan: while !rest.is_empty() {
        for prefix in USER_PREFIXES {
            let at_boundary = out.is_empty() || !out.ends_with(|c: char| c.is_alphanumeric() || c == '/' || c == '_' || c == '.' || c == '-');
            if at_boundary {
                if let Some(after) = rest.strip_prefix(prefix) {
                    let end = after.find(|c: char| c == '/' || c.is_whitespace() || c == ':' || c == ',' || c == '"' || c == '\'').unwrap_or(after.len());
                    if end > 0 {
                        out.push_str(prefix);
                        out.push_str(&pseudonym(&after[..end], salt));
                        rest = &after[end..];
                        continue 'scan;
                    }
                }
            }
        }
        let ch = rest.chars().next().expect("non-empty");
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    out
}

/// Login names of regular users (uid >= 1000, excluding nobody) from passwd text.
pub fn login_names(passwd: &str) -> Vec<String> {
    passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let uid: u32 = f.get(2)?.parse().ok()?;
            let name = *f.first()?;
            (uid >= 1000 && uid != 65534 && !name.is_empty()).then(|| name.to_string())
        })
        .collect()
}

/// Privacy filter: salted pseudonyms for user path components, and for known
/// login names wherever they appear in `filename` and `comm`.
pub struct Privacy {
    salt: [u8; 32],
    users: Vec<String>,
}

impl Privacy {
    pub fn with_users(salt: [u8; 32], mut users: Vec<String>) -> Self {
        users.sort_by_key(|u| std::cmp::Reverse(u.len())); // "quinn2" before "quinn"
        Self { salt, users }
    }

    /// Salt from `<dir>/salt`, login names from `/etc/passwd`.
    pub fn load(dir: &Path) -> Result<Self> {
        let salt = load_or_create_salt(dir)?;
        let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        Ok(Self::with_users(salt, login_names(&passwd)))
    }

    fn scrub(&self, text: &str) -> String {
        let mut out = text.to_string();
        for u in &self.users {
            if out.contains(u.as_str()) {
                out = out.replace(u.as_str(), &pseudonym(u, &self.salt));
            }
        }
        out
    }

    pub fn redact_event(&self, ev: &mut Event) {
        ev.process.comm = self.scrub(&ev.process.comm);
        if let EventKind::Snapshot(sn) = &mut ev.kind {
            sn.image.path = self.scrub(&redact_path(&sn.image.path, &self.salt));
            sn.argv = crate::redact::redact_argv(&sn.argv);
            for a in &mut sn.argv {
                *a = self.scrub(&redact_embedded(&redact_path(a, &self.salt), &self.salt));
            }
        }
        match &mut ev.kind {
            EventKind::Dns(d) => d.name = redact_name(&d.name, &self.salt),
            EventKind::Tls(t) => t.sni = t.sni.as_deref().map(|s| redact_name(s, &self.salt)),
            _ => {}
        }
        if let EventKind::Exec(e) = &mut ev.kind {
            e.filename = self.scrub(&redact_embedded(&redact_path(&e.filename, &self.salt), &self.salt));
            e.image.path = self.scrub(&redact_path(&e.image.path, &self.salt));
            if let Some(i) = &mut e.interpreter {
                i.path = self.scrub(&redact_path(&i.path, &self.salt));
            }
            e.argv = crate::redact::redact_argv(&e.argv);
            for a in &mut e.argv {
                *a = self.scrub(&redact_embedded(&redact_path(a, &self.salt), &self.salt));
            }
        }
    }
}

/// Reads `<dir>/salt` or creates it (32 random bytes, mode 0600).
pub fn load_or_create_salt(dir: &Path) -> Result<[u8; 32]> {
    let path = dir.join("salt");
    let mut salt = [0u8; 32];
    match std::fs::File::open(&path) {
        Ok(mut f) => {
            f.read_exact(&mut salt).with_context(|| format!("reading {}", path.display()))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::File::open("/dev/urandom")?.read_exact(&mut salt)?;
            if salt == [0u8; 32] {
                bail!("random source returned zeros");
            }
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
            f.write_all(&salt)?;
        }
        Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
    }
    Ok(salt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const SALT: [u8; 32] = [7; 32];

    #[test]
    fn recorded_names_keep_only_their_top_level_domain() {
        // Review 1E I1: recordings must not become a browsing history.
        let r = redact_name("mail.alicefamily.org", &SALT);
        assert!(r.starts_with("n_") && r.ends_with(".org") && !r.contains("alice"), "{r}");
        assert_eq!(r, redact_name("mail.alicefamily.org", &SALT), "stable");
        assert_ne!(r, redact_name("www.alicefamily.org", &SALT));
        assert_eq!(redact_name("", &SALT), "");
        let p = Privacy::with_users(SALT, vec![]);
        let mut ev = vigil_proto::Event {
            schema: vigil_proto::SCHEMA_VERSION.into(),
            seq: 0,
            boot_ns: 0,
            process: vigil_proto::ProcessRef { pid: 1, tid: 1, start_time_ns: 0, uid: 0, gid: 0, cgroup_id: 0, comm: "x".into() },
            kind: EventKind::Tls(vigil_proto::TlsEvent { sni: Some("alice.example.com".into()), alpn: None, ja4: None, addr: "192.168.77.5".parse().unwrap(), port: 443, truncated: false }),
        };
        p.redact_event(&mut ev);
        let EventKind::Tls(t) = &ev.kind else { panic!() };
        assert!(!t.sni.as_deref().unwrap().contains("alice"), "{t:?}");
        ev.kind = EventKind::Dns(vigil_proto::DnsEvent { name: "alice.lan".into(), qtype: 1, server: "10.0.0.1".parse().unwrap(), port: 53 });
        p.redact_event(&mut ev);
        let EventKind::Dns(d) = &ev.kind else { panic!() };
        assert!(!d.name.contains("alice"), "{d:?}");
    }

    #[test]
    fn home_user_is_pseudonymised() {
        let r = redact_path("/home/quinn/x", &SALT);
        assert!(r.starts_with("/home/u_"), "{r}");
        assert!(r.ends_with("/x"), "{r}");
        assert!(!r.contains("quinn"), "{r}");
        assert_eq!(r.len(), "/home/u_".len() + 8 + "/x".len());
    }

    #[test]
    fn same_user_same_pseudonym() {
        assert_eq!(redact_path("/home/quinn/a", &SALT)[..16], redact_path("/home/quinn/b", &SALT)[..16]);
    }

    #[test]
    fn different_salt_different_pseudonym() {
        assert_ne!(redact_path("/home/quinn/a", &SALT), redact_path("/home/quinn/a", &[8; 32]));
    }

    #[test]
    fn non_home_paths_unchanged() {
        for p in ["/usr/bin/true", "/root/x", "/home", "/home/", "/homeless/x", ""] {
            assert_eq!(redact_path(p, &SALT), p);
        }
    }

    #[test]
    fn user_without_rest_is_pseudonymised() {
        let r = redact_path("/home/quinn", &SALT);
        assert!(r.starts_with("/home/u_") && !r.contains("quinn"), "{r}");
    }

    #[test]
    fn non_canonical_home_paths_are_pseudonymised() {
        for p in ["//home/quinn/x", "/home//quinn/x", "/home/./quinn/x"] {
            let r = redact_path(p, &SALT);
            assert!(!r.contains("quinn"), "{p} -> {r}");
        }
    }

    #[test]
    fn other_per_user_prefixes_are_pseudonymised() {
        for p in ["/run/media/quinn/usb/x", "/media/quinn/usb/x", "/var/home/quinn/x"] {
            let r = redact_path(p, &SALT);
            assert!(!r.contains("quinn"), "{p} -> {r}");
            assert!(r.ends_with("/x"), "{p} -> {r}");
        }
    }

    #[test]
    fn known_login_names_are_replaced_anywhere() {
        let p = Privacy::with_users(SALT, vec!["quinn".into()]);
        let mut ev = vigil_proto::Event {
            schema: vigil_proto::SCHEMA_VERSION.into(),
            seq: 1,
            boot_ns: 1,
            process: vigil_proto::ProcessRef { pid: 1, tid: 1, start_time_ns: 1, uid: 1000, gid: 1000, cgroup_id: 1, comm: "quinn-backup".into() },
            kind: vigil_proto::EventKind::Exec(vigil_proto::ExecEvent {
                filename: "/srv/quinn/tool".into(),
                image: image("/home/quinn/bin/tool"),
                interpreter: Some(image("/srv/quinn/py")),
                argv: vec!["cp".into(), "--to=/home/alice/x".into(), "/media/quinn/usb".into(), "quinn".into(), "--password".into(), "hunter2".into()],
                argv_truncated: false,
                parent: vigil_proto::ProcessKey { pid: 1, start_time_ns: 0 },
                verdict: vigil_proto::Verdict::Allowed,
            stdin: Default::default(), stdout: Default::default(),
        }),
        };
        p.redact_event(&mut ev);
        let text = serde_json::to_string(&ev).unwrap();
        assert!(!text.contains("quinn"), "{text}");
        assert!(!text.contains("alice"), "home paths inside argv must be pseudonymised: {text}");
        assert!(!text.contains("hunter2"), "secrets never reach training data: {text}");
    }

    fn image(path: &str) -> vigil_proto::Image {
        vigil_proto::Image {
            path: path.into(),
            path_truncated: false,
            file: vigil_proto::FileKey { dev: 1, ino: 1, generation: 0, ctime_sec: 0, ctime_nsec: 0, subvol: 0 },
            flags: vigil_proto::FileFlags::default(),
        }
    }

    #[test]
    fn snapshot_events_are_filtered_like_execs() {
        let p = Privacy::with_users(SALT, vec!["quinn".into()]);
        let mut ev = vigil_proto::Event {
            schema: vigil_proto::SCHEMA_VERSION.into(),
            seq: 1,
            boot_ns: 1,
            process: vigil_proto::ProcessRef { pid: 1, tid: 1, start_time_ns: 1, uid: 1000, gid: 1000, cgroup_id: 1, comm: "quinn-tool".into() },
            kind: vigil_proto::EventKind::Snapshot(vigil_proto::SnapshotEvent {
                parent: vigil_proto::ProcessKey { pid: 1, start_time_ns: 0 },
                image: image("/home/quinn/bin/tool"),
                argv: vec!["tool".into(), "--token=abcdef123456".into(), "/home/bob/x".into()],
                argv_truncated: false,
            }),
        };
        p.redact_event(&mut ev);
        let text = serde_json::to_string(&ev).unwrap();
        for leak in ["quinn", "bob", "abcdef123456"] {
            assert!(!text.contains(leak), "{leak} leaked: {text}");
        }
    }

    #[test]
    fn embedded_home_paths_are_pseudonymised() {
        let r = redact_embedded("--out=/home/bob/x:/var/home/eve/y", &SALT);
        assert!(!r.contains("bob") && !r.contains("eve"), "{r}");
        assert!(r.starts_with("--out=/home/u_") && r.ends_with("/y"), "{r}");
        assert_eq!(redact_embedded("/usr/bin/home/x", &SALT), "/usr/bin/home/x");
    }

    #[test]
    fn login_names_come_from_passwd_uid_1000_and_up() {
        let passwd = "root:x:0:0::/root:/bin/sh\nquinn:x:1000:1000::/home/quinn:/bin/fish\nnobody:x:65534:65534::/:/sbin/nologin\nalice:x:1001:1001::/home/alice:/bin/sh\n";
        assert_eq!(login_names(passwd), vec!["quinn".to_string(), "alice".to_string()]);
    }

    #[test]
    fn salt_file_is_0600_and_reused() {
        let dir = std::env::temp_dir().join(format!("vigil-salt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let a = load_or_create_salt(&dir).unwrap();
        let b = load_or_create_salt(&dir).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 32]);
        let mode = std::fs::metadata(dir.join("salt")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
