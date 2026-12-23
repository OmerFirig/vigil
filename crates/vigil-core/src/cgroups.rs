// SPDX-License-Identifier: Apache-2.0
//! cgroup v2 id → path. The id the kernel reports (`kernfs_node->id`) is the
//! inode number of the cgroup's directory under the cgroup2 mount.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Unknown cgroups trigger a rescan at most this often: a unit's cgroup
/// appears just before its first exec (a full walk is a few ms).
const RESCAN_AFTER: Duration = Duration::from_millis(100);

pub struct CgroupNames {
    root: PathBuf,
    cache: HashMap<u64, String>,
    last_scan: Option<Instant>,
    /// Told by the kernel when they were made, the newest last: they may be
    /// gone before anybody can look. Ids are never used twice.
    told: HashMap<u64, String>,
    order: std::collections::VecDeque<u64>,
    /// Ids not found below `/system.slice` since the last full scan.
    no_service: HashSet<u64>,
}

const MAX_DEPTH: usize = 32;

impl CgroupNames {
    pub fn new(root: PathBuf) -> Self {
        Self { root, cache: HashMap::new(), last_scan: None, told: HashMap::new(), order: Default::default(), no_service: HashSet::new() }
    }

    pub fn learn(&mut self, id: u64, path: String) {
        const KEEP: usize = 4096;
        if self.told.insert(id, path).is_none() {
            self.order.push_back(id);
            if self.order.len() > KEEP {
                if let Some(old) = self.order.pop_front() {
                    self.told.remove(&old);
                }
            }
        }
    }

    /// Path relative to the cgroup root (`/system.slice/x.service`). A miss
    /// triggers a rescan at most once per `RESCAN_AFTER`. In between, only
    /// the system's services are looked at, once per id: rules depend on
    /// them, and only root can add to that directory, so nobody can make
    /// this expensive or keep a service unknown.
    pub fn resolve(&mut self, id: u64) -> Option<String> {
        if let Some(p) = self.cache.get(&id).or_else(|| self.told.get(&id)) {
            return Some(p.clone());
        }
        if self.last_scan.is_some_and(|t| t.elapsed() < RESCAN_AFTER) {
            if self.no_service.insert(id) {
                let services = self.root.join("system.slice");
                self.walk(&services, "/system.slice", 1);
            }
            return self.cache.get(&id).cloned();
        }
        self.rescan();
        self.cache.get(&id).cloned()
    }

    /// Like `resolve`, but a miss always rescans. Only for events of
    /// systemd service sandboxes: their mount namespace is owned by the
    /// initial user namespace, so only root can produce them, and a service
    /// may open its socket within the throttle window of the last scan.
    pub fn resolve_fresh(&mut self, id: u64) -> Option<String> {
        if let Some(p) = self.cache.get(&id).or_else(|| self.told.get(&id)) {
            return Some(p.clone());
        }
        self.rescan();
        self.cache.get(&id).cloned()
    }

    fn rescan(&mut self) {
        self.last_scan = Some(Instant::now());
        self.cache.clear();
        self.no_service.clear();
        let root = self.root.clone();
        if let Ok(md) = std::fs::metadata(&root) {
            self.cache.insert(md.ino(), "/".into());
        }
        self.walk(&root, "", 0);
    }

    fn walk(&mut self, dir: &Path, rel: &str, depth: usize) {
        if depth >= MAX_DEPTH {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for e in entries.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if !ft.is_dir() {
                continue;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            let path = format!("{rel}/{name}");
            if let Ok(md) = e.metadata() {
                self.cache.insert(md.ino(), path.clone());
            }
            self.walk(&e.path(), &path, depth + 1);
        }
    }

    /// The container a cgroup belongs to, with the short id `docker ps` and
    /// `podman ps` print: "docker 3f2a1b4c5d6e". The innermost one counts.
    /// Users can name cgroups of their own like this, so it tells the owner
    /// where to look and decides nothing.
    pub fn container(path: &str) -> Option<String> {
        const KINDS: [(&str, &str); 6] = [("docker-", "docker"), ("libpod-", "podman"), ("cri-containerd-", "containerd"), ("crio-", "cri-o"), ("nerdctl-", "nerdctl"), ("lxc.payload.", "lxc")];
        let id = |s: &str| (s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s[..12].to_string());
        let mut above = "";
        let mut found = None;
        for part in path.split('/') {
            let name = part.strip_suffix(".scope").unwrap_or(part);
            for (prefix, kind) in KINDS {
                let Some(rest) = name.strip_prefix(prefix) else { continue };
                if kind == "lxc" {
                    let plain = !rest.is_empty() && rest.len() <= 64 && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
                    found = plain.then(|| format!("lxc {rest}")).or(found);
                } else {
                    found = id(rest).map(|i| format!("{kind} {i}")).or(found);
                }
            }
            // The cgroupfs driver: /docker/<id>, /kubepods/…/pod<uid>/<id>.
            if let Some(i) = id(name).filter(|_| above == "docker" || above.starts_with("pod")) {
                found = Some(format!("{} {i}", if above == "docker" { "docker" } else { "container" }));
            }
            above = part;
        }
        found
    }

    /// PID 1's own cgroup, where systemd runs its generators, or a service,
    /// Vigil's units among them (not what the responder keeps frozen below).
    pub fn is_init_or_service(path: &str) -> bool {
        let own = path.strip_prefix("/vigil.slice/").is_some_and(|u| u.starts_with("vigil-") && u.ends_with(".service") && !u.contains('/'));
        path == "/init.scope" || own || Self::is_system_service(path)
    }

    /// A system service started by the init system (`/system.slice/*.service`).
    pub fn is_system_service(path: &str) -> bool {
        path.strip_prefix("/system.slice/").is_some_and(|p| p.split('/').any(|c| c.ends_with(".service")))
    }
}

#[cfg(test)]
mod tests {
    use super::CgroupNames;

    #[test]
    fn a_cgroup_that_is_gone_keeps_the_name_the_kernel_told() {
        let mut c = CgroupNames::new("/nonexistent".into());
        assert_eq!(c.resolve(7), None);
        c.learn(7, "/system.slice/x.service".into());
        assert_eq!(c.resolve(7).as_deref(), Some("/system.slice/x.service"));
        for id in 100..5000 {
            c.learn(id, "/user.slice/y".into());
        }
        assert_eq!(c.resolve(7), None, "bounded");
        assert!(c.told.len() <= 4096 && c.order.len() <= 4096);
    }

    #[test]
    fn a_service_with_cgroups_of_its_own_is_a_service() {
        // DelegateSubgroup=, as systemd-udevd has it since systemd 254.
        for p in ["/system.slice/a.service", "/system.slice/systemd-udevd.service/udev", "/system.slice/system-getty.slice/getty@tty1.service"] {
            assert!(CgroupNames::is_system_service(p), "{p}");
        }
        for p in ["/system.slice", "/system.slice/docker-1.scope", "/user.slice/user-1000.slice/user@1000.service/app.slice/x.service", "/a.service"] {
            assert!(!CgroupNames::is_system_service(p), "{p}");
        }
    }

    #[test]
    fn a_container_is_named_as_its_tools_do() {
        let id = "3f2a1b4c5d6e".to_string() + &"0".repeat(52);
        let c = |p: &str| CgroupNames::container(&p.replace("ID", &id));
        assert_eq!(c("/system.slice/docker-ID.scope").as_deref(), Some("docker 3f2a1b4c5d6e"));
        assert_eq!(c("/docker/ID/init").as_deref(), Some("docker 3f2a1b4c5d6e"));
        assert_eq!(c("/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-ID.scope/container").as_deref(), Some("podman 3f2a1b4c5d6e"));
        assert_eq!(c("/kubepods.slice/kubepods-pod1.slice/cri-containerd-ID.scope").as_deref(), Some("containerd 3f2a1b4c5d6e"));
        assert_eq!(c("/kubepods/besteffort/podab-1/ID").as_deref(), Some("container 3f2a1b4c5d6e"));
        assert_eq!(c("/lxc.payload.web-1/system.slice/x.service").as_deref(), Some("lxc web-1"));
        for none in ["/system.slice/docker.service", "/system.slice/docker-short.scope", "/user.slice/lxc.payload.\u{1b}[2J", "/", "/machine.slice/libpod-conmon-ID.scope"] {
            assert_eq!(c(none), None, "{none:?}");
        }
    }

    #[test]
    fn vigils_own_units_are_services_what_it_froze_is_not() {
        for p in ["/vigil.slice/vigil-scan.service", "/vigil.slice/vigil-core.service", "/init.scope", "/system.slice/a.service"] {
            assert!(CgroupNames::is_init_or_service(p), "{p}");
        }
        for p in ["/vigil.slice", "/vigil.slice/evil.service", "/vigil.slice/vigil-responder.service/quarantine/7", "/user.slice/vigil.slice/vigil-scan.service"] {
            assert!(!CgroupNames::is_init_or_service(p), "{p}");
        }
    }
}
