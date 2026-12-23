// SPDX-License-Identifier: Apache-2.0
//! Which filesystems to mark: one mount point per distinct superblock
//! (`FAN_MARK_FILESYSTEM` covers every mount of it). Pseudo file systems are
//! skipped, and those whose answers come over a network or from a program of
//! the user: these may never come, and everything here must end.

use std::collections::HashSet;
use std::path::PathBuf;

const SKIP: &[&str] = &[
    "proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "bpf", "tracefs", "debugfs", "securityfs",
    "pstore", "configfs", "fusectl", "hugetlbfs", "autofs", "binfmt_misc", "efivarfs", "nsfs", "ramfs",
    "fuse", "fuseblk", "nfs", "nfs4", "cifs", "smb3", "9p", "ceph", "afs", "gfs2", "ocfs2", "lustre",
];

const SYSTEM_DIRS: &[&str] = &["/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/nix/store/"];

/// A name in a directory only root writes to.
pub fn system_path(p: &str) -> bool {
    SYSTEM_DIRS.iter().any(|d| p.starts_with(d))
}

/// Decodes mountinfo octal escapes such as `\040` (space).
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn markable_filesystems(mountinfo: &str) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(sep) = fields.iter().position(|f| *f == "-") else { continue };
        let (Some(dev), Some(mnt), Some(fstype)) = (fields.get(2), fields.get(4), fields.get(sep + 1)) else { continue };
        if SKIP.contains(fstype) || fstype.starts_with("fuse.") || !seen.insert(dev.to_string()) {
            continue;
        }
        out.push(PathBuf::from(unescape(mnt)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const SAMPLE: &str = "\
22 1 254:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw
23 22 0:21 / /proc rw,nosuid shared:2 - proc proc rw
24 22 0:30 / /tmp rw,nosuid shared:3 - tmpfs tmpfs rw
25 22 254:1 / /mnt rw,relatime shared:1 - ext4 /dev/vda1 rw
26 22 0:31 / /sys/fs/cgroup rw shared:4 - cgroup2 cgroup2 rw
28 22 0:33 / /home/u/remote rw shared:6 - fuse.sshfs h:/ rw
29 22 0:34 / /srv/nfs rw shared:7 - nfs4 h:/ rw
27 22 0:32 / /mnt/with\\040space rw shared:5 - tmpfs tmpfs rw
";

    #[test]
    fn picks_one_path_per_filesystem_and_skips_pseudo_fs() {
        assert_eq!(
            markable_filesystems(SAMPLE),
            vec![PathBuf::from("/"), PathBuf::from("/tmp"), PathBuf::from("/mnt/with space")]
        );
    }
}
