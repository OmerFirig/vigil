// SPDX-License-Identifier: Apache-2.0
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use vigil_proto::ipc::WatchPattern;
use vigil_proto::{Event, EventKind, FileAccessEvent, FileKey, ProcessRef, SCHEMA_VERSION};
use vigil_sensor::watch::{collect, collect_from, enrich, homes, Collected, Entry, Home, Ids, MAX_PER_PATTERN};

#[test]
fn homes_are_regular_users_and_root() {
    let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                  daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n\
                  u:x:1000:1000::/home/u:/bin/zsh\n\
                  sv:x:1001:1001::/var/home/sv:/bin/bash\n\
                  odd:x:1002:1002::/srv/odd:/bin/bash\n\
                  nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n\
                  broken line\n";
    let h: Vec<Home> = homes(passwd);
    assert_eq!(
        h,
        [
            Home { path: PathBuf::from("/root"), uid: 0 },
            Home { path: PathBuf::from("/home/u"), uid: 1000 },
            Home { path: PathBuf::from("/var/home/sv"), uid: 1001 },
        ]
    );
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vigil-watch-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn touch(h: &std::path::Path, p: &str) {
    let f = h.join(p);
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(&f, b"x").unwrap();
}

fn me(h: &std::path::Path) -> Home {
    Home { path: h.to_path_buf(), uid: unsafe { libc::geteuid() } }
}

fn pat(class: &str, pattern: &str, dir: bool) -> WatchPattern {
    WatchPattern { pattern: pattern.into(), class: class.into(), dir, write: false }
}

fn paths(h: &std::path::Path, found: &[vigil_sensor::watch::Found]) -> Vec<String> {
    let mut v: Vec<String> =
        found.iter().map(|f| format!("{} {}{}", f.entry.class, f.entry.path.strip_prefix(h).unwrap().display(), if f.entry.dir { "/" } else { "" })).collect();
    v.sort();
    v
}

#[test]
fn patterns_expand_per_component_without_following_symlinks() {
    let h = tmp("expand");
    for p in [".mozilla/firefox/abc.default/cookies.sqlite", ".mozilla/firefox/xyz.dev/cookies.sqlite", ".ssh/id_ed25519", ".ssh/id_ed25519.pub"] {
        touch(&h, p);
    }
    touch(&h, "elsewhere/cookies.sqlite");
    symlink(h.join("elsewhere"), h.join(".mozilla/firefox/link.default")).unwrap();
    symlink("/etc/hostname", h.join(".ssh/id_evil")).unwrap();
    // A symlinked intermediate directory is not entered either (C1).
    std::fs::create_dir_all(h.join("real/keyrings")).unwrap();
    touch(&h, "real/keyrings/k");
    std::fs::create_dir_all(h.join(".local")).unwrap();
    symlink(h.join("real"), h.join(".local/share")).unwrap();

    let pats = [
        pat("browser_secrets", ".mozilla/firefox/*/cookies.sqlite", false),
        pat("ssh_keys", ".ssh/id_*", false),
        pat("keyrings", ".local/share/keyrings", true),
        pat("x", "../etc/passwd", false),
    ];
    let got = collect(&[me(&h)], &pats).found;
    assert_eq!(
        paths(&h, &got),
        [
            "browser_secrets .mozilla/firefox/abc.default/cookies.sqlite",
            "browser_secrets .mozilla/firefox/xyz.dev/cookies.sqlite",
            "ssh_keys .ssh/id_ed25519",
            "ssh_keys .ssh/id_ed25519.pub",
        ]
    );
    let _ = std::fs::remove_dir_all(&h);
}

#[test]
fn files_the_home_owner_does_not_own_are_not_watched() {
    let h = tmp("owner");
    touch(&h, ".aws/credentials");
    let mut other = me(&h);
    other.uid += 1;
    assert!(collect(&[other], &[pat("cloud_tokens", ".aws/credentials", false)]).found.is_empty());
    assert_eq!(collect(&[me(&h)], &[pat("cloud_tokens", ".aws/credentials", false)]).found.len(), 1);
    let _ = std::fs::remove_dir_all(&h);
}

#[test]
fn many_matches_of_one_pattern_do_not_crowd_out_the_others() {
    let h = tmp("cap");
    for i in 0..MAX_PER_PATTERN + 8 {
        touch(&h, &format!(".mozilla/firefox/p{i}/cookies.sqlite"));
    }
    touch(&h, ".electrum/wallets/default_wallet");
    let pats = [pat("browser_secrets", ".mozilla/firefox/*/cookies.sqlite", false), pat("wallets", ".electrum/wallets", true)];
    let c = collect(&[me(&h)], &pats);
    assert_eq!(c.found.iter().filter(|f| f.entry.class == "browser_secrets").count(), MAX_PER_PATTERN);
    assert!(c.found.iter().any(|f| f.entry.class == "wallets"));
    // Hitting a cap is reported: files may be hidden among the decoys.
    assert_eq!(c.overflow.len(), 1);
    assert!(c.overflow[0].contains(".mozilla/firefox/*/cookies.sqlite"), "{:?}", c.overflow);
    let _ = std::fs::remove_dir_all(&h);
}

#[test]
fn watched_directories_also_watch_their_files_by_inode() {
    // I3: `ln` or `mv` of a file out of a watched directory keeps its inode.
    let h = tmp("children");
    touch(&h, ".local/share/keyrings/login.keyring");
    std::fs::create_dir_all(h.join(".local/share/keyrings/sub")).unwrap();
    let got = collect(&[me(&h)], &[pat("keyrings", ".local/share/keyrings", true)]).found;
    assert_eq!(paths(&h, &got), ["keyrings .local/share/keyrings/", "keyrings .local/share/keyrings/login.keyring"]);
    let _ = std::fs::remove_dir_all(&h);
}

#[test]
fn entry_ids_are_stable_and_never_reused() {
    // I2: an id in an event still in flight must keep its meaning.
    let e = |p: &str, c: &str| Entry { path: PathBuf::from(p), class: c.into(), ..Entry::default() };
    let mut ids = Ids::default();
    let a = ids.id(&e("/h/a", "ssh_keys"));
    let b = ids.id(&e("/h/b", "keyrings"));
    assert_ne!(a, b);
    assert_eq!(ids.id(&e("/h/a", "ssh_keys")), a);
    // A refresh without /h/a: its id still names it; a new path gets a new id.
    let c = ids.id(&e("/h/c", "wallets"));
    assert!(c != a && c != b);
    assert_eq!(ids.name(a).unwrap().path, PathBuf::from("/h/a"));
    assert_eq!(ids.name(b).unwrap().class, "keyrings");
    assert!(ids.name(999).is_none());
}

fn event(id: u16) -> Event {
    Event {
        schema: SCHEMA_VERSION.into(),
        seq: 1,
        boot_ns: 1,
        process: ProcessRef { pid: 1, tid: 1, uid: 0, gid: 0, cgroup_id: 0, start_time_ns: 1, comm: "x".into() },
        kind: EventKind::FileAccess(FileAccessEvent {
            file: FileKey { dev: 0, ino: 0, generation: 0, ctime_sec: 0, ctime_nsec: 0, subvol: 0 },
            path: String::new(),
            class: format!("#{id}"),
            write: true,
            op: Default::default(),
            denied: false,
        }),
    }
}

fn wpat(class: &str, pattern: &str, dir: bool) -> WatchPattern {
    WatchPattern { write: true, ..pat(class, pattern, dir) }
}

fn names(h: &std::path::Path, c: &Collected) -> Vec<String> {
    c.names.iter().map(|n| format!("{}{}", n.entry.path.strip_prefix(h).unwrap().display(), if n.entry.missing { " (missing)" } else { "" })).collect()
}

#[test]
fn a_write_pattern_watches_the_name_even_before_the_file_exists() {
    let h = tmp("names");
    touch(&h, ".bashrc");
    let c = collect(&[me(&h)], &[wpat("start", ".bashrc", false), wpat("start", ".zshrc", false)]);
    assert_eq!(names(&h, &c), [".bashrc", ".zshrc"]);
    assert_eq!(paths(&h, &c.found), ["start .bashrc"], "an existing file is also watched by inode");
    assert!(c.found[0].entry.write);
    let _ = std::fs::remove_dir_all(&h);
}

#[test]
fn every_directory_on_the_way_is_watched_by_name() {
    let h = tmp("missing");
    std::fs::create_dir_all(h.join(".config/systemd")).unwrap();
    let ps = [wpat("start", ".config/systemd/user", true), wpat("start", ".local/share/x/y", true), wpat("start", ".ssh/authorized_keys", false)];
    let c = collect(&[me(&h)], &ps);
    assert_eq!(names(&h, &c), [".config/systemd/user (missing)", ".config/systemd (missing)", ".config (missing)", ".local (missing)", ".ssh (missing)"]);
    std::fs::create_dir_all(h.join(".config/systemd/user")).unwrap();
    std::fs::create_dir_all(h.join(".ssh")).unwrap();
    let c = collect(&[me(&h)], &ps);
    // Also when they exist: `mv autostart x; mkdir autostart` swaps one.
    assert_eq!(names(&h, &c), [".config/systemd/user (missing)", ".config/systemd (missing)", ".config (missing)", ".local (missing)", ".ssh/authorized_keys", ".ssh (missing)"]);
    assert_eq!(paths(&h, &c.found), ["start .config/systemd/user/"]);
    let _ = std::fs::remove_dir_all(&h);
}

#[test]
fn absolute_patterns_start_at_the_system_root() {
    let h = tmp("system");
    touch(&h, "etc/cron.d/job");
    touch(&h, "home/.bashrc");
    let home = Home { path: h.join("home"), ..me(&h) };
    let c = collect_from(&me(&h), &[home], &[wpat("sys", "/etc/cron.d", true), wpat("sys", "/etc/ld.so.preload", false), wpat("start", ".bashrc", false)]);
    assert_eq!(paths(&h, &c.found), ["start home/.bashrc", "sys etc/cron.d/", "sys etc/cron.d/job"]);
    assert_eq!(names(&h, &c), ["etc/cron.d (missing)", "etc (missing)", "etc/ld.so.preload", "home/.bashrc"]);
    let _ = std::fs::remove_dir_all(&h);
}

#[test]
fn an_event_on_a_missing_directory_asks_for_a_new_walk() {
    let mut ids = Ids::default();
    let id = ids.id(&Entry { path: "/h/.config/autostart".into(), class: "start".into(), write: true, missing: true, ..Entry::default() });
    let mut ev = event(id);
    assert!(enrich(&ids, &mut ev));
    let known = ids.id(&Entry { path: "/h/.bashrc".into(), class: "start".into(), write: true, ..Entry::default() });
    assert!(!enrich(&ids, &mut event(known)));
}

#[test]
fn kernel_helpers_have_ids_of_their_own() {
    let ids = Ids::default();
    let mut ev = event(vigil_ebpf_common::WATCH_KNOBS);
    assert!(!enrich(&ids, &mut ev));
    let EventKind::FileAccess(f) = &ev.kind else { panic!() };
    assert_eq!((f.class.as_str(), f.path.as_str()), ("kernel_helper", "/proc/sys/kernel/core_pattern"));
}

#[test]
fn making_a_directory_on_the_way_is_no_start_file() {
    // Soak of 2026-12-22: podman's first `~/.local` was called an autostart.
    let mut ids = Ids::default();
    let e = Entry { path: "/h/.local".into(), class: "start".into(), write: true, missing: true, above: true, ..Entry::default() };
    let id = ids.id(&e);
    for (op, want) in [(vigil_proto::FileOp::Mkdir, "parent_dir"), (vigil_proto::FileOp::Rename, "start")] {
        let mut ev = event(id);
        if let EventKind::FileAccess(f) = &mut ev.kind {
            f.op = op;
        }
        assert!(enrich(&ids, &mut ev), "still a reason to walk again");
        let EventKind::FileAccess(f) = &ev.kind else { panic!() };
        assert_eq!(f.class, want);
    }
}

#[test]
fn keyboards_are_told_apart_from_mice_and_controllers() {
    use vigil_sensor::watch::types_words;
    let h = tmp("inputs");
    for (name, keys) in [("event0", "402000000 3803078f800d001 feffffdfffefffff fffffffffffffffe"), ("event1", "1f0000 0 0 0 0"), ("event2", "7fdb000000000000 0 0 0 0"), ("event3", "0")] {
        let d = h.join(name).join("device/capabilities");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("key"), format!("{keys}\n")).unwrap();
    }
    assert!(types_words(&h, "event0"));
    assert!(!types_words(&h, "event1") && !types_words(&h, "event2") && !types_words(&h, "event3"));
    // Nothing known of it, or a name from somewhere else: rather one too many.
    assert!(types_words(&h, "event9") && types_words(&h, "../event1") && types_words(&h, "mine"));
    let _ = std::fs::remove_dir_all(&h);
}

#[test]
fn a_file_named_by_its_file_system_gets_its_path() {
    let m = "28 1 0:25 /@ / rw,noatime shared:1 - btrfs /dev/sda2 rw\n\
             40 28 0:25 /@home /home rw shared:2 - btrfs /dev/sda2 rw\n\
             41 28 0:30 / /tmp rw - tmpfs tmpfs rw\n\
             42 28 8:17 / /mnt/my\\040disk rw - ext4 /dev/sdb1 rw\n";
    let at = |major: u32, minor: u32, p: &str| vigil_sensor::watch::below_mount(m, major << 20 | minor, p);
    assert_eq!(at(0, 25, "/@/opt/x"), "/opt/x");
    assert_eq!(at(0, 25, "/@home/a/x"), "/home/a/x");
    assert_eq!(at(0, 30, "/x"), "/tmp/x");
    assert_eq!(at(8, 17, "/d/x"), "/mnt/my disk/d/x");
    assert_eq!(at(0, 25, "/@snapshots/1/x"), "/@snapshots/1/x", "not mounted: as the kernel said it");
}

#[test]
fn a_disk_is_in_use_through_partitions_and_volumes() {
    use std::os::unix::fs::symlink;
    let root = std::env::temp_dir().join(format!("vigil-disk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (dev, sys) = (root.join("devices"), root.join("block"));
    for d in ["sda/sda1", "sda/sda2/holders", "sdb/sdb1/holders", "sdc", "dm-0/dm", "dm-1/dm"] {
        std::fs::create_dir_all(dev.join(d)).unwrap();
    }
    for p in ["sda/sda1", "sda/sda2", "sdb/sdb1"] {
        std::fs::write(dev.join(p).join("partition"), "1").unwrap();
    }
    std::fs::write(dev.join("dm-0/dm/name"), "vg-root\n").unwrap();
    std::fs::write(dev.join("dm-1/dm/name"), "old\n").unwrap();
    symlink(dev.join("dm-0"), dev.join("sda/sda2/holders/dm-0")).unwrap();
    symlink(dev.join("dm-1"), dev.join("sdb/sdb1/holders/dm-1")).unwrap();
    std::fs::create_dir_all(&sys).unwrap();
    for (n, d) in [("8:0", "sda"), ("8:1", "sda/sda1"), ("8:2", "sda/sda2"), ("8:16", "sdb"), ("8:32", "sdc"), ("253:0", "dm-0")] {
        symlink(dev.join(d), sys.join(n)).unwrap();
    }
    let mounts = "28 1 0:25 / / rw - btrfs /dev/mapper/vg-root rw\n29 1 0:5 / /proc rw - proc proc rw\n";
    let used = |a: u32, b: u32, swaps: &str| vigil_sensor::watch::disk_in_use(&sys, mounts, swaps, a << 20 | b);
    assert!(used(253, 0, "") && used(8, 2, "") && used(8, 0, ""), "the volume, its partition, its disk");
    assert!(!used(8, 1, "") && !used(8, 16, "") && !used(8, 32, "") && !used(9, 9, ""));
    assert!(used(8, 32, "Filename Type Size\n/dev/sdc partition 5\n"));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_file_that_is_read_is_also_known_by_its_name() {
    // Chromium writes `Local State` anew and renames it into place: the new
    // file must count from its first moment, not from the next walk on.
    let h = tmp("readnames");
    touch(&h, ".config/chromium/Local State");
    touch(&h, ".ssh/a.pem");
    let c = collect(&[me(&h)], &[pat("browser_secrets", ".config/chromium/Local State", false), pat("ssh_keys", ".ssh/*.pem", false), pat("wallets", ".x/none", false)]);
    assert_eq!(names(&h, &c), [".config/chromium/Local State"]);
    assert!(!c.names[0].entry.write && !c.names[0].entry.above);
    // The same name may also be watched for changes.
    let c = collect(&[me(&h)], &[pat("k", ".ssh/a", false), wpat("k", ".ssh/a", false)]);
    assert_eq!(names(&h, &c), [".ssh/a", ".ssh/a", ".ssh (missing)"]);
    let _ = std::fs::remove_dir_all(&h);
}

#[test]
fn readers_are_found_by_directory_and_name() {
    use vigil_sensor::watch::readers;
    let h = tmp("readers");
    touch(&h, "lib/firefox/firefox");
    touch(&h, "libexec/portal-gtk");
    touch(&h, "libexec/other");
    symlink(h.join("lib"), h.join("lib64")).unwrap();
    let p = |s: &str| h.join(s).display().to_string();
    let r = readers(&[p("lib/firefox/firefox"), p("lib/firefox/not-yet"), p("lib64/firefox/firefox"), p("libexec/portal-*"), p("none/x")]);
    let mut v: Vec<String> = r.iter().map(|r| r.path.strip_prefix(&h).unwrap().display().to_string()).collect();
    v.sort();
    // A name counts before its file exists; a path through a symbolic link
    // is never what the kernel reports.
    assert_eq!(v, ["lib/firefox/firefox", "lib/firefox/not-yet", "libexec/portal-gtk"]);
    let _ = std::fs::remove_dir_all(&h);
}
