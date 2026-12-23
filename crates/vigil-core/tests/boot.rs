// SPDX-License-Identifier: Apache-2.0
//! Boot-chain changes against the stored baseline (phase 2F).
use vigil_core::boot::{diff, BootWatch};
use vigil_proto::ipc::{BootFile, BootManifest};

fn m(cmdline: &str, files: &[(&str, &str)]) -> BootManifest {
    BootManifest { cmdline: cmdline.into(), files: files.iter().map(|(p, d)| BootFile { path: (*p).into(), digest: (*d).into() }).collect(), start: Vec::new() }
}

#[test]
fn diff_names_changed_added_removed_files_and_the_command_line() {
    let a = m("ro quiet", &[("/boot/vmlinuz", "aa"), ("/boot/initrd", "bb"), ("/etc/x.service", "cc")]);
    let b = m("ro quiet vigil.disable=1", &[("/boot/vmlinuz", "aa"), ("/boot/initrd", "XX"), ("/etc/y.service", "dd")]);
    let d = diff(&a, &b);
    assert_eq!(d, vec!["kernel command line: \"ro quiet\" -> \"ro quiet vigil.disable=1\"", "changed /boot/initrd", "removed /etc/x.service", "added /etc/y.service"]);
    assert!(diff(&a, &a).is_empty());
}

#[test]
fn the_first_manifest_is_the_baseline_and_changes_alarm_once_until_accepted() {
    let dir = std::env::temp_dir().join(format!("vigil-bootwatch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("boot-baseline.json");
    let a = m("ro", &[("/boot/vmlinuz", "aa")]);
    let b = m("ro", &[("/boot/vmlinuz", "bb")]);
    let mut w = BootWatch::load(&path);
    assert_eq!(w.observe(&a), None, "the first manifest becomes the baseline");
    assert_eq!(w.observe(&a), None);
    let alarm = w.observe(&b).expect("a change alarms");
    assert!(alarm.contains("changed /boot/vmlinuz"), "{alarm}");
    assert_eq!(w.observe(&b), None, "the same change alarms once");
    // A restart keeps the baseline and the pending change.
    let mut w = BootWatch::load(&path);
    assert_eq!(w.pending(), vec!["changed /boot/vmlinuz".to_string()]);
    w.accept().unwrap();
    assert!(w.pending().is_empty());
    assert_eq!(BootWatch::load(&path).observe(&b), None, "accepted: b is the baseline now");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_second_change_to_an_already_changed_file_alarms_again() {
    // Review I4: the text "changed /boot/initrd" did not change, so a
    // backdoored rewrite after an unaccepted update stayed silent.
    let dir = std::env::temp_dir().join(format!("vigil-bootwatch-i4-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut w = BootWatch::load(&dir.join("b.json"));
    w.observe(&m("ro", &[("/boot/initrd", "aa")]));
    assert!(w.observe(&m("ro", &[("/boot/initrd", "update")])).is_some());
    assert!(w.observe(&m("ro", &[("/boot/initrd", "backdoor")])).is_some(), "a new digest is a new change");
    assert!(w.observe(&m("ro", &[("/boot/initrd", "backdoor")])).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_the_units_vigil_installed_are_taken_without_an_alarm() {
    let dir = std::env::temp_dir().join(format!("vigil-bootwatch-own-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("b.json");
    const S: &str = "/etc/systemd/system";
    let (scan, want) = (format!("{S}/vigil-scan.service"), format!("{S}/multi-user.target.wants/vigil-scan.service"));
    let (evil, link) = (format!("{S}/evil.service"), format!("link:{scan}"));
    let (a, b) = ("a".repeat(64), "b".repeat(64));
    // A line for a file that is not Vigil's does not count.
    let list = format!("{a}  {scan}\n{b}  {evil}\n{b}  {S}/x/../vigil-y.service\nnonsense\n");
    let mut w = BootWatch::load(&path);
    w.observe(&m("ro", &[("/boot/vmlinuz", "aa")]));
    let now = m("ro", &[("/boot/vmlinuz", "aa"), (&scan, &a), (&want, &link)]);
    assert_eq!(w.installed(&now, &list).len(), 2);
    assert_eq!(w.observe(&now), None);
    assert!(w.installed(&now, &list).is_empty(), "once");
    // Kept over a restart; other files, other contents and other targets alarm.
    let mut w = BootWatch::load(&path);
    let bad = m("ro", &[("/boot/vmlinuz", "bb"), (&scan, &b), (&want, "link:/tmp/x"), (&evil, &b)]);
    assert!(w.installed(&bad, &list).is_empty());
    let alarm = w.observe(&bad).unwrap();
    for p in ["/boot/vmlinuz", &scan, &want, &evil] {
        assert!(alarm.contains(p), "{p}: {alarm}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_boot_image_and_initrd_names_on_the_command_line_do_not_alarm() {
    // Review M7: every kernel update changed BOOT_IMAGE=/vmlinuz-<version>.
    let a = m("BOOT_IMAGE=/vmlinuz-6.1.0-1 root=UUID=x ro quiet initrd=\\initrd-1", &[]);
    let b = m("BOOT_IMAGE=/vmlinuz-6.1.0-2 root=UUID=x ro quiet initrd=\\initrd-2", &[]);
    assert!(diff(&a, &b).is_empty(), "{:?}", diff(&a, &b));
    let c = m("BOOT_IMAGE=/vmlinuz-6.1.0-2 root=UUID=x ro quiet vigil.disable=1", &[]);
    assert_eq!(diff(&a, &c).len(), 1);
}

#[test]
fn changes_made_while_vigil_was_off_are_named_once() {
    use vigil_core::boot::StartWatch;
    let dir = std::env::temp_dir().join(format!("vigil-startwatch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("start-files.json");
    let l = |f: &[(&str, &str)]| m("", f).files;
    let mut w = StartWatch::load(&path);
    assert_eq!(w.observe(&l(&[("/etc/crontab", "aa"), ("/etc/cron.d/a", "aa")])), None, "nothing to compare with");
    assert_eq!(w.observe(&l(&[("/etc/crontab", "bb"), ("/etc/cron.d/a", "aa")])), None, "changes made live are judged live");
    w.touched("/etc/cron.d/live");
    let mut w = StartWatch::load(&path);
    let now = l(&[("/etc/crontab", "bb"), ("/etc/cron.d/live", "xx"), ("/etc/cron.d/new", "yy"), ("/etc/cron.d/a", "zz")]);
    assert_eq!(w.observe(&now).as_deref(), Some("added /etc/cron.d/new; changed /etc/cron.d/a"));
    assert_eq!(StartWatch::load(&path).observe(&now), None, "once");
    assert_eq!(StartWatch::load(&path).observe(&[]), None, "an older sensor sends no list");
    assert_eq!(StartWatch::load(&path).observe(&now), None, "and does not empty it");
    let _ = std::fs::remove_dir_all(&dir);
}
