// SPDX-License-Identifier: Apache-2.0
//! The boot-chain manifest (phase 2F) from a fixture root.
use std::os::unix::fs::symlink;
use vigil_sensor::boot::Scanner;

fn root(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("vigil-boot-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    for d in ["boot/grub", "boot/loader/entries", "etc/default", "etc/systemd/system/multi-user.target.wants", "proc"] {
        std::fs::create_dir_all(p.join(d)).unwrap();
    }
    std::fs::write(p.join("proc/cmdline"), "root=UUID=x ro quiet lsm=landlock,lockdown,yama,bpf\n").unwrap();
    std::fs::write(p.join("boot/vmlinuz-linux"), "kernel").unwrap();
    std::fs::write(p.join("boot/initramfs-linux.img"), "initramfs").unwrap();
    std::fs::write(p.join("boot/grub/grub.cfg"), "menuentry x {}").unwrap();
    std::fs::write(p.join("boot/loader/entries/arch.conf"), "linux /vmlinuz-linux").unwrap();
    std::fs::write(p.join("etc/default/grub"), "GRUB_CMDLINE_LINUX=\"\"").unwrap();
    std::fs::write(p.join("etc/systemd/system/backup.service"), "[Service]\nExecStart=/usr/bin/backup\n").unwrap();
    symlink("/etc/systemd/system/backup.service", p.join("etc/systemd/system/multi-user.target.wants/backup.service")).unwrap();
    p
}

#[test]
fn the_manifest_covers_kernel_initramfs_bootloader_cmdline_and_boot_units() {
    let r = root("cover");
    let m = Scanner::default().scan(&r);
    assert!(m.cmdline.contains("lsm=landlock"));
    let paths: Vec<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
    for want in [
        "/boot/vmlinuz-linux",
        "/boot/initramfs-linux.img",
        "/boot/grub/grub.cfg",
        "/boot/loader/entries/arch.conf",
        "/etc/default/grub",
        "/etc/systemd/system/backup.service",
        "/etc/systemd/system/multi-user.target.wants/backup.service",
    ] {
        assert!(paths.contains(&want), "{want} missing: {paths:?}");
    }
    let link = m.files.iter().find(|f| f.path.ends_with("wants/backup.service")).unwrap();
    assert_eq!(link.digest, "link:/etc/systemd/system/backup.service", "links are recorded, not followed");
    let k = m.files.iter().find(|f| f.path == "/boot/vmlinuz-linux").unwrap();
    assert_eq!(k.digest.len(), 64, "sha256 hex");
    let _ = std::fs::remove_dir_all(&r);
}

#[test]
fn a_changed_file_gets_a_new_digest_and_unchanged_ones_are_not_rehashed() {
    let r = root("change");
    let mut s = Scanner::default();
    let a = s.scan(&r);
    assert_eq!(s.hashed(), a.files.iter().filter(|f| !f.digest.starts_with("link:")).count());
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(r.join("boot/initramfs-linux.img"), "initramfs with a backdoor").unwrap();
    let b = s.scan(&r);
    assert_eq!(s.hashed(), a.files.iter().filter(|f| !f.digest.starts_with("link:")).count() + 1, "only the changed file is hashed again");
    let d = |m: &vigil_proto::ipc::BootManifest| m.files.iter().find(|f| f.path == "/boot/initramfs-linux.img").unwrap().digest.clone();
    assert_ne!(d(&a), d(&b));
    let _ = std::fs::remove_dir_all(&r);
}

#[test]
fn drop_ins_the_esp_grub_modules_and_initramfs_hooks_count_but_grubenv_does_not() {
    // Review I6.
    let r = root("i6");
    for (rel, body) in [
        ("etc/systemd/system/sshd.service.d/override.conf", "[Service]\nExecStartPre=/tmp/x\n"),
        ("boot/efi/EFI/BOOT/BOOTX64.EFI", "efi"),
        ("boot/efi/EFI/Linux/arch.efi", "uki"),
        ("boot/grub/x86_64-efi/normal.mod", "mod"),
        ("boot/grub/grubenv", "saved_entry=0"),
        ("etc/initramfs-tools/hooks/evil", "#!/bin/sh"),
        ("etc/dracut.conf.d/90-x.conf", "add_drivers+=x"),
        ("etc/mkinitcpio.conf.d/x.conf", "HOOKS=(x)"),
        ("etc/systemd/system-generators/gen", "#!/bin/sh"),
    ] {
        let p = r.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
    let m = Scanner::default().scan(&r);
    let paths: Vec<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
    for want in [
        "/etc/systemd/system/sshd.service.d/override.conf",
        "/boot/efi/EFI/BOOT/BOOTX64.EFI",
        "/boot/efi/EFI/Linux/arch.efi",
        "/boot/grub/x86_64-efi/normal.mod",
        "/etc/initramfs-tools/hooks/evil",
        "/etc/dracut.conf.d/90-x.conf",
        "/etc/mkinitcpio.conf.d/x.conf",
        "/etc/systemd/system-generators/gen",
    ] {
        assert!(paths.contains(&want), "{want} missing: {paths:?}");
    }
    assert!(!paths.contains(&"/boot/grub/grubenv"), "grubenv is rewritten at boot");
    let _ = std::fs::remove_dir_all(&r);
}

#[test]
fn start_files_are_listed_apart_from_the_boot_chain() {
    let r = root("start");
    for d in ["etc/cron.d", "etc/pam.d", "root/.ssh"] {
        std::fs::create_dir_all(r.join(d)).unwrap();
    }
    for f in ["etc/cron.d/job", "etc/pam.d/sshd", "etc/sudoers", "root/.ssh/authorized_keys"] {
        std::fs::write(r.join(f), "x").unwrap();
    }
    let m = Scanner::default().scan(&r);
    let start: Vec<&str> = m.start.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(start, ["/etc/cron.d/job", "/etc/pam.d/sshd", "/etc/sudoers", "/root/.ssh/authorized_keys"]);
    assert!(!m.files.iter().any(|f| start.contains(&f.path.as_str())));
    let _ = std::fs::remove_dir_all(&r);
}
