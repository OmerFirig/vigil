// SPDX-License-Identifier: Apache-2.0
//! Phase 3B: files destroyed in bulk, and kernel modules.
mod common;
use common::*;
use vigil_proto::{FileChurnEvent, ModuleLoadEvent};

fn churn(w: &mut World, pid: u32, files: u32, kinds: &[&str]) -> Vec<Finding> {
    w.run(ev(k(pid), USER_CG, EventKind::FileChurn(FileChurnEvent { files, kinds: kinds.iter().map(|s| s.to_string()).collect(), apart: false })))
}

fn module(w: &mut World, pid: u32, path: Option<&str>) -> Option<Vec<ActionKind>> {
    let f = w.run(ev(k(pid), USER_CG, EventKind::ModuleLoad(ModuleLoadEvent { image: path.map(|p| image(p, 9)) })));
    rule(&f, "module_from_unusual_place").map(actions)
}

#[test]
fn an_encryptor_is_frozen_also_on_a_desktop() {
    for p in [Profile::Desktop, Profile::Server] {
        let mut w = World::new(p);
        terminal(&mut w);
        snap(&mut w, 30, 21, "/usr/bin/python3.12", &["python3", "x.py"], USER_CG);
        let f = churn(&mut w, 30, 20, &["docx", "jpg", "pdf", "txt"]);
        let r = rule(&f, "ransomware_pattern").expect("found");
        assert!(actions(r).contains(&ActionKind::FreezeProcess));
        assert!(r.evidence.iter().any(|(k, v)| k == "files destroyed" && v.starts_with("20 (docx")), "{:?}", r.evidence);
    }
}

#[test]
fn tools_that_rewrite_source_or_manage_files_are_not() {
    let mut w = World::new(Profile::Desktop);
    terminal(&mut w);
    snap(&mut w, 30, 21, "/usr/bin/node", &["node", "prettier"], USER_CG);
    assert!(churn(&mut w, 30, 640, &["js", "ts", "css", "json", "md", "html"]).is_empty(), "source code");
    snap(&mut w, 31, 21, "/usr/bin/mv", &["mv"], USER_CG);
    snap(&mut w, 32, 21, "/usr/bin/7z", &["7z", "a", "-sdel"], USER_CG);
    for pid in [31, 32] {
        assert!(churn(&mut w, pid, 40, &["docx", "jpg", "pdf"]).is_empty(), "{pid}");
    }
    // The same packer started by a program outside any terminal.
    snap(&mut w, 33, 1, "/usr/bin/7z", &["7z", "a", "-sdel"], USER_CG);
    assert!(!churn(&mut w, 33, 40, &["docx", "jpg", "pdf"]).is_empty());
}

#[test]
fn modules_come_from_the_module_directories() {
    let mut w = World::new(Profile::Server);
    snap(&mut w, 1, 0, "/usr/lib/systemd/systemd", &["/sbin/init"], USER_CG);
    snap(&mut w, 30, 1, "/usr/bin/kmod", &["modprobe", "btrfs"], USER_CG);
    snap(&mut w, 31, 1, "/usr/bin/python3.12", &["python3"], USER_CG);
    assert!(module(&mut w, 30, Some("/usr/lib/modules/6.1.0/kernel/fs/btrfs/btrfs.ko")).is_none());
    assert!(module(&mut w, 30, None).is_none(), "kmod unpacks compressed modules itself");
    assert!(module(&mut w, 31, None).unwrap().contains(&ActionKind::FreezeProcess), "init_module by a program");
    assert!(module(&mut w, 30, Some("/root/evil.ko")).unwrap().contains(&ActionKind::FreezeProcess));
    assert!(module(&mut w, 30, Some("/usr/lib/modules.evil/x.ko")).is_some());
}

#[test]
fn a_game_update_and_a_file_server_only_notify() {
    let mut w = World::new(Profile::Desktop);
    snap(&mut w, 30, 1, "/home/u/.local/share/Steam/ubuntu12_32/steam", &["steam"], USER_CG);
    let f = churn(&mut w, 30, 40, &["png", "zip", "jpg", "pak"]);
    assert!(rule(&f, "ransomware_pattern").is_none());
    assert_eq!(actions(rule(&f, "bulk_file_destruction").expect("noted")), [ActionKind::Notify]);
    snap(&mut w, 31, 1, "/usr/bin/smbd", &["smbd"], USER_CG);
    let f = churn(&mut w, 31, 40, &["docx", "pdf", "jpg"]);
    assert!(rule(&f, "ransomware_pattern").is_none() && rule(&f, "bulk_file_destruction").is_some());
    snap(&mut w, 32, 1, "/usr/bin/convert-photos", &["convert-photos"], USER_CG);
    assert!(churn(&mut w, 32, 80, &["jpg"]).is_empty());
    assert!(!churn(&mut w, 32, 160, &["jpg"]).is_empty());
}

#[test]
fn a_module_from_a_container_only_notifies() {
    let mut w = World::new(Profile::Server);
    snap(&mut w, 30, 1, "/usr/bin/kmod", &["modprobe", "ip_vs"], USER_CG);
    let mut i = image("/usr/lib/modules/6.1.0/ip_vs.ko", 9);
    i.flags.other_mnt_ns = true;
    let f = w.run(ev(k(30), USER_CG, EventKind::ModuleLoad(ModuleLoadEvent { image: Some(i) })));
    assert!(rule(&f, "module_from_unusual_place").is_none());
    assert_eq!(actions(rule(&f, "module_from_container").expect("noted")), [ActionKind::Notify]);
}

#[test]
fn commands_typed_one_after_another_do_not_freeze_the_shell() {
    // `cp -r docs copy && rm -r docs`: one child reads, the next deletes,
    // and the kernel counts the shell above both.
    let mut w = World::new(Profile::Desktop);
    terminal(&mut w);
    let term = 20;
    for (pid, argv) in [(30, &["-zsh"][..]), (31, &["/usr/bin/bash", "--login"]), (32, &["fish"])] {
        snap(&mut w, pid, term, "/usr/bin/bash", argv, USER_CG);
        let f = churn(&mut w, pid, 40, &["docx", "jpg", "pdf"]);
        assert!(rule(&f, "ransomware_pattern").is_none(), "{argv:?}");
        assert_eq!(actions(rule(&f, "bulk_file_destruction").expect("never silent")), [ActionKind::Notify], "{argv:?}");
    }
    // A script, and a shell fed by a pipe below the typed one.
    snap(&mut w, 40, term, "/usr/bin/bash", &["bash", "./evil.sh"], USER_CG);
    snap(&mut w, 41, 30, "/usr/bin/bash", &["bash"], USER_CG);
    for pid in [40, 41] {
        assert!(rule(&churn(&mut w, pid, 40, &["docx", "jpg", "pdf"]), "ransomware_pattern").is_some(), "{pid}");
    }
}

#[test]
fn an_archive_and_then_rm_only_notifies() {
    // Soak of 2026-12-22: `zip -r a.zip docs && rm -r docs` in a script.
    let mut w = World::new(Profile::Desktop);
    snap(&mut w, 30, 1, "/usr/bin/bash", &["bash", "backup.sh"], USER_CG);
    let kinds = ["docx", "pdf", "xlsx"].map(String::from).to_vec();
    let f = w.run(ev(k(30), USER_CG, EventKind::FileChurn(FileChurnEvent { files: 40, kinds, apart: true })));
    assert!(rule(&f, "ransomware_pattern").is_none());
    assert_eq!(actions(rule(&f, "bulk_file_destruction").expect("noted")), [ActionKind::Notify]);
}

#[test]
fn building_an_initramfs_is_no_module_load() {
    // Soak of 2026-12-22: on Debian servers every kernel update froze here
    // and left dpkg locked.
    let mut w = World::new(Profile::Server);
    snap(&mut w, 30, 1, "/usr/bin/dash", &["sh", "mkinitramfs"], USER_CG);
    let id = "kernel_module_from_temp";
    let dir = "/var/tmp/mkinitramfs_qoY4gq";
    assert!(rule(&exec(&mut w, 31, 30, "/usr/bin/kmod", &["depmod", "-a", "-b", dir, "6.12.1"], USER_CG), id).is_none());
    for argv in [&["insmod", "/tmp/a.ko"][..], &["/sbin/modprobe", "-d", "/tmp/x", "a"], &["kmod", "insmod", "/tmp/a.ko"]] {
        assert!(rule(&exec(&mut w, 32, 30, "/usr/bin/kmod", argv, USER_CG), id).is_some(), "{argv:?}");
    }
}
