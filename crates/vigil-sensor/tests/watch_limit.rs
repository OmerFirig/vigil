// SPDX-License-Identifier: Apache-2.0
//! In a program of its own: the limit is the whole process's.
use vigil_proto::ipc::WatchPattern;
use vigil_sensor::watch::{collect, raise_file_limit, Home};

#[test]
fn a_walk_out_of_descriptors_is_told_and_the_limit_is_raised() {
    let d = std::env::temp_dir().join(format!("vigil-watch-limit-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    for i in 0..200 {
        std::fs::create_dir_all(d.join(format!("d{i}"))).unwrap();
        std::fs::write(d.join(format!("d{i}/key")), "x").unwrap();
    }
    // SAFETY: no preconditions; plain data.
    let uid = unsafe { libc::getuid() };
    let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) };
    l.rlim_cur = 100;
    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &l) };
    let pats: Vec<WatchPattern> = (0..200).map(|i| WatchPattern { class: "c".into(), pattern: format!("d{i}/key"), dir: false, write: false }).collect();
    let homes = [Home { path: d.clone(), uid }];
    let c = collect(&homes, &pats);
    assert!(c.found.len() < 200 && c.overflow.iter().any(|o| o.contains("open files")), "{} {:?}", c.found.len(), c.overflow);
    drop(c);
    assert!(raise_file_limit() >= 1024);
    let c = collect(&homes, &pats);
    assert!(c.found.len() == 200 && c.overflow.is_empty(), "{} {:?}", c.found.len(), c.overflow);
    drop(c);
    std::fs::remove_dir_all(d).unwrap();
}
