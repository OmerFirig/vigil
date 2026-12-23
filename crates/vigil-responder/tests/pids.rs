// SPDX-License-Identifier: Apache-2.0
use vigil_responder::pids::*;

#[test]
fn start_time_match_exact_tick_boundary() {
    // CLK_TCK 100: one tick = 10 ms. The kernel reports floor(ns / tick).
    assert!(start_time_matches(150, 1_500_000_000, 100));
    assert!(start_time_matches(150, 1_509_999_999, 100));
    assert!(!start_time_matches(150, 1_510_000_000, 100));
    assert!(!start_time_matches(150, 1_499_999_999, 100));
    assert!(start_time_matches(3, 3_000_000, 1000));
}

#[test]
fn stat_with_hostile_comm_parses() {
    let mut fields = vec!["S".to_string(); 50];
    fields[1] = "42".into(); // ppid (field 4)
    fields[19] = "777".into(); // starttime (field 22)
    let line = format!("123 (a) (b) 7 )) {}", fields.join(" "));
    assert_eq!(parse_stat(&line), Some(StatFields { ppid: 42, start_ticks: 777 }));
    assert_eq!(parse_stat("garbage"), None);
}

#[test]
fn own_start_ticks_readable() {
    let me = std::process::id();
    assert!(read_start_ticks(me).unwrap() > 0);
    let p = read_stat(me).unwrap();
    assert_eq!(p.start_ticks, read_start_ticks(me).unwrap());
}

#[test]
fn descendants_in_proc_finds_children() {
    let mut child = std::process::Command::new("sleep").arg("5").spawn().unwrap();
    let d = descendants_in_proc(&[std::process::id()]);
    assert!(d.contains(&child.id()));
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn pidfd_tracks_liveness() {
    let mut child = std::process::Command::new("sleep").arg("5").spawn().unwrap();
    let fd = pidfd_open(child.id()).unwrap();
    assert!(pidfd_alive(&fd));
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(!pidfd_alive(&fd));
}

#[test]
fn unit_cgroup_found_from_any_subgroup() {
    use vigil_responder::cgroup::service_cgroup;
    assert_eq!(service_cgroup("/vigil.slice/vigil-responder.service"), Some("/vigil.slice/vigil-responder.service"));
    assert_eq!(service_cgroup("/vigil.slice/vigil-responder.service/.control"), Some("/vigil.slice/vigil-responder.service"));
    assert_eq!(service_cgroup("/vigil.slice/vigil-responder.service/responder"), Some("/vigil.slice/vigil-responder.service"));
    assert_eq!(service_cgroup("/user.slice/user-0.slice/session-3.scope"), None);
}
