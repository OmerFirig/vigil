// SPDX-License-Identifier: Apache-2.0
//! Libraries from directories everybody can write to (phase 3Z).
mod common;
use common::*;

fn maps(profile: Profile, parent: &str, exe: &str, service: bool) -> Vec<(String, Vec<ActionKind>)> {
    let mut w = World::new(profile);
    let cg = if service { w.service_cg } else { USER_CG };
    snap(&mut w, 40, 1, parent, &["parent"], cg);
    snap(&mut w, 41, 40, exe, &["x"], cg);
    open_file(&mut w, 41, "/tmp/x.so", "temp_library", false).iter().map(|f| (f.rule_id.to_string(), actions(f))).collect()
}

#[test]
fn a_system_program_that_loads_a_library_from_tmp() {
    use ActionKind::{FreezeProcess, Notify};
    let one = |v: Vec<(String, Vec<ActionKind>)>, id: &str| v.into_iter().find(|x| x.0 == id).map(|x| x.1);
    // PHP with `disable_functions`: LD_PRELOAD and mail().
    for exe in ["/usr/sbin/sendmail", "/usr/bin/dash", "/usr/sbin/php-fpm8.2"] {
        assert_eq!(one(maps(Profile::Server, "/usr/sbin/php-fpm8.2", exe, true), "temp_library_in_server"), Some(vec![FreezeProcess]), "{exe}");
    }
    let other = maps(Profile::Server, "/usr/lib/systemd/systemd", "/usr/bin/backup", true);
    assert_eq!(other, [("temp_library_in_service".to_string(), vec![Notify])]);
    // Runtimes unpack their libraries there; a program of its own may, too.
    for exe in ["/usr/lib/jvm/java-21/bin/java", "/usr/bin/python3.13", "/usr/bin/node", "/opt/app/bin/app"] {
        assert_eq!(maps(Profile::Server, "/usr/lib/systemd/systemd", exe, true), [], "{exe}");
    }
    assert_eq!(maps(Profile::Desktop, "/usr/bin/bash", "/usr/bin/ls", false), []);
}
