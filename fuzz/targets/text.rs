// SPDX-License-Identifier: Apache-2.0
//! Command lines of any process, words split at zero bytes: what a shell
//! runs of them, and what the log shows of them. Also lines of the journal.
#![no_main]
use vigil_core::rules::dsl::script::{code_of, runs_script, script_of};
use vigil_store::redact::{redact, redact_argv};

libfuzzer_sys::fuzz_target!(|d: &[u8]| {
    let argv: Vec<String> = d.split(|c| *c == 0).take(64).map(|w| String::from_utf8_lossy(w).into_owned()).collect();
    script_of(&argv);
    runs_script(&argv);
    code_of(&argv[0]);
    vigil_cli::logins::parse(&argv[0]);
    let entry = serde_json::json!({"MESSAGE": argv[0], "SYSLOG_IDENTIFIER": "sshd", "_UID": "0", "__REALTIME_TIMESTAMP": "1000000"});
    vigil_cli::logins::parse(&entry.to_string());
    assert_eq!(redact_argv(&argv).len(), argv.len());
    redact(&argv[0]);
    // A secret given to a flag that takes one never shows.
    let word = format!("Sec{}ret7", d.len());
    if !argv.iter().any(|a| a.contains(&word)) {
        let mut a = argv.clone();
        a.push(";".into());
        a.push(format!("--password={word}"));
        assert!(!redact_argv(&a).last().unwrap().contains(&word), "{a:?}");
    }
});
