// SPDX-License-Identifier: Apache-2.0
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use vigil_arbiter::ActionKind;
use vigil_proto::ipc::Mode;
use vigil_store::decision::*;
use vigil_store::summary::{summary_for, Summary};

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vigil-dlog-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn rec(i: u64) -> DecisionRecord {
    DecisionRecord {
        kind: RecordKind::Decision,
        time: "2026-12-07T00:00:00Z".into(),
        boot_ns: i,
        host: "h".into(),
        mode: Mode::Shadow,
        profile: "desktop".into(),
        case_id: Some(i),
        summary: Summary { en: "e".into(), tr: "t".into() },
        body: serde_json::json!({"verdict": {"label": "malicious"}, "n": i}),
    }
}

/// Segment files (plain or compressed) in segment-number order.
fn segments(d: &Path) -> Vec<(u64, PathBuf)> {
    let mut files: Vec<(u64, PathBuf)> = std::fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter_map(|p| {
            let name = p.file_name()?.to_str()?.to_string();
            let n = name.strip_prefix("decisions-")?.strip_suffix(".jsonl.zst").or_else(|| name.strip_prefix("decisions-")?.strip_suffix(".jsonl"))?;
            Some((n.parse().ok()?, p))
        })
        .collect();
    files.sort();
    files
}

fn unzstd(bytes: &[u8]) -> Vec<u8> {
    let mut src = bytes;
    let mut out = Vec::new();
    while !src.is_empty() {
        let mut dec = ruzstd::decoding::StreamingDecoder::new(&mut src).unwrap();
        std::io::Read::read_to_end(&mut dec, &mut out).unwrap();
    }
    out
}

fn read_any(f: &Path) -> String {
    let bytes = std::fs::read(f).unwrap();
    String::from_utf8(if f.to_string_lossy().ends_with(".zst") { unzstd(&bytes) } else { bytes }).unwrap()
}

fn lines(d: &Path) -> Vec<(PathBuf, Vec<String>)> {
    segments(d).into_iter().map(|(_, f)| (f.clone(), read_any(&f).lines().map(String::from).collect())).collect()
}

fn names(d: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    v.sort();
    v
}

fn json(line: &str) -> serde_json::Value {
    serde_json::from_str(line).unwrap()
}

#[test]
fn first_record_has_zero_prev_hash_and_fields() {
    let d = dir("first");
    let mut log = DecisionLog::open(&d, 1 << 20).unwrap();
    assert_eq!(log.append(rec(1)).unwrap(), 1);
    let v = json(&lines(&d)[0].1[0]);
    assert_eq!(v["schema"], DECISION_SCHEMA);
    assert_eq!(v["seq"], 1);
    assert_eq!(v["prev_hash"], "0".repeat(64));
    assert_eq!(v["kind"], "decision");
    assert_eq!(v["mode"], "shadow");
    assert_eq!(v["verdict"]["label"], "malicious", "body fields are top-level");
    assert_eq!(v["summary"]["tr"], "t");
}

#[test]
fn chain_verifies() {
    let d = dir("ok");
    let mut log = DecisionLog::open(&d, 1 << 20).unwrap();
    for i in 0..5 {
        log.append(rec(i)).unwrap();
    }
    assert_eq!(verify(&d).unwrap(), VerifyReport { records: 5, first_bad: None, removed_before: None, unrecorded_removal: false });
    assert_eq!(log.tail(2).unwrap().iter().map(|v| v["seq"].as_u64().unwrap()).collect::<Vec<_>>(), vec![4, 5]);
}

#[test]
fn tampered_line_breaks_chain_at_next_record() {
    let d = dir("tamper");
    let mut log = DecisionLog::open(&d, 1 << 20).unwrap();
    for i in 0..4 {
        log.append(rec(i)).unwrap();
    }
    let (f, mut ls) = lines(&d).remove(0);
    ls[1] = ls[1].replace("\"host\":\"h\"", "\"host\":\"x\"");
    std::fs::write(&f, ls.join("\n") + "\n").unwrap();
    assert_eq!(verify(&d).unwrap().first_bad, Some(3));
}

#[test]
fn deleted_line_detected() {
    let d = dir("delete");
    let mut log = DecisionLog::open(&d, 1 << 20).unwrap();
    for i in 0..4 {
        log.append(rec(i)).unwrap();
    }
    let (f, mut ls) = lines(&d).remove(0);
    ls.remove(1);
    std::fs::write(&f, ls.join("\n") + "\n").unwrap();
    assert_eq!(verify(&d).unwrap().first_bad, Some(3));
}

#[test]
fn chain_continues_after_reopen() {
    let d = dir("reopen");
    {
        let mut log = DecisionLog::open(&d, 1 << 20).unwrap();
        log.append(rec(1)).unwrap();
        log.append(rec(2)).unwrap();
    }
    let mut log = DecisionLog::open(&d, 1 << 20).unwrap();
    assert_eq!(log.append(rec(3)).unwrap(), 3);
    assert_eq!(verify(&d).unwrap(), VerifyReport { records: 3, first_bad: None, removed_before: None, unrecorded_removal: false });
}

#[test]
fn chain_continues_across_rotation() {
    let d = dir("rotate");
    let mut log = DecisionLog::open(&d, 1024).unwrap();
    for i in 0..20 {
        log.append(rec(i)).unwrap();
    }
    drop(log);
    let files = lines(&d);
    assert!(files.len() > 1, "rotated");
    assert!(files[1].0.file_name().unwrap().to_str().unwrap().starts_with("decisions-"));
    let mut log = DecisionLog::open(&d, 1024).unwrap();
    assert_eq!(log.append(rec(99)).unwrap(), 21);
    assert_eq!(verify(&d).unwrap(), VerifyReport { records: 21, first_bad: None, removed_before: None, unrecorded_removal: false });
}

#[test]
fn files_are_0600_dir_0700() {
    let d = dir("modes");
    let mut log = DecisionLog::open(&d, 1 << 20).unwrap();
    log.append(rec(1)).unwrap();
    assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
    for (f, _) in lines(&d) {
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn rfc3339_formats_utc() {
    let t = std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_796_662_825_311);
    assert_eq!(rfc3339_utc(t), "2026-12-07T17:00:25.311Z");
    assert_eq!(rfc3339_utc(std::time::UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
}

#[test]
fn summary_has_en_and_tr_for_every_rule_id() {
    let ids = [
        "server_spawns_shell",
        "reverse_shell_args",
        "exec_from_tmp_by_service",
        "memfd_exec",
        "download_pipe_shell",
        "deleted_binary_exec",
        "shell_connects_out",
        "listener_from_tmp",
        "unexpected_listener",
        "public_database_port",
        "portless_listener",
    ];
    let acts = [ActionKind::FreezeProcess, ActionKind::KillProcessTree, ActionKind::DenyExec, ActionKind::DenyBind];
    for id in ids {
        let enf = summary_for(&[id], &acts, false);
        let sh = summary_for(&[id], &acts, true);
        for s in [&enf, &sh] {
            assert!(!s.en.is_empty() && !s.tr.is_empty(), "{id}");
            assert!(!s.en.contains(id) && !s.tr.contains(id), "{id} needs a template: {s:?}");
        }
        assert_ne!(enf.en, sh.en);
        assert_ne!(enf.tr, sh.tr);
    }
    let none = summary_for(&["unknown_rule"], &[], false);
    assert!(none.en.contains("unknown_rule"));
}

#[test]
fn torn_tail_is_dropped_and_chain_continues() {
    let d = dir("torn");
    {
        let mut log = DecisionLog::open(&d, 1 << 20).unwrap();
        log.append(rec(1)).unwrap();
        log.append(rec(2)).unwrap();
    }
    let (f, _) = lines(&d).remove(0);
    let mut bytes = std::fs::read(&f).unwrap();
    bytes.extend_from_slice(b"{\"schema\":\"vigil.decision/1\",\"seq\":3,\"pre");
    std::fs::write(&f, bytes).unwrap();
    let mut log = DecisionLog::open(&d, 1 << 20).expect("a torn last line (power loss) must not stop vigil-core");
    assert_eq!(log.append(rec(3)).unwrap(), 3);
    assert_eq!(verify(&d).unwrap(), VerifyReport { records: 3, first_bad: None, removed_before: None, unrecorded_removal: false });
}

#[test]
fn empty_newest_file_continues_from_previous() {
    let d = dir("emptynew");
    {
        let mut log = DecisionLog::open(&d, 1 << 20).unwrap();
        log.append(rec(1)).unwrap();
        log.append(rec(2)).unwrap();
    }
    std::fs::write(d.join("decisions-2.jsonl"), b"").unwrap();
    let mut log = DecisionLog::open(&d, 1 << 20).unwrap();
    assert_eq!(log.append(rec(3)).unwrap(), 3, "sequence numbers (and action ids) must never repeat");
    assert_eq!(verify(&d).unwrap(), VerifyReport { records: 3, first_bad: None, removed_before: None, unrecorded_removal: false });
}

#[test]
fn summary_with_uses_given_phrases() {
    use vigil_store::summary::summary_with;
    let s = summary_with(&[("A thing happened".into(), "Bir şey oldu".into())], &[ActionKind::FreezeProcess], false);
    assert_eq!(s.en, "A thing happened. Vigil froze the process tree.");
    assert_eq!(s.tr, "Bir şey oldu. Vigil süreç ağacını dondurdu.");
    assert_eq!(summary_for(&["memfd_exec"], &[], false), summary_with(&[vigil_store::summary::rule_phrase("memfd_exec")], &[], false));
}

#[test]
fn alarms_have_bilingual_summaries_and_their_own_kind() {
    use vigil_store::summary::alarm_phrase;
    for kind in ["critical_events_lost", "core_was_away", "sensor_lag", "watch_cap", "disk_full", "log_segments_removed"] {
        let s = alarm_phrase(kind, "12");
        assert!(s.en.contains("12") && s.tr.contains("12"), "{kind}: {s:?}");
        assert_ne!(s.en, s.tr, "{kind}");
    }
    assert!(alarm_phrase("nosuch", "x").en.contains("nosuch"));
    let d = dir("alarm");
    let mut log = DecisionLog::open(&d, 1 << 20).unwrap();
    let mut r = rec(1);
    r.kind = RecordKind::Alarm;
    r.summary = alarm_phrase("sensor_lag", "3000 ms");
    log.append(r).unwrap();
    let t = log.tail(1).unwrap();
    assert_eq!(t[0]["kind"], "alarm");
}

#[test]
fn rotated_segments_are_compressed_and_still_read() {
    let d = dir("zst");
    let mut log = DecisionLog::open(&d, 1024).unwrap();
    for i in 0..20 {
        log.append(rec(i)).unwrap();
    }
    let segs = segments(&d);
    assert!(segs.len() > 2, "rotated: {segs:?}");
    let (live, finished) = segs.split_last().unwrap();
    assert!(live.1.to_string_lossy().ends_with(".jsonl"), "the live segment stays plain: {segs:?}");
    for (_, f) in finished {
        assert!(f.to_string_lossy().ends_with(".jsonl.zst"), "finished segments are compressed: {:?}", names(&d));
        assert_eq!(std::fs::metadata(f).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(names(&d).iter().all(|n| !n.ends_with(".tmp")), "{:?}", names(&d));
    assert_eq!(verify(&d).unwrap().records, 20);
    assert_eq!(verify(&d).unwrap().first_bad, None);
    let all: Vec<u64> = log.tail(20).unwrap().iter().map(|v| v["seq"].as_u64().unwrap()).collect();
    assert_eq!(all, (1..=20).collect::<Vec<_>>());
    drop(log);
    let mut log = DecisionLog::open(&d, 1024).unwrap();
    assert_eq!(log.append(rec(99)).unwrap(), 21);
    assert_eq!(verify(&d).unwrap().first_bad, None);
}

#[test]
fn open_finishes_an_interrupted_compression() {
    let d = dir("zstcrash");
    {
        let mut log = DecisionLog::open(&d, 1024).unwrap();
        for i in 0..20 {
            log.append(rec(i)).unwrap();
        }
    }
    let segs = segments(&d);
    // Crash after the rename: both forms of segment 1 exist.
    let (n1, z1) = &segs[0];
    std::fs::write(d.join(format!("decisions-{n1}.jsonl")), unzstd(&std::fs::read(z1).unwrap())).unwrap();
    // Crash before the rename: segment 2 is plain, with a partial temp file.
    let (n2, z2) = &segs[1];
    std::fs::write(d.join(format!("decisions-{n2}.jsonl")), unzstd(&std::fs::read(z2).unwrap())).unwrap();
    std::fs::write(d.join(format!("decisions-{n2}.jsonl.zst.tmp")), b"partial").unwrap();
    std::fs::remove_file(z2).unwrap();
    assert_eq!(verify(&d).unwrap().first_bad, None, "verify reads a directory in either state");
    assert_eq!(verify(&d).unwrap().records, 20);
    let mut log = DecisionLog::open(&d, 1024).unwrap();
    let n = names(&d);
    assert!(!n.contains(&format!("decisions-{n1}.jsonl")), "{n:?}");
    assert!(!n.contains(&format!("decisions-{n2}.jsonl")), "{n:?}");
    assert!(n.contains(&format!("decisions-{n2}.jsonl.zst")), "{n:?}");
    assert!(n.iter().all(|x| !x.ends_with(".tmp")), "{n:?}");
    assert_eq!(log.append(rec(99)).unwrap(), 21);
    assert_eq!(verify(&d).unwrap().records, 21);
    assert_eq!(verify(&d).unwrap().first_bad, None);
}

#[test]
fn open_after_live_segment_was_compressed_starts_a_new_one() {
    let d = dir("zstnewest");
    {
        let mut log = DecisionLog::open(&d, 1024).unwrap();
        for i in 0..20 {
            log.append(rec(i)).unwrap();
        }
    }
    let segs = segments(&d);
    let (live_n, live) = segs.last().unwrap();
    let bytes = std::fs::read(live).unwrap();
    std::fs::write(d.join(format!("decisions-{live_n}.jsonl.zst")), ruzstd::encoding::compress_to_vec(&bytes[..], ruzstd::encoding::CompressionLevel::Fastest)).unwrap();
    std::fs::remove_file(live).unwrap();
    let mut log = DecisionLog::open(&d, 1024).unwrap();
    assert_eq!(log.append(rec(99)).unwrap(), 21);
    assert_eq!(segments(&d).last().unwrap().0, live_n + 1);
    assert_eq!(verify(&d).unwrap().first_bad, None);
}

fn limits(rotate: u64, budget: u64) -> LogLimits {
    LogLimits { rotate_bytes: rotate, budget_bytes: budget, reserve_bytes: 0 }
}

fn segment_bytes(d: &Path) -> u64 {
    segments(d).iter().map(|(_, f)| std::fs::metadata(f).unwrap().len()).sum()
}

#[test]
fn over_budget_oldest_segments_are_removed_after_an_alarm() {
    let d = dir("budget");
    let mut log = DecisionLog::open_with(&d, limits(1024, 3000)).unwrap();
    for i in 0..80 {
        log.append(rec(i)).unwrap();
    }
    let segs = segments(&d);
    let first_kept = segs[0].0;
    assert!(first_kept > 1, "old segments removed: {:?}", names(&d));
    assert!(segment_bytes(&d) <= 3000 + 1024, "about the budget: {} bytes", segment_bytes(&d));
    let report = verify(&d).unwrap();
    assert_eq!(report.first_bad, None, "kept segments still verify");
    assert_eq!(report.removed_before, Some(first_kept));
    assert!(!report.unrecorded_removal, "the budget recorded its removal");
    // Every removal is named by an alarm in the chain; the newest names the
    // segment just before the first kept one.
    let records: Vec<serde_json::Value> = lines(&d).into_iter().flat_map(|(_, ls)| ls).map(|l| json(&l)).collect();
    let alarms: Vec<&serde_json::Value> = records.iter().filter(|r| r["kind"] == "alarm" && r["alarm"] == "log_segments_removed").collect();
    let newest = alarms.last().expect("an alarm names the removed segments");
    let removed: Vec<u64> = newest["segments"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap()).collect();
    assert_eq!(removed.last(), Some(&(first_kept - 1)), "{newest}");
    assert!(newest["summary"]["en"].as_str().unwrap().contains(newest["detail"].as_str().unwrap()), "{newest}");
    assert!(newest["summary"]["tr"].as_str().unwrap().contains(newest["detail"].as_str().unwrap()), "{newest}");
    assert_eq!(newest["case_id"], serde_json::Value::Null);
    // Decisions keep their sequence numbers; alarms take the next ones.
    let seqs: Vec<u64> = records.iter().map(|r| r["seq"].as_u64().unwrap()).collect();
    assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1));
    drop(log);
    let mut log = DecisionLog::open_with(&d, limits(1024, 3000)).unwrap();
    let next = log.last_seq() + 1;
    assert_eq!(log.append(rec(999)).unwrap(), next);
    assert_eq!(verify(&d).unwrap().first_bad, None);
}

#[test]
fn budget_never_removes_the_live_or_newest_compressed_segment() {
    let d = dir("budgettiny");
    let mut log = DecisionLog::open_with(&d, limits(1024, 1)).unwrap();
    for i in 0..40 {
        log.append(rec(i)).unwrap();
    }
    let segs = segments(&d);
    assert_eq!(segs.len(), 2, "{:?}", names(&d));
    assert!(segs[0].1.to_string_lossy().ends_with(".jsonl.zst"));
    assert!(segs[1].1.to_string_lossy().ends_with(".jsonl"));
    assert_eq!(segs[0].0 + 1, segs[1].0);
    let report = verify(&d).unwrap();
    assert_eq!(report.first_bad, None);
    assert_eq!(report.removed_before, Some(segs[0].0));
}

#[test]
fn verify_still_detects_tampering_and_gaps_after_removal() {
    let d = dir("budgettamper");
    let mut log = DecisionLog::open_with(&d, limits(1024, 3000)).unwrap();
    for i in 0..80 {
        log.append(rec(i)).unwrap();
    }
    drop(log);
    let segs = segments(&d);
    assert!(segs.len() >= 3, "{:?}", names(&d));
    // A missing middle segment is a broken chain, not a budget removal.
    let gap = d.join("gap");
    std::fs::create_dir(&gap).unwrap();
    for (n, f) in &segs {
        if *n != segs[1].0 {
            std::fs::copy(f, gap.join(f.file_name().unwrap())).unwrap();
        }
    }
    assert!(verify(&gap).unwrap().first_bad.is_some(), "a gap must break the chain");
    // A changed record in the live segment.
    let (f, mut ls) = lines(&d).pop().unwrap();
    assert!(ls.len() >= 2);
    ls[0] = ls[0].replace("\"host\":\"h\"", "\"host\":\"x\"");
    std::fs::write(&f, ls.join("\n") + "\n").unwrap();
    assert!(verify(&d).unwrap().first_bad.is_some());
}

#[test]
fn verify_reports_nothing_removed_for_a_complete_log() {
    let d = dir("budgetnone");
    let mut log = DecisionLog::open(&d, 1024).unwrap();
    for i in 0..20 {
        log.append(rec(i)).unwrap();
    }
    assert_eq!(verify(&d).unwrap(), VerifyReport { records: 20, first_bad: None, removed_before: None, unrecorded_removal: false });
}

#[test]
fn reserve_file_is_allocated_and_is_not_a_segment() {
    use std::os::unix::fs::MetadataExt;
    let d = dir("reserve");
    let mut log = DecisionLog::open_with(&d, LogLimits { rotate_bytes: 1 << 20, budget_bytes: u64::MAX, reserve_bytes: 64 << 10 }).unwrap();
    log.append(rec(1)).unwrap();
    let m = std::fs::metadata(d.join("reserve")).expect("reserve file");
    assert_eq!(m.len(), 64 << 10);
    assert!(m.blocks() * 512 >= 64 << 10, "space is allocated, not sparse: {} blocks", m.blocks());
    assert_eq!(m.permissions().mode() & 0o777, 0o600);
    assert_eq!(verify(&d).unwrap(), VerifyReport { records: 1, first_bad: None, removed_before: None, unrecorded_removal: false });
    drop(log);
    let log = DecisionLog::open_with(&d, LogLimits { rotate_bytes: 1 << 20, budget_bytes: u64::MAX, reserve_bytes: 0 }).unwrap();
    assert!(!d.join("reserve").exists(), "a reserve of 0 removes an old reserve file");
    drop(log);
}

#[test]
fn segments_removed_without_a_budget_record_are_reported() {
    // Review 1D M3: deleting the oldest segments by hand must not look like
    // a budget removal.
    let d = dir("unrecorded");
    let mut log = DecisionLog::open_with(&d, limits(1024, 3000)).unwrap();
    for i in 0..80 {
        log.append(rec(i)).unwrap();
    }
    drop(log);
    let segs = segments(&d);
    std::fs::remove_file(&segs[0].1).unwrap();
    let report = verify(&d).unwrap();
    assert_eq!(report.removed_before, Some(segs[1].0));
    assert!(report.unrecorded_removal, "{report:?}");
}

#[test]
fn shadow_summaries_use_the_past_participle() {
    let s = vigil_store::summary::summary_with(&[("A thing happened".into(), "Bir şey oldu".into())], &[vigil_arbiter::ActionKind::FreezeProcess, vigil_arbiter::ActionKind::KillProcessTree], true);
    assert_eq!(s.en, "A thing happened. Vigil would have frozen the process tree, killed the process tree (shadow mode, nothing was done).");
}

#[test]
fn every_sign_has_words_of_its_own() {
    for k in vigil_store::summary::SIGNS {
        let s = vigil_store::summary::alarm_phrase(k, "DETAIL");
        assert!(s.en.contains("DETAIL") && s.tr.contains("DETAIL") && s.en != s.tr && s.en.len() > 50, "{k}: {s:?}");
    }
}
