// SPDX-License-Identifier: Apache-2.0
//! Looks again and again for what `vigil assess` finds only when somebody
//! asks: things that hide, and system programs that are not their package's.
//! Part of vigil-scan.service. Each sign is told once.

use crate::assess::AssessFinding;
use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use vigil_proto::ipc::ToCore;

const EVERY: Duration = Duration::from_secs(600);
/// The programs once a day; first when the machine has settled.
const PROGRAMS_FIRST: u64 = 2;
const PROGRAMS_EVERY: u64 = 144;
const TOLD: &str = "told.json";
const MAX_TOLD: usize = 1000;

/// A changed file that changes once more is told again.
fn mark(f: &AssessFinding) -> String {
    let changed = std::fs::symlink_metadata(&f.evidence).map_or(0, |m| m.ctime());
    format!("{} {} {changed}", f.id, f.evidence)
}

/// Seen in both looks: a package being installed is not a sign.
fn stayed(before: &[AssessFinding], now: Vec<AssessFinding>) -> Vec<AssessFinding> {
    now.into_iter().filter(|f| before.contains(f)).collect()
}

struct Told {
    file: PathBuf,
    marks: BTreeSet<String>,
}

impl Told {
    fn load(file: PathBuf) -> Told {
        let marks = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Told { file, marks }
    }

    fn tell(&mut self, found: Vec<AssessFinding>, send: &mut dyn FnMut(ToCore) -> bool) {
        for f in found.into_iter().filter(|f| vigil_store::summary::SIGNS.contains(&f.id)) {
            let m = mark(&f);
            if self.marks.contains(&m) || !send(ToCore::Sign { id: f.id.into(), evidence: f.evidence }) {
                continue;
            }
            if self.marks.len() >= MAX_TOLD {
                self.marks.clear();
            }
            self.marks.insert(m);
            if let Err(e) = std::fs::write(&self.file, serde_json::to_vec(&self.marks).unwrap_or_default()) {
                eprintln!("vigil-scan: {}: {e}", self.file.display());
            }
        }
    }
}

pub fn watch(socket: &Path) {
    let dir = std::env::var_os("STATE_DIRECTORY").map_or_else(|| PathBuf::from("/var/lib/vigil-scan"), PathBuf::from);
    let mut programs = Told::load(dir.join(TOLD));
    // What hides now is told again after a restart.
    let mut hiding = Told { file: "/dev/null".into(), marks: BTreeSet::new() };
    let mut send = |r: ToCore| crate::scan::send(socket, &r).is_ok();
    let every = std::env::var("VIGIL_SIGNS_SECONDS").ok().and_then(|s| s.parse().ok()).map_or(EVERY, Duration::from_secs);
    let mut waiting: Vec<AssessFinding> = Vec::new();
    for round in 0u64.. {
        std::thread::sleep(if round == 0 { every.min(Duration::from_secs(60)) } else { every });
        hiding.tell(crate::hidden::look(Path::new("/")), &mut send);
        let due = round >= PROGRAMS_FIRST && (round - PROGRAMS_FIRST) % PROGRAMS_EVERY == 0;
        if due || !waiting.is_empty() {
            let now = crate::packages::check(Path::new("/"), true);
            programs.tell(stayed(&waiting, now.clone()), &mut send);
            waiting = if due { now } else { Vec::new() };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assess::finding;

    #[test]
    fn each_sign_is_told_once_and_only_when_it_stays() {
        let f = |p: &str| finding("system_program_changed", "high", "", "", p.into());
        assert_eq!(stayed(&[f("/a"), f("/b")], vec![f("/b"), f("/c")]), [f("/b")]);
        let file = std::env::temp_dir().join(format!("vigil-told-{}", std::process::id()));
        let _ = std::fs::remove_file(&file);
        let mut sent = 0;
        let mut t = Told::load(file.clone());
        t.tell(vec![f("/a")], &mut |_| false);
        for _ in 0..2 {
            t.tell(vec![f("/a"), finding("unowned_program", "low", "", "", "/x".into())], &mut |_| { sent += 1; true });
        }
        Told::load(file.clone()).tell(vec![f("/a")], &mut |_| { sent += 1; true });
        assert_eq!(sent, 1);
        std::fs::remove_file(file).unwrap();
    }
}
