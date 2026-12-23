// SPDX-License-Identifier: Apache-2.0
//! What the gate looks for: files whose SHA-256 is on a malware list.
//! Nothing here parses the file, as this process may do almost anything.

use anyhow::Result;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::time::Duration;
use vigil_runtime::hashlist::HashList;

const CHUNK: usize = 256 << 10;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanResult {
    Clean,
    Listed { sha256: String, title: String },
    /// Could not be judged (too large, unreadable, changed meanwhile).
    Unverified,
}

pub trait Scanner: Send + Sync {
    /// Scans the already-open file (never reopens it by path).
    fn scan(&self, file: &File) -> ScanResult;
}

/// A file as it is now: a changed one has another ctime.
pub type FileId = (u64, u64, i64, i64, u64);

pub fn id_of(f: &File) -> Option<FileId> {
    let m = f.metadata().ok()?;
    Some((m.dev(), m.ino(), m.ctime(), m.ctime_nsec(), m.size()))
}

pub struct Listed {
    list: HashList,
    delay: Duration,
    max_bytes: u64,
}

impl Listed {
    /// `delay`: for tests of the deadline.
    pub fn new(list: HashList, delay: Duration, max_bytes: u64) -> Self {
        Self { list, delay, max_bytes }
    }

    /// The lists `vigil scan` uses too.
    pub fn load(etc: &Path, data: &Path) -> Result<HashList> {
        HashList::parse(&HashList::text(etc, data)?)
    }
}

impl Scanner for Listed {
    fn scan(&self, file: &File) -> ScanResult {
        std::thread::sleep(self.delay);
        let Some(before) = id_of(file).filter(|i| i.4 <= self.max_bytes) else { return ScanResult::Unverified };
        let mut hash = Sha256::new();
        let mut buf = vec![0u8; CHUNK];
        let mut at = 0;
        loop {
            // The position belongs to everybody who has this descriptor.
            match file.read_at(&mut buf, at) {
                Ok(0) => break,
                Ok(n) => {
                    hash.update(&buf[..n]);
                    at += n as u64;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return ScanResult::Unverified,
            }
            if at > self.max_bytes {
                return ScanResult::Unverified;
            }
        }
        let sha256: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        match self.list.name(&sha256) {
            Some(title) => ScanResult::Listed { title: title.to_string(), sha256 },
            None if id_of(file) == Some(before) => ScanResult::Clean,
            None => ScanResult::Unverified,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVIL: &str = "d1d0c59a0ac1ad5a7a3e0a5d0a5d2b3a7a1d2c0e6f8b9c1d2e3f405162738495";

    fn temp(name: &str, content: &[u8]) -> File {
        let p = std::env::temp_dir().join(format!("vigil-gate-{}-{name}", std::process::id()));
        std::fs::write(&p, content).unwrap();
        let f = File::open(&p).unwrap();
        std::fs::remove_file(&p).unwrap();
        f
    }

    fn sha(b: &[u8]) -> String {
        Sha256::digest(b).iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn listed_files_are_named_and_the_owners_word_counts() {
        let big = vec![7u8; CHUNK * 2 + 5];
        let list = HashList::parse(&format!("{EVIL} other\n{} a miner\n{} fine\n!{}\n", sha(&big), sha(b"ok"), sha(b"ok"))).unwrap();
        let s = Listed::new(list, Duration::ZERO, 1 << 20);
        assert_eq!(s.scan(&temp("big", &big)), ScanResult::Listed { sha256: sha(&big), title: "a miner".into() });
        assert_eq!(s.scan(&temp("ok", b"ok")), ScanResult::Clean);
        assert_eq!(s.scan(&temp("empty", b"")), ScanResult::Clean);
        assert_eq!(s.scan(&temp("large", &vec![0; (1 << 20) + 1])), ScanResult::Unverified);
    }
}
