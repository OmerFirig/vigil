// SPDX-License-Identifier: Apache-2.0
//! Brings written records to the disk from a thread of its own. A disk that
//! is busy answers a sync after tens of milliseconds; whoever can make Vigil
//! write many records must not be able to make it wait that often. Records
//! are in the file at once (a crash of Vigil loses nothing); only a power
//! cut can lose those of the last moment.

use std::fs::File;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;
use std::time::Duration;

/// Rest after a sync: what is written meanwhile shares the next one.
const REST: Duration = Duration::from_secs(1);

#[derive(Default)]
struct Shared {
    failed: AtomicBool,
    syncs: AtomicU64,
}

pub struct Syncer {
    tx: Option<Sender<(File, Arc<AtomicBool>)>>,
    /// A sync of the current file is asked for and has not begun.
    asked: Arc<AtomicBool>,
    shared: Arc<Shared>,
}

impl Syncer {
    pub fn start() -> Syncer {
        let (tx, rx) = channel::<(File, Arc<AtomicBool>)>();
        let shared = Arc::new(Shared::default());
        let s = shared.clone();
        let thread = std::thread::Builder::new().name("log-sync".into()).spawn(move || {
            for (file, asked) in rx {
                // From here on a new record asks for a sync of its own.
                asked.store(false, SeqCst);
                if let Err(e) = file.sync_data() {
                    eprintln!("vigil: syncing the decision log failed: {e}");
                    s.failed.store(true, SeqCst);
                }
                s.syncs.fetch_add(1, SeqCst);
                std::thread::sleep(REST);
            }
        });
        // Without a thread every record is synced by the caller.
        Syncer { tx: thread.is_ok().then_some(tx), asked: Arc::default(), shared }
    }

    /// `file` has a new record. After a failed sync, or without the thread,
    /// the caller waits for the disk and hears its error.
    pub fn written(&self, file: &File) -> std::io::Result<()> {
        if self.shared.failed.swap(false, SeqCst) {
            return file.sync_data();
        }
        if self.asked.swap(true, SeqCst) {
            return Ok(());
        }
        let sent = self.tx.as_ref().is_some_and(|tx| file.try_clone().is_ok_and(|f| tx.send((f, self.asked.clone())).is_ok()));
        if !sent {
            self.asked.store(false, SeqCst);
            return file.sync_data();
        }
        Ok(())
    }

    /// The next record goes to another file.
    pub fn new_file(&mut self) {
        self.asked = Arc::default();
    }

    #[cfg(test)]
    pub fn syncs(&self) -> u64 {
        self.shared.syncs.load(SeqCst)
    }

    #[cfg(test)]
    pub fn idle(&self) -> bool {
        !self.asked.load(SeqCst)
    }
}
