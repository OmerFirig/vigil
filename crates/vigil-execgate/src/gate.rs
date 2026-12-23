// SPDX-License-Identifier: Apache-2.0
//! The fanotify loop. Every start of a program on a marked file system waits
//! for a verdict; a thread of its own answers FAN_ALLOW when that takes too
//! long (fail-open, DESIGN §7.3). If this process dies, the kernel closes the
//! group and releases every waiting start.
//!
//! The whole machine waits for this process, so: the reader never reads file
//! contents or writes a log line, everything has a limit, and the system's
//! own programs and files known to be clean are left to the kernel (an ignore
//! mark, which a write to the file takes away).

use crate::mounts::{markable_filesystems, system_path};
use crate::pending::PendingTable;
use crate::scanner::{id_of, FileId, ScanResult, Scanner};
use crate::watchdog::Watchdog;
use anyhow::{bail, Context, Result};
use nix::errno::Errno;
use nix::fcntl::AT_FDCWD;
use nix::sys::fanotify::{EventFFlags, Fanotify, FanotifyEvent, FanotifyResponse, InitFlags, MarkFlags, MaskFlags, Response};
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const WORKERS: usize = 4;
/// Starts that wait for a worker; more are let through.
const QUEUE: usize = 128;
/// For the answer of core about a listed file.
const ASKING: Duration = Duration::from_secs(3);
const MAX_CACHE: usize = 20_000;

/// A listed file that is about to run.
pub struct Start<'a> {
    pub file: &'a File,
    pub path: String,
    pub pid: i32,
    pub sha256: String,
    pub title: String,
}

/// May it run? Asked by a worker, never by the reader.
pub type Ask = dyn Fn(&Start) -> Result<bool> + Send + Sync;

pub struct GateConfig {
    pub deadline: Duration,
}

struct Job {
    id: u64,
    file: File,
    path: String,
    pid: i32,
}

struct Gate {
    fan: Fanotify,
    table: Mutex<PendingTable<FanotifyEvent>>,
    /// A new entry of the table.
    added: Condvar,
    clean: Mutex<HashSet<FileId>>,
    log: SyncSender<String>,
    dog: Watchdog,
}

/// A panic aborts the process (see `run`), so a lock is never left broken.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Gate {
    /// Lines that do not fit are lost: journald may itself wait for us.
    fn log(&self, line: String) {
        let _ = self.log.try_send(line);
    }

    fn respond(&self, ev: &FanotifyEvent, response: Response) {
        if let Some(fd) = ev.fd() {
            if let Err(e) = self.fan.write_response(FanotifyResponse::new(fd, response)) {
                self.log(format!("response failed: {e}"));
            }
        }
    }

    /// The kernel no longer asks about this file until it is written to.
    fn ignore(&self, file: &File) {
        let mark = |how| self.fan.mark(how | MarkFlags::FAN_MARK_IGNORED_MASK | MarkFlags::FAN_MARK_EVICTABLE, MaskFlags::FAN_OPEN_EXEC_PERM, file.as_fd(), None::<&Path>);
        let before = id_of(file);
        // On an error (no read permission, an old file system) the cache is
        // enough.
        if mark(MarkFlags::FAN_MARK_ADD).is_ok() && id_of(file) != before {
            let _ = mark(MarkFlags::FAN_MARK_REMOVE);
        }
    }

    fn deadline_loop(&self) {
        let mut table = lock(&self.table);
        loop {
            let now = Instant::now();
            let expired = table.expired(now);
            if !expired.is_empty() {
                drop(table);
                for (_, ev) in expired {
                    self.respond(&ev, Response::FAN_ALLOW);
                    self.log(format!("deadline_allow path={}", ev.fd().map(path_of).unwrap_or_default()));
                }
                table = lock(&self.table);
                continue;
            }
            self.dog.beats.timer.fetch_add(1, Ordering::Relaxed);
            if !self.dog.alive() {
                std::process::abort();
            }
            const BEAT: Duration = Duration::from_secs(1);
            let nap = table.next().map_or(BEAT, |d| d.saturating_duration_since(now)).min(BEAT);
            table = self.added.wait_timeout(table, nap).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    fn work(&self, jobs: &Mutex<Receiver<Job>>, scanner: &dyn Scanner, ask: &Ask) {
        loop {
            let Ok(job) = lock(jobs).recv() else { return };
            let Job { id, file, path, pid } = job;
            let response = match scanner.scan(&file) {
                ScanResult::Clean => {
                    let mut clean = lock(&self.clean);
                    if clean.len() >= MAX_CACHE {
                        clean.clear();
                    }
                    clean.extend(id_of(&file));
                    drop(clean);
                    self.ignore(&file);
                    Response::FAN_ALLOW
                }
                ScanResult::Unverified => Response::FAN_ALLOW,
                ScanResult::Listed { sha256, title } => {
                    let waits = lock(&self.table).extend(id, Instant::now() + ASKING);
                    let s = Start { file: &file, path, pid, sha256, title };
                    // Also when it runs already: core stops the next start.
                    let allowed = ask(&s).unwrap_or_else(|e| {
                        self.log(format!("{}: core did not answer, allowed: {e:#}", s.path));
                        true
                    });
                    self.log(format!("{} path={} title={}", if allowed { "allow_listed" } else if waits { "deny" } else { "late_deny" }, s.path, s.title));
                    if allowed { Response::FAN_ALLOW } else { Response::FAN_DENY }
                }
            };
            let waiting = lock(&self.table).resolve(id);
            if let Some(ev) = waiting {
                self.respond(&ev, response);
            }
        }
    }

    /// Marks every file system there is, and those that come later.
    fn mark_all(&self) -> usize {
        let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") else { return 0 };
        let mark = |fs: &Path| self.fan.mark(MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_FILESYSTEM, MaskFlags::FAN_OPEN_EXEC_PERM, AT_FDCWD, Some(fs));
        markable_filesystems(&mountinfo).iter().filter(|fs| mark(fs).is_ok()).count()
    }

    fn follow_mounts(&self) -> std::io::Result<()> {
        // Poll tells about changes since the last read.
        let mut f = File::open("/proc/self/mountinfo")?;
        loop {
            f.rewind()?;
            std::io::copy(&mut f.by_ref(), &mut std::io::sink())?;
            self.mark_all();
            let mut p = libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLPRI, revents: 0 };
            // SAFETY: one valid pollfd.
            unsafe { libc::poll(&mut p, 1, -1) };
            // Containers mount in rushes.
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn read_loop(&self, jobs: SyncSender<Job>, deadline: Duration) -> Result<()> {
        let me = std::process::id() as i32;
        let mut next_id: u64 = 0;
        loop {
            self.dog.beats.reader.fetch_add(1, Ordering::Relaxed);
            let mut p = libc::pollfd { fd: self.fan.as_fd().as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one valid pollfd. The time limit keeps the beat going.
            if unsafe { libc::poll(&mut p, 1, 1000) } <= 0 {
                continue;
            }
            let events = match self.fan.read_events() {
                Ok(evs) => evs,
                Err(Errno::EINTR | Errno::EAGAIN) => continue,
                // One event's file could not be opened for us: the kernel
                // has refused that start already.
                Err(e @ (Errno::EMFILE | Errno::ENFILE | Errno::ETXTBSY | Errno::EACCES | Errno::EPERM | Errno::ENXIO | Errno::ENODEV)) => {
                    self.log(format!("an event could not be read: {e}"));
                    continue;
                }
                Err(e) => return Err(e).context("reading fanotify events"),
            };
            for ev in events {
                if !ev.check_version() {
                    bail!("the kernel speaks another fanotify version");
                }
                let Some(fd) = ev.fd() else { continue }; // queue overflow: nothing to answer
                let Ok(file) = fd.try_clone_to_owned().map(File::from) else {
                    self.respond(&ev, Response::FAN_ALLOW);
                    continue;
                };
                let pid = ev.pid();
                let mut path = path_of(fd);
                let known = id_of(&file).is_some_and(|i| lock(&self.clean).contains(&i));
                let ours = system_path(&path) && is_the_systems(&file, &path);
                if pid == me || known || ours {
                    self.respond(&ev, Response::FAN_ALLOW);
                    if pid != me {
                        self.ignore(&file);
                    }
                    continue;
                }
                // Named like the system's, but in a view of its own.
                if system_path(&path) {
                    path = format!("/proc/{pid}/root{path}");
                }
                next_id += 1;
                lock(&self.table).insert(next_id, Instant::now() + deadline, ev);
                self.added.notify_one();
                if jobs.try_send(Job { id: next_id, file, path, pid }).is_err() {
                    let waiting = lock(&self.table).resolve(next_id);
                    if let Some(ev) = waiting {
                        self.respond(&ev, Response::FAN_ALLOW);
                    }
                    self.log("too many programs start at once, one was not looked at".into());
                }
            }
        }
    }
}

fn path_of(fd: BorrowedFd<'_>) -> String {
    std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| "?".into())
}

/// Only root can change it, and it is what this path means for everybody: a
/// user can mount anything over `/usr/bin/x` in a namespace of their own.
fn is_the_systems(f: &File, path: &str) -> bool {
    let (Ok(a), Ok(b)) = (f.metadata(), std::fs::symlink_metadata(path)) else { return false };
    (a.dev(), a.ino()) == (b.dev(), b.ino()) && a.uid() == 0 && a.mode() & 0o022 == 0
}

pub fn run(scanner: Arc<dyn Scanner>, ask: Arc<Ask>, cfg: GateConfig) -> Result<()> {
    // Better no gate than half of one.
    let say = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |i| {
        say(i);
        std::process::abort();
    }));
    // Before the group exists: the child must not keep it open.
    let dog = Watchdog::start()?;
    let fan = Fanotify::init(
        InitFlags::FAN_CLASS_CONTENT | InitFlags::FAN_CLOEXEC | InitFlags::FAN_NONBLOCK,
        EventFFlags::O_RDONLY | EventFFlags::O_LARGEFILE | EventFFlags::O_CLOEXEC,
    )
    .context("fanotify_init (needs CAP_SYS_ADMIN)")?;
    // Reading our own code back from a slow disk would make everybody wait.
    // SAFETY: no pointers.
    if unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE | libc::MCL_ONFAULT) } != 0 {
        eprintln!("vigil-execgate: memory is not locked: {}", std::io::Error::last_os_error());
    }
    let (log, lines) = sync_channel::<String>(256);
    std::thread::spawn(move || lines.iter().for_each(|l| eprintln!("vigil-execgate: {l}")));
    let g = Arc::new(Gate {
        fan,
        table: Default::default(),
        added: Condvar::new(),
        clean: Default::default(),
        log,
        dog,
    });
    let (tx, rx) = sync_channel::<Job>(QUEUE);
    let rx = Arc::new(Mutex::new(rx));
    // Every helper stands before the first program can wait.
    for _ in 0..WORKERS {
        let (g, rx, scanner, ask) = (g.clone(), rx.clone(), scanner.clone(), ask.clone());
        std::thread::Builder::new().spawn(move || g.work(&rx, &*scanner, &*ask))?;
    }
    {
        let g = g.clone();
        std::thread::Builder::new().spawn(move || g.deadline_loop())?;
    }
    let marked = g.mark_all();
    anyhow::ensure!(marked > 0, "no file system can be watched");
    {
        let g = g.clone();
        std::thread::Builder::new().spawn(move || {
            if let Err(e) = g.follow_mounts() {
                g.log(format!("new file systems are not watched: {e}"));
            }
        })?;
    }
    g.log(format!("watching {marked} filesystems, deadline {:?}", cfg.deadline));
    vigil_runtime::notify::send("READY=1");
    g.read_loop(tx, cfg.deadline)
}
