// SPDX-License-Identifier: Apache-2.0
//! Ends a gate that hangs. systemd cannot do it: it starts services itself
//! and waits for each to be executed, so a gate that does not answer stops
//! systemd too, and with it the whole machine. A child of the gate watches
//! instead; it never executes anything and holds no fanotify descriptor.

use anyhow::{ensure, Result};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// Counters both processes see. A thread that lives counts at least once a
/// second.
pub struct Beats {
    pub reader: AtomicU32,
    pub timer: AtomicU32,
}

/// Looks, one second apart, without a beat until the gate is ended. Counted
/// in looks and not in time, so that a suspend of the machine is no silence.
const MISSED: u32 = 4;

pub struct Watchdog {
    child: libc::pid_t,
    pub beats: &'static Beats,
}

impl Watchdog {
    /// Call before the first thread and before `fanotify_init`.
    pub fn start() -> Result<Watchdog> {
        let size = std::mem::size_of::<Beats>();
        // SAFETY: a new shared mapping, zeroed and never unmapped.
        let beats: &'static Beats = unsafe {
            let p = libc::mmap(std::ptr::null_mut(), size, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1, 0);
            ensure!(p != libc::MAP_FAILED, "mmap: {}", std::io::Error::last_os_error());
            &*(p as *const Beats)
        };
        let gate = std::process::id() as libc::pid_t;
        // SAFETY: there is one thread; the child only does plain system calls.
        let child = unsafe { libc::fork() };
        ensure!(child >= 0, "fork: {}", std::io::Error::last_os_error());
        if child == 0 {
            watch(gate, beats);
        }
        Ok(Watchdog { child, beats })
    }

    /// Without its watchdog the gate must not go on.
    pub fn alive(&self) -> bool {
        // SAFETY: no pointers but a null one, which is allowed.
        unsafe { libc::waitpid(self.child, std::ptr::null_mut(), libc::WNOHANG) == 0 }
    }
}

fn watch(gate: libc::pid_t, beats: &Beats) -> ! {
    // SAFETY: no pointers. When the gate dies this process has no use.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE);
        if libc::getppid() != gate {
            libc::_exit(0);
        }
    }
    let now = || (beats.reader.load(Ordering::Relaxed), beats.timer.load(Ordering::Relaxed));
    let (mut last, mut quiet) = (now(), (0, 0));
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let n = now();
        quiet.0 = if n.0 == last.0 { quiet.0 + 1 } else { 0 };
        quiet.1 = if n.1 == last.1 { quiet.1 + 1 } else { 0 };
        last = n;
        if quiet.0 >= MISSED || quiet.1 >= MISSED {
            // SAFETY: the parent is the gate: with another parent we are dead.
            unsafe {
                libc::kill(gate, libc::SIGKILL);
                libc::_exit(1);
            }
        }
    }
}
