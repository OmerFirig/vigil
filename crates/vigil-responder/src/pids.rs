// SPDX-License-Identifier: Apache-2.0
//! Process identity checks against `/proc` and pidfds. A ProcessKey's
//! start time is `start_boottime` in ns; `/proc/<pid>/stat` field 22 is the
//! same value in clock ticks (floor), so the two can be compared exactly.

use std::collections::{HashMap, HashSet};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd, AsRawFd};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatFields {
    pub ppid: u32,
    pub start_ticks: u64,
}

pub fn clk_tck() -> u64 {
    // SAFETY: sysconf has no preconditions.
    let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if v > 0 { v as u64 } else { 100 }
}

/// True when `start_time_ns` (start_boottime) is the process whose
/// `/proc/<pid>/stat` starttime is `stat_field22`.
pub fn start_time_matches(stat_field22: u64, start_time_ns: u64, clk_tck: u64) -> bool {
    let tick_ns = 1_000_000_000 / clk_tck.max(1);
    start_time_ns / tick_ns == stat_field22
}

/// Parses `/proc/<pid>/stat`. `comm` may contain spaces and parentheses, so
/// the fields are taken after the last `)`.
pub fn parse_stat(line: &str) -> Option<StatFields> {
    let rest = &line[line.rfind(')')? + 1..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    // f[0] = state (field 3), f[1] = ppid (field 4), f[19] = starttime (field 22).
    Some(StatFields { ppid: f.get(1)?.parse().ok()?, start_ticks: f.get(19)?.parse().ok()? })
}

pub fn read_stat(pid: u32) -> io::Result<StatFields> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    parse_stat(&text).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unparsable /proc stat"))
}

pub fn read_start_ticks(pid: u32) -> io::Result<u64> {
    Ok(read_stat(pid)?.start_ticks)
}

/// True when `pid` is alive and is the process identified by `start_time_ns`.
pub fn is_same_process(pid: u32, start_time_ns: u64) -> bool {
    read_start_ticks(pid).is_ok_and(|t| start_time_matches(t, start_time_ns, clk_tck()))
}

/// Live descendants of `roots` (not the roots themselves), from `/proc` ppids.
pub fn descendants_in_proc(roots: &[u32]) -> Vec<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            if let Ok(st) = read_stat(pid) {
                children.entry(st.ppid).or_default().push(pid);
            }
        }
    }
    let mut seen: HashSet<u32> = roots.iter().copied().collect();
    let mut out = Vec::new();
    let mut stack: Vec<u32> = roots.to_vec();
    while let Some(p) = stack.pop() {
        for &c in children.get(&p).into_iter().flatten() {
            if seen.insert(c) {
                out.push(c);
                stack.push(c);
            }
        }
    }
    out
}

pub fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: plain syscall; a non-negative return is a new fd we own.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh, owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// The process behind the pidfd has not exited (zombies count as exited).
pub fn pidfd_alive(fd: &OwnedFd) -> bool {
    // SAFETY: signal 0 only checks; null siginfo is allowed.
    let rc = unsafe { libc::syscall(libc::SYS_pidfd_send_signal, fd.as_raw_fd(), 0, std::ptr::null::<libc::siginfo_t>(), 0) };
    rc == 0
}
