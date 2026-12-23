// SPDX-License-Identifier: Apache-2.0
//! Processes that existed before the sensor started, read with a BPF task
//! iterator (start times in the same `start_boottime` nanoseconds as live
//! events). Only the arguments come from `/proc/<pid>/cmdline`, which anyone
//! may read: the kernel leaves out file-backed pages there, so a process
//! cannot make the reader wait.

use crate::convert::{record_to_event, split_argv};
use crate::loader::{Sensor, LISTENERS_PROGRAM, SNAPSHOT_PROGRAM};
use anyhow::{Context, Result};
use aya::programs::Iter;
use std::io::Read;
use vigil_ebpf_common::{RawEvent, RawExecRecord, ARGV_MAX};
use vigil_proto::{Event, EventKind};

fn run_iter(sensor: &mut Sensor, name: &str) -> Result<Vec<u8>> {
    let prog: &mut Iter = sensor.ebpf.program_mut(name).with_context(|| format!("program {name} missing"))?.try_into()?;
    let link_id = prog.attach().with_context(|| format!("attaching {name}"))?;
    let link = prog.take_link(link_id)?;
    let mut bytes = Vec::new();
    link.into_file()?.read_to_end(&mut bytes).with_context(|| format!("reading {name}"))?;
    Ok(bytes)
}

fn records(sensor: &mut Sensor, bytes: &[u8], size: usize) -> Vec<Event> {
    let mut out = Vec::with_capacity(bytes.len() / size);
    for chunk in bytes.chunks_exact(size) {
        sensor.seq += 1;
        if let Some(ev) = record_to_event(chunk, sensor.seq) {
            out.push(ev);
        }
    }
    out
}

/// One `Listener` event per (listening socket, holding process).
pub fn listeners(sensor: &mut Sensor) -> Result<Vec<Event>> {
    let bytes = run_iter(sensor, LISTENERS_PROGRAM)?;
    Ok(records(sensor, &bytes, std::mem::size_of::<RawEvent>()))
}

/// Start time of a process in clock ticks (field 22 of `stat`; the name in
/// field 2 may hold spaces and parentheses).
fn start_ticks(stat: &str) -> Option<u64> {
    stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()
}

/// The arguments of `pid`, if it is still the process that started then.
/// (argv, cut at ARGV_MAX).
fn argv_of(pid: u32, start_time_ns: u64) -> Option<(Vec<String>, bool)> {
    let mut bytes = Vec::new();
    std::fs::File::open(format!("/proc/{pid}/cmdline")).ok()?.take(ARGV_MAX as u64 + 1).read_to_end(&mut bytes).ok()?;
    // After the read: the id may have gone to another process before it.
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    // SAFETY: sysconf has no preconditions.
    let hz = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).ok().filter(|h| *h > 0)?;
    if start_ticks(&String::from_utf8_lossy(&stat))? != start_time_ns / (1_000_000_000 / hz) {
        return None;
    }
    let cut = bytes.len() > ARGV_MAX;
    bytes.truncate(ARGV_MAX);
    Some((split_argv(&bytes), cut))
}

/// One `Snapshot` event per process with an address space.
pub fn snapshot(sensor: &mut Sensor) -> Result<Vec<Event>> {
    let bytes = run_iter(sensor, SNAPSHOT_PROGRAM)?;
    let mut events = records(sensor, &bytes, std::mem::size_of::<RawExecRecord>());
    for ev in &mut events {
        let (pid, start) = (ev.process.pid, ev.process.start_time_ns);
        if let EventKind::Snapshot(s) = &mut ev.kind {
            if let Some((argv, cut)) = argv_of(pid, start) {
                (s.argv, s.argv_truncated) = (argv, cut);
            }
        }
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_belong_to_the_process_that_was_seen() {
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        let start = start_ticks(&stat).unwrap() * (1_000_000_000 / hz);
        let want: Vec<String> = std::env::args().collect();
        assert_eq!(argv_of(std::process::id(), start + 5), Some((want, false)));
        assert_eq!(argv_of(std::process::id(), start + 2_000_000_000), None, "another process with this id");
        assert_eq!(start_ticks("7 (a) b) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 4242 9"), Some(4242));
    }
}
