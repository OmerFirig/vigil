// SPDX-License-Identifier: Apache-2.0
//! Loads and attaches the LSM programs. Nothing is pinned: dropping [`Sensor`]
//! detaches every program and frees every map (DESIGN §12.7).

use crate::convert::record_to_event;
use anyhow::{Context, Result};
use aya::{
    maps::{Array, HashMap, MapData, PerCpuArray, RingBuf},
    programs::{BtfTracePoint, Iter, Lsm},
    Btf, Ebpf, EbpfLoader,
};
use vigil_ebpf_common::*;
use vigil_proto::{Event, FileKey, Proto};
use vigil_runtime::clock::AwakeClock;
use std::os::fd::{AsFd, AsRawFd};
use std::time::Duration;

/// (program symbol, tracepoint) for `tp_btf` programs.
const TRACEPOINTS: &[(&str, &str)] = &[
    ("vigil_fork", "sched_process_fork"),
    ("vigil_fork_2", "sched_process_fork"),
    ("vigil_fork_3", "sched_process_fork"),
    ("vigil_fork_4", "sched_process_fork"),
    ("vigil_fork_5", "sched_process_fork"),
    ("vigil_fork_6", "sched_process_fork"),
    ("vigil_exit", "sched_process_exit"),
    ("vigil_cgroup_attach", "cgroup_attach_task"),
    ("vigil_cgroup_new", "cgroup_mkdir"),
];

/// Task iterator used by [`crate::snapshot::snapshot`]; loaded here, attached per use.
pub(crate) const SNAPSHOT_PROGRAM: &str = "vigil_snapshot";
/// Listening-socket iterator used by [`crate::snapshot::listeners`].
pub(crate) const LISTENERS_PROGRAM: &str = "vigil_listeners";

/// (program symbol, LSM hook)
const PROGRAMS: &[(&str, &str)] = &[
    ("vigil_exec", "bprm_check_security"),
    ("vigil_guard_exec", "bprm_check_security"),
    ("vigil_guard_commit", "bprm_committed_creds"),
    ("vigil_guard_fork", "task_alloc"),
    ("vigil_guard_rename", "inode_rename"),
    ("vigil_guard_link", "inode_link"),
    ("vigil_guard_gone", "inode_free_security"),
    ("vigil_file_open", "file_open"),
    ("vigil_inode_rename", "inode_rename"),
    ("vigil_churn_open", "file_open"),
    ("vigil_churn_rename", "inode_rename"),
    ("vigil_inode_unlink", "inode_unlink"),
    ("vigil_kernel_read_file", "kernel_read_file"),
    ("vigil_fix_setuid", "task_fix_setuid"),
    ("vigil_committed_creds", "bprm_committed_creds"),
    ("vigil_exec_done", "bprm_committed_creds"),
    ("vigil_task_free", "task_free"),
    ("vigil_privilege_jump", "bprm_creds_for_exec"),
    ("vigil_kernel_load_data", "kernel_load_data"),
    ("vigil_inode_link", "inode_link"),
    ("vigil_inode_symlink", "inode_symlink"),
    ("vigil_inode_mkdir", "inode_mkdir"),
    ("vigil_chmod", "path_chmod"),
    ("vigil_mknod", "path_mknod"),
    ("vigil_setxattr", "inode_setxattr"),
    ("vigil_connect", "socket_connect"),
    ("vigil_bind", "socket_bind"),
    ("vigil_listen", "socket_listen"),
    ("vigil_socket_create", "socket_create"),
    ("vigil_setsockopt", "socket_setsockopt"),
    ("vigil_sendmsg", "socket_sendmsg"),
    ("vigil_net_send", "socket_sendmsg"),
    ("vigil_net_exec", "bprm_check_security"),
    ("vigil_mmap_file", "mmap_file"),
    ("vigil_file_mprotect", "file_mprotect"),
    ("vigil_task_kill", "task_kill"),
    ("vigil_setrlimit", "task_setrlimit"),
    ("vigil_setscheduler", "task_setscheduler"),
    ("vigil_setnice", "task_setnice"),
    ("vigil_setioprio", "task_setioprio"),
    ("vigil_ptrace_check", "ptrace_access_check"),
    ("vigil_bpf_map", "bpf_map"),
    ("vigil_bpf", "bpf"),
];

fn proto_number(proto: Proto) -> u16 {
    match proto {
        Proto::Tcp => IPPROTO_TCP,
        Proto::Udp => IPPROTO_UDP,
        Proto::Other(p) => p,
    }
}

fn inode_key(key: &FileKey) -> RawInodeKey {
    RawInodeKey { dev: key.dev, generation: key.generation, ino: key.ino, subvol: key.subvol, _pad: 0 }
}

/// Tells the programs where btrfs keeps an inode's subvolume. Without btrfs
/// (or with a layout this parser does not know) keys carry none.
fn learn_btrfs(ebpf: &mut Ebpf) -> Result<bool> {
    let Some(layout) = crate::btf::btrfs_layout(std::path::Path::new("/sys/kernel/btf")) else { return Ok(false) };
    let mut m = Array::<_, RawBtrfsLayout>::try_from(ebpf.map_mut(MAP_BTRFS_LAYOUT).context("BTRFS_LAYOUT map missing")?)?;
    m.set(0, layout, 0)?;
    Ok(true)
}

pub struct Sensor {
    pub(crate) ebpf: Ebpf,
    ring: RingBuf<MapData>,
    critical: RingBuf<MapData>,
    pub(crate) seq: u64,
    max_lag_ns: u64,
    clock: AwakeClock,
    /// btrfs was there when last looked; it can be loaded later.
    btrfs: bool,
}

/// How long ago (ns, without suspends) the oldest of these events happened.
pub fn max_lag_ns(clock: &AwakeClock, events: &[Event]) -> u64 {
    events.iter().map(|e| clock.age_ns(e.boot_ns)).max().unwrap_or(0)
}

/// Two rings make one stream: by time, equal times as they were read.
pub fn in_order(events: &mut [Event], seq: &mut u64) {
    events.sort_by_key(|e| e.boot_ns);
    for e in events {
        *seq += 1;
        e.seq = *seq;
    }
}

impl Sensor {
    pub fn load() -> Result<Sensor> {
        // Needed only on kernels without memcg-based BPF memory accounting (< 5.11).
        let rlim = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
        // SAFETY: plain syscall with a valid pointer.
        unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };

        // GUARD_WHO is a task storage, which only the kernel side uses.
        let mut ebpf = EbpfLoader::new().allow_unsupported_maps().load(aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/vigil.bpf.o")))
            .context("loading eBPF object")?;
        let btf = Btf::from_sys_fs().context("reading kernel BTF")?;
        // Before any program runs, so every key is complete from the start.
        let btrfs = learn_btrfs(&mut ebpf)?;
        for (name, hook) in PROGRAMS {
            let prog: &mut Lsm = ebpf
                .program_mut(name)
                .with_context(|| format!("program {name} missing"))?
                .try_into()?;
            prog.load(hook, &btf).with_context(|| format!("loading {name}"))?;
            prog.attach().with_context(|| format!("attaching {name} to {hook}"))?;
        }
        for (name, tp) in TRACEPOINTS {
            let prog: &mut BtfTracePoint = ebpf
                .program_mut(name)
                .with_context(|| format!("program {name} missing"))?
                .try_into()?;
            prog.load(tp, &btf).with_context(|| format!("loading {name}"))?;
            prog.attach().with_context(|| format!("attaching {name} to {tp}"))?;
        }
        let it: &mut Iter = ebpf
            .program_mut(SNAPSHOT_PROGRAM)
            .context("program vigil_snapshot missing")?
            .try_into()?;
        it.load("task", &btf).context("loading vigil_snapshot")?;
        let it: &mut Iter = ebpf
            .program_mut(LISTENERS_PROGRAM)
            .context("program vigil_listeners missing")?
            .try_into()?;
        it.load("task_file", &btf).context("loading vigil_listeners")?;
        let ring = RingBuf::try_from(ebpf.take_map(MAP_EVENTS).context("EVENTS map missing")?)?;
        let critical = RingBuf::try_from(ebpf.take_map(MAP_CRITICAL).context("CRITICAL map missing")?)?;
        Ok(Sensor { ebpf, ring, critical, seq: 0, max_lag_ns: 0, clock: AwakeClock::start(), btrfs })
    }

    /// Waits up to `timeout` for records and returns every complete one.
    pub fn next_events(&mut self, timeout: Duration) -> Vec<Event> {
        let mut pfds = self.ring_fds().map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
        // SAFETY: a valid array of two pollfd.
        unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout.as_millis().min(i32::MAX as u128) as i32) };
        self.drain()
    }

    /// File descriptors (critical, bulk) that become readable when records are available.
    pub fn ring_fds(&self) -> [std::os::fd::RawFd; 2] {
        [self.critical.as_fd().as_raw_fd(), self.ring.as_fd().as_raw_fd()]
    }

    /// Every record available now, without waiting, in the order of their
    /// times. The critical ring is read first, so whatever led to one of its
    /// records (the fork of the process) is in the same or an earlier batch.
    pub fn drain(&mut self) -> Vec<Event> {
        let mut out = Vec::new();
        for ring in [&mut self.critical, &mut self.ring] {
            while let Some(item) = ring.next() {
                if let Some(ev) = record_to_event(&item, 0) {
                    out.push(ev);
                }
            }
        }
        in_order(&mut out, &mut self.seq);
        self.clock.tick();
        self.max_lag_ns = self.max_lag_ns.max(max_lag_ns(&self.clock, &out));
        out
    }

    /// The largest lag seen since the last call, in milliseconds.
    pub fn take_lag_ms(&mut self) -> u64 {
        std::mem::take(&mut self.max_lag_ns) / 1_000_000
    }

    /// Denies exec of the inode identified by `key` (and its hardlinks and
    /// renamed names) until this sensor is dropped.
    pub fn deny_exec(&mut self, key: &FileKey) -> Result<()> {
        if !self.btrfs {
            self.btrfs = learn_btrfs(&mut self.ebpf)?;
        }
        let map = self.ebpf.map_mut(MAP_DENY_EXEC).context("DENY_EXEC map missing")?;
        let mut deny = HashMap::<_, RawInodeKey, u8>::try_from(map)?;
        let ik = inode_key(key);
        deny.insert(ik, 1, 0)?;
        Ok(())
    }

    /// Keeps the program `key`, and whatever it starts, off the network until
    /// this sensor is dropped. Connections within this machine stay.
    pub fn deny_net(&mut self, key: &FileKey) -> Result<()> {
        if !self.btrfs {
            self.btrfs = learn_btrfs(&mut self.ebpf)?;
        }
        let map = self.ebpf.map_mut(MAP_DENY_NET).context("DENY_NET map missing")?;
        HashMap::<_, RawInodeKey, u8>::try_from(map)?.insert(inode_key(key), 1, 0)?;
        self.count_net()
    }

    /// Lets it use the network again; an absent entry is not an error.
    pub fn allow_net(&mut self, key: &FileKey) -> Result<()> {
        let map = self.ebpf.map_mut(MAP_DENY_NET).context("DENY_NET map missing")?;
        let mut deny = HashMap::<_, RawInodeKey, u8>::try_from(map)?;
        let ik = inode_key(key);
        if deny.get(&ik, 0).is_ok() {
            deny.remove(&ik)?;
        }
        self.count_net()
    }

    fn count_net(&mut self) -> Result<()> {
        let map = self.ebpf.map(MAP_DENY_NET).context("DENY_NET map missing")?;
        let n = HashMap::<_, RawInodeKey, u8>::try_from(map)?.keys().filter_map(Result::ok).count();
        let mut on = Array::<_, u32>::try_from(self.ebpf.map_mut(MAP_NET_ON).context("NET_ON map missing")?)?;
        on.set(0, n as u32, 0)?;
        Ok(())
    }

    /// Denies `bind` to `port` for `proto` until this sensor is dropped.
    pub fn deny_bind(&mut self, proto: Proto, port: u16) -> Result<()> {
        let p = proto_number(proto);
        let map = self.ebpf.map_mut(MAP_DENY_BIND).context("DENY_BIND map missing")?;
        let mut deny = HashMap::<_, u32, u8>::try_from(map)?;
        deny.insert(bind_key(p, port), 1, 0)?;
        Ok(())
    }

    /// Self-protection: refuse signals and ptrace attaches to `tgid` from
    /// anyone but PID 1 and other protected processes, until this sensor is
    /// dropped or [`Sensor::unprotect`] is called.
    pub fn protect(&mut self, tgid: u32) -> Result<()> {
        let map = self.ebpf.map_mut(MAP_PROTECT).context("PROTECT map missing")?;
        let mut m = HashMap::<_, u32, u8>::try_from(map)?;
        m.insert(tgid, 1, 0)?;
        Ok(())
    }

    /// Only systemd and Vigil may write to the control files of vigil.slice
    /// and what is below it. False: this process does not run there.
    pub fn protect_cgroup(&mut self) -> Result<bool> {
        use std::os::unix::fs::MetadataExt;
        const SLICE: &str = "/vigil.slice/";
        if !std::fs::read_to_string("/proc/self/cgroup")?.lines().any(|l| l.starts_with("0::") && l[3..].starts_with(SLICE)) {
            return Ok(false);
        }
        let id = std::fs::metadata(format!("/sys/fs/cgroup{SLICE}"))?.ino();
        let map = self.ebpf.map_mut(MAP_OWN_CGROUP).context("OWN_CGROUP map missing")?;
        aya::maps::Array::<_, u64>::try_from(map)?.set(0, id, 0)?;
        Ok(true)
    }

    /// Protects Vigil's own maps (writes) and links (any open) from other
    /// processes: their ids go into the OWN map. Call once, after attach.
    /// The ids come from this process's own fdinfo (every BPF map and link
    /// fd here is Vigil's), which needs no CAP_SYS_ADMIN, unlike opening
    /// objects by id.
    pub fn protect_objects(&mut self) -> Result<usize> {
        let (map_ids, link_ids) = own_bpf_ids(std::path::Path::new("/proc/self/fdinfo"));
        let map = self.ebpf.map_mut(MAP_OWN).context("OWN map missing")?;
        let mut own = HashMap::<_, RawOwnKey, u8>::try_from(map)?;
        for id in &map_ids {
            own.insert(RawOwnKey { kind: OWN_MAP, id: *id }, 1, 0)?;
        }
        for id in &link_ids {
            own.insert(RawOwnKey { kind: OWN_LINK, id: *id }, 1, 0)?;
        }
        Ok(map_ids.len() + link_ids.len())
    }

    /// Stops protecting `tgid`; an absent entry is not an error.
    pub fn unprotect(&mut self, tgid: u32) -> Result<()> {
        let map = self.ebpf.map_mut(MAP_PROTECT).context("PROTECT map missing")?;
        let mut m = HashMap::<_, u32, u8>::try_from(map)?;
        if m.get(&tgid, 0).is_ok() {
            m.remove(&tgid)?;
        }
        Ok(())
    }

    /// Removes an exec deny; an absent entry is not an error.
    pub fn allow_exec(&mut self, key: &FileKey) -> Result<()> {
        let map = self.ebpf.map_mut(MAP_DENY_EXEC).context("DENY_EXEC map missing")?;
        let mut deny = HashMap::<_, RawInodeKey, u8>::try_from(map)?;
        let ik = inode_key(key);
        if deny.get(&ik, 0).is_ok() {
            deny.remove(&ik)?;
        }
        Ok(())
    }

    /// Removes a bind deny; an absent entry is not an error.
    pub fn allow_bind(&mut self, proto: Proto, port: u16) -> Result<()> {
        let map = self.ebpf.map_mut(MAP_DENY_BIND).context("DENY_BIND map missing")?;
        let mut deny = HashMap::<_, u32, u8>::try_from(map)?;
        let k = bind_key(proto_number(proto), port);
        if deny.get(&k, 0).is_ok() {
            deny.remove(&k)?;
        }
        Ok(())
    }

    /// Records lost because a ring buffer was full (both rings).
    pub fn drops(&self) -> u64 {
        let (b, c) = self.drops_per_ring();
        b + c
    }

    /// Records lost per ring buffer: (bulk, critical).
    pub fn drops_per_ring(&self) -> (u64, u64) {
        let Some(map) = self.ebpf.map(MAP_DROPS) else { return (0, 0) };
        let Ok(arr) = PerCpuArray::<_, u64>::try_from(map) else { return (0, 0) };
        let get = |i: u32| arr.get(&i, 0).map(|v| v.iter().sum()).unwrap_or(0);
        (get(DROPS_BULK), get(DROPS_CRITICAL))
    }
}

/// Map and link ids of the BPF fds listed in `fdinfo_dir` (`map_id:` and
/// `link_id:` lines).
pub fn own_bpf_ids(fdinfo_dir: &std::path::Path) -> (Vec<u32>, Vec<u32>) {
    let mut maps = std::collections::BTreeSet::new();
    let mut links = std::collections::BTreeSet::new();
    let Ok(rd) = std::fs::read_dir(fdinfo_dir) else { return (Vec::new(), Vec::new()) };
    for e in rd.flatten() {
        let Ok(text) = std::fs::read_to_string(e.path()) else { continue };
        for l in text.lines() {
            let mut it = l.split_whitespace();
            match (it.next(), it.next().and_then(|v| v.parse::<u32>().ok())) {
                (Some("map_id:"), Some(id)) => {
                    maps.insert(id);
                }
                (Some("link_id:"), Some(id)) => {
                    links.insert(id);
                }
                _ => {}
            }
        }
    }
    (maps.into_iter().collect(), links.into_iter().collect())
}

#[cfg(test)]
mod own_ids_tests {
    #[test]
    fn fdinfo_lines_name_maps_and_links() {
        let d = std::env::temp_dir().join(format!("vigil-fdinfo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("3"), "pos:\t0\nflags:\t02000002\nmap_type:\t1\nmap_id:\t42\n").unwrap();
        std::fs::write(d.join("4"), "pos:\t0\nlink_type:\ttracing\nlink_id:\t7\nprog_tag:\tab\nprog_id:\t99\n").unwrap();
        std::fs::write(d.join("5"), "pos:\t0\nflags:\t02\n").unwrap();
        assert_eq!(super::own_bpf_ids(&d), (vec![42], vec![7]));
        let _ = std::fs::remove_dir_all(&d);
    }
}
