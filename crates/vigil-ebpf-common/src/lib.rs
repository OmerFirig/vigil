// SPDX-License-Identifier: Apache-2.0
//! Rust mirror of `crates/vigil-ebpf/vigil.h`. Layout is pinned by `tests/layout.rs`.

pub const KIND_EXEC: u8 = 1;
pub const KIND_CONNECT: u8 = 2;
pub const KIND_BIND: u8 = 3;
pub const KIND_FILE_IDENTITY: u8 = 4;
pub const KIND_SNAPSHOT: u8 = 5;
pub const KIND_FORK: u8 = 6;
pub const KIND_EXIT: u8 = 7;
pub const KIND_LISTEN: u8 = 8;
pub const KIND_RAW_SOCKET: u8 = 9;
pub const KIND_SOCKET_FILTER: u8 = 10;
pub const KIND_LISTENER: u8 = 11;
pub const KIND_FILE_ACCESS: u8 = 12;
/// `struct vigil_payload_record`: first bytes of a DNS query or TLS ClientHello.
pub const KIND_NET_PAYLOAD: u8 = 13;
pub const PAYLOAD_MAX: usize = 2048;
pub const PAYLOAD_DNS: u8 = 1;
pub const PAYLOAD_TLS: u8 = 2;
/// `struct vigil_event`: an executable mapping of a denied file was refused.
pub const KIND_MAP_DENIED: u8 = 14;
/// A signal or ptrace access to a protected Vigil daemon was refused.
pub const KIND_TAMPER: u8 = 15;
/// Files read and then destroyed by one process (spec 3B).
pub const KIND_FILE_CHURN: u8 = 16;
pub const KIND_MODULE_LOAD: u8 = 17;
/// Phase 3C.
pub const KIND_PRIVILEGE_JUMP: u8 = 18;
pub const KIND_MEMORY_ACCESS: u8 = 19;
pub const KIND_BPF_LOAD: u8 = 20;
pub const KIND_CGROUP: u8 = 21;
pub const CHURN_TAILS: usize = 16;
pub const TAMPER_SIGNAL: u16 = 1;
pub const TAMPER_PTRACE: u16 = 2;
pub const TAMPER_BPF: u16 = 3;
pub const TAMPER_CGROUP: u16 = 4;
pub const TAMPER_LIMIT: u16 = 5;
pub const OWN_MAP: u32 = 1;
pub const OWN_LINK: u32 = 2;
/// Self-protection: Vigil's own map and link ids.
pub const MAP_OWN: &str = "OWN";

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct RawOwnKey {
    pub kind: u32,
    pub id: u32,
}

#[cfg(feature = "user")]
// SAFETY: repr(C), two u32, no padding.
unsafe impl aya::Pod for RawOwnKey {}
pub const WATCH_DIR: u16 = 1;
/// Only changes count, not reads.
pub const WATCH_WRITE: u16 = 2;
/// A directory where the names in `WATCH_NAMES` count.
pub const WATCH_NAMES: u16 = 4;
/// In `WATCH_NAMES`: reads count, and files renamed there too.
pub const WATCH_RENAMES: u16 = 8;
/// The guard (1 to 15) of an entry is kept in its flags from this bit on.
pub const WATCH_GUARD_SHIFT: u16 = 8;
pub const MAX_GUARDS: usize = 15;
pub const WATCH_NAME_MAX: usize = 64;
/// Class ids from here on name the pseudo-files of `watch::KNOBS`.
pub const WATCH_KNOBS: u16 = 65000;
pub const WATCH_INPUT: u16 = 65100;
pub const WATCH_CAMERA: u16 = 65101;
pub const WATCH_SETUID: u16 = 65102;
pub const WATCH_CAPS: u16 = 65103;
pub const WATCH_DISK: u16 = 65104;
pub const WATCH_LIBRARY: u16 = 65105;

/// `proto` of a file event: 0-2 are open()'s access modes.
pub const FILE_OP_RENAME: u16 = 8;
pub const FILE_OP_LINK: u16 = 9;
pub const FILE_OP_SYMLINK: u16 = 10;
pub const FILE_OP_MKDIR: u16 = 11;
pub const FILE_OP_RIGHTS: u16 = 12;

pub const PATH_MAX: usize = 512;
pub const ARGV_MAX: usize = 1024;
pub const FLAG_UNLINKED: u8 = 1;
pub const FLAG_MEMFD: u8 = 2;
pub const FLAG_OTHER_MNTNS: u8 = 4;
/// With `FLAG_OTHER_MNTNS`: initial user namespace and PID 1's root.
pub const FLAG_SANDBOX: u8 = 8;

pub const VERDICT_ALLOWED: u8 = 0;
pub const VERDICT_DENIED: u8 = 1;

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const IPPROTO_TCP: u16 = 6;
pub const IPPROTO_UDP: u16 = 17;

/// Map names in the eBPF object.
pub const MAP_EVENTS: &str = "EVENTS";
pub const MAP_DROPS: &str = "DROPS";
/// Ring buffer for security-relevant records (see [`is_critical`]).
pub const MAP_CRITICAL: &str = "CRITICAL";
/// `DROPS` index of each ring buffer.
pub const DROPS_BULK: u32 = 0;
pub const DROPS_CRITICAL: u32 = 1;

/// Kinds written to the reserved `CRITICAL` ring buffer, which bulk events
/// (fork, exit, connect, iterator output) cannot fill. Mirrors
/// `vigil_critical()` in vigil.bpf.c.
pub const fn is_critical(kind: u8) -> bool {
    matches!(
        kind,
        KIND_EXEC | KIND_BIND | KIND_LISTEN | KIND_FILE_IDENTITY | KIND_RAW_SOCKET | KIND_SOCKET_FILTER | KIND_FILE_ACCESS | KIND_MAP_DENIED | KIND_TAMPER | KIND_FILE_CHURN | KIND_MODULE_LOAD | KIND_PRIVILEGE_JUMP | KIND_MEMORY_ACCESS | KIND_BPF_LOAD
    )
}
pub const MAP_DENY_EXEC: &str = "DENY_EXEC";
pub const MAP_DENY_BIND: &str = "DENY_BIND";
/// Programs without a network (the owner's choice), and their number.
pub const MAP_DENY_NET: &str = "DENY_NET";
pub const MAP_NET_ON: &str = "NET_ON";
/// Self-protection: the inode number of vigil.slice.
pub const MAP_OWN_CGROUP: &str = "OWN_CGROUP";
/// Self-protection: tgids of the Vigil daemons.
pub const MAP_PROTECT: &str = "PROTECT";
pub const MAP_IDENTIFY_TGID: &str = "IDENTIFY_TGID";
pub const MAP_WATCH: &str = "WATCH";
pub const MAP_WATCH_IDENT: &str = "WATCH_IDENT";
pub const MAP_WATCH_NAMES: &str = "WATCH_NAMES";
pub const MAP_READERS: &str = "READERS";
pub const MAP_GUARD_CTL: &str = "GUARD_CTL";
pub const MAP_BTRFS_LAYOUT: &str = "BTRFS_LAYOUT";

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct RawFileKey {
    pub dev: u32,
    pub generation: u32,
    pub ino: u64,
    pub ctime_sec: i64,
    pub ctime_nsec: u32,
    /// btrfs subvolume (low 32 bits of its id); 0 on other file systems.
    pub subvol: u32,
}

/// Value of the `BTRFS_LAYOUT` map: byte offsets inside btrfs structures.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RawBtrfsLayout {
    pub ready: u32,
    pub vfs_inode: u32,
    pub root: u32,
    pub root_key: u32,
}

/// Key of the `DENY_EXEC` map (inode identity, no ctime).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct RawInodeKey {
    pub dev: u32,
    pub generation: u32,
    pub ino: u64,
    /// 0 in `DENY_EXEC` means every subvolume.
    pub subvol: u32,
    pub _pad: u32,
}

/// Key of the `WATCH_NAMES` map: a name in a directory, NUL-padded.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RawWatchName {
    pub dir: RawInodeKey,
    pub name: [u8; WATCH_NAME_MAX],
}

/// Key of the `READERS` map: a program by the directory it is in and the
/// [`name_hash`] of its name.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RawProgram {
    pub dir: RawInodeKey,
    pub name: u64,
}

/// Value of the `READERS` map: bit g of `may` is guard g, bit 16 + g the
/// same for the programs it starts. `ino`: only that very file (0: any).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RawReader {
    pub ino: u64,
    pub may: u32,
    pub _pad: u32,
}

/// The `GUARD_CTL` map.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RawGuardCtl {
    /// Bit g: guard g refuses now.
    pub active: u32,
    pub _pad: u32,
    /// CLOCK_BOOTTIME: older processes are not refused.
    pub loaded_ns: u64,
    /// CLOCK_MONOTONIC: the guard ends then unless it is renewed.
    pub until_ns: u64,
}

/// FNV-1a over a file name as the kernel side reads it: at most
/// `WATCH_NAME_MAX - 1` bytes.
pub fn name_hash(name: &[u8]) -> u64 {
    name.iter().take(WATCH_NAME_MAX - 1).fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3))
}

/// Value of the `WATCH` map (key: [`RawInodeKey`]).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RawWatchValue {
    pub class: u16,
    pub flags: u16,
}

/// The single entry of `WATCH_IDENT`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RawIdent {
    pub tid: u32,
    pub done: u32,
    pub key: RawFileKey,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RawEvent {
    pub kind: u8,
    pub verdict: u8,
    pub family: u16,
    pub port: u16,
    pub proto: u16,
    pub tgid: u32,
    pub tid: u32,
    pub uid: u32,
    pub gid: u32,
    pub cgroup_id: u64,
    pub start_time_ns: u64,
    pub boot_ns: u64,
    pub comm: [u8; 16],
    pub file: RawFileKey,
    pub addr: [u8; 16],
    pub other_netns: u8,
    /// The first event of this process over its rate limit in this flood.
    pub rate_first: u8,
    pub _pad2: [u8; 2],
    /// Connects suppressed by the per-process rate limit since the last
    /// reported one (connect events only).
    pub suppressed: u32,
    pub filename: [u8; 248],
}

impl RawEvent {
    pub fn zeroed() -> Self {
        // SAFETY: every field is an integer or an integer array; all-zero is valid.
        unsafe { core::mem::zeroed() }
    }

    /// Reads a record from ring-buffer bytes; `None` if too short.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < core::mem::size_of::<Self>() {
            return None;
        }
        // SAFETY: length checked; RawEvent is plain data valid for any bit pattern.
        Some(unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<Self>()) })
    }
}

/// `struct vigil_image`: kernel key plus the resolved path (`path[..path_len]`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RawImage {
    pub file: RawFileKey,
    pub path_len: u16,
    pub flags: u8,
    pub path_truncated: u8,
    pub _pad: u32,
    pub path: [u8; PATH_MAX],
}

pub const IO_TTY: u8 = 1;
pub const IO_FILE: u8 = 2;
pub const IO_PIPE: u8 = 3;
pub const IO_DEVICE: u8 = 4;
pub const IO_LOCAL: u8 = 5;
pub const IO_LOOPBACK: u8 = 6;
pub const IO_NET: u8 = 7;

/// `struct vigil_exec_record` (kind `KIND_EXEC`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RawExecRecord {
    pub kind: u8,
    pub verdict: u8,
    pub has_interp: u8,
    pub argv_truncated: u8,
    pub argv_len: u16,
    /// `IO_*`: what the program reads from and writes to.
    pub in_kind: u8,
    pub out_kind: u8,
    pub tgid: u32,
    pub tid: u32,
    pub uid: u32,
    pub gid: u32,
    pub parent_tgid: u32,
    /// Strings of argv in `argv`; what follows them is not argv. Exec only.
    pub argc: u32,
    pub cgroup_id: u64,
    pub start_time_ns: u64,
    pub parent_start_ns: u64,
    pub boot_ns: u64,
    pub comm: [u8; 16],
    pub image: RawImage,
    pub interp: RawImage,
    pub filename: [u8; 256],
    pub argv: [u8; ARGV_MAX],
}

impl RawExecRecord {
    pub fn zeroed() -> Self {
        // SAFETY: every field is an integer or an integer array; all-zero is valid.
        unsafe { core::mem::zeroed() }
    }

    /// Reads a record from ring-buffer bytes; `None` if too short.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < core::mem::size_of::<Self>() {
            return None;
        }
        // SAFETY: length checked; plain data valid for any bit pattern.
        Some(unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<Self>()) })
    }
}

/// `struct vigil_task_record` (kinds `KIND_FORK`, `KIND_EXIT`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RawTaskRecord {
    pub kind: u8,
    /// Fork: one memory or one descriptor table with the parent.
    pub shares: u8,
    pub _pad0: [u8; 2],
    pub tgid: u32,
    pub tid: u32,
    pub uid: u32,
    pub gid: u32,
    pub child_tgid: u32,
    pub exit_code: i32,
    pub _pad1: u32,
    pub cgroup_id: u64,
    pub start_time_ns: u64,
    pub child_start_ns: u64,
    pub boot_ns: u64,
    pub comm: [u8; 16],
}

impl RawTaskRecord {
    pub fn zeroed() -> Self {
        // SAFETY: plain integers; all-zero is valid.
        unsafe { core::mem::zeroed() }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < core::mem::size_of::<Self>() {
            return None;
        }
        // SAFETY: length checked; plain data valid for any bit pattern.
        Some(unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<Self>()) })
    }
}

/// Key of the `DENY_BIND` map.
pub fn bind_key(proto: u16, port: u16) -> u32 {
    (u32::from(proto) << 16) | u32::from(port)
}

/// `struct vigil_payload_record` (kind `KIND_NET_PAYLOAD`): header fields as
/// for connect (destination family, port, address; `proto` = IP protocol).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawPayloadRecord {
    pub ev: RawEvent,
    pub len: u16,
    pub what: u8,
    pub cut: u8,
    pub size: u32,
    pub data: [u8; PAYLOAD_MAX],
}

impl RawPayloadRecord {
    pub fn zeroed() -> Self {
        // SAFETY: plain integers and arrays; all-zero is valid.
        unsafe { core::mem::zeroed() }
    }

    /// The kernel sends only the header and the copied bytes; anything
    /// shorter than the header is not a record.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        const HEADER: usize = core::mem::size_of::<RawEvent>() + 8;
        if bytes.len() < HEADER {
            return None;
        }
        let mut r = Self::zeroed();
        let n = bytes.len().min(core::mem::size_of::<Self>());
        // SAFETY: r is plain data of at least n bytes; the source has n bytes.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), (&mut r as *mut Self).cast::<u8>(), n) };
        r.len = r.len.min((n - HEADER) as u16);
        Some(r)
    }

    /// The copied bytes (`len` clamped to the buffer).
    pub fn payload(&self) -> &[u8] {
        &self.data[..usize::from(self.len).min(PAYLOAD_MAX)]
    }
}

#[cfg(feature = "user")]
// SAFETY: plain data, no padding (pinned by tests).
unsafe impl aya::Pod for RawFileKey {}

#[cfg(feature = "user")]
// SAFETY: plain data, no padding (pinned by tests).
unsafe impl aya::Pod for RawInodeKey {}
#[cfg(feature = "user")]
// SAFETY: repr(C), only integers, no padding (pinned by tests).
unsafe impl aya::Pod for RawWatchValue {}
#[cfg(feature = "user")]
// SAFETY: repr(C), only integers, no padding (pinned by tests).
unsafe impl aya::Pod for RawIdent {}
#[cfg(feature = "user")]
// SAFETY: repr(C), only integers, no padding (pinned by tests).
unsafe impl aya::Pod for RawBtrfsLayout {}
#[cfg(feature = "user")]
// SAFETY: repr(C), only integers, no padding (pinned by tests).
unsafe impl aya::Pod for RawProgram {}
#[cfg(feature = "user")]
// SAFETY: repr(C), only integers, no padding (pinned by tests).
unsafe impl aya::Pod for RawReader {}
#[cfg(feature = "user")]
// SAFETY: repr(C), only integers, no padding (pinned by tests).
unsafe impl aya::Pod for RawGuardCtl {}
#[cfg(feature = "user")]
// SAFETY: repr(C), only integers and bytes, no padding (pinned by tests).
unsafe impl aya::Pod for RawWatchName {}
