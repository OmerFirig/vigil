// SPDX-License-Identifier: Apache-2.0
//! Vigil event schema v2.
//!
//! These types are the contract between the agent (Rust) and the training
//! pipeline (Python). The JSON Schema generated from them is committed at
//! `training/schema/event.schema.json`; a test fails if it drifts.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub mod ipc;
pub mod launcher;
pub mod net;

/// Identifier written into every event.
pub const SCHEMA_VERSION: &str = "vigil.event/2";

/// Kernel identity of a file: `(s_dev, i_ino, i_generation, ctime)`.
/// `dev` is the kernel's internal `s_dev`, which can differ from `stat`'s
/// device number (e.g. on btrfs subvolumes). On btrfs every subvolume shares
/// `s_dev` and snapshots copy inode numbers, so `subvol` belongs to the key
/// (DESIGN §7.3).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq, Hash)]
pub struct FileKey {
    pub dev: u32,
    pub ino: u64,
    pub generation: u32,
    pub ctime_sec: i64,
    pub ctime_nsec: u32,
    /// btrfs subvolume id (low 32 bits); 0 on other file systems and in
    /// records of versions that did not know it.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub subvol: u32,
}

impl FileKey {
    /// The same inode, whatever happened to its content since.
    pub fn same_inode(&self, o: &FileKey) -> bool {
        (self.dev, self.ino, self.generation, self.subvol) == (o.dev, o.ino, o.generation, o.subvol)
    }
}

/// The process that caused an event. Identity is `(pid, start_time_ns)`;
/// `comm` is informational only and must never be trusted.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct ProcessRef {
    pub pid: u32,
    pub tid: u32,
    pub start_time_ns: u64,
    pub uid: u32,
    pub gid: u32,
    pub cgroup_id: u64,
    pub comm: String,
}

/// Identity of a process: thread-group id plus the group leader's
/// `start_boottime` (ns). Survives PID reuse.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProcessKey {
    pub pid: u32,
    pub start_time_ns: u64,
}

impl ProcessRef {
    pub fn key(&self) -> ProcessKey {
        ProcessKey { pid: self.pid, start_time_ns: self.start_time_ns }
    }
}

/// Properties of the executed inode, read by the kernel.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FileFlags {
    /// `i_nlink == 0`: deleted file or memfd, reachable only through an fd.
    pub unlinked: bool,
    /// Anonymous memory file (`memfd_create`).
    pub memfd: bool,
    /// Executed from a mount namespace other than PID 1's: the path may be
    /// a bind-mount disguise and must not earn trust or a file deny.
    #[serde(default)]
    pub other_mnt_ns: bool,
    /// With `other_mnt_ns`: the mount namespace belongs to the initial user
    /// namespace and has PID 1's root (a systemd service sandbox such as
    /// PrivateTmp or ProtectSystem). Core trusts the path only when the
    /// process also runs in a system service.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sandbox: bool,
}

/// An executed file as the kernel resolved it. `path` is built from the
/// dentry chain, never from the caller-supplied name.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Image {
    pub path: String,
    pub path_truncated: bool,
    pub file: FileKey,
    pub flags: FileFlags,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allowed,
    Denied,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Inet,
    Inet6,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
    Other(u16),
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct ExecEvent {
    /// Name as passed to execve (untrusted: may be relative or `/dev/fd/N`).
    pub filename: String,
    /// The script or binary being executed.
    pub image: Image,
    /// For `#!` scripts: the interpreter the kernel ran.
    pub interpreter: Option<Image>,
    /// Arguments, lossy UTF-8, bounded to 1024 bytes in total.
    pub argv: Vec<String>,
    pub argv_truncated: bool,
    pub parent: ProcessKey,
    pub verdict: Verdict,
    /// Where the program reads from and writes to.
    #[serde(default, skip_serializing_if = "Stdio::is_unknown")]
    pub stdin: Stdio,
    #[serde(default, skip_serializing_if = "Stdio::is_unknown")]
    pub stdout: Stdio,
}

/// What one end of a program is connected to.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Stdio {
    #[default]
    Unknown,
    Tty,
    File,
    Pipe,
    /// `/dev/null` and other devices that are no terminal.
    Device,
    /// A socket that is not a network connection.
    Local,
    /// A network connection to this machine.
    Loopback,
    /// A network connection to another machine.
    Net,
}

impl Stdio {
    pub fn is_unknown(&self) -> bool {
        *self == Stdio::Unknown
    }

    pub fn name(self) -> &'static str {
        match self {
            Stdio::Unknown => "",
            Stdio::Tty => "tty",
            Stdio::File => "file",
            Stdio::Pipe => "pipe",
            Stdio::Device => "device",
            Stdio::Local => "local",
            Stdio::Loopback => "loopback",
            Stdio::Net => "net",
        }
    }
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct NetEvent {
    pub family: Family,
    pub addr: IpAddr,
    pub port: u16,
    pub proto: Proto,
    pub verdict: Verdict,
    /// The socket lives in a network namespace other than PID 1's
    /// (container, `unshare -n`): not a host port.
    #[serde(default)]
    pub other_net_ns: bool,
    /// Connects of this process the kernel did not report since its last
    /// reported one (per-process rate limit; connect events only).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub suppressed: u32,
    /// The first event of this process over the kernel's rate limit in
    /// this flood (once per flood, not per report).
    #[serde(default, skip_serializing_if = "is_false")]
    pub rate_limited: bool,
}

/// A new process (not a thread). `process` is the forking process.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct ForkEvent {
    pub child: ProcessKey,
    /// Parent and child use one memory or one descriptor table: what one
    /// opens, the other has.
    #[serde(default, skip_serializing_if = "is_false")]
    pub shares: bool,
}

/// A watched sensitive file (credentials, keys, browser secrets) was opened;
/// reported once per process and file.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct FileAccessEvent {
    pub file: FileKey,
    /// Path of the watched file as the sensor found it (for a watched
    /// directory: the directory plus the opened file's name).
    pub path: String,
    /// Watch class from `watch.toml` (e.g. `browser_secrets`).
    pub class: String,
    /// Opened for writing, or put there by one of the other operations.
    pub write: bool,
    #[serde(default, skip_serializing_if = "FileOp::is_open")]
    pub op: FileOp,
    /// The kernel refused the open: nothing was read or written.
    #[serde(default, skip_serializing_if = "is_false")]
    pub denied: bool,
}

/// How a process reached a watched file.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileOp {
    #[default]
    Open,
    /// Another file was renamed to this name.
    Rename,
    Link,
    Symlink,
    Mkdir,
    /// The file now lends its owner's rights (setuid) or capabilities.
    Rights,
}

impl FileOp {
    fn is_open(&self) -> bool {
        *self == FileOp::Open
    }

    pub fn name(self) -> &'static str {
        match self {
            FileOp::Open => "open",
            FileOp::Rename => "rename",
            FileOp::Link => "link",
            FileOp::Symlink => "symlink",
            FileOp::Mkdir => "mkdir",
            FileOp::Rights => "rights",
        }
    }
}

/// An executable mapping of a denied file was refused (the file run through
/// `ld.so`, preloaded or dlopened). Always a denial.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct MapDeniedEvent {
    pub file: FileKey,
    /// The file's name (last path component).
    pub name: String,
}

/// The process read files and then destroyed them (overwrote, deleted or
/// replaced them), as an encryptor does. Reported at 20 files within 30
/// seconds and at every doubling.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct FileChurnEvent {
    /// Files so far in this window, each counted once.
    pub files: u32,
    /// Kinds (lowercase extensions) of the last 16.
    pub kinds: Vec<String>,
    /// One child read the files and another destroyed most of them in one
    /// go: `zip -r a.zip docs && rm -r docs`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub apart: bool,
}

/// The process loaded a kernel module.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct ModuleLoadEvent {
    /// The module's file; absent when the bytes came from memory (`init_module`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<Image>,
}

/// The process is root although no system call made it root: its credentials
/// were changed inside the kernel, as privilege-escalation exploits do.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct PrivilegeJumpEvent {
    /// The user it should have been.
    pub from_uid: u32,
}

/// The process may now read and write another process's memory (debugger
/// attach, `/proc/<pid>/mem`, `process_vm_readv`). Once per pair and minute.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct MemoryAccessEvent {
    pub target: ProcessKey,
}

/// The process loaded a BPF program into the kernel.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct BpfLoadEvent {
    /// `enum bpf_prog_type` of the kernel.
    pub prog_type: u16,
    /// The name its author gave it.
    pub name: String,
}

/// What was refused to protect a Vigil daemon.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TamperOp {
    /// A signal (kill, stop, ...).
    Signal,
    /// A ptrace attach or a write to its memory.
    Ptrace,
    /// Opening one of Vigil's BPF maps for writing, or one of its links
    /// (to delete denies or detach programs). `target_pid` is 0 and
    /// `detail` the object's id.
    Bpf,
    /// A control file of Vigil's cgroup opened for writing (`detail` 0), or
    /// a daemon moved out of it (1; this cannot be refused).
    Cgroup,
    /// Limits or priority of a daemon (`detail` 1 rlimit, 2 scheduler,
    /// 3 nice, 4 io priority).
    Limit,
}

/// The process tried to stop or inject into a Vigil daemon; the kernel
/// refused it (self-protection).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct TamperEvent {
    pub op: TamperOp,
    /// The Vigil daemon's process id.
    pub target_pid: u32,
    /// Signal number (`signal`) or ptrace access mode (`ptrace`).
    pub detail: u32,
}

/// A new cgroup; `process.cgroup_id` is its id, not that of its maker.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct CgroupEvent {
    /// From the root of the hierarchy: `/system.slice/x.service`.
    pub path: String,
}

/// A DNS query the process sent (its first question).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct DnsEvent {
    /// Lowercase; bytes outside printable ASCII written as `\xNN`.
    pub name: String,
    pub qtype: u16,
    pub server: IpAddr,
    pub port: u16,
}

/// A TLS ClientHello the process sent on a new TCP connection.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct TlsEvent {
    pub sni: Option<String>,
    /// First ALPN protocol (e.g. `h2`).
    pub alpn: Option<String>,
    /// JA4 TLS client fingerprint; absent when the hello was cut before
    /// its extensions ended.
    pub ja4: Option<String>,
    pub addr: IpAddr,
    pub port: u16,
    /// The kernel copied only part of the hello.
    pub truncated: bool,
}

/// A raw (`SOCK_RAW`) or packet (`AF_PACKET`) socket was created.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct RawSocketEvent {
    /// Address family number (2 = AF_INET, 10 = AF_INET6, 17 = AF_PACKET).
    pub socket_family: u16,
    pub sock_type: u16,
    pub protocol: u16,
}

/// A packet filter was attached to a socket (`SO_ATTACH_FILTER` = 26,
/// `SO_ATTACH_BPF` = 50, reuseport variants 51/52).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct SocketFilterEvent {
    pub socket_family: u16,
    pub optname: u32,
}

/// The last thread of a process exited. `exit_code` is the raw wait status.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct ExitEvent {
    pub exit_code: i32,
}

/// A process that existed when the sensor started (from a BPF task iterator).
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct SnapshotEvent {
    pub parent: ProcessKey,
    pub image: Image,
    pub argv: Vec<String>,
    pub argv_truncated: bool,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct FileIdentityEvent {
    pub file: FileKey,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    Exec(ExecEvent),
    Connect(NetEvent),
    Bind(NetEvent),
    FileIdentity(FileIdentityEvent),
    Fork(ForkEvent),
    Exit(ExitEvent),
    Snapshot(SnapshotEvent),
    /// A socket started listening (address and port as bound).
    Listen(NetEvent),
    RawSocket(RawSocketEvent),
    SocketFilter(SocketFilterEvent),
    /// A listening socket found by the start-up (or requested) snapshot.
    Listener(NetEvent),
    FileAccess(FileAccessEvent),
    Dns(DnsEvent),
    Tls(TlsEvent),
    MapDenied(MapDeniedEvent),
    Tamper(TamperEvent),
    FileChurn(FileChurnEvent),
    ModuleLoad(ModuleLoadEvent),
    PrivilegeJump(PrivilegeJumpEvent),
    MemoryAccess(MemoryAccessEvent),
    BpfLoad(BpfLoadEvent),
    Cgroup(CgroupEvent),
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub schema: String,
    pub seq: u64,
    /// CLOCK_BOOTTIME nanoseconds.
    pub boot_ns: u64,
    pub process: ProcessRef,
    #[serde(flatten)]
    pub kind: EventKind,
}

/// JSON Schema of [`Event`].
pub fn json_schema() -> serde_json::Value {
    serde_json::to_value(schemars::schema_for!(Event)).expect("schema serialises")
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

fn is_false(b: &bool) -> bool {
    !*b
}
