// SPDX-License-Identifier: Apache-2.0
//! Messages between Vigil's daemons and the CLI (`vigil.ipc/1`).
//!
//! Framing: one JSON object per line over a UNIX stream socket. Every enum
//! is tagged with `"msg"`; payloads that are not plain fields are wrapped in
//! named fields because serde's internally tagged enums cannot hold
//! sequences or flattened structs directly.

use crate::{Event, FileKey, ProcessKey, Proto};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{self, BufRead, Read, Write};

pub const IPC_VERSION: &str = "vigil.ipc/1";

/// Longest accepted line (bytes, without the newline).
pub const MAX_LINE: usize = 1 << 20;

/// Writes one message as a JSON line and flushes.
pub fn write_msg<W: Write, T: Serialize>(w: &mut W, msg: &T) -> io::Result<()> {
    let mut line = serde_json::to_vec(msg).map_err(io::Error::other)?;
    line.push(b'\n');
    w.write_all(&line)?;
    w.flush()
}

/// Reads one message; `None` at end of stream. Lines longer than
/// [`MAX_LINE`] and malformed JSON are `InvalidData`.
pub fn read_msg<R: BufRead, T: DeserializeOwned>(r: &mut R) -> io::Result<Option<T>> {
    let mut buf = Vec::new();
    r.by_ref().take(MAX_LINE as u64 + 1).read_until(b'\n', &mut buf)?;
    if buf.is_empty() {
        return Ok(None);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    } else if buf.len() > MAX_LINE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message line too long"));
    }
    serde_json::from_slice(&buf).map(Some).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// What a client of the sensor socket wants.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Receives the event stream (core).
    Subscriber,
    /// Sends deny/allow commands (responder, uid 0).
    Commander,
}

/// Operating mode: `shadow` decides and logs but never acts.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Shadow,
    Enforce,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum ToSensor {
    Hello { version: String, role: Role },
    DenyExec { req: u64, file: FileKey },
    AllowExec { req: u64, file: FileKey },
    DenyBind { req: u64, proto: Proto, port: u16 },
    AllowBind { req: u64, proto: Proto, port: u16 },
    /// Keep the program `file`, and what it starts, off the network.
    DenyNet { req: u64, file: FileKey },
    AllowNet { req: u64, file: FileKey },
    /// Subscriber: send a fresh listener snapshot, then an ack.
    Listeners { req: u64 },
    /// Subscriber: watch these sensitive files in every home directory
    /// (replaces the previous list), then an ack. Opens of guarded classes
    /// are refused to every program that is not on the guard's list, for
    /// three minutes after the last such message.
    Watch {
        req: u64,
        patterns: Vec<WatchPattern>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        guards: Vec<Guard>,
    },
}

/// Who may open the files of one watch class (home directories only).
/// Programs are named by path patterns, `*` within one component.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Guard {
    pub class: String,
    pub readers: Vec<String>,
    /// Programs whose children, three generations deep, may open them too.
    #[serde(default)]
    pub above: Vec<String>,
    /// (path, inode number): only that very file.
    #[serde(default)]
    pub pinned: Vec<(String, u64)>,
}

/// A path pattern (`*` within one component): relative to each home
/// directory, e.g. `.ssh/id_*`, or absolute for a system file.
/// `dir`: watch the directory's children. `write`: only changes count.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct WatchPattern {
    pub pattern: String,
    pub class: String,
    #[serde(default)]
    pub dir: bool,
    #[serde(default)]
    pub write: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum FromSensor {
    Event { event: Event },
    Drops { total: u64 },
    Ack { req: u64, error: Option<String> },
    /// After each watch refresh: watched objects, and `home: pattern` for
    /// every cap that was hit (decoy files may hide credentials there).
    WatchStatus { watched: u64, overflow: Vec<String> },
    /// Every 5 s: records lost per ring buffer (totals) and the age of the
    /// oldest event drained in that window.
    /// `away`: security events that passed before this subscription, while
    /// core was gone (not in `drops_critical`).
    Health {
        drops_bulk: u64,
        drops_critical: u64,
        lag_ms: u64,
        #[serde(default)]
        away: u64,
    },
    /// The process snapshot sent at subscription is complete.
    SnapshotDone,
    /// The boot chain as it is now (at subscription and when it changes).
    Boot { manifest: BootManifest },
    /// A message from a newer peer (an upgrade in progress): skipped.
    #[serde(other)]
    Unknown,
}

/// One file of the boot chain.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BootFile {
    pub path: String,
    /// sha256 hex; `link:<target>` for a symlink; `big:<size>` for a file
    /// too large to hash.
    pub digest: String,
}

/// What the next boot runs: kernel command line, kernels and initramfs
/// images, bootloader configuration, units started at boot (phase 2F).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct BootManifest {
    pub cmdline: String,
    pub files: Vec<BootFile>,
    /// Files that start programs or decide who may log in (phase 3E).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub start: Vec<BootFile>,
}

/// A typed action the responder can execute.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    /// The targets (the first is the one it is about) with everything below
    /// them.
    FreezeProcess {
        targets: Vec<ProcessKey>,
        /// Shells running the script that started the first target. Below
        /// them only what started since: a session's start script has the
        /// whole session below it.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        scripts: Vec<ProcessKey>,
    },
    KillProcessTree { targets: Vec<ProcessKey> },
    DenyExec { file: FileKey },
    DenyBind { proto: Proto, port: u16 },
    /// Drop new inbound connections to the port (IPv4 and IPv6).
    BlockPort { proto: Proto, port: u16 },
    /// Drop connections this host opens to a remote address (IPv6: its /64).
    BlockAddr { addr: std::net::IpAddr },
    /// Drop everything a remote address starts towards this host (IPv6: its
    /// /64), such as further password guesses.
    BlockSource { addr: std::net::IpAddr },
    /// Keep a program, and what it starts, off the network (the owner's
    /// command, never a rule's).
    DenyNet { file: FileKey, path: String },
    /// Move a file out of a user-writable directory into the responder's
    /// store; undo puts it back (phase 2G).
    QuarantineFile {
        file: FileKey,
        path: String,
        /// The process that ran it: its mount namespace resolves the path
        /// (a service with PrivateTmp sees its own /tmp).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum ToResponder {
    Hello { version: String },
    Execute {
        action_id: String,
        case: u64,
        decision_seq: u64,
        action: Action,
        /// Undo by itself after this many seconds (address blocks).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_in_secs: Option<u64>,
    },
    Undo { action_id: String },
    /// Thaw every quarantined case not listed (after a crash or restart).
    ThawAll { keep_cases: Vec<u64> },
    Active,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ActiveAction {
    pub action_id: String,
    pub case: u64,
    pub action: Action,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum FromResponder {
    Done { action_id: String, undo: Option<String>, error: Option<String> },
    Undone { action_id: String, error: Option<String> },
    ActiveActions { actions: Vec<ActiveAction> },
    /// A message from a newer peer (an upgrade in progress): skipped.
    #[serde(other)]
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum ToCore {
    Hello { version: String },
    Status,
    Events { limit: usize, follow: bool },
    Cases,
    Case { id: u64 },
    Decisions { limit: usize, follow: bool },
    Verify,
    Undo { action_id: Option<String>, case: Option<u64> },
    /// Carry out one action held at a rate limit, or every held action of a
    /// case. Every check but the limits runs again. Admin socket only.
    Approve { action_id: Option<String>, case: Option<u64> },
    SetMode { mode: Mode },
    /// `desktop` or `server`, at runtime (persisted). Admin socket only.
    SetProfile { profile: String },
    PanicOff,
    Ports,
    /// Every action Vigil decided, newest last.
    Actions,
    /// The owner's exceptions (admin and view socket).
    Exceptions,
    /// Silence one rule for one program. From a case (`case`): the program
    /// is the subject of that case's finding for `rule`, and a program in a
    /// user-writable directory is pinned to its file. Without a case: `exe`,
    /// an absolute path outside user-writable directories. Admin socket only.
    AddException { case: Option<u64>, rule: String, exe: Option<String>, #[serde(default)] note: String },
    RemoveException { id: u64 },
    /// What each system service usually does (admin and view socket).
    Habits,
    /// Learn a service from the start again. Admin socket only.
    ForgetHabits { service: String },
    /// Which program talks to where (admin and view socket).
    Net,
    /// Keep a program off the network, or let it back. `file`: when the
    /// client could look it up; else the one core saw last. Holds in shadow
    /// mode too: it is the owner's command. Admin socket only.
    NetBlock {
        path: String,
        #[serde(default)]
        file: Option<FileKey>,
    },
    NetAllow { path: String },
    /// Boot-chain changes since the accepted baseline.
    Boot,
    /// The current boot chain becomes the baseline. Admin socket only.
    BootAccept,
    /// Every rule with its state (admin and view socket).
    Rules,
    /// Read the rule files again; on any error the old rules stay. Admin
    /// socket only.
    ReloadRules,
    /// observe | notify | contain | remediate | full, at runtime
    /// (persisted). Admin socket only.
    SetCeiling { ceiling: String },
    /// One of [`OPTIONS`], at runtime (persisted). Admin socket only.
    SetOption { name: String, value: String },
    /// A change made for user `uid` through `via` (pkexec or sudo): logged
    /// with that user. Admin socket only, from root; never nested.
    As { uid: u32, via: String, req: Box<ToCore> },
    /// vigil-scan.service: a program that ran matches a signature
    /// (`severity`: medium or high). Only notifies. Admin socket only.
    ScanHit { process: ProcessKey, path: String, sha256: String, signature: String, title: String, severity: String },
    /// The scheduled scan found `count` files on the disk; the first of them
    /// as (path, what it is). One alarm. `arrived`: they are new here.
    /// Admin socket only.
    ScanReport {
        count: usize,
        files: Vec<(String, String)>,
        #[serde(default)]
        arrived: bool,
    },
    /// vigil-scan.service: a file was written whose SHA-256 is listed as
    /// malware. Admin socket only.
    ListedFile { file: FileKey, path: String, sha256: String, title: String },
    /// vigil-execgate.service: such a file is about to run, and waits for the
    /// answer ([`FromCore::Start`]). Admin socket only.
    ListedStart { file: FileKey, path: String, sha256: String, title: String },
    /// vigil-scan.service: something hides here, or a system program is not
    /// its package's (`id` of a finding of `vigil assess`). Admin socket only.
    Sign { id: String, evidence: String },
    /// vigil-keyboards.service, or `vigil keyboards allow`. Admin socket only.
    Keyboard { what: KeyboardNews, name: String },
    /// vigil-logins.service: something about logins, read from the journal.
    /// Admin socket only.
    Login { what: LoginNews, user: String, addr: Option<std::net::IpAddr>, failures: u32 },
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum LoginNews {
    /// `addr` failed `failures` times; `known`: somebody logged in from there
    /// lately, so it may be the owner with a forgotten password.
    BruteForce { known: bool },
    /// It got in after so many failures.
    AfterFailures,
    /// A login of `user` from a public network not seen for them before.
    NewSource,
    /// Wrong passwords for sudo or su on this machine.
    Local,
}

/// What vigil-keyboards.service saw, or the owner did.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum KeyboardNews {
    New,
    /// Switched off until the owner allows it.
    Held,
    Allowed,
}

/// A program that used the network since core started.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NetProgram {
    pub program: String,
    /// The same, or the interpreter of a script: what a block would hit.
    pub runs_as: String,
    pub blocked: bool,
    pub connections: u64,
    /// Unix seconds; 0: not seen since core started.
    pub last: u64,
    /// Newest first.
    pub places: Vec<NetPlace>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NetPlace {
    /// The name a TLS connection asked for, else the address.
    pub name: String,
    pub port: u16,
    pub proto: Proto,
    pub count: u64,
    pub last: u64,
}

/// What one system service did so far.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HabitEntry {
    /// Instances together: `getty@.service`.
    pub service: String,
    pub programs: Vec<String>,
    pub connections: Vec<String>,
    /// Quiet days until something new is told (0: now). None: it does new
    /// things all the time, so nothing is told.
    pub programs_days_left: Option<u32>,
    pub connections_days_left: Option<u32>,
}

/// One rule as the owner's files made it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RuleInfo {
    pub id: String,
    pub title: String,
    pub title_tr: String,
    pub severity: String,
    /// Event kind: exec, connect, bind, listen, file_access, dns, tls.
    pub on: String,
    /// Shipped responses for the current profile.
    pub respond: Vec<String>,
    /// default | notify_only | off
    pub state: String,
    /// The file that set `state`, else the file that defined the rule.
    pub source: String,
}

/// One owner exception: findings of `rule` whose subject runs `exe`
/// (trusted path; and this file when `file` is set) are not acted on.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ExceptionEntry {
    pub id: u64,
    pub rule: String,
    pub exe: String,
    /// `(dev, ino, generation)` of the file when the path is user-writable.
    #[serde(default)]
    pub file: Option<(u64, u64, u32)>,
    /// With `file`: its btrfs subvolume (0: not btrfs, or an older exception).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub subvol: u32,
    /// With `file`: its change time `(sec, nsec)`; a rewrite in place
    /// (same inode) moves it and ends the exception.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctime: Option<(i64, u32)>,
    #[serde(default)]
    pub note: String,
    pub added: String,
    pub by_uid: u32,
    #[serde(default)]
    pub hits: u64,
    #[serde(default)]
    pub last_hit: Option<String>,
}

/// One action Vigil decided.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ActionEntry {
    pub id: String,
    pub case: u64,
    pub action: Action,
    /// held | pending | active | irreversible | failed | undone
    pub status: String,
    /// Can still be undone (`vigil undo <id>`).
    pub reversible: bool,
}

/// One row of the port table.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PortEntry {
    pub proto: Proto,
    pub addr: std::net::IpAddr,
    pub port: u16,
    /// local-only | expected | unexpected | forbidden
    pub class: String,
    pub exe: Option<String>,
    pub pids: Vec<u32>,
    pub uid: u32,
    pub blocked: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProcStat {
    pub name: String,
    pub pid: u32,
    pub rss_kb: u64,
    pub cpu_percent: f32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct StatusReport {
    pub mode: Mode,
    pub profile: String,
    /// observe | notify | contain | remediate | full ("" from older cores).
    #[serde(default)]
    pub ceiling: String,
    /// Sequence number of the newest decision-log record (0 from older
    /// cores): readers fetch decisions only when it moved.
    #[serde(default)]
    pub last_seq: u64,
    pub processes: Vec<ProcStat>,
    pub events_per_sec: f32,
    pub drops: u64,
    pub open_cases: usize,
    /// Actions held at a rate limit, waiting for `vigil approve`.
    #[serde(default)]
    pub held: usize,
    #[serde(default)]
    pub watched_files: u64,
    #[serde(default)]
    pub watch_overflow: Vec<String>,
    /// Of `drops`, records lost from the critical ring buffer.
    #[serde(default)]
    pub drops_critical: u64,
    /// Largest processing lag the sensor saw in its last 5 s window.
    #[serde(default)]
    pub lag_ms: u64,
    /// The values of [`OPTIONS`] (empty from older cores).
    #[serde(default)]
    pub options: std::collections::BTreeMap<String, String>,
}

/// Settings of vigil.toml that can also be changed while core runs:
/// `login_block_minutes` (0 to 10080), `listed_hash` (contain or notify),
/// `new_keyboard` (notify or hold), `service_habits` (notify or off).
pub const OPTIONS: [&str; 4] = ["login_block_minutes", "listed_hash", "new_keyboard", "service_habits"];

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CaseSummary {
    pub id: u64,
    pub severity: String,
    pub rules: Vec<String>,
    pub actions: usize,
    pub updated: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum FromCore {
    Status { status: StatusReport },
    /// May the program that waits start?
    Start { allowed: bool },
    Event { event: Event },
    Cases { cases: Vec<CaseSummary> },
    Case { case: serde_json::Value },
    Decision { record: serde_json::Value },
    /// `removed_before`: the first kept segment when older segments are
    /// missing; `unrecorded_removal`: no budget alarm names their removal.
    Verify {
        records: u64,
        first_bad: Option<u64>,
        removed_before: Option<u64>,
        #[serde(default)]
        unrecorded_removal: bool,
    },
    Ports { ports: Vec<PortEntry> },
    Actions { actions: Vec<ActionEntry> },
    Exceptions { exceptions: Vec<ExceptionEntry> },
    /// `pending`: differences from the accepted baseline; `files`: files
    /// in the current boot chain (0 before the first manifest).
    Boot { pending: Vec<String>, files: usize },
    Habits { services: Vec<HabitEntry> },
    Net { programs: Vec<NetProgram> },
    Rules { rules: Vec<RuleInfo> },
    Ok,
    Error { message: String },
    /// A message from a newer peer (an upgrade in progress): skipped.
    #[serde(other)]
    Unknown,
}

fn is_zero_u32(n: &u32) -> bool {
    *n == 0
}
