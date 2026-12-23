// SPDX-License-Identifier: Apache-2.0
//! The responder daemon: accepts typed actions from core only, executes
//! them, keeps undo records, and holds the commander link to the sensor
//! (kernel deny maps). After the sensor restarts, every active deny is
//! applied again, because the sensor's maps die with it.

use crate::cgroup::{FrozenState, Quarantine};
use crate::nft::{Firewall, Nft};
use crate::undo::{UndoRecord, UndoState, UndoStore};
use anyhow::{bail, Context, Result};
use std::io::{BufReader, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};
use vigil_proto::ipc::*;
use vigil_proto::ProcessKey;

/// What the responder needs from the quarantine cgroup (a trait so tests
/// can run without cgroups).
pub trait Containment {
    fn freeze(&self, case: u64, targets: &[ProcessKey], scripts: &[ProcessKey]) -> Result<FrozenState>;
    fn thaw(&self, st: &FrozenState) -> Result<()>;
    fn kill(&self, case: u64) -> Result<()>;
    fn thaw_all(&self, keep: &[u64], known: &[FrozenState]) -> Result<Vec<u64>>;
    /// The quarantine cgroup relative to the cgroup root ("" when none).
    fn quarantine_rel(&self) -> String {
        String::new()
    }
}

impl Containment for Quarantine {
    fn freeze(&self, case: u64, targets: &[ProcessKey], scripts: &[ProcessKey]) -> Result<FrozenState> {
        Quarantine::freeze(self, case, targets, scripts)
    }
    fn thaw(&self, st: &FrozenState) -> Result<()> {
        Quarantine::thaw(self, st)
    }
    fn kill(&self, case: u64) -> Result<()> {
        Quarantine::kill(self, case)
    }
    fn thaw_all(&self, keep: &[u64], known: &[FrozenState]) -> Result<Vec<u64>> {
        Quarantine::thaw_all(self, keep, known)
    }
    fn quarantine_rel(&self) -> String {
        format!("/{}", self.base().strip_prefix(crate::cgroup::CGROUP_ROOT).unwrap_or(self.base()).display())
    }
}

/// How often the responder rebuilds its nftables table from the records
/// (repairs `nft flush ruleset`, review I6).
pub const FIREWALL_SYNC: Duration = Duration::from_secs(30);

/// Only core may command the responder; root is not core.
pub fn peer_allowed(peer_uid: u32, core_uid: u32) -> bool {
    peer_uid == core_uid
}

/// Commander connection to the sensor; each command waits for its ack.
pub struct SensorLink {
    w: UnixStream,
    r: BufReader<UnixStream>,
}

impl SensorLink {
    pub fn new(stream: UnixStream) -> Result<SensorLink> {
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut w = stream.try_clone()?;
        write_msg(&mut w, &ToSensor::Hello { version: IPC_VERSION.into(), role: Role::Commander })?;
        Ok(SensorLink { w, r: BufReader::new(stream) })
    }

    pub fn fd(&self) -> i32 {
        self.w.as_raw_fd()
    }

    fn request(&mut self, req: u64, cmd: &ToSensor) -> Result<()> {
        write_msg(&mut self.w, cmd)?;
        loop {
            match read_msg::<_, FromSensor>(&mut self.r)? {
                Some(FromSensor::Ack { req: r, error }) if r == req => {
                    return match error {
                        None => Ok(()),
                        Some(e) => bail!("sensor refused: {e}"),
                    }
                }
                Some(_) => continue,
                None => bail!("sensor closed the connection"),
            }
        }
    }
}

pub struct Responder<C: Containment> {
    cg: C,
    undo: UndoStore,
    sensor: Option<SensorLink>,
    next_req: u64,
    firewall: Box<dyn Firewall>,
    boot_id: String,
    /// Address ranges never blocked, read at the moment of a block.
    protected_addrs: ProtectedAddrs,
    quarantine: Option<crate::quarantine::Quarantine>,
    vital: Vital,
}

/// Why a process must never be stopped, if there is a reason.
pub type Vital = Box<dyn Fn(u32) -> Option<String> + Send>;

/// Supplies the address ranges (address, prefix length) never blocked.
pub type ProtectedAddrs = Box<dyn Fn(bool) -> Vec<(std::net::IpAddr, u8)> + Send>;

/// CLOCK_BOOTTIME in nanoseconds.
pub fn boot_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: valid pointer to a timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn addr_block(a: &Action) -> Option<crate::nft::AddrBlock> {
    match a {
        Action::BlockAddr { addr } => Some((*addr, false)),
        Action::BlockSource { addr } => Some((*addr, true)),
        _ => None,
    }
}

fn unix_now(t: std::time::SystemTime) -> u64 {
    t.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl<C: Containment> Responder<C> {
    pub fn new(cg: C, undo: UndoStore) -> Self {
        Self { cg, undo, sensor: None, next_req: 1, firewall: Box::new(Nft), boot_id: crate::undo::current_boot_id(), protected_addrs: Box::new(|_| Vec::new()), quarantine: None, vital: Box::new(|_| None) }
    }

    /// What the file quarantine needs to attest a service sandbox: frozen
    /// processes are judged by the cgroup they came from.
    fn cgroup_view(&self) -> crate::quarantine::CgroupView {
        let origins = self
            .undo
            .active()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|r| if let UndoState::Frozen(s) = r.state { Some(s.moved) } else { None })
            .flatten()
            .map(|(k, origin)| (k.pid, origin))
            .collect();
        let own = crate::cgroup::cgroup_of(std::process::id()).ok();
        crate::quarantine::CgroupView {
            quarantine: self.cg.quarantine_rel(),
            own_unit: own.as_deref().and_then(crate::cgroup::service_cgroup).map(str::to_string),
            origins,
        }
    }

    pub fn with_quarantine(mut self, q: crate::quarantine::Quarantine) -> Self {
        self.quarantine = Some(q);
        self
    }

    pub fn with_vital(mut self, f: Vital) -> Self {
        self.vital = f;
        self
    }

    pub fn with_protected_addrs(mut self, f: ProtectedAddrs) -> Self {
        self.protected_addrs = f;
        self
    }

    pub fn with_boot_id(mut self, id: String) -> Self {
        self.boot_id = id;
        self
    }

    pub fn with_firewall(mut self, fw: Box<dyn Firewall>) -> Self {
        self.firewall = fw;
        self
    }

    fn blocked_records(&self) -> Vec<UndoRecord> {
        self.undo.active().unwrap_or_default().into_iter().filter(|r| r.state == UndoState::Blocked).collect()
    }

    /// Makes the kernel table hold exactly the recorded blocks (after a
    /// reboot, or when `nft flush ruleset` or an edit removed them).
    pub fn sync_firewall(&mut self) {
        let mut blocked: Vec<(vigil_proto::Proto, u16)> = Vec::new();
        let mut addrs: Vec<crate::nft::AddrBlock> = Vec::new();
        for r in self.blocked_records() {
            match r.action {
                Action::BlockPort { proto, port } if !blocked.contains(&(proto, port)) => blocked.push((proto, port)),
                a => addrs.extend(addr_block(&a).filter(|b| !addrs.contains(b))),
            }
        }
        if blocked.is_empty() && addrs.is_empty() {
            return;
        }
        if let Err(e) = self.firewall.sync(&blocked, &addrs) {
            eprintln!("vigil-responder: firewall sync failed: {e:#}");
        }
    }

    /// Deletes Vigil's firewall table and every block record (a deliberate
    /// stop, uninstall).
    pub fn release_firewall(&mut self) {
        if let Err(e) = self.firewall.remove_all() {
            eprintln!("vigil-responder: removing the firewall table failed: {e:#}");
        }
        for r in self.blocked_records() {
            let _ = self.undo.remove(&r.action_id);
        }
    }

    pub fn sensor_fd(&self) -> Option<i32> {
        self.sensor.as_ref().map(|s| s.fd())
    }

    pub fn sensor_lost(&mut self) {
        self.sensor = None;
    }

    /// A (new) sensor connection: apply every active deny again.
    pub fn sensor_connected(&mut self, link: SensorLink) {
        self.sensor = Some(link);
        for rec in self.undo.active().unwrap_or_default() {
            if rec.state != UndoState::Denied {
                continue;
            }
            if let Err(e) = self.sensor_cmd(&rec.action, true) {
                eprintln!("vigil-responder: re-applying {} failed: {e:#}", rec.action_id);
            }
        }
    }

    fn sensor_cmd(&mut self, action: &Action, deny: bool) -> Result<()> {
        let req = self.next_req;
        self.next_req += 1;
        let cmd = match (action, deny) {
            (Action::DenyExec { file }, true) => ToSensor::DenyExec { req, file: file.clone() },
            (Action::DenyExec { file }, false) => ToSensor::AllowExec { req, file: file.clone() },
            (Action::DenyBind { proto, port }, true) => ToSensor::DenyBind { req, proto: *proto, port: *port },
            (Action::DenyBind { proto, port }, false) => ToSensor::AllowBind { req, proto: *proto, port: *port },
            (Action::DenyNet { file, .. }, true) => ToSensor::DenyNet { req, file: file.clone() },
            (Action::DenyNet { file, .. }, false) => ToSensor::AllowNet { req, file: file.clone() },
            _ => bail!("not a sensor action"),
        };
        let link = self.sensor.as_mut().context("sensor unavailable")?;
        let r = link.request(req, &cmd);
        if let Err(e) = &r {
            if e.downcast_ref::<std::io::Error>().is_some() || e.to_string().contains("closed") {
                self.sensor = None;
            }
        }
        r
    }

    fn frozen_of_case(&self, case: u64) -> Vec<UndoRecord> {
        self.undo.active().unwrap_or_default().into_iter().filter(|r| r.case == case && matches!(r.state, UndoState::Frozen(_))).collect()
    }

    fn try_execute(&mut self, action_id: &str, case: u64, action: Action, expires_in: Option<u64>) -> Result<Option<String>> {
        if let Action::FreezeProcess { targets, .. } | Action::KillProcessTree { targets } = &action {
            let scripts = if let Action::FreezeProcess { scripts, .. } = &action { scripts.as_slice() } else { &[] };
            for k in targets.iter().chain(scripts) {
                if let Some(why) = (self.vital)(k.pid) {
                    bail!("process {} is never stopped: {why}", k.pid);
                }
            }
        }
        match &action {
            Action::FreezeProcess { targets, scripts } => {
                let st = self.cg.freeze(case, targets, scripts)?;
                let rec = UndoRecord { action_id: action_id.into(), case, action, state: UndoState::Frozen(st.clone()), boot_id: self.boot_id.clone(), expires_unix: None, expires_boot_ns: None };
                if let Err(e) = self.undo.put(&rec) {
                    // Without a record nobody could undo it: do not keep it frozen.
                    let _ = self.cg.thaw(&st);
                    return Err(e.context("writing the undo record; the freeze was rolled back"));
                }
                Ok(Some(action_id.into()))
            }
            Action::KillProcessTree { targets } => {
                let mut frozen = self.frozen_of_case(case);
                if frozen.is_empty() {
                    let st = self.cg.freeze(case, targets, &[])?;
                    let rec = UndoRecord {
                        action_id: format!("{action_id}-freeze"),
                        case,
                        action: Action::FreezeProcess { targets: targets.clone(), scripts: Vec::new() },
                        state: UndoState::Frozen(st.clone()),
                        boot_id: self.boot_id.clone(),
                        expires_unix: None,
                        expires_boot_ns: None,
                    };
                    if let Err(e) = self.undo.put(&rec) {
                        let _ = self.cg.thaw(&st);
                        return Err(e.context("writing the undo record; the freeze was rolled back"));
                    }
                    frozen.push(rec);
                }
                // If the kill fails, the freeze records stay: the tree remains
                // frozen and undoable.
                self.cg.kill(case)?;
                for r in frozen {
                    self.undo.remove(&r.action_id)?;
                }
                self.undo.put(&UndoRecord { action_id: action_id.into(), case, action, state: UndoState::Killed, boot_id: self.boot_id.clone(), expires_unix: None, expires_boot_ns: None })?;
                Ok(None)
            }
            Action::BlockPort { proto, port } => {
                self.firewall.block(*proto, *port)?;
                self.undo.put(&UndoRecord { action_id: action_id.into(), case, action, state: UndoState::Blocked, boot_id: self.boot_id.clone(), expires_unix: None, expires_boot_ns: None })?;
                Ok(Some(action_id.into()))
            }
            Action::BlockAddr { addr } | Action::BlockSource { addr } => {
                let block = addr_block(&action).expect("an address");
                let source = block.1;
                // Resolvers, gateways, the administrator's session and the
                // host's own addresses are never blocked (phase 2D).
                if crate::addrs::blocks_protected(*addr, &(self.protected_addrs)(source)) {
                    anyhow::bail!("{addr} is a protected address (resolver, gateway, management session or this host): not blocked");
                }
                self.firewall.block_addr(block)?;
                let expires_unix = expires_in.map(|s| unix_now(std::time::SystemTime::now()).saturating_add(s));
                let expires_boot_ns = expires_in.map(|s| boot_ns().saturating_add(s.saturating_mul(1_000_000_000)));
                self.undo.put(&UndoRecord {
                    action_id: action_id.into(),
                    case,
                    action,
                    state: UndoState::Blocked,
                    boot_id: self.boot_id.clone(),
                    expires_unix,
                    expires_boot_ns,
                })?;
                Ok(Some(action_id.into()))
            }
            Action::QuarantineFile { file, path, pid } => {
                let q = self.quarantine.as_ref().context("no quarantine store")?;
                let stored = q.take(action_id, path, file.ino, *pid, &self.cgroup_view())?;
                let rec = UndoRecord {
                    action_id: action_id.into(),
                    case,
                    action: action.clone(),
                    state: UndoState::Quarantined(stored.clone()),
                    boot_id: self.boot_id.clone(),
                    expires_unix: None,
                    expires_boot_ns: None,
                };
                if let Err(e) = self.undo.put(&rec) {
                    // Without a record nobody could restore it: put it back now.
                    let _ = q.restore(&stored, &self.cgroup_view());
                    return Err(e.context("writing the undo record; the file was put back"));
                }
                Ok(Some(action_id.into()))
            }
            Action::DenyExec { .. } | Action::DenyBind { .. } | Action::DenyNet { .. } => {
                self.sensor_cmd(&action, true)?;
                self.undo.put(&UndoRecord { action_id: action_id.into(), case, action, state: UndoState::Denied, boot_id: self.boot_id.clone(), expires_unix: None, expires_boot_ns: None })?;
                Ok(Some(action_id.into()))
            }
        }
    }

    pub fn execute(&mut self, action_id: &str, case: u64, action: Action) -> FromResponder {
        self.execute_with(action_id, case, action, None)
    }

    /// `expires_in`: seconds until an address block undoes itself.
    pub fn execute_with(&mut self, action_id: &str, case: u64, action: Action, expires_in: Option<u64>) -> FromResponder {
        match self.try_execute(action_id, case, action, expires_in) {
            Ok(undo) => FromResponder::Done { action_id: action_id.into(), undo, error: None },
            Err(e) => FromResponder::Done { action_id: action_id.into(), undo: None, error: Some(format!("{e:#}")) },
        }
    }

    fn try_undo(&mut self, action_id: &str) -> Result<()> {
        let rec = self.undo.get(action_id)?.with_context(|| format!("no undo record for {action_id}"))?;
        rec.reversible()?;
        match &rec.state {
            UndoState::Frozen(st) => self.cg.thaw(st)?,
            UndoState::Denied => self.sensor_cmd(&rec.action, false)?,
            UndoState::Blocked => {
                // Another record may block the same port or address (review I5).
                let same = |a: &Action| match (a, &rec.action) {
                    (x, y) => match (addr_block(x), addr_block(y)) {
                        (Some(x), Some(y)) => crate::nft::addr_key(x) == crate::nft::addr_key(y),
                        _ => x == y,
                    },
                };
                let others = self.blocked_records().iter().any(|r| r.action_id != rec.action_id && same(&r.action));
                if !others {
                    match &rec.action {
                        Action::BlockPort { proto, port } => self.firewall.unblock(*proto, *port)?,
                        a => addr_block(a).map_or(Ok(()), |b| self.firewall.unblock_addr(b))?,
                    }
                }
            }
            UndoState::Quarantined(s) => self.quarantine.as_ref().context("no quarantine store")?.restore(s, &self.cgroup_view())?,
            UndoState::Killed => unreachable!("checked by reversible()"),
        }
        self.undo.remove(action_id)?;
        if rec.state == UndoState::Blocked && self.blocked_records().is_empty() {
            self.firewall.remove_all()?;
        }
        Ok(())
    }

    /// Undoes every action whose expiry has passed: on the boot clock while
    /// the record is from this boot, on the wall clock after a reboot.
    pub fn expire(&mut self, now_wall: std::time::SystemTime, now_boot_ns: u64) -> Vec<FromResponder> {
        let wall = unix_now(now_wall);
        let boot_id = self.boot_id.clone();
        let due: Vec<String> = self
            .undo
            .active()
            .unwrap_or_default()
            .into_iter()
            .filter(|r| match (r.expires_boot_ns, r.expires_unix) {
                (Some(b), _) if !r.boot_id.is_empty() && r.boot_id == boot_id => b <= now_boot_ns,
                (_, Some(w)) => w <= wall,
                _ => false,
            })
            .map(|r| r.action_id)
            .collect();
        due.into_iter().map(|id| self.undo(&id)).collect()
    }

    pub fn undo(&mut self, action_id: &str) -> FromResponder {
        let error = self.try_undo(action_id).err().map(|e| format!("{e:#}"));
        FromResponder::Undone { action_id: action_id.into(), error }
    }

    /// At start-up: thaw only quarantine cgroups without an undo record
    /// (orphans). Recorded freezes stay until undo, panic-off or a
    /// deliberate stop, whatever happened to core or the responder.
    pub fn reconcile(&mut self) -> Vec<u64> {
        // Freezes from an earlier boot: those processes are gone, and their
        // pids may belong to someone else now. Drop the records, move nothing.
        // Bind denies end with the boot too: the squatter is gone, and the
        // port may belong to a service that starts now (audit I-4). Exec
        // denies stay: the file is still there.
        for r in self.undo.active().unwrap_or_default() {
            let of_boot = matches!(r.state, UndoState::Frozen(_)) || matches!((&r.state, &r.action), (UndoState::Denied, Action::DenyBind { .. }));
            if of_boot && !r.boot_id.is_empty() && r.boot_id != self.boot_id {
                let _ = self.undo.remove(&r.action_id);
            }
        }
        // The kernel table does not survive a reboot; the records do. With
        // no block recorded, a leftover table (an older layout) goes away,
        // so the next block builds the current one (review M5).
        if self.blocked_records().is_empty() {
            let _ = self.firewall.remove_all();
        }
        self.sync_firewall();
        let keep: Vec<u64> = self
            .undo
            .active()
            .unwrap_or_default()
            .into_iter()
            .filter(|r| matches!(r.state, UndoState::Frozen(_)))
            .map(|r| r.case)
            .collect();
        self.thaw_all(&keep)
    }

    /// Thaws every frozen case not in `keep` (after a crash or restart).
    pub fn thaw_all(&mut self, keep: &[u64]) -> Vec<u64> {
        let frozen: Vec<UndoRecord> = self.undo.active().unwrap_or_default().into_iter().filter(|r| matches!(r.state, UndoState::Frozen(_))).collect();
        let known: Vec<FrozenState> = frozen.iter().filter_map(|r| if let UndoState::Frozen(s) = &r.state { Some(s.clone()) } else { None }).collect();
        let thawed = match self.cg.thaw_all(keep, &known) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("vigil-responder: thaw-all failed: {e:#}");
                return Vec::new();
            }
        };
        for r in frozen.iter().filter(|r| thawed.contains(&r.case)) {
            let _ = self.undo.remove(&r.action_id);
        }
        thawed
    }

    pub fn active(&self) -> Vec<ActiveAction> {
        self.undo
            .active()
            .unwrap_or_default()
            .into_iter()
            .map(|r| ActiveAction { action_id: r.action_id, case: r.case, action: r.action })
            .collect()
    }

    pub fn handle(&mut self, msg: ToResponder) -> Option<FromResponder> {
        match msg {
            ToResponder::Hello { .. } => None,
            ToResponder::Execute { action_id, case, action, expires_in_secs, .. } => Some(self.execute_with(&action_id, case, action, expires_in_secs)),
            ToResponder::Undo { action_id } => Some(self.undo(&action_id)),
            ToResponder::ThawAll { keep_cases } => {
                self.thaw_all(&keep_cases);
                None
            }
            ToResponder::Active => Some(FromResponder::ActiveActions { actions: self.active() }),
        }
    }
}

/// Notices the responder sends on its own (expired blocks), kept until
/// core can read them (review M3). Bounded: the oldest go first.
#[derive(Default)]
pub struct Outbox {
    q: std::collections::VecDeque<FromResponder>,
}

impl Outbox {
    pub const CAP: usize = 1024;

    pub fn push(&mut self, m: FromResponder) {
        if self.q.len() == Self::CAP {
            self.q.pop_front();
        }
        self.q.push_back(m);
    }

    pub fn is_empty(&self) -> bool {
        self.q.is_empty()
    }

    /// Writes every queued notice; false (and the rest kept) on the first
    /// failed write.
    pub fn send<W: std::io::Write>(&mut self, w: &mut W) -> bool {
        while let Some(m) = self.q.front() {
            if write_msg(w, m).is_err() {
                return false;
            }
            self.q.pop_front();
        }
        true
    }
}

pub struct RunConfig {
    pub socket: PathBuf,
    pub sensor_socket: PathBuf,
    pub core_uid: u32,
}

enum Msg {
    Core(UnixStream),
    Request(ToResponder),
}

fn bind(path: &Path, core_uid: u32) -> Result<UnixListener> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("removing stale {}", path.display())),
    }
    // The directory belongs to the vigil user, so never follow a path there
    // as root: create the socket with the right mode via umask, and change
    // its owner with lchown (a swapped-in symlink only gets its own owner
    // changed).
    // SAFETY: umask has no preconditions.
    let old = unsafe { libc::umask(0o177) };
    let l = UnixListener::bind(path);
    // SAFETY: as above.
    unsafe { libc::umask(old) };
    let l = l.with_context(|| format!("binding {}", path.display()))?;
    std::os::unix::fs::lchown(path, Some(core_uid), Some(0))?;
    Ok(l)
}

fn readable_or_hup(fd: i32) -> bool {
    let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // SAFETY: one valid pollfd, zero timeout.
    unsafe { libc::poll(&mut p, 1, 0) > 0 }
}

pub fn run<C: Containment>(mut resp: Responder<C>, cfg: RunConfig, stop: Arc<AtomicBool>) -> Result<()> {
    let listener = bind(&cfg.socket, cfg.core_uid)?;
    let (tx, rx) = mpsc::channel::<Msg>();
    let core_uid = cfg.core_uid;
    let atx: Sender<Msg> = tx.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let uid = vigil_runtime::peer_uid(&conn).unwrap_or(u32::MAX);
            if !peer_allowed(uid, core_uid) {
                eprintln!("vigil-responder: refused a connection from uid {uid}");
                continue;
            }
            let Ok(w) = conn.try_clone() else { continue };
            if atx.send(Msg::Core(w)).is_err() {
                return;
            }
            let t = atx.clone();
            std::thread::spawn(move || {
                let mut r = BufReader::new(conn);
                while let Ok(Some(m)) = read_msg::<_, ToResponder>(&mut r) {
                    if t.send(Msg::Request(m)).is_err() {
                        return;
                    }
                }
            });
        }
    });
    let mut core: Option<UnixStream> = None;
    let mut last_try = Instant::now() - Duration::from_secs(10);
    let mut last_sync = Instant::now();
    let mut last_expire = Instant::now();
    let mut outbox = Outbox::default();
    let orphans = resp.reconcile();
    if !orphans.is_empty() {
        eprintln!("vigil-responder: thawed quarantine cgroups without undo records: {orphans:?}");
    }
    eprintln!("vigil-responder: running");
    let mut watchdog = vigil_runtime::notify::Watchdog::default();
    while !stop.load(Ordering::Relaxed) {
        watchdog.alive();
        if let Some(fd) = resp.sensor_fd() {
            if readable_or_hup(fd) {
                eprintln!("vigil-responder: sensor connection lost");
                resp.sensor_lost();
            }
        }
        if resp.sensor_fd().is_none() && last_try.elapsed() >= Duration::from_secs(1) {
            last_try = Instant::now();
            if let Ok(s) = UnixStream::connect(&cfg.sensor_socket) {
                match SensorLink::new(s) {
                    Ok(link) => {
                        eprintln!("vigil-responder: sensor connected");
                        resp.sensor_connected(link);
                    }
                    Err(e) => eprintln!("vigil-responder: sensor hello failed: {e:#}"),
                }
            }
        }
        if last_sync.elapsed() >= FIREWALL_SYNC {
            last_sync = Instant::now();
            resp.sync_firewall();
        }
        if last_expire.elapsed() >= Duration::from_secs(5) {
            last_expire = Instant::now();
            for reply in resp.expire(std::time::SystemTime::now(), boot_ns()) {
                outbox.push(reply);
            }
        }
        if !outbox.is_empty() {
            if let Some(c) = core.as_mut() {
                if !outbox.send(c) {
                    core = None;
                }
            }
        }
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(Msg::Core(w)) => core = Some(w),
            Ok(Msg::Request(m)) => {
                if let Some(reply) = resp.handle(m) {
                    if let Some(c) = core.as_mut() {
                        if write_msg(c, &reply).is_err() {
                            core = None;
                        }
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(())
}
