// SPDX-License-Identifier: Apache-2.0
//! `vigil-sensor serve`: the event stream and the deny maps behind a UNIX
//! socket. One subscriber (core) receives the snapshot and then live events;
//! one commander (the responder, uid 0 by default) may change deny maps.
//! One poll loop serves the clients; the watch and boot-chain scanners run in threads of their own.

use crate::loader::Sensor;
use anyhow::{Context, Result};
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use vigil_proto::ipc::{FromSensor, Role, ToSensor, IPC_VERSION, MAX_LINE};
use vigil_proto::Event;

/// Messages queued for one client before further events are dropped.
pub const MAX_QUEUE: usize = 65_536;

pub struct ServeConfig {
    pub socket: PathBuf,
    pub core_uid: u32,
    pub commander_uid: u32,
    /// Protect this sensor, core (the subscriber) and the responder (the
    /// commander) from signals and ptrace (spec 2C).
    pub self_protect: bool,
}

struct Client {
    stream: UnixStream,
    uid: u32,
    pid: u32,
    /// This client's process is in the PROTECT map.
    protected: bool,
    /// The Vigil unit the client's process runs in (from its cgroup at
    /// connect time): only vigil-core and vigil-responder are protected.
    unit: Option<VigilUnit>,
    /// The boot-chain manifest went to this client.
    boot_sent: bool,
    role: Option<Role>,
    inbuf: Vec<u8>,
    out: VecDeque<Vec<u8>>,
    out_off: usize,
    closed: bool,
}

/// Events drained from the rings but not handed to core.
#[derive(Default)]
struct Undelivered {
    bulk: u64,
    critical: u64,
    subscribed_once: bool,
    /// Security events since core left, and those before it came back.
    leaving: u64,
    away: u64,
}

impl Undelivered {
    fn count(&mut self, critical: bool) {
        if critical {
            self.critical += 1;
        } else {
            self.bulk += 1;
        }
    }

    fn total(&self) -> u64 {
        self.bulk + self.critical
    }
}

/// Whether a queue of `len` messages takes one more: bulk events stop at
/// 90 %, so a backlog of forks and exits cannot push out execs (review I1).
pub fn admits(len: usize, critical: bool) -> bool {
    len < if critical { MAX_QUEUE } else { MAX_QUEUE * 9 / 10 }
}

/// Events that travel on the critical ring (mirrors `is_critical` in the
/// common crate).
pub fn is_critical_event(k: &vigil_proto::EventKind) -> bool {
    use vigil_proto::EventKind as K;
    matches!(k, K::Exec(_) | K::Bind(_) | K::Listen(_) | K::FileIdentity(_) | K::RawSocket(_) | K::SocketFilter(_) | K::FileAccess(_) | K::MapDenied(_) | K::Tamper(_) | K::FileChurn(_) | K::ModuleLoad(_) | K::PrivilegeJump(_) | K::MemoryAccess(_) | K::BpfLoad(_))
}

impl Client {
    fn queue_event(&mut self, ev: Event) -> bool {
        if !admits(self.out.len(), is_critical_event(&ev.kind)) {
            return false;
        }
        self.queue(&FromSensor::Event { event: ev })
    }

    fn queue(&mut self, msg: &FromSensor) -> bool {
        if self.out.len() >= MAX_QUEUE {
            return false;
        }
        let mut line = serde_json::to_vec(msg).expect("message serialises");
        line.push(b'\n');
        self.out.push_back(line);
        true
    }

    fn flush(&mut self) {
        while let Some(front) = self.out.front() {
            match self.stream.write(&front[self.out_off..]) {
                Ok(0) => {
                    self.closed = true;
                    return;
                }
                Ok(n) => {
                    self.out_off += n;
                    if self.out_off == front.len() {
                        self.out.pop_front();
                        self.out_off = 0;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.closed = true;
                    return;
                }
            }
        }
    }

    /// Reads available bytes and returns complete lines.
    fn read_lines(&mut self) -> Vec<Vec<u8>> {
        let mut buf = [0u8; 8192];
        loop {
            match self.stream.read(&mut buf) {
                Ok(0) => {
                    self.closed = true;
                    break;
                }
                Ok(n) => self.inbuf.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.closed = true;
                    break;
                }
            }
        }
        let mut lines = Vec::new();
        while let Some(i) = self.inbuf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.inbuf.drain(..=i).collect();
            lines.push(line[..line.len() - 1].to_vec());
        }
        if self.inbuf.len() > MAX_LINE {
            self.closed = true;
        }
        lines
    }
}

fn bind_socket(path: &Path) -> Result<UnixListener> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("removing stale {}", path.display())),
    }
    let listener = UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Runs until SIGINT/SIGTERM. Dropping the sensor on return releases every deny.
pub fn serve(mut sensor: Sensor, cfg: ServeConfig, stop: Arc<AtomicBool>) -> Result<()> {
    let listener = bind_socket(&cfg.socket)?;
    let mut clients: Vec<Client> = Vec::new();
    let watcher = crate::watch::spawn(&mut sensor)?;
    let mut undelivered = Undelivered::default();
    let mut last_drops = Instant::now();
    let mut boot = crate::boot::BootThread::spawn(std::path::PathBuf::from("/"), Duration::from_secs(600));
    if cfg.self_protect {
        // A failure here weakens self-protection but must never stop the
        // sensor (and with it every deny).
        if let Err(e) = sensor.protect(std::process::id()) {
            eprintln!("vigil-sensor: self-protection of the sensor failed: {e:#}");
        }
        match sensor.protect_cgroup() {
            Ok(true) => {}
            Ok(false) => eprintln!("vigil-sensor: not in vigil.slice: its cgroup is not protected"),
            Err(e) => eprintln!("vigil-sensor: protecting vigil.slice failed: {e:#}"),
        }
        match sensor.protect_objects() {
            Ok(n) => eprintln!("vigil-sensor: self-protection on ({n} BPF objects)"),
            Err(e) => eprintln!("vigil-sensor: protecting Vigil's BPF objects failed: {e:#}"),
        }
    }
    eprintln!("vigil-sensor: serving on {}", cfg.socket.display());
    // Type=notify: the unit becomes active only now, with every program
    // attached and the socket ready (units ordered before it can rely on that).
    vigil_runtime::notify::send("READY=1");
    let mut watchdog = vigil_runtime::notify::Watchdog::default();

    while !stop.load(Ordering::Relaxed) {
        watchdog.alive();
        let mut fds = vec![
            libc::pollfd { fd: sensor.ring_fds()[0], events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: sensor.ring_fds()[1], events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        for c in &clients {
            let events = libc::POLLIN | if c.out.is_empty() { 0 } else { libc::POLLOUT };
            fds.push(libc::pollfd { fd: c.stream.as_raw_fd(), events, revents: 0 });
        }
        // SAFETY: fds is a valid array of pollfd.
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 200) };

        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(true)?;
                    let (uid, pid) = vigil_runtime::peer_cred(&stream).map(|c| (c.uid, c.pid as u32)).unwrap_or((u32::MAX, 0));
                    let unit = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok().and_then(|t| vigil_unit(&t));
                    clients.push(Client { stream, uid, pid, protected: false, unit, boot_sent: false, role: None, inbuf: Vec::new(), out: VecDeque::new(), out_off: 0, closed: false });
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e).context("accept"),
            }
        }

        for i in 0..clients.len() {
            for line in clients[i].read_lines() {
                handle_line(&mut sensor, &cfg, &mut clients, i, &line, &mut undelivered, &watcher)?;
            }
        }

        let mut events = sensor.drain();
        for ev in &mut events {
            watcher.enrich(ev);
        }
        let sub = clients.iter().position(|c| c.role == Some(Role::Subscriber) && !c.closed);
        match sub {
            Some(s) => {
                for ev in events {
                    let critical = is_critical_event(&ev.kind);
                    if !clients[s].queue_event(ev) {
                        undelivered.count(critical);
                    }
                }
                // The boot chain (phase 2F, scanned by its own thread): to a
                // new subscriber, then whenever it changed.
                if let Some(m) = boot.take_new(!clients[s].boot_sent) {
                    clients[s].queue(&FromSensor::Boot { manifest: m });
                    clients[s].boot_sent = true;
                }
                if let Some(st) = watcher.take_status() {
                    clients[s].queue(&FromSensor::WatchStatus { watched: st.watched, overflow: st.overflow });
                }
                if last_drops.elapsed() >= Duration::from_secs(5) {
                    let (bulk, critical) = sensor.drops_per_ring();
                    let lag_ms = sensor.take_lag_ms();
                    clients[s].queue(&FromSensor::Health {
                        drops_bulk: bulk + undelivered.bulk,
                        drops_critical: critical + undelivered.critical,
                        lag_ms,
                        away: undelivered.away,
                    });
                    last_drops = Instant::now();
                }
            }
            // Before core's first subscription the snapshot it receives
            // covers these; after that (core restarting) they are lost.
            None if undelivered.subscribed_once => {
                for ev in &events {
                    if is_critical_event(&ev.kind) {
                        undelivered.leaving += 1;
                    } else {
                        undelivered.count(false);
                    }
                }
            }
            None => {}
        }

        for c in &mut clients {
            c.flush();
        }
        if cfg.self_protect {
            update_protection(&mut sensor, &cfg, &mut clients);
        }
        clients.retain(|c| !c.closed);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VigilUnit {
    Core,
    Responder,
}

/// The Vigil service a `/proc/<pid>/cgroup` text places a process in.
/// Any root process can connect as subscriber or commander; only the real
/// units are protected (review M4: otherwise root malware could make
/// itself unkillable or fill the map).
pub fn vigil_unit(cgroup: &str) -> Option<VigilUnit> {
    cgroup.lines().find_map(|l| {
        let path = l.rsplit(':').next()?;
        // The unit is the first service from the root: a delegated
        // service may create sub-cgroups with any name.
        let unit = path.split('/').find(|c| c.ends_with(".service"))?;
        match unit {
            "vigil-core.service" => Some(VigilUnit::Core),
            "vigil-responder.service" => Some(VigilUnit::Responder),
            _ => None,
        }
    })
}

/// Protects core (an authorised subscriber) and the responder (the
/// commander uid) while they are connected. A pid stays protected while any
/// open client still has it (a reconnect overlaps the old connection).
fn update_protection(sensor: &mut Sensor, cfg: &ServeConfig, clients: &mut [Client]) {
    let trusted = |c: &Client| {
        !c.closed
            && c.pid > 1
            && match c.role {
                Some(Role::Subscriber) => c.unit == Some(VigilUnit::Core),
                Some(Role::Commander) => c.uid == cfg.commander_uid && c.unit == Some(VigilUnit::Responder),
                None => false,
            }
    };
    let keep: Vec<u32> = clients.iter().filter(|c| trusted(c)).map(|c| c.pid).collect();
    for c in clients.iter_mut() {
        if trusted(c) && !c.protected {
            match sensor.protect(c.pid) {
                Ok(()) => {
                    c.protected = true;
                    eprintln!("vigil-sensor: protecting pid {}", c.pid);
                }
                Err(e) => eprintln!("vigil-sensor: cannot protect pid {}: {e:#}", c.pid),
            }
        } else if c.protected && c.closed {
            c.protected = false;
            if !keep.contains(&c.pid) {
                let _ = sensor.unprotect(c.pid);
            }
        }
    }
}

fn send_snapshot(sensor: &mut Sensor, client: &mut Client, drops: u64) -> Result<()> {
    client.queue(&FromSensor::Drops { total: drops });
    let events: Vec<Event> = crate::snapshot::snapshot(sensor)?;
    for ev in events {
        client.queue(&FromSensor::Event { event: ev });
    }
    client.queue(&FromSensor::SnapshotDone);
    send_listeners(sensor, client)
}

fn send_listeners(sensor: &mut Sensor, client: &mut Client) -> Result<()> {
    for ev in crate::snapshot::listeners(sensor)? {
        client.queue(&FromSensor::Event { event: ev });
    }
    Ok(())
}

fn handle_line(
    sensor: &mut Sensor,
    cfg: &ServeConfig,
    clients: &mut [Client],
    i: usize,
    line: &[u8],
    undelivered: &mut Undelivered,
    watcher: &crate::watch::WatchHandle,
) -> Result<()> {
    let Ok(msg) = serde_json::from_slice::<ToSensor>(line) else {
        clients[i].closed = true;
        return Ok(());
    };
    match msg {
        ToSensor::Hello { version, role } => {
            if version != IPC_VERSION || clients[i].role.is_some() {
                clients[i].closed = true;
                return Ok(());
            }
            match role {
                Role::Subscriber => {
                    if clients[i].uid != cfg.core_uid && clients[i].uid != 0 {
                        clients[i].closed = true;
                        return Ok(());
                    }
                    for (j, c) in clients.iter_mut().enumerate() {
                        if j != i && c.role == Some(Role::Subscriber) {
                            c.closed = true;
                        }
                    }
                    clients[i].role = Some(Role::Subscriber);
                    undelivered.subscribed_once = true;
                    undelivered.away = std::mem::take(&mut undelivered.leaving);
                    let drops = sensor.drops() + undelivered.total();
                    send_snapshot(sensor, &mut clients[i], drops)?;
                }
                Role::Commander => clients[i].role = Some(Role::Commander),
            }
        }
        ToSensor::Watch { req, patterns, guards } => {
            let error = if clients[i].role == Some(Role::Subscriber) {
                // The watch thread walks the homes; a slow or hanging
                // filesystem there must not stall this loop.
                watcher.request(patterns, guards).err().map(|e| format!("{e:#}"))
            } else {
                Some("not a subscriber".into())
            };
            clients[i].queue(&FromSensor::Ack { req, error });
        }
        ToSensor::Listeners { req } => {
            let error = if clients[i].role == Some(Role::Subscriber) {
                send_listeners(sensor, &mut clients[i]).err().map(|e| format!("{e:#}"))
            } else {
                Some("not a subscriber".into())
            };
            clients[i].queue(&FromSensor::Ack { req, error });
        }
        cmd => {
            let (req, result) = if clients[i].role != Some(Role::Commander) || clients[i].uid != cfg.commander_uid {
                (request_id(&cmd), Err(anyhow::anyhow!("not authorised")))
            } else {
                (request_id(&cmd), apply(sensor, &cmd))
            };
            let error = result.err().map(|e| e.to_string());
            clients[i].queue(&FromSensor::Ack { req, error });
        }
    }
    Ok(())
}

fn request_id(cmd: &ToSensor) -> u64 {
    match cmd {
        ToSensor::DenyExec { req, .. }
        | ToSensor::AllowExec { req, .. }
        | ToSensor::DenyBind { req, .. }
        | ToSensor::AllowBind { req, .. }
        | ToSensor::DenyNet { req, .. }
        | ToSensor::AllowNet { req, .. }
        | ToSensor::Listeners { req }
        | ToSensor::Watch { req, .. } => *req,
        ToSensor::Hello { .. } => 0,
    }
}

fn apply(sensor: &mut Sensor, cmd: &ToSensor) -> Result<()> {
    match cmd {
        ToSensor::DenyExec { file, .. } => sensor.deny_exec(file),
        ToSensor::AllowExec { file, .. } => sensor.allow_exec(file),
        ToSensor::DenyBind { proto, port, .. } => sensor.deny_bind(*proto, *port),
        ToSensor::AllowBind { proto, port, .. } => sensor.allow_bind(*proto, *port),
        ToSensor::DenyNet { file, .. } => sensor.deny_net(file),
        ToSensor::AllowNet { file, .. } => sensor.allow_net(file),
        ToSensor::Hello { .. } | ToSensor::Listeners { .. } | ToSensor::Watch { .. } => Ok(()),
    }
}

#[cfg(test)]
mod unit_tests {
    use super::{vigil_unit, VigilUnit};

    #[test]
    fn only_the_vigil_units_are_recognised() {
        assert_eq!(vigil_unit("0::/vigil.slice/vigil-core.service\n"), Some(VigilUnit::Core));
        assert_eq!(vigil_unit("0::/system.slice/vigil-responder.service\n"), Some(VigilUnit::Responder));
        assert_eq!(vigil_unit("0::/user.slice/user-0.slice/session-3.scope\n"), None);
        assert_eq!(vigil_unit("0::/system.slice/evil.service/vigil-core.service\n"), None, "the outermost service is the unit");
    }
}
