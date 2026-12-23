// SPDX-License-Identifier: Apache-2.0
//! `vigil-core` daemon: connects to the sensor (events) and the responder
//! (actions), serves the CLI socket, and feeds everything through
//! [`Engine`] on one thread. Socket readers are small threads that only
//! forward messages over a channel.

use crate::config::Config;
use crate::engine::Engine;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::io::{BufReader, ErrorKind};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};
use vigil_proto::ipc::*;
use vigil_runtime::peer_cred;

enum Msg {
    Sensor(FromSensor),
    SensorUp(u32, UnixStream),
    SensorDown,
    Responder(FromResponder),
    ResponderUp(UnixStream, u32),
    ResponderDown,
    Api { req: ToCore, uid: u32, view: bool, reply: Follower },
}

/// Messages a client may have queued and not yet written before core drops
/// it (audit I-2: a view client that never read grew core's memory).
pub const FOLLOW_QUEUE: usize = 8192;

/// The way back to one API client: replies, then (when it follows) live
/// events or decisions. Counts what is queued and not yet written.
#[derive(Clone)]
pub struct Follower {
    tx: Sender<FromCore>,
    pending: Arc<AtomicUsize>,
    /// From the view socket: events are shown without secrets.
    pub view: bool,
}

impl Follower {
    pub fn new(view: bool) -> (Follower, Receiver<FromCore>) {
        let (tx, rx) = mpsc::channel();
        (Follower { tx, pending: Arc::new(AtomicUsize::new(0)), view }, rx)
    }

    /// Queues a reply to a request (bounded by the request itself).
    pub fn reply(&self, m: FromCore) {
        if self.tx.send(m).is_ok() {
            self.pending.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Queues a live message; false (drop the follower) when the client
    /// is gone or has not kept up.
    pub fn offer(&self, m: FromCore) -> bool {
        if self.pending.load(Ordering::SeqCst) >= FOLLOW_QUEUE || self.tx.send(m).is_err() {
            return false;
        }
        self.pending.fetch_add(1, Ordering::SeqCst);
        true
    }

    /// The client wrote one message.
    pub fn delivered(&self) {
        delivered(&self.pending);
    }

    /// The queue counter, for the thread that writes to the client. That
    /// thread must not hold a `Follower`: its sender would keep the channel
    /// open and a one-shot connection would never close.
    pub fn counter(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.pending)
    }
}

fn delivered(pending: &AtomicUsize) {
    let _ = pending.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
}

pub use vigil_runtime::clock::boottime_ns;

/// Asks for a listener snapshot; returns when it started. The clock is read
/// first: the sensor may answer before this thread runs again.
fn ask_listeners(w: &mut impl std::io::Write, req: u64) -> std::io::Result<u64> {
    let started = boottime_ns();
    write_msg(w, &ToSensor::Listeners { req })?;
    Ok(started)
}

/// Reconnect delays double up to 1 s: connecting to a Unix socket is cheap,
/// and every second without the sensor is a second Vigil does not see.
fn next_delay(d: Duration) -> Duration {
    (d * 2).min(Duration::from_secs(1))
}

fn backoff(d: &mut Duration) {
    std::thread::sleep(*d);
    *d = next_delay(*d);
}

/// Sensor messages waiting for the engine. More stay with the sensor, whose
/// own queue has an end and counts what it drops: a flood of events must
/// cost events, told as lost, and not core's memory and life. Questions of
/// the owner wait behind these at most.
#[derive(Clone, Default)]
struct Backlog(Arc<AtomicUsize>);

const BACKLOG: usize = 4096;

impl Backlog {
    /// Counts one more message, after waiting for room. False: stopped.
    fn enter(&self, stop: &AtomicBool) -> bool {
        while self.0.load(Ordering::SeqCst) >= BACKLOG {
            if stop.load(Ordering::Relaxed) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        self.0.fetch_add(1, Ordering::SeqCst);
        true
    }

    fn leave(&self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn sensor_thread(path: PathBuf, tx: Sender<Msg>, backlog: Backlog, stop: Arc<AtomicBool>) {
    let mut delay = Duration::from_millis(100);
    while !stop.load(Ordering::Relaxed) {
        let Ok(mut s) = UnixStream::connect(&path) else {
            backoff(&mut delay);
            continue;
        };
        delay = Duration::from_millis(100);
        let pid = peer_cred(&s).map(|c| c.pid as u32).unwrap_or(0);
        if write_msg(&mut s, &ToSensor::Hello { version: IPC_VERSION.into(), role: Role::Subscriber }).is_err() {
            continue;
        }
        let Ok(w) = s.try_clone() else { continue };
        if tx.send(Msg::SensorUp(pid, w)).is_err() {
            return;
        }
        let mut r = BufReader::new(s);
        while let Ok(Some(m)) = read_msg::<_, FromSensor>(&mut r) {
            if !backlog.enter(&stop) || tx.send(Msg::Sensor(m)).is_err() {
                return;
            }
        }
        let _ = tx.send(Msg::SensorDown);
        backoff(&mut delay);
    }
}

fn responder_thread(path: PathBuf, tx: Sender<Msg>, stop: Arc<AtomicBool>) {
    let mut delay = Duration::from_millis(100);
    while !stop.load(Ordering::Relaxed) {
        let Ok(mut s) = UnixStream::connect(&path) else {
            backoff(&mut delay);
            continue;
        };
        delay = Duration::from_millis(100);
        let pid = peer_cred(&s).map(|c| c.pid as u32).unwrap_or(0);
        if write_msg(&mut s, &ToResponder::Hello { version: IPC_VERSION.into() }).is_err() {
            continue;
        }
        let Ok(w) = s.try_clone() else { continue };
        if tx.send(Msg::ResponderUp(w, pid)).is_err() {
            return;
        }
        let mut r = BufReader::new(s);
        while let Ok(Some(m)) = read_msg::<_, FromResponder>(&mut r) {
            if tx.send(Msg::Responder(m)).is_err() {
                return;
            }
        }
        let _ = tx.send(Msg::ResponderDown);
        backoff(&mut delay);
    }
}

/// A fixed number of connections, and of those for one user; a place is free
/// again when its guard drops.
#[derive(Clone)]
pub struct Slots(Arc<std::sync::Mutex<HashMap<u32, usize>>>, usize, usize);

pub struct Slot(Arc<std::sync::Mutex<HashMap<u32, usize>>>, u32);

impl Drop for Slot {
    fn drop(&mut self) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

impl Slots {
    pub fn new(max: usize, per_user: usize) -> Slots {
        Slots(Arc::default(), max, per_user)
    }

    pub fn take(&self, uid: u32) -> Option<Slot> {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if m.values().sum::<usize>() >= self.1 || m.get(&uid).is_some_and(|n| *n >= self.2) {
            return None;
        }
        *m.entry(uid).or_default() += 1;
        Some(Slot(Arc::clone(&self.0), uid))
    }
}

/// Concurrent connections on the view socket: any vigil-view member
/// (including malware running as the desktop user) can connect. One user
/// gets half of them, so nobody can shut out `vigil alerts`, which has a
/// user of its own.
const VIEW_SLOTS: usize = 16;
const VIEW_SLOTS_PER_USER: usize = 8;
/// Rest after each of them: at most 200 a second.
const VIEW_PACE: Duration = Duration::from_millis(5);

/// One request per connection; the server closes after the replies unless
/// the request follows a stream.
fn api_client(mut stream: UnixStream, tx: Sender<Msg>, view: bool, log: &Path) {
    let uid = peer_cred(&stream).map(|c| c.uid).unwrap_or(u32::MAX);
    // An idle or stalled client must not hold a slot forever (audit I-2, M-3).
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let Ok(read_half) = stream.try_clone() else { return };
    let mut r = BufReader::new(read_half);
    let Ok(Some(req)) = read_msg::<_, ToCore>(&mut r) else { return };
    let (reply, rrx) = Follower::new(view);
    let pending = reply.counter();
    let mut last = 0;
    if let ToCore::Decisions { limit: limit @ 1.., follow } = req {
        // Old records are read here, from the files: on the engine's loop
        // anybody who may look could keep it from judging events.
        if follow && tx.send(Msg::Api { req: ToCore::Decisions { limit: 0, follow }, uid, view, reply }).is_err() {
            return;
        }
        let read = {
            // One reader at a time: for root, for services (`vigil alerts`,
            // systemd's dynamic users) and for people.
            static READERS: [std::sync::Mutex<()>; 3] = [const { std::sync::Mutex::new(()) }; 3];
            let service = uid < 1000 || (61_184..=65_519).contains(&uid);
            let _one = READERS[if !view { 0 } else if service { 1 } else { 2 }].lock().unwrap_or_else(|e| e.into_inner());
            let mut gone = false;
            let r = vigil_store::decision::read_tail(log, crate::engine::reply_limit(limit), view, |record| {
                last = record["seq"].as_u64().unwrap_or(last);
                gone = write_msg(&mut stream, &FromCore::Decision { record }).is_err();
                !gone
            });
            if gone {
                return;
            }
            r
        };
        if let Err(e) = read {
            let _ = write_msg(&mut stream, &FromCore::Error { message: format!("{e:#}") });
            return;
        }
        if !follow {
            return;
        }
    } else if tx.send(Msg::Api { req, uid, view, reply }).is_err() {
        return;
    }
    for m in rrx {
        // Written while the old records were read.
        if matches!(&m, FromCore::Decision { record } if record["seq"].as_u64().is_some_and(|s| s <= last)) {
            delivered(&pending);
            continue;
        }
        if write_msg(&mut stream, &m).is_err() {
            return;
        }
        delivered(&pending);
    }
}

/// Gives the view socket to the `vigil-view` group when it exists (core is a
/// member through the unit's SupplementaryGroups).
fn share_with_viewers(path: &Path) {
    let name = std::ffi::CString::new("vigil-view").expect("no NUL");
    // SAFETY: getgrnam reads a static buffer; we copy gr_gid immediately and
    // this thread is the only caller at start-up.
    let gid = unsafe {
        let g = libc::getgrnam(name.as_ptr());
        if g.is_null() {
            None
        } else {
            Some((*g).gr_gid)
        }
    };
    match gid {
        Some(gid) => {
            if let Err(e) = std::os::unix::fs::chown(path, None, Some(gid)) {
                eprintln!("vigil-core: cannot give {} to group vigil-view: {e}", path.display());
            }
        }
        None => eprintln!("vigil-core: no group vigil-view; {} stays private", path.display()),
    }
}

fn bind_api(path: &Path) -> Result<UnixListener> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("removing stale {}", path.display())),
    }
    let l = UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(l)
}

#[derive(Default)]
struct ProcSampler {
    prev: HashMap<u32, (u64, Instant)>,
}

impl ProcSampler {
    fn sample(&mut self, name: &str, pid: u32) -> Option<ProcStat> {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let rss_kb = status.lines().find_map(|l| l.strip_prefix("VmRSS:")).and_then(|v| v.split_whitespace().next()?.parse().ok()).unwrap_or(0);
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rest = &stat[stat.rfind(')')? + 1..];
        let f: Vec<&str> = rest.split_whitespace().collect();
        let ticks: u64 = f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?;
        // SAFETY: sysconf has no preconditions.
        let tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f32;
        let now = Instant::now();
        let cpu_percent = match self.prev.insert(pid, (ticks, now)) {
            Some((t0, i0)) if now > i0 => (ticks.saturating_sub(t0) as f32 / tck) / now.duration_since(i0).as_secs_f32() * 100.0,
            _ => 0.0,
        };
        Some(ProcStat { name: name.into(), pid, rss_kb, cpu_percent })
    }
}

fn session_leaders() -> Vec<u32> {
    let Ok(rd) = std::fs::read_dir("/run/systemd/sessions") else { return Vec::new() };
    rd.flatten()
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .filter_map(|t| t.lines().find_map(|l| l.strip_prefix("LEADER=")).and_then(|v| v.trim().parse().ok()))
        .collect()
}

/// Period of the sensitive-file watch refresh (spec 1F §4.2): browsers
/// replace their files and new profiles appear.
const WATCH_REFRESH: Duration = Duration::from_secs(60);

/// Period of the listener resync (spec 1B §4.1).
const LISTENER_RESYNC: Duration = Duration::from_secs(60);
/// The sensor reports its health every five seconds.
const SENSOR_SILENT: Duration = Duration::from_secs(30);

struct Loop {
    engine: Engine,
    sensor: Option<UnixStream>,
    /// (request id, CLOCK_BOOTTIME at request) of the pending listener snapshot.
    resync: Option<(u64, u64)>,
    next_req: u64,
    last_resync: Instant,
    responder: Option<UnixStream>,
    event_followers: Vec<Follower>,
    decision_followers: Vec<Follower>,
    sent_seq: u64,
    watch: Vec<WatchPattern>,
    /// Sent with the watch list.
    guards: Vec<vigil_proto::ipc::Guard>,
    /// When the watch list was last sent (None: send at the next chance).
    last_watch: Option<Instant>,
    watch_req: u64,
}

impl Loop {
    fn send_commands(&mut self, cmds: Vec<ToResponder>) {
        // The arbiter limits how many there are in a minute.
        if cmds.iter().any(|c| matches!(c, ToResponder::Execute { .. })) {
            self.engine.sync_log();
        }
        for c in cmds {
            let ok = match self.responder.as_mut() {
                Some(s) => write_msg(s, &c).is_ok(),
                None => false,
            };
            if !ok {
                self.responder = None;
                let msg = match c {
                    ToResponder::Execute { action_id, .. } => {
                        FromResponder::Done { action_id, undo: None, error: Some("responder unavailable".into()) }
                    }
                    ToResponder::Undo { action_id } => FromResponder::Undone { action_id, error: Some("responder unavailable".into()) },
                    _ => continue,
                };
                self.engine.on_responder(msg);
            }
        }
    }

    fn send_watch(&mut self) {
        self.last_watch = Some(Instant::now());
        if self.watch.is_empty() {
            return;
        }
        self.guards = self.engine.guards();
        let Some(s) = self.sensor.as_mut() else { return };
        self.next_req += 1;
        self.watch_req = self.next_req;
        if write_msg(s, &ToSensor::Watch { req: self.watch_req, patterns: self.watch.clone(), guards: self.guards.clone() }).is_err() {
            self.sensor = None;
        }
    }

    fn request_listeners(&mut self) {
        let Some(s) = self.sensor.as_mut() else { return };
        self.next_req += 1;
        let req = self.next_req;
        match ask_listeners(s, req) {
            Ok(started) => self.resync = Some((req, started)),
            Err(_) => self.sensor = None,
        }
        self.last_resync = Instant::now();
    }

    fn push_decisions(&mut self) {
        let recs = self.engine.records_after(self.sent_seq);
        self.sent_seq = self.engine.last_seq();
        for record in recs {
            self.decision_followers.retain(|f| f.offer(FromCore::Decision { record: record.clone() }));
        }
    }
}

pub fn run(cfg: Config, stop: Arc<AtomicBool>) -> Result<()> {
    let api = bind_api(&cfg.api_socket)?;
    let view = bind_api(&cfg.view_socket)?;
    share_with_viewers(&cfg.view_socket);
    let (tx, rx): (Sender<Msg>, Receiver<Msg>) = mpsc::channel();
    let backlog = Backlog::default();
    {
        let (p, t, b, s) = (cfg.sensor_socket.clone(), tx.clone(), backlog.clone(), stop.clone());
        std::thread::spawn(move || sensor_thread(p, t, b, s));
        let (p, t, s) = (cfg.responder_socket.clone(), tx.clone(), stop.clone());
        std::thread::spawn(move || responder_thread(p, t, s));
        for (listener, is_view) in [(api, false), (view, true)] {
            let t = tx.clone();
            let log = cfg.state_dir.join("decisions");
            let (max, each) = if is_view { (VIEW_SLOTS, VIEW_SLOTS_PER_USER) } else { (usize::MAX, usize::MAX) };
            let slots = Slots::new(max, each);
            std::thread::spawn(move || {
                for c in listener.incoming().flatten() {
                    // A full view socket drops the connection (the client retries).
                    let uid = peer_cred(&c).map(|c| c.uid).unwrap_or(u32::MAX);
                    let Some(slot) = slots.take(uid) else { continue };
                    let (t, log) = (t.clone(), log.clone());
                    std::thread::spawn(move || {
                        let _slot = slot;
                        api_client(c, t, is_view, &log)
                    });
                    if is_view {
                        // Every question takes a little of the engine's time.
                        std::thread::sleep(VIEW_PACE);
                    }
                }
            });
        }
    }
    let watch = cfg.watch.clone();
    let engine = Engine::new(cfg)?;
    let sent_seq = engine.last_seq();
    let mut lp = Loop {
        engine,
        sensor: None,
        resync: None,
        next_req: 0,
        last_resync: Instant::now(),
        responder: None,
        event_followers: Vec::new(),
        decision_followers: Vec::new(),
        sent_seq,
        watch,
        guards: Vec::new(),
        last_watch: None,
        watch_req: 0,
    };
    let own = std::process::id();
    let (mut sensor_pid, mut responder_pid) = (0u32, 0u32);
    let mut sampler = ProcSampler::default();
    let mut events_in_window = 0u64;
    let mut clock = vigil_runtime::clock::AwakeClock::start();
    let mut last_tick = Instant::now();
    let mut last_sessions = Instant::now() - Duration::from_secs(60);
    eprintln!("vigil-core: running (mode {:?})", lp.engine.mode());

    let mut watchdog = vigil_runtime::notify::Watchdog::default();
    let mut sensor_heard = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        watchdog.alive();
        lp.engine.maybe_flush_state();
        let msg = rx.recv_timeout(Duration::from_millis(500));
        if let Ok(Msg::Sensor(_)) = &msg {
            backlog.leave();
            sensor_heard = Instant::now();
        }
        match msg {
            Ok(Msg::Sensor(FromSensor::Unknown)) => eprintln!("vigil-core: skipped a sensor message of an unknown kind (versions differ?)"),
            Ok(Msg::Sensor(FromSensor::Event { event })) => {
                events_in_window += 1;
                let now = event.boot_ns;
                lp.engine.mark_arrival(clock.tick());
                lp.engine.note_lag(clock.age_ns(now));
                if !lp.event_followers.is_empty() {
                    let shown = crate::engine::view_event(&event);
                    lp.event_followers.retain(|f| f.offer(FromCore::Event { event: if f.view { shown.clone() } else { event.clone() } }));
                }
                let cmds = lp.engine.on_event(event, now);
                lp.send_commands(cmds);
            }
            Ok(Msg::Sensor(FromSensor::Drops { total })) => lp.engine.set_drops(total),
            Ok(Msg::Sensor(FromSensor::Boot { manifest })) => lp.engine.on_boot(manifest),
            Ok(Msg::Sensor(FromSensor::SnapshotDone)) => lp.engine.snapshot_done(boottime_ns()),
            Ok(Msg::Sensor(FromSensor::Health { drops_bulk, drops_critical, lag_ms, away })) => {
                lp.engine.set_health(drops_bulk, drops_critical, lag_ms, boottime_ns());
                lp.engine.set_away(away);
            }
            Ok(Msg::Sensor(FromSensor::WatchStatus { watched, overflow })) => {
                for o in &overflow {
                    eprintln!("vigil-core: watch cap reached in {o}; some files there are not watched");
                }
                lp.engine.set_watch_status(watched, overflow);
            }
            Ok(Msg::Sensor(FromSensor::Ack { req, error })) => {
                if req == lp.watch_req {
                    if let Some(e) = &error {
                        eprintln!("vigil-core: sensitive-file watch failed: {e}");
                    }
                }
                if let Some((r, started)) = lp.resync {
                    if r == req {
                        // A failed snapshot must neither drop entries nor
                        // teach the baseline (review I4).
                        match error {
                            None => lp.engine.ports_resync_done(started),
                            Some(e) => eprintln!("vigil-core: listener snapshot failed: {e}"),
                        }
                        lp.resync = None;
                    }
                }
            }
            Ok(Msg::SensorUp(pid, w)) => {
                sensor_pid = pid;
                lp.sensor = Some(w);
                lp.request_listeners();
                lp.send_watch();
                eprintln!("vigil-core: sensor connected (pid {pid})");
            }
            Ok(Msg::SensorDown) => {
                sensor_pid = 0;
                lp.sensor = None;
                lp.resync = None;
                eprintln!("vigil-core: sensor disconnected");
            }
            Ok(Msg::ResponderUp(mut s, pid)) => {
                responder_pid = pid;
                // Recorded freezes stay frozen across restarts; the responder
                // thaws only orphans by itself. Resync which actions are active.
                let ok = write_msg(&mut s, &ToResponder::Active).is_ok();
                lp.responder = ok.then_some(s);
                eprintln!("vigil-core: responder connected (pid {pid})");
            }
            Ok(Msg::ResponderDown) => {
                responder_pid = 0;
                lp.responder = None;
                eprintln!("vigil-core: responder disconnected");
            }
            Ok(Msg::Responder(m)) => lp.engine.on_responder(m),
            Ok(Msg::Api { req, uid, view, reply }) => {
                let follow = matches!(req, ToCore::Events { follow: true, .. } | ToCore::Decisions { follow: true, .. });
                let is_events = matches!(req, ToCore::Events { .. });
                let out = if view { lp.engine.handle_view_api(req, uid) } else { lp.engine.handle_api(req, uid) };
                let denied = matches!(out.replies.first(), Some(FromCore::Error { .. }));
                lp.sent_seq = lp.sent_seq.max(if follow && !is_events { lp.engine.last_seq() } else { 0 });
                for r in out.replies {
                    reply.reply(r);
                }
                lp.send_commands(out.commands);
                // The mode, the rules or an exception may be others now.
                if lp.engine.guards() != lp.guards {
                    lp.send_watch();
                }
                if follow && !denied {
                    if is_events {
                        lp.event_followers.push(reply);
                    } else {
                        lp.decision_followers.push(reply);
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        lp.push_decisions();
        if lp.sensor.is_some() && lp.last_watch.is_none_or(|t| t.elapsed() >= WATCH_REFRESH) {
            lp.send_watch();
        }
        if lp.resync.is_none() && lp.last_resync.elapsed() >= LISTENER_RESYNC {
            lp.request_listeners();
        }
        if last_tick.elapsed() >= Duration::from_secs(1) {
            let secs = last_tick.elapsed().as_secs_f32();
            last_tick = Instant::now();
            lp.engine.expire(boottime_ns());
            // It says something every five seconds, its health at least.
            if sensor_heard.elapsed() >= SENSOR_SILENT {
                lp.engine.alarm("sensor_silent", sensor_heard.elapsed().as_secs().to_string());
            }
            let mut stats = Vec::new();
            stats.extend(sampler.sample("vigil-core", own));
            if sensor_pid != 0 {
                stats.extend(sampler.sample("vigil-sensor", sensor_pid));
            }
            if responder_pid != 0 {
                stats.extend(sampler.sample("vigil-responder", responder_pid));
            }
            lp.engine.set_proc_stats(stats, events_in_window as f32 / secs);
            events_in_window = 0;
            let mut own_pids = vec![own];
            own_pids.extend([sensor_pid, responder_pid].into_iter().filter(|p| *p != 0));
            lp.engine.set_own_pids(own_pids);
            if last_sessions.elapsed() >= Duration::from_secs(10) {
                lp.engine.set_session_leaders(session_leaders());
                last_sessions = Instant::now();
            }
            let _ = lp.engine.flush();
        }
    }
    lp.engine.flush_state();
    lp.engine.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flood_of_events_waits_outside() {
        let (b, stop) = (Backlog::default(), Arc::new(AtomicBool::new(false)));
        for _ in 0..BACKLOG {
            assert!(b.enter(&stop));
        }
        let (b2, s2) = (b.clone(), stop.clone());
        let t = std::thread::spawn(move || (b2.enter(&s2), b2.enter(&s2)));
        std::thread::sleep(Duration::from_millis(50));
        assert!(!t.is_finished(), "full");
        b.leave();
        std::thread::sleep(Duration::from_millis(50));
        assert!(!t.is_finished(), "one place, two messages");
        stop.store(true, Ordering::Relaxed);
        assert_eq!(t.join().unwrap(), (true, false));
    }

    #[test]
    fn reconnect_delay_stays_short() {
        // A restarted sensor takes a few seconds to load its programs; a
        // 5 s backoff left core blind for up to 5 s more (Fedora/Arch VMs).
        let mut d = Duration::from_millis(100);
        for _ in 0..10 {
            d = next_delay(d);
        }
        assert_eq!(d, Duration::from_secs(1));
    }

    #[test]
    fn a_listener_snapshot_starts_before_it_is_asked_for() {
        // The sensor may walk the sockets before core runs again (single-CPU
        // VM, kernel 6.1): its events must not look older than the request,
        // or the port table and the learned baseline end up empty.
        struct FastSensor(u64);
        impl std::io::Write for FastSensor {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.0 = boottime_ns();
                std::thread::sleep(Duration::from_millis(2));
                Ok(())
            }
        }
        let mut s = FastSensor(0);
        let started = ask_listeners(&mut s, 1).unwrap();
        assert!(started <= s.0, "listener events at {} look older than the start {started}", s.0);
    }
}
