// SPDX-License-Identifier: Apache-2.0
//! `vigil-sensor` command line.

use anyhow::Result;
use clap::{Parser, Subcommand};
use vigil_sensor::Sensor;
use vigil_store::record::Recorder;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(name = "vigil-sensor", about = "Vigil eBPF sensor")]
struct Cli {
    /// Kernel command line to check for vigil.disable=1 (tests override it).
    #[arg(long, default_value = "/proc/cmdline")]
    cmdline_path: std::path::PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print events as JSON lines until interrupted.
    Monitor {
        /// Stop after this many seconds.
        #[arg(long)]
        exit_after: Option<u64>,
        /// Also record privacy-filtered events into this directory (zstd JSON Lines).
        #[arg(long)]
        record: Option<std::path::PathBuf>,
        /// First print one `snapshot` event per already running process.
        #[arg(long)]
        snapshot: bool,
    },
    /// Print the kernel file key of a path as JSON.
    Identify { path: std::path::PathBuf },
    /// Serve the event stream and deny commands on a UNIX socket (daemon mode).
    Serve {
        #[arg(long, default_value = "/run/vigil/sensor.sock")]
        socket: std::path::PathBuf,
        /// uid allowed to subscribe (default: our own uid).
        #[arg(long)]
        core_uid: Option<u32>,
        /// uid allowed to change deny maps.
        #[arg(long, default_value_t = 0)]
        commander_uid: u32,
        /// Refuse signals and ptrace attaches to the sensor, core and the
        /// responder from anyone but PID 1 (systemd).
        #[arg(long)]
        self_protect: bool,
    },
    /// Deny exec of the given files (by inode) while running; prints events.
    DenyExec {
        #[arg(required = true)]
        paths: Vec<std::path::PathBuf>,
    },
    /// Keep the given programs off the network while running; prints events.
    DenyNet {
        #[arg(required = true)]
        paths: Vec<std::path::PathBuf>,
    },
    /// Deny bind to a TCP (or --udp) port while running; prints events.
    DenyBind {
        port: u16,
        #[arg(long)]
        udp: bool,
    },
}

fn stop_flag() -> Result<Arc<AtomicBool>> {
    let stop = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stop))?;
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop))?;
    Ok(stop)
}

fn run_monitor(mut sensor: Sensor, exit_after: Option<Duration>, mut recorder: Option<Recorder>, snapshot: bool) -> Result<()> {
    let stop = stop_flag()?;
    if snapshot {
        let mut events = vigil_sensor::snapshot::snapshot(&mut sensor)?;
        events.extend(vigil_sensor::snapshot::listeners(&mut sensor)?);
        let mut out = std::io::stdout().lock();
        for ev in &events {
            serde_json::to_writer(&mut out, ev)?;
            out.write_all(b"\n")?;
            if let Some(r) = recorder.as_mut() {
                r.write(ev)?;
            }
        }
        out.flush()?;
    }
    let start = Instant::now();
    let mut last_report = Instant::now();
    let stdout = std::io::stdout();
    eprintln!("vigil-sensor: monitoring");
    while !stop.load(Ordering::Relaxed) && exit_after.is_none_or(|d| start.elapsed() < d) {
        let events = sensor.next_events(Duration::from_millis(200));
        if !events.is_empty() {
            let mut out = stdout.lock();
            for ev in &events {
                serde_json::to_writer(&mut out, ev)?;
                out.write_all(b"\n")?;
                if let Some(r) = recorder.as_mut() {
                    r.write(ev)?;
                }
            }
            out.flush()?;
        }
        if last_report.elapsed() >= Duration::from_secs(5) {
            eprintln!("drops total={}", sensor.drops());
            last_report = Instant::now();
        }
    }
    eprintln!("drops total={}", sensor.drops());
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    vigil_runtime::exit_if_boot_disabled("vigil-sensor", &cli.cmdline_path);
    match cli.cmd {
        Cmd::Monitor { exit_after, record, snapshot } => {
            let recorder = record.as_deref().map(Recorder::open).transpose()?;
            run_monitor(Sensor::load()?, exit_after.map(Duration::from_secs), recorder, snapshot)
        }
        Cmd::Serve { socket, core_uid, commander_uid, self_protect } => {
            vigil_sensor::watch::raise_file_limit();
            let sensor = Sensor::load()?;
            // SAFETY: getuid has no preconditions.
            let core_uid = core_uid.unwrap_or_else(|| unsafe { libc::getuid() });
            let cfg = vigil_sensor::serve::ServeConfig { socket, core_uid, commander_uid, self_protect };
            vigil_sensor::serve::serve(sensor, cfg, stop_flag()?)
        }
        Cmd::Identify { path } => {
            let mut sensor = Sensor::load()?;
            let key = vigil_sensor::identify::identify(&mut sensor, &path, Duration::from_secs(2))?;
            println!("{}", serde_json::to_string(&key)?);
            Ok(())
        }
        Cmd::DenyExec { paths } => {
            let mut sensor = Sensor::load()?;
            for path in &paths {
                let key = vigil_sensor::identify::identify(&mut sensor, path, Duration::from_secs(2))?;
                sensor.deny_exec(&key)?;
                eprintln!("vigil-sensor: denying exec of {} {}", path.display(), serde_json::to_string(&key)?);
            }
            run_monitor(sensor, None, None, false)
        }
        Cmd::DenyNet { paths } => {
            let mut sensor = Sensor::load()?;
            for path in &paths {
                let key = vigil_sensor::identify::identify(&mut sensor, path, Duration::from_secs(2))?;
                sensor.deny_net(&key)?;
                eprintln!("vigil-sensor: keeping {} off the network", path.display());
            }
            run_monitor(sensor, None, None, false)
        }
        Cmd::DenyBind { port, udp } => {
            let mut sensor = Sensor::load()?;
            let proto = if udp { vigil_proto::Proto::Udp } else { vigil_proto::Proto::Tcp };
            sensor.deny_bind(proto, port)?;
            eprintln!("vigil-sensor: denying bind to {port}/{}", if udp { "udp" } else { "tcp" });
            run_monitor(sensor, None, None, false)
        }
    }
}
