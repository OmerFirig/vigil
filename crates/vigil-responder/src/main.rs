// SPDX-License-Identifier: Apache-2.0
//! `vigil-responder`: executes actions approved by core. Runs as root.

use anyhow::{Context, Result};
use clap::Parser;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use vigil_responder::cgroup::{FrozenState, Quarantine};
use vigil_responder::daemon::{run, Responder, RunConfig};
use vigil_responder::undo::{UndoState, UndoStore};

#[derive(Parser)]
#[command(name = "vigil-responder", about = "Vigil responder daemon")]
struct Cli {
    #[arg(long, default_value = "/run/vigil/responder.sock")]
    socket: PathBuf,
    #[arg(long, default_value = "/run/vigil/sensor.sock")]
    sensor_socket: PathBuf,
    #[arg(long, default_value = "/var/lib/vigil-responder/undo")]
    undo_dir: PathBuf,
    /// uid of vigil-core (default: the `vigil` user).
    #[arg(long)]
    core_uid: Option<u32>,
    /// Kernel command line to check for vigil.disable=1 (tests override it).
    #[arg(long, default_value = "/proc/cmdline")]
    cmdline_path: PathBuf,
    /// Thaw every quarantined process, remove the firewall table and exit
    /// (used when the unit stops deliberately).
    #[arg(long)]
    thaw_all: bool,
    /// With --thaw-all: the quarantine directory (when not run inside the
    /// responder's own unit, e.g. from vigil-thaw.service).
    #[arg(long)]
    quarantine_base: Option<PathBuf>,
    /// With --thaw-all: only act when systemd has given up on
    /// vigil-responder.service (ActiveState=failed after a short wait), not
    /// while it is being restarted after a crash.
    #[arg(long)]
    only_if_failed: bool,
    /// Peers of established connections to this port (an administrator's
    /// session) are never blocked; `management_port` in
    /// /etc/vigil/ports.toml wins when set.
    #[arg(long, default_value_t = 22)]
    management_port: u16,
}

fn responder_gave_up() -> bool {
    std::thread::sleep(std::time::Duration::from_secs(3));
    std::process::Command::new("systemctl")
        .args(["show", "-p", "ActiveState", "--value", "vigil-responder.service"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "failed")
        .unwrap_or(false)
}

fn uid_of(user: &str) -> Option<u32> {
    std::fs::read_to_string("/etc/passwd").ok()?.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.first() == Some(&user)).then(|| f.get(2)?.parse().ok()).flatten()
    })
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let undo = UndoStore::open(&cli.undo_dir)?;
    if cli.thaw_all {
        // systemd sets SERVICE_RESULT for ExecStopPost: anything but
        // "success" is a crash, and the restarted responder reconciles
        // with core (cases still open stay frozen).
        if std::env::var("SERVICE_RESULT").is_ok_and(|r| r != "success") {
            eprintln!("vigil-responder: not thawing after a crash; the restarted responder reconciles");
            return Ok(());
        }
        if cli.only_if_failed && !responder_gave_up() {
            eprintln!("vigil-responder: the responder is being restarted; nothing to release");
            return Ok(());
        }
        let q = match &cli.quarantine_base {
            Some(base) => Quarantine::with_root(base.clone()),
            None => Quarantine::discover()?,
        };
        let known: Vec<FrozenState> = undo
            .active()?
            .into_iter()
            .filter_map(|r| if let UndoState::Frozen(s) = r.state { Some(s) } else { None })
            .collect();
        let thawed = q.thaw_all(&[], &known)?;
        for r in undo.active()? {
            if matches!(&r.state, UndoState::Frozen(s) if thawed.contains(&s.case)) {
                undo.remove(&r.action_id)?;
            }
        }
        eprintln!("vigil-responder: thawed cases {thawed:?}");
        use vigil_responder::nft::Firewall;
        if let Err(e) = vigil_responder::nft::Nft.remove_all() {
            eprintln!("vigil-responder: removing the firewall table: {e:#}");
        }
        for r in undo.active()? {
            if r.state == UndoState::Blocked {
                undo.remove(&r.action_id)?;
            }
        }
        return Ok(());
    }
    vigil_runtime::exit_if_boot_disabled("vigil-responder", &cli.cmdline_path);
    let core_uid = match cli.core_uid {
        Some(u) => u,
        None => uid_of("vigil").context("no --core-uid given and no user `vigil`")?,
    };
    let stop = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stop))?;
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop))?;
    let q = Quarantine::discover()?;
    let port = cli.management_port;
    // ports.toml is read at every block: the owner may move SSH.
    // Quarantined files live next to the undo records (root-only).
    let qdir = cli.undo_dir.parent().map(|p| p.join("quarantine")).unwrap_or_else(|| PathBuf::from("/var/lib/vigil-responder/quarantine"));
    let quarantine = vigil_responder::quarantine::Quarantine::new(&qdir)?;
    let resp = Responder::new(q, undo).with_quarantine(quarantine).with_vital(Box::new(|pid| {
        vigil_responder::vital::why_vital(pid, std::path::Path::new("/proc"), std::path::Path::new("/run/systemd/sessions"))
    })).with_protected_addrs(Box::new(move |source| {
        let p = vigil_responder::addrs::management_port(std::path::Path::new("/etc/vigil/ports.toml")).unwrap_or(port);
        vigil_responder::addrs::live_protected(p, source)
    }));
    run(resp, RunConfig { socket: cli.socket, sensor_socket: cli.sensor_socket, core_uid }, stop)
}
