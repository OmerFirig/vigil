// SPDX-License-Identifier: Apache-2.0
//! `vigil-core`: the deciding daemon. Runs unprivileged.

use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "vigil-core", about = "Vigil core daemon")]
struct Cli {
    /// Configuration directory.
    #[arg(long, default_value = "/etc/vigil")]
    etc: PathBuf,
    /// Kernel command line to check for vigil.disable=1 (tests override it).
    #[arg(long, default_value = "/proc/cmdline")]
    cmdline_path: PathBuf,
    /// Check every configuration file and exit (0 when valid).
    #[arg(long)]
    check_config: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.check_config {
        let cfg = vigil_core::config::Config::load(&cli.etc)?;
        println!("configuration in {} is valid: {} rules", cli.etc.display(), cfg.rules.rules().len());
        return Ok(());
    }
    vigil_runtime::exit_if_boot_disabled("vigil-core", &cli.cmdline_path);
    let cfg = vigil_core::config::Config::load(&cli.etc)?;
    let stop = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stop))?;
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop))?;
    vigil_core::daemon::run(cfg, stop)
}
