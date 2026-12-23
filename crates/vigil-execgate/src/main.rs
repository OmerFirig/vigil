// SPDX-License-Identifier: Apache-2.0
//! `vigil-execgate` (vigil-execgate.service, off unless the owner turns it
//! on): a program on a malware list does not start even once. Core decides;
//! without core, in shadow mode or on a timeout the program starts.

use anyhow::{bail, Result};
use clap::Parser;
use std::io::BufReader;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use vigil_execgate::gate::{self, Ask, Start};
use vigil_execgate::scanner::Listed;
use vigil_proto::ipc::{read_msg, write_msg, FromCore, ToCore};
use vigil_runtime::hashlist::HashList;

#[derive(Parser)]
#[command(name = "vigil-execgate", about = "Stops listed malware before it starts")]
struct Cli {
    /// Directory of hashes.txt.
    #[arg(long, default_value = "/etc/vigil")]
    etc: PathBuf,
    /// Directory of the downloaded lists.
    #[arg(long, default_value = "/var/lib/vigil-scan")]
    data: PathBuf,
    /// Core's admin socket.
    #[arg(long, default_value = "/run/vigil/core.sock")]
    socket: PathBuf,
    /// Only this list, without core: every listed file is refused (tests).
    #[arg(long)]
    deny_list: Option<PathBuf>,
    /// A program starts when its scan takes longer than this.
    #[arg(long, default_value_t = 200)]
    deadline_ms: u64,
    /// Artificial scan delay (tests only).
    #[arg(long, default_value_t = 0)]
    scan_delay_ms: u64,
    /// Larger files are not read.
    #[arg(long, default_value_t = 256 << 20)]
    max_bytes: u64,
    /// Kernel command line to check for vigil.disable=1 (tests override it).
    #[arg(long, default_value = "/proc/cmdline")]
    cmdline_path: PathBuf,
}

fn ask_core(socket: &Path, s: &Start) -> Result<bool> {
    // The mount the file was opened through is the program's, not ours.
    let theirs = format!("/proc/{}/mountinfo", s.pid);
    let file = vigil_runtime::filekey::of_seen_by(s.file, &[&theirs, "/proc/1/mountinfo", "/proc/self/mountinfo"])?;
    let path: String = s.path.chars().map(|c| if c.is_control() { '?' } else { c }).collect();
    let mut c = UnixStream::connect(socket)?;
    c.set_read_timeout(Some(Duration::from_secs(2)))?;
    c.set_write_timeout(Some(Duration::from_secs(1)))?;
    write_msg(&mut c, &ToCore::ListedStart { file, path, sha256: s.sha256.clone(), title: s.title.clone() })?;
    match read_msg::<_, FromCore>(&mut BufReader::new(c))? {
        Some(FromCore::Start { allowed }) => Ok(allowed),
        r => bail!("unexpected answer: {r:?}"),
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    vigil_runtime::exit_if_boot_disabled("vigil-execgate", &cli.cmdline_path);
    let (list, ask): (HashList, Arc<Ask>) = match cli.deny_list {
        Some(p) => (HashList::parse(&std::fs::read_to_string(p)?)?, Arc::new(|_: &Start| Ok(false))),
        None => (Listed::load(&cli.etc, &cli.data)?, Arc::new(move |s: &Start| ask_core(&cli.socket, s))),
    };
    eprintln!("vigil-execgate: {} hashes", list.len());
    let scanner = Listed::new(list, Duration::from_millis(cli.scan_delay_ms), cli.max_bytes);
    gate::run(Arc::new(scanner), ask, gate::GateConfig { deadline: Duration::from_millis(cli.deadline_ms) })
}
