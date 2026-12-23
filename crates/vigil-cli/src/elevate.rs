// SPDX-License-Identifier: Apache-2.0
//! Changes from the desktop (`vigil-gui`, `vigil notify`): the root-owned
//! `vigil` command runs through pkexec, after polkit asked for a password.

use std::ffi::OsString;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const PKEXEC: &str = "/usr/bin/pkexec";

/// Where `install.sh` puts `vigil` (the polkit action names the same path).
pub const VIGIL_CANDIDATES: [&str; 2] = ["/usr/local/bin/vigil", "/usr/bin/vigil"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// What `vigil` printed.
    Done(String),
    /// The owner closed the password dialog.
    Cancelled,
    NotAuthorized,
    Failed(String),
}

/// pkexec exit codes: 126 dialog dismissed, 127 not authorised. `vigil`
/// prints core's errors on stdout, its own on stderr.
pub fn outcome(code: Option<i32>, stdout: &str, stderr: &str) -> Outcome {
    let why = |c: i32| [stderr.trim(), stdout.trim()].into_iter().find(|s| !s.is_empty()).map(String::from).unwrap_or_else(|| format!("exit {c}"));
    match code {
        Some(0) => Outcome::Done(stdout.trim().to_string()),
        Some(126) => Outcome::Cancelled,
        Some(127) => Outcome::NotAuthorized,
        Some(c) => Outcome::Failed(why(c)),
        None => Outcome::Failed("killed".into()),
    }
}

fn root_only(m: &std::fs::Metadata) -> bool {
    m.uid() == 0 && m.mode() & 0o022 == 0
}

/// The first candidate that is a root-owned regular file nobody else can
/// write, in directories that are root-owned and not writable by others
/// all the way up. A user-writable `vigil` would run as root.
pub fn find_vigil(candidates: &[&Path]) -> Option<PathBuf> {
    candidates
        .iter()
        .find(|p| {
            let Ok(m) = std::fs::symlink_metadata(p) else { return false };
            m.is_file() && root_only(&m) && p.ancestors().skip(1).all(|d| std::fs::symlink_metadata(d).is_ok_and(|m| m.is_dir() && root_only(&m)))
        })
        .map(|p| p.to_path_buf())
}

/// pkexec's arguments: the absolute program, then its arguments; no shell.
pub fn pkexec_argv(vigil: &Path, args: &[&str]) -> Vec<OsString> {
    std::iter::once(vigil.as_os_str().to_os_string()).chain(args.iter().map(OsString::from)).collect()
}

/// Runs `pkexec vigil <args>` (blocking: call it off the UI thread).
pub fn run_pkexec(vigil: &Path, args: &[&str]) -> Outcome {
    let mut cmd = Command::new(PKEXEC);
    cmd.args(pkexec_argv(vigil, args)).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    match cmd.output() {
        Ok(o) => outcome(o.status.code(), &String::from_utf8_lossy(&o.stdout), &String::from_utf8_lossy(&o.stderr)),
        Err(e) => Outcome::Failed(format!("{PKEXEC}: {e}")),
    }
}
