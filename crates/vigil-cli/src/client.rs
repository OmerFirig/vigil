// SPDX-License-Identifier: Apache-2.0
//! Client of the core API socket: one request per connection; the server
//! closes after the replies, or keeps streaming for `follow` requests.

use anyhow::Result;
use std::io::BufReader;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;
use vigil_proto::ipc::{read_msg, write_msg, FromCore, ToCore};

/// Longest wait for a reply to a single request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Debug)]
pub struct Client {
    socket: PathBuf,
}

/// Connects to a core socket; a refused permission says how to get access.
pub fn connect(socket: &std::path::Path) -> Result<UnixStream> {
    UnixStream::connect(socket).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            anyhow::anyhow!(
                "no access to {}: use sudo, or ask root to add you to the vigil-view group (sudo usermod -aG vigil-view $USER, then log in again)",
                socket.display()
            )
        } else {
            anyhow::Error::new(e).context(format!("connecting to {} (is vigil-core running?)", socket.display()))
        }
    })
}

/// A change made by root on behalf of the user behind `pkexec` (`PKEXEC_UID`)
/// or `sudo` (`SUDO_UID`) is sent as `As`, so the decision log names that
/// user. Reads are sent unchanged.
pub fn wrap_change(req: ToCore, env: impl Fn(&str) -> Option<String>) -> ToCore {
    let change = matches!(
        req,
        ToCore::Undo { .. }
            | ToCore::Approve { .. }
            | ToCore::SetMode { .. }
            | ToCore::SetProfile { .. }
            | ToCore::SetCeiling { .. }
            | ToCore::SetOption { .. }
            | ToCore::PanicOff
            | ToCore::AddException { .. }
            | ToCore::RemoveException { .. }
            | ToCore::BootAccept
            | ToCore::ReloadRules
            | ToCore::NetBlock { .. }
            | ToCore::NetAllow { .. }
    );
    if !change {
        return req;
    }
    for (var, via) in [("PKEXEC_UID", "pkexec"), ("SUDO_UID", "sudo")] {
        if let Some(uid) = env(var).and_then(|v| v.parse::<u32>().ok()) {
            return ToCore::As { uid, via: via.into(), req: Box::new(req) };
        }
    }
    req
}

/// How long the `vigil` command waits for each reply line of a one-shot
/// request: `None` for follows (they wait for events), long for `Verify`
/// (core hashes the whole log before it answers).
pub fn one_shot_timeout(req: &ToCore) -> Option<Duration> {
    match req {
        ToCore::Events { follow: true, .. } | ToCore::Decisions { follow: true, .. } => None,
        ToCore::Verify => Some(Duration::from_secs(600)),
        _ => Some(Duration::from_secs(30)),
    }
}

/// Sends one request and returns the reply stream; each read fails after
/// `timeout`, so a stalled core cannot hang the caller.
pub fn open_one_shot(socket: &std::path::Path, req: &ToCore, timeout: Option<Duration>) -> Result<BufReader<UnixStream>> {
    let mut s = connect(socket)?;
    s.set_read_timeout(timeout)?;
    s.set_write_timeout(timeout)?;
    write_msg(&mut s, req)?;
    Ok(BufReader::new(s))
}

impl Client {
    pub fn new(socket: PathBuf) -> Client {
        Client { socket }
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    fn connect(&self, req: &ToCore, timeout: Option<Duration>) -> Result<BufReader<UnixStream>> {
        let mut s = connect(&self.socket)?;
        s.set_read_timeout(timeout)?;
        s.set_write_timeout(timeout)?;
        write_msg(&mut s, req)?;
        Ok(BufReader::new(s))
    }

    /// Sends one request and returns every reply. A core that does not
    /// answer within [`REQUEST_TIMEOUT`] is an error, so an interactive
    /// caller never hangs during an incident.
    pub fn request(&self, req: &ToCore) -> Result<Vec<FromCore>> {
        let mut r = self.connect(req, Some(REQUEST_TIMEOUT))?;
        let mut out = Vec::new();
        while let Some(m) = read_msg::<_, FromCore>(&mut r)? {
            out.push(m);
        }
        Ok(out)
    }

    /// Streams the replies of a follow request from a background thread,
    /// reconnecting every second after a failure. The thread ends when the
    /// receiver is dropped.
    pub fn follow(&self, req: ToCore) -> Receiver<FromCore> {
        let (tx, rx) = mpsc::channel();
        let me = self.clone();
        std::thread::spawn(move || loop {
            if let Ok(mut r) = me.connect(&req, None) {
                while let Ok(Some(m)) = read_msg::<_, FromCore>(&mut r) {
                    if tx.send(m).is_err() {
                        return;
                    }
                }
            }
            std::thread::sleep(Duration::from_secs(1));
        });
        rx
    }
}
