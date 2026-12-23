// SPDX-License-Identifier: Apache-2.0
//! Messages to systemd (sd_notify).

use std::time::{Duration, Instant};

/// Sends `msg` to the service manager, if one asked for it.
pub fn send(msg: &str) -> bool {
    sd_notify_to(&std::env::var("NOTIFY_SOCKET").unwrap_or_default(), msg)
}

/// Sends `msg` to systemd's notify socket at `path` (`@name` for an
/// abstract socket). False when there is no socket or the send failed.
pub fn sd_notify_to(path: &str, msg: &str) -> bool {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    if path.is_empty() {
        return false;
    }
    let Ok(sock) = UnixDatagram::unbound() else { return false };
    let addr = match path.strip_prefix('@') {
        Some(abs) => SocketAddr::from_abstract_name(abs.as_bytes()),
        None => SocketAddr::from_pathname(path),
    };
    addr.and_then(|a| sock.send_to_addr(msg.as_bytes(), &a)).is_ok()
}

/// Tells systemd that the main loop still turns. A daemon that hangs, or was
/// frozen by somebody, is started again (`WatchdogSec=` of its unit).
#[derive(Default)]
pub struct Watchdog {
    last: Option<Instant>,
}

impl Watchdog {
    pub fn alive(&mut self) {
        const EVERY: Duration = Duration::from_secs(5);
        if self.last.is_none_or(|t| t.elapsed() >= EVERY) {
            self.last = Some(Instant::now());
            send("WATCHDOG=1");
        }
    }
}
