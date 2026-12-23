// SPDX-License-Identifier: Apache-2.0
//! Shared runtime helpers for Vigil daemons.

pub mod clock;
pub mod filekey;
pub mod hashlist;
pub mod notify;

use std::path::Path;

/// Kernel command-line token that disables every Vigil daemon (DESIGN §12.7).
pub const DISABLE_TOKEN: &str = "vigil.disable=1";

/// True when the command line contains exactly the token `vigil.disable=1`.
pub fn boot_disabled(cmdline: &str) -> bool {
    cmdline.split_whitespace().any(|t| t == DISABLE_TOKEN)
}

/// Exits with status 0 before anything is loaded when the boot switch is set.
/// An unreadable command line does not disable (the daemon keeps protecting).
pub fn exit_if_boot_disabled(component: &str, cmdline_path: &Path) {
    if let Ok(cmdline) = std::fs::read_to_string(cmdline_path) {
        if boot_disabled(&cmdline) {
            eprintln!("{component}: disabled by {DISABLE_TOKEN}");
            std::process::exit(0);
        }
    }
}
/// Effective uid of the process at the other end of a UNIX socket (`SO_PEERCRED`).
pub fn peer_uid(stream: &std::os::unix::net::UnixStream) -> std::io::Result<u32> {
    Ok(peer_cred(stream)?.uid)
}

/// Full `SO_PEERCRED` credentials (pid, uid, gid) of the peer.
pub fn peer_cred(stream: &std::os::unix::net::UnixStream) -> std::io::Result<libc::ucred> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: valid fd, out-pointer and length for SO_PEERCRED.
    let rc = unsafe {
        libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len)
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(cred)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_token_disables() {
        assert!(boot_disabled("quiet vigil.disable=1 splash"));
        assert!(boot_disabled("vigil.disable=1\n"));
    }

    #[test]
    fn other_values_do_not() {
        for c in ["vigil.disable=0", "vigil.disable=10", "xvigil.disable=1", "vigil.disable=1x", "vigil.disable"] {
            assert!(!boot_disabled(c), "{c}");
        }
    }

    #[test]
    fn peer_uid_of_socketpair_is_own_uid() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        // SAFETY: getuid has no preconditions.
        assert_eq!(peer_uid(&a).unwrap(), unsafe { libc::getuid() });
    }

    #[test]
    fn empty_cmdline_does_not() {
        assert!(!boot_disabled(""));
    }
}
