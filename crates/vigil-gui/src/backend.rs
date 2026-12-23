// SPDX-License-Identifier: Apache-2.0
//! Reading from the view socket and changing things through pkexec. The
//! app never holds a privilege: every change runs the root `vigil` command
//! after polkit asked for a password.

use crate::state::{decisions_needed, Conn, Snapshot};
use std::path::Path;
use vigil_cli::client::Client;
use vigil_proto::ipc::{FromCore, ToCore};

pub use vigil_cli::elevate::{find_vigil, outcome, pkexec_argv, run_pkexec, Outcome, PKEXEC, VIGIL_CANDIDATES};

/// Decisions fetched per poll (the activity list keeps at most 500).
pub const DECISIONS: usize = 500;

/// Why the view socket could not be read.
pub fn conn_of(err: &str) -> Conn {
    if err.contains("no access to") {
        Conn::NoAccess
    } else if err.contains("os error 2)") {
        Conn::NoSocket
    } else {
        Conn::CoreDown
    }
}

fn one(c: &Client, req: ToCore) -> Result<Vec<FromCore>, Conn> {
    c.request(&req).map_err(|e| conn_of(&format!("{e:#}")))
}

/// Each list's first line, no more: this runs with every poll.
fn lists() -> Vec<(String, Option<(usize, u64)>)> {
    use vigil_cli::feeds;
    let Ok(f) = feeds::load(Path::new(vigil_cli::scan::ETC)) else { return Vec::new() };
    f.feed.into_iter().map(|x| (feeds::state(Path::new(feeds::DATA), &x.name).map(|(n, age)| (n, age.as_secs() / 3600)), x.name)).map(|(s, n)| (n, s)).collect()
}

/// One poll of the view socket (blocking: call it off the UI thread).
/// Decisions are read only when the log moved past `known_seq`.
pub fn fetch(c: &Client, known_seq: Option<u64>) -> Result<Snapshot, Conn> {
    let mut s = Snapshot { lists: lists(), ..Default::default() };
    let mut reqs = vec![ToCore::Status, ToCore::Actions, ToCore::Cases, ToCore::Rules, ToCore::Exceptions, ToCore::Boot];
    for m in one(c, reqs.remove(0))? {
        if let FromCore::Status { status } = m {
            s.decisions_kept = !decisions_needed(status.last_seq, known_seq);
            s.status = Some(status);
        }
    }
    if !s.decisions_kept {
        reqs.push(ToCore::Decisions { limit: DECISIONS, follow: false });
    }
    for req in reqs {
        for m in one(c, req)? {
            match m {
                FromCore::Status { status } => s.status = Some(status),
                FromCore::Actions { actions } => s.actions = actions,
                FromCore::Cases { cases } => s.cases = cases,
                FromCore::Rules { rules } => s.rules = rules,
                FromCore::Exceptions { exceptions } => s.exceptions = exceptions,
                FromCore::Boot { pending, .. } => s.boot_pending = pending,
                FromCore::Decision { record } => s.decisions.push(record),
                _ => {}
            }
        }
    }
    Ok(s)
}

/// Which program talks to where; None when core does not say (an older one).
pub fn network(c: &Client) -> Option<Vec<vigil_proto::ipc::NetProgram>> {
    c.request(&ToCore::Net).ok()?.into_iter().find_map(|m| if let FromCore::Net { programs } = m { Some(programs) } else { None })
}
