// SPDX-License-Identifier: Apache-2.0
//! Which program talks to where, since core started. In memory only: it is
//! a record of what people do. Bounded: the longest unused goes first.

use std::collections::HashMap;
use std::net::IpAddr;
use vigil_proto::ipc::{NetPlace, NetProgram};
use vigil_proto::{Event, EventKind, FileKey, Image, Proto, Verdict};

const MAX_PROGRAMS: usize = 300;
const MAX_PLACES: usize = 60;
/// Address → the name a TLS client gave it.
const MAX_NAMES: usize = 4000;

#[derive(Default)]
struct Use {
    /// The file that runs (of a script: its interpreter).
    file: Option<FileKey>,
    runs_as: String,
    places: Vec<NetPlace>,
    connections: u64,
    last: u64,
}

#[derive(Default)]
pub struct NetUse {
    programs: HashMap<String, Use>,
    names: HashMap<IpAddr, (String, u64)>,
}

impl NetUse {
    /// `image` and `interpreter` of the process, `wall`: unix seconds.
    pub fn on_event(&mut self, ev: &Event, image: Option<&Image>, interpreter: Option<&Image>, wall: u64) {
        let (addr, port, proto, count, name) = match &ev.kind {
            EventKind::Connect(n) if n.verdict == Verdict::Allowed => (n.addr, n.port, n.proto, 1 + u64::from(n.suppressed), None),
            EventKind::Tls(t) => (t.addr, t.port, Proto::Tcp, 0, t.sni.clone()),
            _ => return,
        };
        let addr = addr.to_canonical();
        // Port 0: a probe for a route, nothing is sent.
        if addr.is_loopback() || addr.is_unspecified() || port == 0 {
            return;
        }
        let Some(image) = image else { return };
        if let Some(n) = &name {
            if self.names.len() >= MAX_NAMES {
                if let Some(old) = self.names.iter().min_by_key(|(_, (_, t))| *t).map(|(a, _)| *a) {
                    self.names.remove(&old);
                }
            }
            self.names.insert(addr, (n.clone(), wall));
        }
        if !self.programs.contains_key(&image.path) && self.programs.len() >= MAX_PROGRAMS {
            if let Some(old) = self.programs.iter().min_by_key(|(_, u)| u.last).map(|(p, _)| p.clone()) {
                self.programs.remove(&old);
            }
        }
        let u = self.programs.entry(image.path.clone()).or_default();
        let runs = interpreter.unwrap_or(image);
        u.file = Some(runs.file.clone());
        u.runs_as = runs.path.clone();
        u.connections += count;
        u.last = wall;
        // A name replaces the address the same connection was counted under.
        let known = name.clone().or_else(|| self.names.get(&addr).map(|(n, _)| n.clone()));
        let is = |p: &NetPlace, name: &str| p.name == name && p.port == port && p.proto == proto;
        let bare = addr.to_string();
        let mut moved = 0;
        if name.is_some() {
            if let Some(i) = u.places.iter().position(|p| is(p, &bare)) {
                moved = u.places.remove(i).count;
            }
        }
        let label = known.unwrap_or(bare);
        match u.places.iter_mut().find(|p| is(p, &label)) {
            Some(p) => {
                p.count += count + moved;
                p.last = wall;
            }
            None => {
                if u.places.len() >= MAX_PLACES {
                    if let Some(i) = (0..u.places.len()).min_by_key(|i| u.places[*i].last) {
                        u.places.remove(i);
                    }
                }
                u.places.push(NetPlace { name: label, port, proto, count: (count + moved).max(1), last: wall });
            }
        }
    }

    /// The file a program ran from when it was last seen on the network.
    pub fn file_of(&self, program: &str) -> Option<FileKey> {
        self.programs.get(program).filter(|u| u.runs_as == program).and_then(|u| u.file.clone())
    }

    /// Newest first. `blocked`: programs kept off the network.
    pub fn list(&self, blocked: &[String]) -> Vec<NetProgram> {
        let mut out: Vec<NetProgram> = self
            .programs
            .iter()
            .map(|(p, u)| {
                let mut places = u.places.clone();
                places.sort_by_key(|p| std::cmp::Reverse(p.last));
                NetProgram { program: p.clone(), runs_as: u.runs_as.clone(), blocked: blocked.contains(&u.runs_as), connections: u.connections, last: u.last, places }
            })
            .collect();
        for b in blocked {
            if !out.iter().any(|p| p.runs_as == *b) {
                out.push(NetProgram { program: b.clone(), runs_as: b.clone(), blocked: true, connections: 0, last: 0, places: Vec::new() });
            }
        }
        out.sort_by(|a, b| b.last.cmp(&a.last).then_with(|| a.program.cmp(&b.program)));
        out
    }
}
