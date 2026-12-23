// SPDX-License-Identifier: Apache-2.0
//! The `ports` module (spec 1B §4.2): new exposed listeners, database ports
//! open to the network, and portless listeners (raw/packet sockets with
//! packet filters).

use crate::module::{Ctx, Finding, Manifest, Module, Profile, Severity};
use crate::ports::config::PortsConfig;
use crate::ports::table::{Baseline, Class, PortTable};
use crate::rules::config::any_match;
use crate::tree::Process;
use vigil_arbiter::{ActionKind, Level, Proposal, Target};
use vigil_proto::{Event, EventKind, ProcessKey};

pub const MODULE: &str = "ports";
/// The rule ids this module reports.
pub const RULES: &[&str] = &["public_database_port", "unexpected_listener", "portless_listener"];
const PROPOSES: &[ActionKind] = &[ActionKind::Notify, ActionKind::BlockPort];
const AF_PACKET: u16 = 17;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

pub struct PortsModule {
    table: PortTable,
    manifest: Manifest,
}

fn proposal(action: ActionKind, target: Target) -> Proposal {
    Proposal { module: MODULE.into(), action, target, rule_ceiling: Level::Full }
}

impl PortsModule {
    pub fn new(cfg: PortsConfig, baseline: Baseline) -> PortsModule {
        PortsModule {
            table: PortTable::new(cfg, baseline),
            manifest: Manifest { name: MODULE, version: env!("CARGO_PKG_VERSION"), proposes: PROPOSES, max_level: Level::Full },
        }
    }

    pub fn table(&self) -> &PortTable {
        &self.table
    }

    pub fn finish_resync(&mut self, started_ns: u64) {
        self.table.finish_resync(started_ns);
    }

    pub fn flush(&mut self, now: bool) {
        self.table.flush(now);
    }

    pub fn accept(&mut self, proto: vigil_proto::Proto, port: u16) {
        self.table.accept(proto, port);
    }

    /// Raw-socket trust: a listed executable path, not seen from a private
    /// mount namespace. No uid requirement: capture tools run as users with
    /// file capabilities, and the loader ignores LD_PRELOAD for those.
    fn raw_allowed(&self, p: Option<&Process>) -> bool {
        p.and_then(|p| p.image.as_ref()).is_some_and(|i| !i.flags.other_mnt_ns && any_match(&self.table.config().raw_allow, &i.path))
    }

    fn finding(rule_id: &'static str, severity: Severity, subject: ProcessKey, proposals: Vec<Proposal>, evidence: Vec<(String, String)>) -> Finding {
        Finding { rule_id, severity, subject, files: Vec::new(), ports: Vec::new(), proposals, evidence, second_signal: false, scripts: Vec::new() }
    }
}

impl Module for PortsModule {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn on_event(&mut self, ev: &Event, ctx: &mut Ctx) -> Vec<Finding> {
        let subject = ev.process.key();
        match &ev.kind {
            EventKind::Listen(_) | EventKind::Listener(_) | EventKind::Exit(_) => {
                let learning = self.table.baseline().learning();
                let Some(key) = self.table.apply(ev, ctx.tree) else { return Vec::new() };
                if learning {
                    return Vec::new();
                }
                if self.table.was_reported(&key) {
                    return Vec::new();
                }
                let Some(l) = self.table.get(&key) else { return Vec::new() };
                let (rule, severity) = match l.class {
                    Class::Forbidden => ("public_database_port", Severity::High),
                    Class::Unexpected => ("unexpected_listener", Severity::Medium),
                    Class::LocalOnly | Class::Expected => return Vec::new(),
                };
                let l = l.clone();
                self.table.mark_reported(&key);
                let management = key.port == self.table.config().management_port;
                // Dynamic ports (RPC, FTP passive, TURN relays) come and go:
                // report, never block.
                let dynamic = self.table.is_ephemeral(key.port);
                let block = !management && !dynamic && (rule == "public_database_port" || ctx.profile == Profile::Server);
                let action = if block {
                    proposal(ActionKind::BlockPort, Target::Port(key.proto, key.port))
                } else {
                    proposal(ActionKind::Notify, Target::None)
                };
                let mut f = Self::finding(
                    rule,
                    severity,
                    subject,
                    vec![action],
                    vec![
                        ("listen".into(), format!("{:?} {}:{}", key.proto, key.addr, key.port).to_lowercase()),
                        ("image".into(), l.exe.clone().unwrap_or_default()),
                    ],
                );
                f.ports.push((key.proto, key.port));
                vec![f]
            }
            EventKind::RawSocket(r) => {
                // Packet sockets and raw IP sockets only (netlink is SOCK_RAW too).
                if !matches!(r.socket_family, AF_PACKET | AF_INET | AF_INET6) || self.raw_allowed(ctx.tree.get(subject)) {
                    return Vec::new();
                }
                let image = ctx.tree.get(subject).and_then(|p| p.image.as_ref()).map(|i| i.path.clone()).unwrap_or_default();
                vec![Self::finding(
                    "portless_listener",
                    Severity::Medium,
                    subject,
                    vec![proposal(ActionKind::Notify, Target::None)],
                    vec![("image".into(), image), ("socket".into(), format!("family {} type {} protocol {}", r.socket_family, r.sock_type, r.protocol))],
                )]
            }
            EventKind::SocketFilter(s) if s.socket_family == AF_PACKET => {
                if self.raw_allowed(ctx.tree.get(subject)) {
                    return Vec::new();
                }
                let image = ctx.tree.get(subject).and_then(|p| p.image.as_ref()).map(|i| i.path.clone()).unwrap_or_default();
                // High, but never frozen: DHCP servers, IDSs and VPN daemons
                // attach packet filters too (review I7).
                vec![Self::finding(
                    "portless_listener",
                    Severity::High,
                    subject,
                    vec![proposal(ActionKind::Notify, Target::None)],
                    vec![("image".into(), image), ("filter".into(), format!("option {} on a packet socket", s.optname))],
                )]
            }
            _ => Vec::new(),
        }
    }
}
