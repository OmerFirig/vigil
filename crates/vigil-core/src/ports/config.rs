// SPDX-License-Identifier: Apache-2.0
//! `/etc/vigil/ports.toml`.

use crate::rules::config::path_matches;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use vigil_proto::Proto;

/// The shipped `packaging/etc/ports.toml` is the default.
pub const DEFAULT_PORTS_TOML: &str = include_str!("../../../../packaging/etc/ports.toml");

/// One `allow` entry: `"tcp/22"` or `"tcp/8000:/usr/bin/python3*"`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowRule {
    pub proto: Proto,
    pub port: u16,
    pub exe: Option<String>,
}

impl AllowRule {
    pub fn parse(s: &str) -> Result<AllowRule> {
        let (pp, exe) = match s.split_once(':') {
            Some((a, b)) => (a, Some(b.to_string())),
            None => (s, None),
        };
        let (proto, port) = pp.split_once('/').with_context(|| format!("allow entry {s:?}: want proto/port"))?;
        let proto = match proto {
            "tcp" => Proto::Tcp,
            "udp" => Proto::Udp,
            other => bail!("allow entry {s:?}: unknown protocol {other:?}"),
        };
        let port = port.parse().with_context(|| format!("allow entry {s:?}: bad port"))?;
        Ok(AllowRule { proto, port, exe })
    }

    pub fn matches(&self, proto: Proto, port: u16, exe: Option<&str>) -> bool {
        self.proto == proto && self.port == port && self.exe.as_deref().is_none_or(|pat| exe.is_some_and(|e| path_matches(pat, e)))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    #[serde(default)]
    allow: Vec<String>,
    management_port: Option<u16>,
    database_ports: Option<Vec<u16>>,
    raw_allow: Option<Vec<String>>,
    udp_clients: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortsConfig {
    pub allow: Vec<AllowRule>,
    pub management_port: u16,
    pub database_ports: Vec<u16>,
    pub raw_allow: Vec<String>,
    /// Programs whose UDP sockets on ephemeral ports are client sockets
    /// (WebRTC, HTTP/3), not listeners.
    pub udp_clients: Vec<String>,
    /// The kernel's ephemeral port range (`net.ipv4.ip_local_port_range`):
    /// listeners there are dynamic (RPC, FTP passive, TURN) and only notify.
    pub ephemeral: (u16, u16),
}

/// Reads `/proc/sys/net/ipv4/ip_local_port_range`; Linux's default if unreadable.
pub fn ephemeral_range() -> (u16, u16) {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| {
            let mut it = s.split_whitespace().map(|x| x.parse::<u16>().ok());
            Some((it.next()??, it.next()??))
        })
        .unwrap_or((32768, 60999))
}

impl PortsConfig {
    /// Missing keys take the shipped defaults.
    pub fn from_toml(text: &str) -> Result<PortsConfig> {
        let d: Raw = toml::from_str(DEFAULT_PORTS_TOML).expect("shipped ports.toml parses");
        let r: Raw = toml::from_str(text).context("ports.toml")?;
        Ok(PortsConfig {
            allow: r.allow.iter().map(|s| AllowRule::parse(s)).collect::<Result<_>>()?,
            management_port: r.management_port.or(d.management_port).unwrap_or(22),
            database_ports: r.database_ports.or(d.database_ports).unwrap_or_default(),
            raw_allow: r.raw_allow.or(d.raw_allow).unwrap_or_default(),
            udp_clients: r.udp_clients.or(d.udp_clients).unwrap_or_default(),
            ephemeral: (32768, 60999),
        })
    }
}

impl Default for PortsConfig {
    fn default() -> Self {
        Self::from_toml(DEFAULT_PORTS_TOML).expect("shipped ports.toml parses")
    }
}
