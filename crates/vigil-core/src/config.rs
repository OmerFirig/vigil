// SPDX-License-Identifier: Apache-2.0
//! `/etc/vigil/{vigil.toml,rules.toml,rules.d/*.toml,protected.toml,ports.toml}`. Missing files mean
//! defaults; invalid values are errors (a typo must not silently weaken
//! the configuration).

use crate::module::Profile;
use crate::ports::config::PortsConfig;
use crate::rules::dsl::check::{RuleSet, DEFAULT_RULES_TOML};
use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use vigil_arbiter::Level;
use vigil_proto::ipc::{Mode, WatchPattern};

/// The shipped `watch.toml`.
pub const DEFAULT_WATCH_TOML: &str = include_str!("../../../packaging/etc/watch.toml");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchToml {
    watch: Vec<WatchClass>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchClass {
    class: String,
    #[serde(default)]
    dir: bool,
    #[serde(default)]
    write: bool,
    patterns: Vec<String>,
}

fn parse_watch(text: &str) -> Result<Vec<WatchPattern>> {
    let w: WatchToml = toml::from_str(text)?;
    let mut out = Vec::new();
    for c in w.watch {
        for p in c.patterns {
            anyhow::ensure!(!p.split('/').any(|x| x == ".."), "watch pattern {p:?} must not contain ..");
            let last = p.rsplit('/').next().unwrap_or_default();
            anyhow::ensure!(!c.write || c.dir || !last.contains('*'), "watch pattern {p:?}: `write` needs a file name without *, or `dir = true`");
            out.push(WatchPattern { pattern: p, class: c.class.clone(), dir: c.dir, write: c.write });
        }
    }
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct Config {
    /// The directory the configuration was read from (`ReloadRules`).
    pub etc_dir: PathBuf,
    pub mode: Mode,
    pub ceiling: Level,
    pub profile: Profile,
    pub host: String,
    pub sensor_socket: PathBuf,
    pub responder_socket: PathBuf,
    pub api_socket: PathBuf,
    /// Read-only API socket for viewers (group `vigil-view`).
    pub view_socket: PathBuf,
    pub state_dir: PathBuf,
    pub record_dir: Option<PathBuf>,
    pub cgroup_root: PathBuf,
    pub rules: RuleSet,
    pub ports: PortsConfig,
    pub protected_paths: Vec<String>,
    /// Sensitive files watched in every home (`watch.toml`).
    pub watch: Vec<WatchPattern>,
    /// Decision-log budget; the oldest segments are removed beyond it.
    pub decision_log_max_mb: u64,
    /// Space reserved for the decision log when the disk fills up (0: none).
    pub decision_log_reserve_mb: u64,
    /// Rolling budget of the training recording.
    pub record_max_mb: u64,
    /// Address blocks undo themselves after this long (0: never).
    pub block_addr_ttl_minutes: u64,
    /// A program whose file is on a SHA-256 list is frozen and denied.
    pub listed_hash_contains: bool,
    /// Keep addresses out that guess passwords, this long the first time;
    /// None: only tell.
    pub login_block_minutes: Option<u64>,
    /// vigil-keyboards switches keyboards off that it does not know.
    pub hold_new_keyboards: bool,
    /// Tell when a service does something new.
    pub service_habits: bool,
    /// Address ranges never blocked (`protected.toml` `addrs`).
    pub protected_addrs: Vec<(std::net::IpAddr, u8)>,
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
enum ListedHash {
    Contain,
    Notify,
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
enum NewKeyboard {
    Hold,
    Notify,
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
enum ServiceHabits {
    Notify,
    Off,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct VigilToml {
    mode: Option<Mode>,
    ceiling: Option<Level>,
    profile: Option<Profile>,
    host: Option<String>,
    sensor_socket: Option<PathBuf>,
    responder_socket: Option<PathBuf>,
    api_socket: Option<PathBuf>,
    view_socket: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    record_dir: Option<PathBuf>,
    cgroup_root: Option<PathBuf>,
    decision_log_max_mb: Option<u64>,
    decision_log_reserve_mb: Option<u64>,
    record_max_mb: Option<u64>,
    block_addr_ttl_minutes: Option<u64>,
    listed_hash: Option<ListedHash>,
    new_keyboard: Option<NewKeyboard>,
    service_habits: Option<ServiceHabits>,
    login_block_minutes: Option<u64>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ProtectedToml {
    #[serde(default)]
    paths: Vec<String>,
    /// Addresses or CIDR ranges never blocked ("203.0.113.7", "2001:db8::/48").
    #[serde(default)]
    addrs: Vec<String>,
}

fn read_optional(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "localhost".into())
}

/// `rules.toml` (shipped default when missing) followed by
/// `rules.d/*.toml` in name order.
pub fn load_rules(etc: &Path) -> Result<RuleSet> {
    let main = etc.join("rules.toml");
    let mut files = vec![(main.display().to_string(), read_optional(&main)?.unwrap_or_else(|| DEFAULT_RULES_TOML.to_string()))];
    let dir = etc.join("rules.d");
    let mut local: Vec<PathBuf> = match std::fs::read_dir(&dir) {
        Ok(rd) => rd
            .map(|e| e.map(|e| e.path()))
            .collect::<std::io::Result<Vec<_>>>()
            .with_context(|| format!("reading {}", dir.display()))?
            .into_iter()
            .filter(|p| p.extension().is_some_and(|x| x == "toml"))
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", dir.display())),
    };
    local.sort();
    for p in local {
        let text = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
        files.push((p.display().to_string(), text));
    }
    RuleSet::compile(&files)
}

impl Config {
    /// Sets one of `ipc::OPTIONS`, as vigil.toml would.
    pub fn set_option(&mut self, name: &str, value: &str) -> Result<()> {
        match (name, value) {
            ("login_block_minutes", v) => {
                let m: u64 = v.parse().ok().filter(|m| *m <= 7 * 24 * 60).with_context(|| format!("login_block_minutes: {v:?} is not a number from 0 to 10080"))?;
                self.login_block_minutes = Some(m).filter(|m| *m > 0);
            }
            ("listed_hash", "contain") => self.listed_hash_contains = true,
            ("listed_hash", "notify") => self.listed_hash_contains = false,
            ("listed_hash", v) => anyhow::bail!("listed_hash: {v:?} (contain or notify)"),
            ("new_keyboard", "hold") => self.hold_new_keyboards = true,
            ("new_keyboard", "notify") => self.hold_new_keyboards = false,
            ("service_habits", "notify") => self.service_habits = true,
            ("service_habits", "off") => self.service_habits = false,
            ("service_habits", v) => anyhow::bail!("service_habits: {v:?} (notify or off)"),
            ("new_keyboard", v) => anyhow::bail!("new_keyboard: {v:?} (notify or hold)"),
            _ => anyhow::bail!("unknown option {name:?} ({})", vigil_proto::ipc::OPTIONS.join(", ")),
        }
        Ok(())
    }

    pub fn options(&self) -> std::collections::BTreeMap<String, String> {
        let listed = if self.listed_hash_contains { "contain" } else { "notify" };
        let keyboard = if self.hold_new_keyboards { "hold" } else { "notify" };
        let habits = if self.service_habits { "notify" } else { "off" };
        [("service_habits", habits.into()), ("new_keyboard", keyboard.into()), ("login_block_minutes", self.login_block_minutes.unwrap_or(0).to_string()), ("listed_hash", listed.into())].map(|(k, v)| (k.to_string(), v)).into()
    }

    pub fn load(etc: &Path) -> Result<Config> {
        let v: VigilToml = match read_optional(&etc.join("vigil.toml"))? {
            Some(t) => toml::from_str(&t).context("vigil.toml")?,
            None => VigilToml::default(),
        };
        let rules = load_rules(etc)?;
        for w in rules.warnings() {
            eprintln!("vigil-core: {w}");
        }
        let mut ports = match read_optional(&etc.join("ports.toml"))? {
            Some(t) => PortsConfig::from_toml(&t)?,
            None => PortsConfig::default(),
        };
        ports.ephemeral = crate::ports::config::ephemeral_range();
        let protected: ProtectedToml = match read_optional(&etc.join("protected.toml"))? {
            Some(t) => toml::from_str(&t).context("protected.toml")?,
            None => ProtectedToml::default(),
        };
        let protected_addrs = protected
            .addrs
            .iter()
            .map(|a| vigil_proto::net::parse_cidr(a).map_err(|e| anyhow::anyhow!("protected.toml addrs: {e}")))
            .collect::<Result<Vec<_>>>()?;
        let decision_log_max_mb = v.decision_log_max_mb.unwrap_or(500);
        let record_max_mb = v.record_max_mb.unwrap_or(5120);
        anyhow::ensure!(decision_log_max_mb > 0, "vigil.toml: decision_log_max_mb must be at least 1");
        anyhow::ensure!(record_max_mb > 0, "vigil.toml: record_max_mb must be at least 1");
        let watch = parse_watch(&read_optional(&etc.join("watch.toml"))?.unwrap_or_else(|| DEFAULT_WATCH_TOML.to_string())).context("watch.toml")?;
        Ok(Config {
            etc_dir: etc.to_path_buf(),
            mode: v.mode.unwrap_or(Mode::Shadow),
            ceiling: v.ceiling.unwrap_or(Level::Remediate),
            profile: v.profile.unwrap_or(Profile::Desktop),
            host: v.host.unwrap_or_else(hostname),
            sensor_socket: v.sensor_socket.unwrap_or_else(|| "/run/vigil/sensor.sock".into()),
            responder_socket: v.responder_socket.unwrap_or_else(|| "/run/vigil/responder.sock".into()),
            api_socket: v.api_socket.unwrap_or_else(|| "/run/vigil/core.sock".into()),
            view_socket: v.view_socket.unwrap_or_else(|| "/run/vigil/view.sock".into()),
            state_dir: v.state_dir.unwrap_or_else(|| "/var/lib/vigil".into()),
            record_dir: v.record_dir,
            cgroup_root: v.cgroup_root.unwrap_or_else(|| "/sys/fs/cgroup".into()),
            rules,
            ports,
            protected_paths: protected.paths.clone(),
            watch,
            decision_log_max_mb,
            decision_log_reserve_mb: v.decision_log_reserve_mb.unwrap_or(64),
            record_max_mb,
            block_addr_ttl_minutes: v.block_addr_ttl_minutes.unwrap_or(60),
            login_block_minutes: Some(v.login_block_minutes.unwrap_or(60)).filter(|m| *m > 0),
            service_habits: v.service_habits != Some(ServiceHabits::Off),
            hold_new_keyboards: v.new_keyboard == Some(NewKeyboard::Hold),
            listed_hash_contains: v.listed_hash != Some(ListedHash::Notify),
            protected_addrs,
        })
    }
}
