// SPDX-License-Identifier: Apache-2.0
//! `vigil`: talk to vigil-core. Every command needs root (sudo).

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use std::io::Write;
use std::path::PathBuf;
use vigil_cli::render::render_replies_lang;
use vigil_proto::ipc::*;

#[derive(Parser)]
#[command(name = "vigil", about = "Vigil defender control")]
struct Cli {
    /// API socket. Default: the admin socket for root, the read-only view
    /// socket (group vigil-view) for everyone else.
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    /// Print raw JSON lines.
    #[arg(long, global = true)]
    json: bool,
    /// Turkish summaries.
    #[arg(long, global = true)]
    tr: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum TabArg {
    Overview,
    Events,
    Cases,
    Decisions,
    Ports,
    Actions,
    Exceptions,
    Control,
    Report,
    Changes,
    Checkup,
    Network,
}

#[derive(Subcommand)]
enum NetOp {
    /// Holds in shadow mode too, and after a reboot or an upgrade.
    Block { program: PathBuf },
    Allow { program: PathBuf },
}

#[derive(Clone, Copy, ValueEnum)]
enum ExportArg {
    /// Masked Markdown package for an external LLM.
    Llm,
}

#[derive(Clone, Copy, ValueEnum)]
enum ModeArg {
    Shadow,
    Enforce,
}

#[derive(Subcommand)]
enum KeyboardsCmd {
    /// Switch a held keyboard on, and know it from now on (sudo).
    Allow { id: String },
}

#[derive(Subcommand)]
enum SettingsOp {
    /// Apply settings: `mode=`, `profile=`, `ceiling=`, `rule:<id>=default|notify_only|off`
    /// (the desktop app runs this through pkexec). Without arguments, a
    /// JSON document (at most 64 KiB) is read from stdin.
    Apply {
        #[arg(value_name = "KEY=VALUE")]
        change: Vec<String>,
        #[arg(long, default_value = "/etc/vigil")]
        etc: PathBuf,
    },
}

#[derive(Subcommand)]
enum SigOp {
    /// Download the lists named in /etc/vigil/feeds.toml (root). Nothing
    /// from this machine is sent.
    Update,
    /// This exact file is fine: add its hash to /etc/vigil/hashes.txt, so it
    /// is never reported again (root). A changed copy is judged anew.
    Allow { file: PathBuf },
}

#[derive(Subcommand)]
enum SnapOp {
    /// Take one now and delete the expired ones (the hourly timer runs this).
    Take,
    /// Copy a file or directory from a snapshot into a new directory beside
    /// the data; nothing is overwritten.
    Restore {
        path: PathBuf,
        /// Which snapshot (see the list); default: the newest that has it.
        #[arg(long)]
        at: Option<String>,
    },
}

#[derive(Subcommand)]
enum ExcOp {
    /// Silence a rule for one program: from a case (`--case`), or by path
    /// (`--exe`, outside user-writable directories).
    Add {
        #[arg(long)]
        rule: String,
        #[arg(long)]
        case: Option<u64>,
        #[arg(long)]
        exe: Option<String>,
        #[arg(long, default_value = "")]
        note: String,
    },
    /// Remove an exception by its id.
    Remove { id: u64 },
}

#[derive(Subcommand)]
enum Cmd {
    /// Mode, processes, memory and CPU.
    Status,
    /// Recent events.
    Events {
        #[arg(short = 'n', default_value_t = 20)]
        n: usize,
        #[arg(long)]
        follow: bool,
    },
    /// Cases (grouped findings).
    Cases,
    /// One case with findings and actions.
    Case {
        id: u64,
        /// Print the case as a package for an external LLM: user names,
        /// homes, the host name, private addresses and secrets masked.
        #[arg(long, value_enum)]
        export: Option<ExportArg>,
        /// With --export: print the pseudonym mapping to stderr.
        #[arg(long, requires = "export")]
        show_mapping: bool,
    },
    /// Decision log; `vigil decisions verify` checks the hash chain.
    Decisions {
        /// `verify`
        what: Option<String>,
        /// With `verify`: number:hash from alerts sent off this machine.
        /// Reads the log itself, without asking Vigil (root).
        anchors: Vec<String>,
        #[arg(short = 'n', default_value_t = 20)]
        n: usize,
        #[arg(long)]
        follow: bool,
    },
    /// Undo one action, or every reversible action of a case.
    Undo {
        action_id: Option<String>,
        #[arg(long)]
        case: Option<u64>,
    },
    /// Carry out one action held at the action limit, or all of a case.
    Approve {
        action_id: Option<String>,
        #[arg(long)]
        case: Option<u64>,
    },
    /// Switch between shadow (log only) and enforce.
    Mode { mode: ModeArg },
    /// Undo every reversible action and switch to shadow.
    PanicOff,
    /// Switch the profile at runtime: desktop or server.
    Profile { profile: String },
    /// The port table: who listens where, and how Vigil classifies it.
    Ports,
    /// Every action Vigil took, with its case and whether it can be undone.
    Actions,
    /// What the next boot runs, compared with the accepted baseline;
    /// `vigil boot accept` (root) accepts the current chain.
    Boot { what: Option<String> },
    /// Which program talks to where, since vigil-core started; keep one off
    /// the network with everything it starts, or let it back (root).
    Net {
        #[command(subcommand)]
        op: Option<NetOp>,
    },
    /// What each system service usually runs and connects to, as Vigil
    /// learned it. `--forget` (root) learns one again.
    Habits {
        service: Option<String>,
        #[arg(long, requires = "service")]
        forget: bool,
    },
    /// Warm-up report: what Vigil decided in the last days, likely false
    /// positives with the exception command, and whether to switch to enforce.
    Report {
        #[arg(long, default_value_t = 7)]
        days: u32,
    },
    /// Every rule with its state (default, notify_only, off).
    Rules,
    /// Change settings (root).
    Settings {
        #[command(subcommand)]
        op: SettingsOp,
    },
    /// The owner's exceptions: rules silenced for one program.
    Exceptions {
        #[command(subcommand)]
        op: Option<ExcOp>,
    },
    /// Look for signs that the machine was compromised before Vigil was
    /// installed (read-only; run as root to see every process).
    Assess {
        /// Assess a system mounted elsewhere (tests, rescue disks).
        #[arg(long, default_value = "/")]
        root: PathBuf,
        /// Do not compare system programs with their packages.
        #[arg(long)]
        quick: bool,
    },
    /// Read-only btrfs snapshots of the user's data: list, take, restore.
    Snapshots {
        #[command(subcommand)]
        op: Option<SnapOp>,
        #[arg(long, hide = true, default_value = vigil_cli::snapshots::CONFIG)]
        config: PathBuf,
    },
    /// Look for known malware in files or directories (SHA-256 list and byte
    /// signatures). Exit code 2: something matched. Nothing is changed.
    Scan {
        #[arg(value_name = "PATH", required_unless_present_any = ["watch", "scheduled"])]
        paths: Vec<PathBuf>,
        /// Service mode: scan every program that runs from outside the
        /// system's directories and report matches to Vigil (root).
        #[arg(long, conflicts_with = "paths")]
        watch: bool,
        /// Scan the programs changed since the last run in the directories
        /// of scan.toml (root; vigil-scan-files.timer runs this).
        #[arg(long, conflicts_with_all = ["paths", "watch"])]
        scheduled: bool,
        /// Directory with signatures.toml and hashes.txt.
        #[arg(long, default_value = vigil_cli::scan::ETC)]
        etc: PathBuf,
    },
    /// Lists of known malware for the scanner: where they come from, how
    /// old they are; `update` downloads them.
    Signatures {
        #[command(subcommand)]
        op: Option<SigOp>,
    },
    /// Completions for a shell; install.sh puts them in place.
    #[command(hide = true)]
    Completions { shell: clap_complete::Shell },
    /// Weak settings of this machine and how to fix them. Reads only; use
    /// sudo to see everything.
    Audit,
    /// Changes of the files that start programs or decide who may log in;
    /// with a number: what changed in it (sudo).
    Changes { id: Option<u64> },
    /// Takes one of these changes back (sudo). The restore is listed as a
    /// change too, and can be taken back the same way.
    Restore {
        id: u64,
        /// Also when the file changed again since.
        #[arg(long)]
        force: bool,
    },
    /// Looks for such changes once (vigil-keep.timer).
    #[command(hide = true)]
    Keep,
    /// Prints the kernel's key of a file, as events and denies name it.
    #[command(hide = true)]
    FileKey { path: PathBuf },
    /// Follows logins in the journal and tells core about guessed passwords
    /// (vigil-logins.service).
    #[command(hide = true)]
    Logins {
        #[arg(long)]
        watch: bool,
    },
    /// Keyboards attached to this machine, and those Vigil switched off.
    Keyboards {
        #[command(subcommand)]
        what: Option<KeyboardsCmd>,
        /// Look for new ones (vigil-keyboards.service).
        #[arg(long, hide = true)]
        watch: bool,
    },
    /// Sends decisions and alarms where /etc/vigil/alerts.toml says
    /// (vigil-alerts.service).
    Alerts {
        /// Send a test message to every target and exit (sudo).
        #[arg(long)]
        test: bool,
        #[arg(long, default_value = vigil_cli::alerts::FILE)]
        config: PathBuf,
    },
    /// Check the kernel features Vigil needs (no root needed).
    Doctor,
    /// Show Vigil's decisions as desktop notifications (runs as your user;
    /// needs the vigil-view group).
    Notify,
    /// Live terminal view (q quits).
    Tui {
        /// Print one frame of this tab as text and exit.
        #[arg(long)]
        dump: Option<TabArg>,
    },
}

fn snapshots(op: Option<&SnapOp>, config: &std::path::Path) -> anyhow::Result<()> {
    use vigil_cli::snapshots as snap;
    // SAFETY: geteuid has no preconditions.
    anyhow::ensure!(unsafe { libc::geteuid() } == 0, "root required (use sudo)");
    let cfg = snap::load_config(config)?;
    match op {
        None => {
            for p in &cfg.paths {
                let names = snap::list(p)?;
                println!("{}: {} snapshots", p.display(), names.len());
                names.iter().for_each(|n| println!("  {n}"));
            }
        }
        Some(SnapOp::Take) => {
            // One path that fails must not keep the others from theirs.
            let mut failed = 0;
            for p in &cfg.paths {
                match snap::take(p, &cfg, std::time::SystemTime::now()) {
                    Ok((name, gone)) => println!("{}: took {name}, deleted {}", p.display(), gone.len()),
                    Err(e) => {
                        eprintln!("vigil: {e:#}");
                        failed += 1;
                    }
                }
            }
            anyhow::ensure!(failed == 0, "{failed} path(s) have no new snapshot");
        }
        Some(SnapOp::Restore { path, at }) => println!("restored into {}", snap::restore(&cfg, path, at.as_deref())?.display()),
    }
    Ok(())
}

fn scan(cli: &Cli, paths: &[PathBuf], watch: bool, scheduled: bool, etc: &std::path::Path) -> Result<i32> {
    use vigil_cli::{render::escape_untrusted, scan as sc};
    let data = std::path::Path::new(vigil_cli::feeds::DATA);
    let s = sc::Scanner::load(etc, data)?;
    if watch || scheduled {
        // SAFETY: geteuid has no preconditions.
        anyhow::ensure!(unsafe { libc::geteuid() } == 0, "root required (use sudo)");
        let socket = cli.socket.clone().unwrap_or_else(|| PathBuf::from(ADMIN_SOCKET));
        if watch {
            sc::watch(s, socket, etc)?;
        } else {
            let t = sc::scheduled(&s, etc, data, &mut |r| sc::send(&socket, &r))?;
            println!("{} programs scanned, {} matched, {} not read", t.files, t.infected, t.errors);
        }
        return Ok(0);
    }
    let json = cli.json;
    let t = sc::scan_paths(
        &s,
        paths,
        &sc::Filter::default(),
        &mut |p, v| {
            if json {
                println!("{}", serde_json::json!({ "path": p.to_string_lossy(), "sha256": v.sha256, "matches": v.matches }));
            } else {
                for m in &v.matches {
                    println!("{}: {} [{}, {}]", escape_untrusted(&p.to_string_lossy()), m.title, m.signature, m.severity);
                }
            }
        },
        &mut |p, e| eprintln!("vigil scan: {}: {e:#}", escape_untrusted(&p.to_string_lossy())),
    );
    if !json {
        let (sigs, hashes) = s.size();
        if cli.tr {
            println!("{} dosya tarandı, {} eşleşme, {} okunamadı ({sigs} imza, {hashes} hash).", t.files, t.infected, t.errors);
        } else {
            println!("{} files scanned, {} matched, {} not read ({sigs} signatures, {hashes} hashes).", t.files, t.infected, t.errors);
        }
    }
    Ok(if t.infected > 0 { 2 } else { i32::from(t.files == 0 && t.errors > 0) })
}

fn keep(cli: &Cli) -> Result<()> {
    use anyhow::Context;
    use vigil_cli::{keep as k, render::escape_untrusted};
    let when = |t: u64| vigil_store::decision::rfc3339_utc(std::time::UNIX_EPOCH + std::time::Duration::from_secs(t));
    let data = std::path::Path::new(k::DATA);
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    anyhow::ensure!(root || matches!(cli.cmd, Cmd::Changes { id: None }), "root required (use sudo)");
    let look = || k::run(std::path::Path::new(vigil_cli::scan::ETC), data);
    match &cli.cmd {
        Cmd::Changes { id: None } => {
            // As root also what the timer has not seen yet.
            if root {
                look()?;
            }
            let all = k::Store::changes(data)?;
            if cli.json {
                println!("{}", serde_json::json!({ "changes": all }));
                return Ok(());
            }
            for c in all.iter().rev().take(50).rev() {
                let what = match (c.what(), cli.tr) {
                    ("added", true) => "eklendi",
                    ("removed", true) => "silindi",
                    (_, true) => "değişti",
                    (w, false) => w,
                };
                println!("{:>5}  {}  {what:<8} {}", c.id, when(c.at), escape_untrusted(&c.path));
            }
            if all.is_empty() {
                println!("{}", if cli.tr { "Kayıtlı değişiklik yok." } else { "No changes so far." });
            }
        }
        Cmd::Changes { id: Some(id) } => {
            let c = k::Store::changes(data)?.into_iter().find(|c| c.id == *id).with_context(|| format!("no change {id}"))?;
            println!("{} ({}, {})", escape_untrusted(&c.path), c.what(), when(c.at));
            for l in k::describe(&k::Store::open(data)?, &c).lines() {
                println!("{}", escape_untrusted(l));
            }
        }
        Cmd::Restore { id, force } => {
            look()?;
            let c = k::Store::open(data)?.restore(*id, *force)?;
            look()?;
            let p = escape_untrusted(&c.path);
            println!("{}", match (c.before.is_some(), cli.tr) {
                (true, false) => format!("{p}: the earlier version is back"),
                (false, false) => format!("{p}: removed"),
                (true, true) => format!("{p}: önceki sürüm geri geldi"),
                (false, true) => format!("{p}: kaldırıldı"),
            });
            if c.path.contains("/systemd/") {
                println!("{}", if cli.tr { "Birim dosyaları için: systemctl daemon-reload (çalışan servis kendiliğinden durmaz)" } else { "For unit files: systemctl daemon-reload (a service that runs is not stopped by this)" });
            }
        }
        _ => {
            let n = look()?;
            if n > 0 {
                println!("vigil-keep: {n} changes");
            }
        }
    }
    Ok(())
}

/// The path as the kernel names it, and its file. A path that is not here
/// (a program inside a container) is left to core, which saw it run.
fn net_program(p: &std::path::Path) -> (String, Option<vigil_proto::FileKey>) {
    let real = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let regular = std::fs::metadata(&real).is_ok_and(|m| m.is_file());
    let file = regular.then(|| std::fs::File::open(&real).ok().and_then(|f| vigil_runtime::filekey::of(&f).ok())).flatten();
    (real.to_string_lossy().into_owned(), file)
}

fn signatures(op: Option<&SigOp>) -> Result<()> {
    use vigil_cli::feeds;
    let data = std::path::Path::new(feeds::DATA);
    let f = feeds::load(std::path::Path::new(vigil_cli::scan::ETC))?;
    if op.is_none() {
        for x in &f.feed {
            match feeds::state(data, &x.name) {
                Some((n, age)) => println!("{}: {n} {}, {} hours old ({})", x.name, x.unit(), age.as_secs() / 3600, x.credit),
                None => println!("{}: not downloaded ({})", x.name, x.credit),
            }
        }
        let etc = std::path::Path::new(vigil_cli::scan::ETC);
        let s = vigil_cli::scan::Scanner::load(etc, data)?;
        let (sigs, hashes) = s.size();
        println!("in use: {sigs} signatures and rules, {hashes} hashes (your own rules: {}/*.yar)", etc.join(vigil_cli::scan::OWN_RULES).display());
        for x in &s.skipped {
            println!("your rule {} is not used: {}", x.rule, x.reason);
        }
        return Ok(());
    }
    // SAFETY: geteuid has no preconditions.
    anyhow::ensure!(unsafe { libc::geteuid() } == 0, "root required (use sudo)");
    let restart = || {
        // The scanner reads the lists when it starts.
        let _ = std::process::Command::new("/usr/bin/systemctl").args(["try-restart", "vigil-scan.service", "vigil-execgate.service"]).status();
    };
    if let Some(SigOp::Allow { file }) = op {
        let etc = std::path::Path::new(vigil_cli::scan::ETC);
        let h = vigil_cli::scan::allow(&vigil_cli::scan::Scanner::load(etc, data)?, etc, file)?;
        println!("allowed: {h}");
        restart();
        return Ok(());
    }
    let mut failed = Vec::new();
    for (name, r) in feeds::update(&f, data)? {
        match r {
            Ok(n) => println!("{name}: {n} {}", f.feed.iter().find(|x| x.name == name).map_or("", |x| x.unit())),
            Err(e) => failed.push(format!("{name}: {e:#}")),
        }
    }
    restart();
    anyhow::ensure!(failed.is_empty(), "{} (the last good copy stays)", failed.join("; "));
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    if let Cmd::Signatures { op } = &cli.cmd {
        if let Err(e) = signatures(op.as_ref()) {
            eprintln!("vigil: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    if let Cmd::Scan { paths, watch, scheduled, etc } = &cli.cmd {
        std::process::exit(scan(&cli, paths, *watch, *scheduled, etc).unwrap_or_else(|e| {
            eprintln!("vigil: {e:#}");
            1
        }));
    }
    if let Cmd::Completions { shell } = cli.cmd {
        clap_complete::generate(shell, &mut <Cli as clap::CommandFactory>::command(), "vigil", &mut std::io::stdout());
        return;
    }
    if let Cmd::Audit = cli.cmd {
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        let socket = cli.socket.clone().unwrap_or_else(|| PathBuf::from(if root { ADMIN_SOCKET } else { VIEW_SOCKET }));
        let c = vigil_cli::audit::here(&socket, root);
        if cli.json {
            let mut v = serde_json::json!({ "score": vigil_cli::audit::score(&c), "checks": c });
            // Signs of a break-in: for the desktop app, whose user gives the
            // password once for both.
            if root {
                let here = std::path::Path::new("/");
                let mut signs = vigil_cli::assess::assess(here, std::time::SystemTime::now());
                signs.extend(vigil_cli::packages::check(here, false));
                v["signs"] = serde_json::json!(signs);
            }
            println!("{v}");
        } else {
            print!("{}", vigil_cli::audit::render(&c, cli.tr));
        }
        return;
    }
    if let Cmd::Changes { .. } | Cmd::Restore { .. } | Cmd::Keep = cli.cmd {
        if let Err(e) = keep(&cli) {
            eprintln!("vigil: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    if let Cmd::FileKey { path } = &cli.cmd {
        let key = std::fs::File::open(path).map_err(Into::into).and_then(|f| vigil_runtime::filekey::of(&f));
        match key {
            Ok(k) => println!("{}", serde_json::to_string(&k).expect("plain numbers")),
            Err(e) => {
                eprintln!("vigil: {}: {e:#}", path.display());
                std::process::exit(1);
            }
        }
        return;
    }
    if let Cmd::Logins { watch } = cli.cmd {
        let socket = cli.socket.clone().unwrap_or_else(|| PathBuf::from(ADMIN_SOCKET));
        if !watch {
            eprintln!("vigil: logins --watch is run by vigil-logins.service");
        } else if let Err(e) = vigil_cli::logins::watch(socket, std::path::Path::new(vigil_cli::logins::DATA)) {
            eprintln!("vigil-logins: {e:#}");
        }
        std::process::exit(1);
    }
    if let Cmd::Keyboards { what, watch } = &cli.cmd {
        use vigil_cli::keyboards;
        let c = vigil_cli::client::Client::new(cli.socket.clone().unwrap_or_else(|| PathBuf::from(ADMIN_SOCKET)));
        let done = match what {
            None if *watch => keyboards::watch(&c, &keyboards::data()),
            None => {
                keyboards::list(&keyboards::data()).iter().for_each(|l| println!("{l}"));
                Ok(())
            }
            Some(KeyboardsCmd::Allow { id }) => keyboards::allow(&c, &keyboards::data(), id).map(|n| println!("{} is allowed", vigil_cli::render::escape_untrusted(&n))),
        };
        std::process::exit(done.map_or_else(
            |e| {
                eprintln!("vigil: {e:#}");
                1
            },
            |()| 0,
        ));
    }
    if let Cmd::Decisions { what: Some(w), anchors, .. } = &cli.cmd {
        if w == "verify" && !anchors.is_empty() {
            std::process::exit(check_log(std::path::Path::new(LOG_DIR), anchors).unwrap_or_else(|e| {
                eprintln!("vigil: {e:#}");
                1
            }));
        }
    }
    if let Cmd::Alerts { test, config } = &cli.cmd {
        use vigil_cli::alerts;
        let done = alerts::load(config).and_then(|a| {
            if *test {
                let (ok, lines) = alerts::test(&a);
                lines.iter().for_each(|l| println!("{l}"));
                anyhow::ensure!(!lines.is_empty(), "no [[target]] in {}", config.display());
                return Ok(i32::from(!ok));
            }
            let socket = cli.socket.clone().unwrap_or_else(|| PathBuf::from(VIEW_SOCKET));
            alerts::run(&vigil_cli::client::Client::new(socket), a).map(|()| 0)
        });
        std::process::exit(done.unwrap_or_else(|e| {
            eprintln!("vigil: {e:#}");
            1
        }));
    }
    if let Cmd::Doctor = cli.cmd {
        std::process::exit(doctor(cli.json));
    }
    if let Cmd::Assess { root, quick } = &cli.cmd {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("vigil assess: not root, other users' processes and files cannot be checked (use sudo)");
        }
        let mut f = vigil_cli::assess::assess(root, std::time::SystemTime::now());
        if !quick {
            f.extend(vigil_cli::packages::check(root, false));
        }
        if cli.json {
            println!("{}", serde_json::json!({ "findings": f }));
        } else {
            print!("{}", vigil_cli::assess::render(&f, cli.tr));
        }
        std::process::exit(vigil_cli::assess::exit_code(&f));
    }
    if let Cmd::Snapshots { op, config } = &cli.cmd {
        if let Err(e) = snapshots(op.as_ref(), config) {
            eprintln!("vigil: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    let writes = matches!(cli.cmd, Cmd::Undo { .. } | Cmd::Approve { .. } | Cmd::Mode { .. } | Cmd::PanicOff | Cmd::Exceptions { op: Some(_) } | Cmd::Boot { what: Some(_) } | Cmd::Habits { forget: true, .. } | Cmd::Net { op: Some(_) } | Cmd::Profile { .. } | Cmd::Settings { .. });
    if !root && writes {
        eprintln!("vigil: root required (use sudo)");
        std::process::exit(1);
    }
    let socket = cli.socket.clone().unwrap_or_else(|| PathBuf::from(if root { ADMIN_SOCKET } else { VIEW_SOCKET }));
    if let Cmd::Notify = cli.cmd {
        let socket = cli.socket.clone().unwrap_or_else(|| PathBuf::from(VIEW_SOCKET));
        let turkish = cli.tr || vigil_cli::notify::turkish_locale(|k| std::env::var(k).ok());
        vigil_cli::notify::run(&vigil_cli::client::Client::new(socket), turkish);
    }
    match run(cli, socket) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("vigil: {e:#}");
            std::process::exit(1);
        }
    }
}

/// Exit code 1 only when a required feature is missing (warnings pass).
fn doctor(json: bool) -> i32 {
    use vigil_cli::doctor::{check, worst, Level};
    let checks = check(std::path::Path::new("/"));
    if json {
        for c in &checks {
            println!("{}", serde_json::to_string(c).expect("serialises"));
        }
    } else {
        print!("{}", vigil_cli::doctor::render_checks(&checks));
    }
    i32::from(worst(&checks) == Level::Fail)
}

const LOG_DIR: &str = "/var/lib/vigil/decisions";

/// The chain, and records whose hash was sent off this machine: 0 all is
/// well, 2 the log was changed.
fn check_log(dir: &std::path::Path, anchors: &[String]) -> Result<i32> {
    use anyhow::Context;
    use vigil_store::decision::{check_anchor, verify, Anchor};
    let mut parsed = Vec::new();
    for a in anchors {
        let (seq, hash) = a.split_once(':').and_then(|(s, h)| Some((s.parse::<u64>().ok()?, h.to_ascii_lowercase()))).filter(|(_, h)| h.len() >= 8 && h.chars().all(|c| c.is_ascii_hexdigit())).with_context(|| format!("{a:?} is not number:hash, as in the alerts"))?;
        parsed.push((seq, hash));
    }
    let r = verify(dir)?;
    let mut bad = r.first_bad.is_some() || r.unrecorded_removal;
    print!("{}", vigil_cli::render::render_replies(&[FromCore::Verify { records: r.records, first_bad: r.first_bad, removed_before: r.removed_before, unrecorded_removal: r.unrecorded_removal }], false));
    for (seq, hash) in parsed {
        let found = check_anchor(dir, seq, &hash)?;
        bad |= matches!(found, Anchor::Changed | Anchor::Missing);
        println!(
            "record {seq}: {}",
            match found {
                Anchor::Same => "as it was sent; everything up to it is unchanged if the chain is intact",
                Anchor::Changed => "WARNING: not the record that was sent: the log was written anew",
                Anchor::Missing => "WARNING: the log ends before it: records were deleted",
                Anchor::Removed => "no longer kept (log budget)",
            }
        );
    }
    Ok(if bad { 2 } else { 0 })
}

const ADMIN_SOCKET: &str = "/run/vigil/core.sock";
const VIEW_SOCKET: &str = "/run/vigil/view.sock";

fn run(cli: Cli, socket: PathBuf) -> Result<i32> {
    // The view socket is read-only; the TUI says so before core would.
    // SAFETY: geteuid has no preconditions.
    let read_only = socket.as_path() == std::path::Path::new(VIEW_SOCKET) || unsafe { libc::geteuid() } != 0;
    if let Cmd::Settings { op: SettingsOp::Apply { change, etc } } = &cli.cmd {
        let change = if change.is_empty() { vigil_cli::settings::parse_change(std::io::stdin().lock())? } else { vigil_cli::settings::from_args(change)? };
        let mut send = |req: ToCore| -> Result<Vec<FromCore>> {
            let req = vigil_cli::client::wrap_change(req, |k| std::env::var(k).ok());
            let mut r = vigil_cli::client::open_one_shot(&socket, &req, vigil_cli::client::one_shot_timeout(&req))?;
            let mut out = Vec::new();
            while let Some(m) = read_msg::<_, FromCore>(&mut r)? {
                out.push(m);
            }
            Ok(out)
        };
        for line in vigil_cli::settings::apply(&mut send, etc, &change)? {
            println!("{line}");
        }
        return Ok(0);
    }
    if let Cmd::Tui { dump } = cli.cmd {
        use vigil_cli::tui::app::Tab;
        let client = vigil_cli::client::Client::new(socket);
        return match dump {
            Some(t) => {
                let tab = match t {
                    TabArg::Overview => Tab::Overview,
                    TabArg::Events => Tab::Events,
                    TabArg::Cases => Tab::Cases,
                    TabArg::Decisions => Tab::Decisions,
                    TabArg::Ports => Tab::Ports,
                    TabArg::Actions => Tab::Actions,
                    TabArg::Exceptions => Tab::Exceptions,
                    TabArg::Control => Tab::Control,
                    TabArg::Report => Tab::Report,
                    TabArg::Changes => Tab::Changes,
                    TabArg::Checkup => Tab::Checkup,
                    TabArg::Network => Tab::Network,
                };
                print!("{}", vigil_cli::tui::run::dump_once(&client, tab, cli.tr, read_only)?);
                Ok(0)
            }
            None => vigil_cli::tui::run::run(client, cli.tr, read_only).map(|()| 0),
        };
    }
    if let Cmd::Report { days } = cli.cmd {
        let client = vigil_cli::client::Client::new(socket);
        let mut recs = Vec::new();
        for r in client.request(&ToCore::Decisions { limit: 200_000, follow: false })? {
            match r {
                FromCore::Decision { record } => recs.push(record),
                FromCore::Error { message } => anyhow::bail!("{message}"),
                _ => {}
            }
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
        print!("{}", vigil_cli::report::render(&vigil_cli::report::build(&recs, now, days), cli.tr));
        return Ok(0);
    }
    if let Cmd::Case { id, export: Some(ExportArg::Llm), show_mapping } = cli.cmd {
        return export_llm(socket, id, cli.tr, show_mapping);
    }
    // `vigil habits NAME`: one service of the answer.
    let mut only: Option<String> = None;
    let req = match cli.cmd {
        Cmd::Tui { .. } | Cmd::Doctor | Cmd::Logins { .. } | Cmd::Alerts { .. } | Cmd::Keyboards { .. } | Cmd::FileKey { .. } | Cmd::Completions { .. } | Cmd::Audit | Cmd::Changes { .. } | Cmd::Restore { .. } | Cmd::Keep | Cmd::Notify | Cmd::Scan { .. } | Cmd::Signatures { .. } | Cmd::Snapshots { .. } | Cmd::Assess { .. } | Cmd::Report { .. } | Cmd::Settings { .. } => unreachable!("handled above"),
        Cmd::Status => ToCore::Status,
        Cmd::Events { n, follow } => ToCore::Events { limit: n, follow },
        Cmd::Cases => ToCore::Cases,
        Cmd::Case { id, .. } => ToCore::Case { id },
        Cmd::Decisions { what: Some(w), .. } if w == "verify" => ToCore::Verify,
        Cmd::Decisions { what: Some(w), .. } => anyhow::bail!("unknown argument {w:?} (did you mean `verify`?)"),
        Cmd::Decisions { what: None, n, follow, .. } => ToCore::Decisions { limit: n, follow },
        Cmd::Undo { action_id, case } => {
            anyhow::ensure!(action_id.is_some() != case.is_some(), "give an action id or --case <id>");
            ToCore::Undo { action_id, case }
        }
        Cmd::Approve { action_id, case } => {
            anyhow::ensure!(action_id.is_some() != case.is_some(), "give an action id or --case <id>");
            ToCore::Approve { action_id, case }
        }
        Cmd::Mode { mode } => ToCore::SetMode { mode: if matches!(mode, ModeArg::Enforce) { Mode::Enforce } else { Mode::Shadow } },
        Cmd::PanicOff => ToCore::PanicOff,
        Cmd::Profile { profile } => ToCore::SetProfile { profile },
        Cmd::Ports => ToCore::Ports,
        Cmd::Actions => ToCore::Actions,
        Cmd::Habits { service: Some(service), forget: true } => ToCore::ForgetHabits { service },
        Cmd::Habits { service, .. } => {
            only = service;
            ToCore::Habits
        }
        Cmd::Net { op: None } => ToCore::Net,
        Cmd::Net { op: Some(NetOp::Block { program }) } => {
            let (path, file) = net_program(&program);
            ToCore::NetBlock { path, file }
        }
        Cmd::Net { op: Some(NetOp::Allow { program }) } => ToCore::NetAllow { path: net_program(&program).0 },
        Cmd::Boot { what: None } => ToCore::Boot,
        Cmd::Boot { what: Some(w) } if w == "accept" => ToCore::BootAccept,
        Cmd::Boot { what: Some(w) } => anyhow::bail!("unknown argument {w:?} (did you mean `accept`?)"),
        Cmd::Exceptions { op: None } => ToCore::Exceptions,
        Cmd::Rules => ToCore::Rules,
        Cmd::Exceptions { op: Some(ExcOp::Add { rule, case, exe, note }) } => {
            anyhow::ensure!(case.is_some() || exe.is_some(), "give --case <id> or --exe <path>");
            ToCore::AddException { case, rule, exe, note }
        }
        Cmd::Exceptions { op: Some(ExcOp::Remove { id }) } => ToCore::RemoveException { id },
    };
    let req = vigil_cli::client::wrap_change(req, |k| std::env::var(k).ok());
    let timeout = vigil_cli::client::one_shot_timeout(&req);
    let mut r = vigil_cli::client::open_one_shot(&socket, &req, timeout)?;
    let mut code = 0;
    let stdout = std::io::stdout();
    while let Some(reply) = read_msg::<_, FromCore>(&mut r)? {
        match &reply {
            FromCore::Error { .. } => code = 1,
            FromCore::Verify { first_bad: Some(_), .. } | FromCore::Verify { unrecorded_removal: true, .. } => code = 2,
            FromCore::Unknown => {
                eprintln!("vigil: core sent a reply this vigil does not know (versions differ?)");
                code = 1;
                continue;
            }
            _ => {}
        }
        let reply = match (reply, &only) {
            (FromCore::Habits { mut services }, Some(name)) => {
                services.retain(|s| s.service == *name || s.service.strip_suffix(".service") == Some(name));
                FromCore::Habits { services }
            }
            (r, _) => r,
        };
        let text = render_replies_lang(std::slice::from_ref(&reply), cli.json, cli.tr);
        let mut out = stdout.lock();
        if out.write_all(text.as_bytes()).and_then(|_| out.flush()).is_err() {
            break;
        }
    }
    Ok(code)
}

/// `vigil case <id> --export llm`: read-only requests (works on the view
/// socket); the package goes to stdout, the mapping only to stderr.
fn export_llm(socket: PathBuf, id: u64, turkish: bool, show_mapping: bool) -> Result<i32> {
    use vigil_cli::export::{export, requests, CaseData, Identity};
    let client = vigil_cli::client::Client::new(socket);
    let [case, decisions, events] = requests(id);
    let data = CaseData::from_replies(id, client.request(&case)?, client.request(&decisions)?, client.request(&events)?)?;
    let (md, mapping) = export(&data, Identity::from_system(), turkish);
    if show_mapping {
        let mut err = std::io::stderr().lock();
        for (pseudonym, real) in mapping {
            let _ = writeln!(err, "{pseudonym}\t{}", vigil_cli::render::escape_untrusted(&real));
        }
    }
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(md.as_bytes()).and_then(|_| out.flush());
    Ok(0)
}
