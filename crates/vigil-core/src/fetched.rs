// SPDX-License-Identifier: Apache-2.0
//! Scripts straight from the network (phase 3T): `curl … | sh`,
//! `echo … | base64 -d | bash`, `bash -c "$(curl …)"`, `sh <(curl …)`. Many
//! honest installers ask for this, and so do pages that tell people to paste
//! a line into their terminal. Nothing is wrong with running one; the tree
//! remembers it, so that rules can ask what it does then.

use crate::tree::{Process, ProcessTree};
use vigil_proto::ProcessKey;

/// Members of one pipeline are forked right after each other.
const TOGETHER_NS: u64 = 1_000_000_000;
/// `$(curl …)` has ended just before the shell that runs its output starts.
const JUST_BEFORE_NS: u64 = 2_000_000_000;
const FETCHERS: &[&str] = &["curl", "wget", "wget2", "aria2c", "http", "https", "xh", "base64", "base32", "xxd", "openssl", "basenc"];
/// Run the next program in the pipeline for somebody else.
const WRAPPERS: &[&str] = &["sudo", "sudo-rs", "doas", "su", "env", "nice", "nohup", "setsid", "coreutils", "busybox"];

fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// The name of the program, also for the ones that are many in one file.
fn name(p: &Process) -> &str {
    let n = p.image.as_ref().map_or("", |i| base(&i.path));
    if !matches!(n, "busybox" | "coreutils") {
        return n;
    }
    let a0 = p.argv.first().map_or("", |a| base(a));
    if a0 == n { p.argv.get(1).map_or(n, |a| base(a)) } else { a0 }
}

fn fetcher(p: &Process) -> bool {
    FETCHERS.contains(&name(p))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Reads {
    /// The script comes through stdin or `/dev/fd/N`: whoever writes it runs
    /// at the same time.
    Pipe,
    /// The script is an argument.
    Argument,
}

/// Where an interpreter has its script from, if that can be the network.
fn reads(p: &Process) -> Option<Reads> {
    if p.interpreter.is_some() {
        return None;
    }
    let n = name(p);
    let shell = matches!(n, "sh" | "bash" | "dash" | "zsh" | "ash" | "ksh" | "mksh" | "fish");
    let other = ["python", "perl", "ruby", "node", "php", "osascript", "bun", "deno"].iter().any(|x| n.strip_prefix(x).is_some_and(|r| r.bytes().all(|b| b.is_ascii_digit() || b == b'.')));
    if !shell && !other {
        return None;
    }
    let args = p.argv.iter().skip(if base(p.argv.first().map_or("", |a| a)) == "busybox" { 2 } else { 1 });
    for a in args {
        match a.as_str() {
            "-" => return Some(Reads::Pipe),
            // `-c`, `-lc`; perl's and node's `-e`.
            _ if a.starts_with('-') && !a.starts_with("--") && a.contains(if shell || n.starts_with("python") { 'c' } else { 'e' }) => return Some(Reads::Argument),
            // Everything after `-s` is for the script.
            "-s" | "-se" | "-es" | "-xs" => return Some(Reads::Pipe),
            "-m" if other => return None,
            _ if a.starts_with('-') => {}
            _ => return (a.starts_with("/dev/fd/") || a.starts_with("/proc/self/fd/") || a == "/dev/stdin").then_some(Reads::Pipe),
        }
    }
    Some(Reads::Pipe)
}

impl ProcessTree {
    /// `key` as a member of its pipeline: what runs it for somebody else
    /// (`curl … | sudo bash`) stands for it.
    fn member(&self, key: ProcessKey) -> Option<&Process> {
        let mut p = self.get(key)?;
        for _ in 0..4 {
            match p.parent.and_then(|k| self.get(k)) {
                Some(up) if WRAPPERS.contains(&name(up)) => p = up,
                _ => break,
            }
        }
        Some(p)
    }

    /// Do these two belong to one line that fetches a script and runs it?
    fn fetched_by(&self, reader: ProcessKey, how: Reads, f: &Process) -> bool {
        let Some(m) = self.member(reader) else { return false };
        // `$(…)` and `<(…)` may put a shell between.
        let up = |k: Option<ProcessKey>| k.and_then(|k| self.get(k)).and_then(|p| p.parent);
        let Some(line) = m.parent else { return false };
        // The shell the line is typed into is above both.
        if f.key == m.key || f.parent == Some(m.key) || f.parent == Some(reader) || !(f.parent == Some(line) || up(f.parent) == Some(line)) {
            return false;
        }
        let (r, w) = (m.key.start_time_ns, f.key.start_time_ns);
        match how {
            Reads::Pipe => r.abs_diff(w) <= TOGETHER_NS && f.exited_at_ns.is_none_or(|t| t >= r),
            Reads::Argument => w <= r && f.exited_at_ns.is_some_and(|t| t <= r && r - t <= JUST_BEFORE_NS),
        }
    }

    /// After an exec: is this a script from the network, or the program that
    /// fetches one for a shell that is there already?
    pub(crate) fn note_fetched(&mut self, key: ProcessKey) {
        let Some(p) = self.get(key) else { return };
        if p.fetched_root && reads(p) == Some(Reads::Pipe) {
            // An installer that ends in a shell for its owner (`exec zsh -l`).
            if let Some(p) = self.get_mut(key) {
                (p.fetched, p.fetched_root) = (false, false);
            }
            return;
        }
        let found = if let Some(how) = reads(p) {
            let line = self.member(key).and_then(|m| m.parent);
            let near: Vec<ProcessKey> = line.into_iter().flat_map(|l| self.near(l, key.start_time_ns)).collect();
            near.iter().filter_map(|k| self.get(*k)).any(|f| fetcher(f) && self.fetched_by(key, how, f)).then_some(key)
        } else if fetcher(p) {
            let lines = [p.parent, p.parent.and_then(|k| self.get(k)).and_then(|p| p.parent)];
            lines.into_iter().flatten().flat_map(|l| self.near(l, key.start_time_ns)).find(|k| {
                self.get(*k).is_some_and(|r| r.execed && !r.fetched && reads(r) == Some(Reads::Pipe) && self.fetched_by(*k, Reads::Pipe, p))
            })
        } else {
            None
        };
        match found {
            Some(k) => self.mark_fetched(k),
            None => {}
        }
    }

    /// Children and grandchildren that began lately, the newest line first; a
    /// shell that has run for days has many behind it.
    fn near(&self, of: ProcessKey, start_ns: u64) -> Vec<ProcessKey> {
        // A `configure` leaves thousands of children behind within a minute.
        let lately = |k: &ProcessKey| self.get(*k).is_some_and(|p| p.exited_at_ns.is_none_or(|t| t + JUST_BEFORE_NS >= start_ns));
        let kids = |k: ProcessKey| self.children_of(k).filter(lately).collect::<Vec<_>>();
        let mut v = kids(of);
        v.sort_by_key(|k| std::cmp::Reverse(k.start_time_ns));
        v.truncate(16);
        for k in v.clone() {
            v.extend(kids(k).into_iter().take(8));
        }
        v
    }

    fn mark_fetched(&mut self, key: ProcessKey) {
        for k in self.descendants(key) {
            if let Some(p) = self.get_mut(k) {
                p.fetched = true;
            }
        }
        if let Some(p) = self.get_mut(key) {
            (p.fetched, p.fetched_root) = (true, true);
        }
    }

    /// The process that runs the script `key` belongs to, or the highest one
    /// known.
    pub fn fetched_root(&self, key: ProcessKey) -> Option<ProcessKey> {
        self.get(key).filter(|p| p.fetched)?;
        let up: Vec<&Process> = self.ancestors(key, 64).into_iter().take_while(|p| p.fetched).collect();
        Some(up.last().map_or(key, |p| p.key))
    }
}
