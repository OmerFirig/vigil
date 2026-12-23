// SPDX-License-Identifier: Apache-2.0
//! What hides on this machine: processes and kernel modules that exist and
//! are not listed. A rootkit leaves them out of the lists people look at;
//! asking the kernel about each one by itself still finds them.

use crate::assess::{at, finding, AssessFinding};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

/// Kernel functions behind `ls`, `ps`, `ss`, `lsmod` and packet capture. A
/// module that sits on one of them changes what everybody sees.
const LISTING: [&str; 17] = [
    "sys_getdents", "sys_getdents64", "sys_kill", "filldir", "filldir64", "fillonedir", "proc_pid_readdir", "iterate_dir", "find_task_by_vpid",
    "tcp4_seq_show", "tcp6_seq_show", "udp4_seq_show", "udp6_seq_show", "packet_rcv", "tpacket_rcv", "audit_log_start", "m_show",
];

fn names(dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok()).collect()
}

fn listed() -> BTreeSet<i32> {
    names(Path::new("/proc")).iter().filter_map(|n| n.parse().ok()).collect()
}

/// Pids for which `exists` says yes and no listing showed them.
fn unlisted(max: i32, exists: impl Fn(i32) -> bool, list: impl Fn() -> BTreeSet<i32>, pause: Duration) -> Vec<i32> {
    let before = list();
    let alive: Vec<i32> = (1..=max).filter(|p| !before.contains(p) && exists(*p)).collect();
    if alive.is_empty() {
        return alive;
    }
    // Processes come and go while we look: one that hides stays both alive
    // and unlisted.
    let after = list();
    std::thread::sleep(pause);
    let last = list();
    alive.into_iter().filter(|p| !after.contains(p) && !last.contains(p) && exists(*p)).collect()
}

/// A process, not a thread of one. Asked in ways a rootkit seldom covers.
fn exists(pid: i32) -> bool {
    // SAFETY: neither call changes anything or touches memory of ours.
    if unsafe { libc::getpgid(pid) } < 0 && unsafe { libc::sched_getscheduler(pid) } < 0 {
        return false;
    }
    // Threads are never listed; their status names their process.
    match std::fs::read_to_string(format!("/proc/{pid}/status")) {
        Ok(s) => s.lines().find_map(|l| l.strip_prefix("Tgid:")).is_none_or(|t| t.trim() == pid.to_string()),
        // Not a trace of it there: signal 0 to it as a process tells.
        Err(_) => unsafe { libc::syscall(libc::SYS_tgkill, pid, pid, 0) == 0 || *libc::__errno_location() == libc::EPERM },
    }
}

fn processes(out: &mut Vec<AssessFinding>) {
    // With hidepid, other users' processes are unlisted for everybody
    // without the right to trace them.
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let restricted = mounts.lines().any(|l| l.contains(" /proc ") && l.contains("hidepid=") && !l.contains("hidepid=0"));
    // SAFETY: geteuid has no preconditions.
    if restricted && unsafe { libc::geteuid() } != 0 {
        return;
    }
    let max = std::fs::read_to_string("/proc/sys/kernel/pid_max").ok().and_then(|m| m.trim().parse().ok()).unwrap_or(1 << 22);
    let found = unlisted(max, exists, listed, Duration::from_millis(300));
    for p in found.iter().take(10) {
        let comm = std::fs::read_to_string(format!("/proc/{p}/comm")).unwrap_or_default();
        out.push(finding(
            "hidden_process",
            "critical",
            "A process runs that the kernel leaves out of the process list (a rootkit hides it)",
            "Çekirdeğin süreç listesinde göstermediği bir süreç çalışıyor (bir rootkit onu gizliyor)",
            format!("pid {p} {} ({} in all)", comm.trim(), found.len()),
        ));
    }
}

fn mounts(root: &Path, out: &mut Vec<AssessFinding>) {
    let over = |p: &str| p.strip_prefix("/proc/").and_then(|r| r.split('/').next()).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    // Init's view: this program may have mounts of its own.
    let Ok(m) = std::fs::read_to_string(at(root, "/proc/1/mountinfo")).or_else(|_| std::fs::read_to_string(at(root, "/proc/self/mountinfo"))) else { return };
    for p in m.lines().filter_map(|l| l.split(' ').nth(4)).filter(|p| over(p)) {
        out.push(finding(
            "proc_overmount",
            "critical",
            "Something is mounted over a process in /proc: ps and top no longer show what it is",
            "/proc içindeki bir sürecin üstüne bir şey bağlanmış: ps ve top onun ne olduğunu artık göstermiyor",
            p.to_string(),
        ));
    }
}

fn modules(root: &Path, out: &mut Vec<AssessFinding>) {
    let list = || -> Option<(BTreeSet<String>, bool)> {
        let t = std::fs::read_to_string(at(root, "/proc/modules")).ok()?;
        Some((t.lines().filter_map(|l| l.split(' ').next()).map(String::from).collect(), t.lines().any(|l| l.ends_with(')') && l.contains('O'))))
    };
    let Some((before, _)) = list() else { return };
    // Built-in ones have no state.
    let sys: Vec<String> = names(&at(root, "/sys/module")).into_iter().filter(|m| at(root, "/sys/module").join(m).join("initstate").exists()).collect();
    let Some((after, foreign)) = list() else { return };
    for m in sys.iter().filter(|m| !before.contains(*m) && !after.contains(*m) && at(root, "/sys/module").join(m).join("initstate").exists()) {
        out.push(finding(
            "hidden_module",
            "critical",
            "A kernel module is loaded that lsmod does not show (a rootkit hides itself)",
            "lsmod'un göstermediği bir çekirdek modülü yüklü (bir rootkit kendini gizliyor)",
            m.clone(),
        ));
    }
    let taint: u64 = std::fs::read_to_string(at(root, "/proc/sys/kernel/tainted")).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0);
    if taint >> 12 & 1 == 1 && !foreign {
        out.push(finding(
            "vanished_module",
            "low",
            "A module that is not part of the kernel was loaded since the start and is not listed now (unloaded, or hidden)",
            "Açılıştan beri çekirdeğe ait olmayan bir modül yüklenmiş, şimdi listede yok (kaldırılmış ya da gizli)",
            "/proc/sys/kernel/tainted".into(),
        ));
    }
}

/// `enabled_functions`: `name (count) flags [tramp: address (handler)] …`.
fn hooks(root: &Path, out: &mut Vec<AssessFinding>) {
    let read = |p: &str| std::fs::read_to_string(at(root, p)).ok();
    let Some(t) = read("/sys/kernel/tracing/enabled_functions").or_else(|| read("/sys/kernel/debug/tracing/enabled_functions")) else { return };
    let mut name = "";
    for l in t.lines() {
        if !l.starts_with(char::is_whitespace) {
            name = l.split(' ').next().unwrap_or_default();
        }
        let short = name.trim_start_matches("__x64_").trim_start_matches("__ia32_").trim_start_matches("__arm64_");
        // A handler inside a module, or at an address no module owns up to.
        let handler = l.split_once("tramp:").map_or("", |h| h.1);
        let module = handler.split('[').nth(1).and_then(|m| m.split(']').next());
        let nameless = handler.split('(').nth(1).is_some_and(|h| h.starts_with("0x"));
        if LISTING.contains(&short) && !handler.contains("bpf_") && (module.is_some() || nameless) {
            out.push(finding(
                "listing_hooked",
                "critical",
                "A kernel module changes what the kernel lists (files, processes, connections)",
                "Bir çekirdek modülü, çekirdeğin listelediklerini (dosya, süreç, bağlantı) değiştiriyor",
                format!("{short}: {}", module.unwrap_or("a module without a name")),
            ));
        }
    }
}

/// Everything that hides. Processes are asked for only on the running
/// system, not below another root.
pub fn look(root: &Path) -> Vec<AssessFinding> {
    let mut out = Vec::new();
    if root == Path::new("/") {
        processes(&mut out);
    }
    mounts(root, &mut out);
    modules(root, &mut out);
    hooks(root, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn a_process_nobody_lists_is_found_and_a_short_one_is_not() {
        let list = || BTreeSet::from([1, 5]);
        assert_eq!(unlisted(100, |p| [1, 5, 66].contains(&p), list, Duration::ZERO), [66]);
        // Started after the first look.
        let n = Cell::new(0);
        let list = || { n.set(n.get() + 1); if n.get() == 1 { BTreeSet::new() } else { BTreeSet::from([7]) } };
        assert!(unlisted(10, |p| p == 7, list, Duration::ZERO).is_empty());
        // Gone at the second question.
        let asked = Cell::new(0);
        assert!(unlisted(10, |p| p == 7 && { asked.set(asked.get() + 1); asked.get() == 1 }, BTreeSet::new, Duration::ZERO).is_empty());
    }

    #[test]
    fn this_process_and_its_threads_are_no_rootkit() {
        assert!(exists(std::process::id() as i32));
        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::thread::spawn(move || {
            // SAFETY: no preconditions.
            tx.send(unsafe { libc::gettid() }).unwrap();
            std::thread::sleep(Duration::from_millis(300));
        });
        assert!(!exists(rx.recv().unwrap()), "a thread");
        t.join().unwrap();
        assert!(!exists(1 << 22));
    }

    #[test]
    fn modules_mounts_and_hooks_are_compared() {
        let d = std::env::temp_dir().join(format!("vigil-hidden-{}", std::process::id()));
        let put = |p: &str, t: &str| {
            let f = d.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, t).unwrap();
        };
        put("proc/modules", "ext4 1 0 - Live 0x0\nnvidia 1 0 - Live 0x0 (POE)\n");
        put("proc/sys/kernel/tainted", "4096");
        put("sys/module/ext4/initstate", "live");
        put("sys/module/printk/parameters/x", "");
        put("proc/1/mountinfo", "22 1 0:21 / /proc rw - proc proc rw\n23 22 0:22 / /proc/sys/fs/binfmt_misc rw - autofs x rw\n");
        put("sys/kernel/tracing/enabled_functions", "__x64_sys_getdents64 (1) R\ttramp: 0xffffffffc0a (bpf_trampoline_64+0x0/0x1000) ->x\ntcp4_seq_show (1) R\ttramp: 0xffffffffc0b (kprobe_ftrace_handler+0x0/0x1c0) ->x\nvfs_read (1) R\ttramp: 0xffffffffc0b (h+0x0/0x1c0 [other]) ->x\n");
        assert_eq!(look(&d), []);
        put("sys/module/evil/initstate", "live");
        put("proc/modules", "ext4 1 0 - Live 0x0\n");
        put("proc/1/mountinfo", "30 22 0:40 / /proc/812 rw - tmpfs x rw\n");
        put("sys/kernel/tracing/enabled_functions", "__x64_sys_getdents64 (1) R I M\ttramp: 0xffffffffc0a (fh_thunk+0x0/0x50 [evil]) ->x\n__x64_sys_kill (1) R I\ttramp: 0xffffffffc0b (0xffffffffc0b12345) ->x\n");
        let ids: Vec<_> = look(&d).iter().map(|f| f.id).collect();
        assert_eq!(ids, ["proc_overmount", "hidden_module", "vanished_module", "listing_hooked", "listing_hooked"]);
        std::fs::remove_dir_all(d).unwrap();
    }
}
