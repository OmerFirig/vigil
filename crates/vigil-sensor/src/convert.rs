// SPDX-License-Identifier: Apache-2.0
//! Raw kernel records → schema events.

use vigil_ebpf_common::*;
use vigil_proto::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

pub fn file_key(k: &RawFileKey) -> FileKey {
    FileKey { dev: k.dev, ino: k.ino, generation: k.generation, ctime_sec: k.ctime_sec, ctime_nsec: k.ctime_nsec, subvol: k.subvol }
}

pub fn raw_file_key(k: &FileKey) -> RawFileKey {
    RawFileKey { dev: k.dev, generation: k.generation, ino: k.ino, ctime_sec: k.ctime_sec, ctime_nsec: k.ctime_nsec, subvol: k.subvol }
}

/// Distinct extensions in 8-byte ends of file names, lowercase, in order.
fn kinds(tails: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in tails.chunks(8) {
        let end = t.iter().position(|b| *b == 0).unwrap_or(t.len());
        let Some(dot) = t[..end].iter().rposition(|b| *b == b'.') else { continue };
        let ext = &t[dot + 1..end];
        if ext.is_empty() || !ext.iter().all(u8::is_ascii_alphanumeric) {
            continue;
        }
        let ext = String::from_utf8_lossy(ext).to_ascii_lowercase();
        if !out.contains(&ext) {
            out.push(ext);
        }
    }
    out
}

fn verdict(v: u8) -> Verdict {
    if v == VERDICT_DENIED { Verdict::Denied } else { Verdict::Allowed }
}

fn net(r: &RawEvent) -> Option<NetEvent> {
    let (family, addr) = match r.family {
        AF_INET => (Family::Inet, IpAddr::V4(Ipv4Addr::new(r.addr[0], r.addr[1], r.addr[2], r.addr[3]))),
        AF_INET6 => (Family::Inet6, IpAddr::V6(Ipv6Addr::from(r.addr))),
        _ => return None,
    };
    let proto = match r.proto {
        IPPROTO_TCP => Proto::Tcp,
        IPPROTO_UDP => Proto::Udp,
        p => Proto::Other(p),
    };
    Some(NetEvent { family, addr, port: r.port, proto, verdict: verdict(r.verdict), other_net_ns: r.other_netns != 0, suppressed: r.suppressed, rate_limited: r.rate_first != 0 })
}

fn image(i: &RawImage) -> Image {
    let len = usize::from(i.path_len).min(i.path.len());
    Image {
        path: String::from_utf8_lossy(&i.path[..len]).into_owned(),
        path_truncated: i.path_truncated != 0,
        file: file_key(&i.file),
        flags: file_flags(i.flags),
    }
}

fn file_flags(f: u8) -> FileFlags {
    FileFlags {
        unlinked: f & FLAG_UNLINKED != 0,
        memfd: f & FLAG_MEMFD != 0,
        other_mnt_ns: f & FLAG_OTHER_MNTNS != 0,
        sandbox: f & FLAG_SANDBOX != 0,
    }
}

/// The first `argc` strings of `bytes`, and whether some are missing.
fn only_argv(bytes: &[u8], argc: u32) -> (&[u8], bool) {
    if argc == 0 || bytes.is_empty() {
        return (&[], argc != 0);
    }
    let end = bytes.iter().enumerate().filter(|(_, b)| **b == 0).nth(argc as usize - 1);
    end.map_or((bytes, true), |(i, _)| (&bytes[..=i], false))
}

/// NUL-separated argv bytes → arguments (lossy UTF-8). A trailing NUL ends
/// the last argument; a missing one means the last argument was cut.
pub fn split_argv(bytes: &[u8]) -> Vec<String> {
    let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    if bytes.is_empty() {
        return Vec::new();
    }
    bytes.split(|&b| b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect()
}

/// Converts one ring-buffer record of any kind.
pub fn record_to_event(bytes: &[u8], seq: u64) -> Option<Event> {
    match bytes.first()? {
        &KIND_EXEC | &KIND_SNAPSHOT => exec_to_event(&RawExecRecord::from_bytes(bytes)?, seq),
        &KIND_FORK | &KIND_EXIT => task_to_event(&RawTaskRecord::from_bytes(bytes)?, seq),
        &KIND_NET_PAYLOAD => payload_to_event(&RawPayloadRecord::from_bytes(bytes)?, seq),
        _ => to_event(&RawEvent::from_bytes(bytes)?, seq),
    }
}

fn stdio(kind: u8) -> Stdio {
    match kind {
        IO_TTY => Stdio::Tty,
        IO_FILE => Stdio::File,
        IO_PIPE => Stdio::Pipe,
        IO_DEVICE => Stdio::Device,
        IO_LOCAL => Stdio::Local,
        IO_LOOPBACK => Stdio::Loopback,
        IO_NET => Stdio::Net,
        _ => Stdio::Unknown,
    }
}

pub fn task_to_event(r: &RawTaskRecord, seq: u64) -> Option<Event> {
    let kind = match r.kind {
        KIND_FORK => EventKind::Fork(ForkEvent { child: ProcessKey { pid: r.child_tgid, start_time_ns: r.child_start_ns }, shares: r.shares != 0 }),
        KIND_EXIT => EventKind::Exit(ExitEvent { exit_code: r.exit_code }),
        _ => return None,
    };
    Some(Event {
        schema: SCHEMA_VERSION.to_string(),
        seq,
        boot_ns: r.boot_ns,
        process: ProcessRef {
            pid: r.tgid,
            tid: r.tid,
            start_time_ns: r.start_time_ns,
            uid: r.uid,
            gid: r.gid,
            cgroup_id: r.cgroup_id,
            comm: c_string(&r.comm),
        },
        kind,
    })
}

pub fn exec_to_event(r: &RawExecRecord, seq: u64) -> Option<Event> {
    let argv_len = usize::from(r.argv_len).min(r.argv.len());
    let parent = ProcessKey { pid: r.parent_tgid, start_time_ns: r.parent_start_ns };
    let (args, cut) = match r.kind {
        // Cut before anything else sees it: the environment holds secrets.
        KIND_EXEC => only_argv(&r.argv[..argv_len], r.argc),
        _ => (&r.argv[..argv_len], r.argv_truncated != 0),
    };
    let argv = split_argv(args);
    let kind = match r.kind {
        KIND_EXEC => EventKind::Exec(ExecEvent {
            filename: c_string(&r.filename),
            image: image(&r.image),
            interpreter: (r.has_interp != 0).then(|| image(&r.interp)),
            argv,
            argv_truncated: cut,
            parent,
            verdict: verdict(r.verdict),
            stdin: stdio(r.in_kind),
            stdout: stdio(r.out_kind),
        }),
        KIND_SNAPSHOT => EventKind::Snapshot(SnapshotEvent {
            parent,
            image: image(&r.image),
            argv,
            argv_truncated: cut,
        }),
        _ => return None,
    };
    Some(Event {
        schema: SCHEMA_VERSION.to_string(),
        seq,
        boot_ns: r.boot_ns,
        process: ProcessRef {
            pid: r.tgid,
            tid: r.tid,
            start_time_ns: r.start_time_ns,
            uid: r.uid,
            gid: r.gid,
            cgroup_id: r.cgroup_id,
            comm: c_string(&r.comm),
        },
        kind,
    })
}

/// A DNS query or TLS ClientHello; None when the bytes are neither.
pub fn payload_to_event(p: &RawPayloadRecord, seq: u64) -> Option<Event> {
    let addr = net(&p.ev)?.addr;
    let kind = match p.what {
        PAYLOAD_DNS => {
            let q = if p.ev.proto == IPPROTO_TCP { crate::netparse::parse_dns_tcp(p.payload()) } else { crate::netparse::parse_dns_query(p.payload()) }?;
            EventKind::Dns(DnsEvent { name: q.name, qtype: q.qtype, server: addr, port: p.ev.port })
        }
        PAYLOAD_TLS => {
            let h = crate::netparse::parse_client_hello(p.payload())?;
            let alpn = h.alpn.first().map(|a| a.iter().map(|&b| if b.is_ascii_graphic() { (b as char).to_string() } else { format!("\\x{b:02x}") }).collect());
            let ja4 = h.complete.then(|| crate::netparse::ja4(&h));
            EventKind::Tls(TlsEvent { sni: h.sni, alpn, ja4, addr, port: p.ev.port, truncated: p.cut != 0 || !h.complete })
        }
        _ => return None,
    };
    Some(wrap(&p.ev, kind, seq))
}

fn wrap(r: &RawEvent, kind: EventKind, seq: u64) -> Event {
    Event {
        schema: SCHEMA_VERSION.to_string(),
        seq,
        boot_ns: r.boot_ns,
        process: ProcessRef {
            pid: r.tgid,
            tid: r.tid,
            start_time_ns: r.start_time_ns,
            uid: r.uid,
            gid: r.gid,
            cgroup_id: r.cgroup_id,
            comm: c_string(&r.comm),
        },
        kind,
    }
}

/// Converts one non-exec kernel record; `None` for unknown kinds or malformed network records.
pub fn to_event(r: &RawEvent, seq: u64) -> Option<Event> {
    let kind = match r.kind {
        KIND_CONNECT => EventKind::Connect(net(r)?),
        KIND_BIND => EventKind::Bind(net(r)?),
        KIND_LISTEN => EventKind::Listen(net(r)?),
        KIND_LISTENER => EventKind::Listener(net(r)?),
        KIND_RAW_SOCKET => EventKind::RawSocket(RawSocketEvent { socket_family: r.family, sock_type: r.port, protocol: r.proto }),
        KIND_SOCKET_FILTER => EventKind::SocketFilter(SocketFilterEvent { socket_family: r.family, optname: u32::from(r.port) }),
        KIND_FILE_IDENTITY => EventKind::FileIdentity(FileIdentityEvent { file: file_key(&r.file) }),
        // The watch entry id and the child's name; `watch::Watcher::enrich` names them.
        KIND_TAMPER => EventKind::Tamper(TamperEvent {
            op: match r.family {
                TAMPER_SIGNAL => TamperOp::Signal,
                TAMPER_PTRACE => TamperOp::Ptrace,
                TAMPER_BPF => TamperOp::Bpf,
                TAMPER_CGROUP => TamperOp::Cgroup,
                TAMPER_LIMIT => TamperOp::Limit,
                _ => return None,
            },
            target_pid: if r.family == TAMPER_BPF { 0 } else { r.suppressed },
            detail: if r.family == TAMPER_BPF { r.suppressed } else { u32::from(r.port) },
        }),
        KIND_MAP_DENIED => EventKind::MapDenied(MapDeniedEvent { file: file_key(&r.file), name: c_string(&r.filename) }),
        KIND_FILE_CHURN => EventKind::FileChurn(FileChurnEvent { files: r.suppressed, kinds: kinds(&r.filename[..CHURN_TAILS * 8]), apart: r.family == 1 }),
        KIND_MODULE_LOAD => EventKind::ModuleLoad(ModuleLoadEvent {
            image: (r.family == 1).then(|| Image {
                path: c_string(&r.filename),
                path_truncated: r.proto != 0,
                file: file_key(&r.file),
                flags: file_flags(r.port as u8),
            }),
        }),
        KIND_PRIVILEGE_JUMP => EventKind::PrivilegeJump(PrivilegeJumpEvent { from_uid: r.suppressed }),
        KIND_MEMORY_ACCESS => EventKind::MemoryAccess(MemoryAccessEvent {
            target: ProcessKey { pid: r.suppressed, start_time_ns: u64::from_ne_bytes(r.addr[..8].try_into().expect("8 bytes")) },
        }),
        KIND_CGROUP => {
            let path = c_string(&r.filename);
            // Cut names are left to core's own look.
            if path.len() + 1 >= r.filename.len() || !path.starts_with('/') {
                return None;
            }
            EventKind::Cgroup(CgroupEvent { path })
        }
        KIND_BPF_LOAD => EventKind::BpfLoad(BpfLoadEvent { prog_type: r.port, name: c_string(&r.filename[..16]) }),
        KIND_FILE_ACCESS => EventKind::FileAccess(FileAccessEvent {
            file: file_key(&r.file),
            path: if r.family == 1 { c_string(&r.filename) } else { String::new() },
            class: format!("#{}", r.port),
            write: r.proto != 0,
            op: match r.proto {
                FILE_OP_RENAME => FileOp::Rename,
                FILE_OP_LINK => FileOp::Link,
                FILE_OP_SYMLINK => FileOp::Symlink,
                FILE_OP_MKDIR => FileOp::Mkdir,
                FILE_OP_RIGHTS => FileOp::Rights,
                _ => FileOp::Open,
            },
            denied: r.verdict == VERDICT_DENIED,
        }),
        _ => return None,
    };
    Some(Event {
        schema: SCHEMA_VERSION.to_string(),
        seq,
        boot_ns: r.boot_ns,
        process: ProcessRef {
            pid: r.tgid,
            tid: r.tid,
            start_time_ns: r.start_time_ns,
            uid: r.uid,
            gid: r.gid,
            cgroup_id: r.cgroup_id,
            comm: c_string(&r.comm),
        },
        kind,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn raw(kind: u8) -> RawEvent {
        let mut r = RawEvent::zeroed();
        r.kind = kind;
        r.tgid = 10;
        r.tid = 11;
        r.uid = 1000;
        r.gid = 1000;
        r.cgroup_id = 7;
        r.start_time_ns = 5;
        r.boot_ns = 99;
        r.comm[..4].copy_from_slice(b"bash");
        r
    }

    fn exec_raw() -> RawExecRecord {
        let mut r = RawExecRecord::zeroed();
        r.kind = KIND_EXEC;
        r.tgid = 10;
        r.tid = 11;
        r.parent_tgid = 9;
        r.parent_start_ns = 4;
        r.start_time_ns = 5;
        r.boot_ns = 99;
        r.comm[..4].copy_from_slice(b"bash");
        r.filename[..6].copy_from_slice(b"./true");
        r.image.file = RawFileKey { dev: 2049, generation: 7, ino: 42, ctime_sec: 1, ctime_nsec: 2, subvol: 0 };
        r.image.path[..13].copy_from_slice(b"/usr/bin/true");
        r.image.path_len = 13;
        r.image.flags = FLAG_UNLINKED;
        let argv = b"true\0a b\0\xff\x1b\0";
        r.argv[..argv.len()].copy_from_slice(argv);
        r.argv_len = argv.len() as u16;
        r.argc = 3;
        r.in_kind = IO_NET;
        r.out_kind = IO_TTY;
        r
    }

    fn bytes_of<T>(v: &T) -> Vec<u8> {
        // SAFETY: test-only view of plain data.
        unsafe { std::slice::from_raw_parts((v as *const T).cast::<u8>(), std::mem::size_of::<T>()) }.to_vec()
    }

    fn payload(what: u8, port: u16, data: &[u8]) -> Vec<u8> {
        let mut r = RawPayloadRecord::zeroed();
        r.ev = raw(KIND_NET_PAYLOAD);
        r.ev.family = 2;
        r.ev.proto = if what == PAYLOAD_DNS { 17 } else { 6 };
        r.ev.port = port;
        r.ev.addr[..4].copy_from_slice(&[10, 0, 0, 53]);
        r.what = what;
        r.size = data.len() as u32;
        r.len = data.len() as u16;
        r.data[..data.len()].copy_from_slice(data);
        bytes_of(&r)
    }

    #[test]
    fn dns_and_tls_payloads_become_name_events() {
        let q = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'a', b'p', b'i', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1];
        let EventKind::Dns(d) = record_to_event(&payload(PAYLOAD_DNS, 53, &q), 1).unwrap().kind else { panic!("not dns") };
        assert_eq!((d.name.as_str(), d.qtype, d.port), ("api.com", 1, 53));
        assert_eq!(d.server.to_string(), "10.0.0.53");
        // Over TCP: its length in front, or sent before it by itself.
        let tcp = |d: &[u8]| {
            let mut b = payload(PAYLOAD_DNS, 53, d);
            b[std::mem::offset_of!(RawEvent, proto)] = 6;
            record_to_event(&b, 1).map(|e| e.kind)
        };
        let long = [&[0, q.len() as u8][..], &q].concat();
        for d in [&q[..], &long, &[&long[..], &long].concat()] {
            assert!(matches!(tcp(d), Some(EventKind::Dns(d)) if d.name == "api.com"), "{d:?}");
        }
        assert!(tcp(b"GET / HTTP/1.1\r\nHost: x\r\n").is_none());
        // A ClientHello without extensions: no SNI, a JA4 all the same.
        let mut body = vec![3u8, 3];
        body.extend([0u8; 32]);
        body.push(0);
        body.extend([0, 2, 0x13, 0x01, 1, 0, 0, 0]);
        let mut hs = vec![1u8, 0, 0, body.len() as u8];
        hs.extend(body);
        let mut rec = vec![0x16, 3, 1, 0, hs.len() as u8];
        rec.extend(hs);
        let EventKind::Tls(t) = record_to_event(&payload(PAYLOAD_TLS, 443, &rec), 1).unwrap().kind else { panic!("not tls") };
        assert_eq!((t.sni.clone(), t.port, t.truncated), (None, 443, false));
        assert!(t.ja4.as_deref().unwrap().starts_with("t12i0100"));
        assert!(record_to_event(&payload(PAYLOAD_TLS, 443, b"GET / HTTP/1.1"), 1).is_none());
        // Review 1E C1: the kernel sends only header + payload bytes.
        let full = payload(PAYLOAD_DNS, 53, &q);
        let short = &full[..std::mem::size_of::<RawEvent>() + 8 + q.len()];
        assert!(matches!(record_to_event(short, 1).unwrap().kind, EventKind::Dns(_)));
        assert!(record_to_event(&full[..100], 1).is_none());
    }

    #[test]
    fn churn_names_the_kinds_of_files_once() {
        let mut r = raw(KIND_FILE_CHURN);
        r.suppressed = 20;
        for (i, t) in [&b"ort.DOCX"[..], b"a.jpg\0\0\0", b"b.jpg\0\0\0", b"noending", b"Makefile", b"x.\0\0\0\0\0\0", b"/../\xff.p"].iter().enumerate() {
            r.filename[i * 8..i * 8 + t.len()].copy_from_slice(t);
        }
        let EventKind::FileChurn(c) = record_to_event(&bytes_of(&r), 1).unwrap().kind else { panic!("not file_churn") };
        assert_eq!((c.files, c.kinds, c.apart), (20, vec!["docx".to_string(), "jpg".into(), "p".into()], false));
        r.family = 1;
        let EventKind::FileChurn(c) = record_to_event(&bytes_of(&r), 1).unwrap().kind else { panic!("not file_churn") };
        assert!(c.apart);
    }

    #[test]
    fn a_memory_access_names_the_other_process() {
        let mut r = raw(KIND_MEMORY_ACCESS);
        r.suppressed = 77;
        r.addr[..8].copy_from_slice(&1234u64.to_ne_bytes());
        let EventKind::MemoryAccess(m) = record_to_event(&bytes_of(&r), 1).unwrap().kind else { panic!("not memory_access") };
        assert_eq!(m.target, ProcessKey { pid: 77, start_time_ns: 1234 });
    }

    #[test]
    fn a_module_from_memory_has_no_file() {
        let mut r = raw(KIND_MODULE_LOAD);
        r.family = 0;
        let EventKind::ModuleLoad(m) = record_to_event(&bytes_of(&r), 1).unwrap().kind else { panic!("not module_load") };
        assert!(m.image.is_none());
        r.family = 1;
        r.proto = 0;
        r.filename = [0; 248];
        r.filename[..8].copy_from_slice(b"/tmp/a.k");
        let EventKind::ModuleLoad(m) = record_to_event(&bytes_of(&r), 1).unwrap().kind else { panic!("not module_load") };
        assert_eq!(m.image.unwrap().path, "/tmp/a.k");
    }

    #[test]
    fn refused_mappings_name_the_file() {
        let mut r = raw(KIND_MAP_DENIED);
        r.file.ino = 42;
        r.filename[..6].copy_from_slice(b"lib.so");
        let EventKind::MapDenied(m) = record_to_event(&bytes_of(&r), 1).unwrap().kind else { panic!("not map_denied") };
        assert_eq!((m.file.ino, m.name.as_str()), (42, "lib.so"));
    }

    #[test]
    fn tamper_names_the_target_and_the_signal() {
        let mut r = raw(KIND_TAMPER);
        r.family = 1;
        r.port = 9;
        r.suppressed = 4242;
        let EventKind::Tamper(t) = record_to_event(&bytes_of(&r), 1).unwrap().kind else { panic!("not tamper") };
        assert_eq!((t.op, t.target_pid, t.detail), (TamperOp::Signal, 4242, 9));
        r.family = 2;
        r.port = 2;
        let EventKind::Tamper(t) = record_to_event(&bytes_of(&r), 1).unwrap().kind else { panic!("not tamper") };
        assert_eq!(t.op, TamperOp::Ptrace);
        r.family = 3;
        r.port = 1;
        r.suppressed = 77;
        let EventKind::Tamper(t) = record_to_event(&bytes_of(&r), 1).unwrap().kind else { panic!("not tamper") };
        assert_eq!((t.op, t.target_pid, t.detail), (TamperOp::Bpf, 0, 77));
        r.family = 7;
        assert!(record_to_event(&bytes_of(&r), 1).is_none(), "unknown op");
    }

    #[test]
    fn connect_carries_the_suppressed_count() {
        let mut r = raw(KIND_CONNECT);
        r.family = 2;
        r.proto = 6;
        r.port = 443;
        r.suppressed = 1234;
        r.rate_first = 1;
        let EventKind::Connect(n) = record_to_event(&bytes_of(&r), 1).unwrap().kind else { panic!("not connect") };
        assert_eq!(n.suppressed, 1234);
        assert!(n.rate_limited);
    }

    #[test]
    fn exec_record_converts_image_argv_and_parent() {
        let ev = record_to_event(&bytes_of(&exec_raw()), 3).unwrap();
        assert_eq!(ev.schema, SCHEMA_VERSION);
        assert_eq!(ev.seq, 3);
        assert_eq!(ev.process.pid, 10);
        let EventKind::Exec(e) = ev.kind else { panic!("not exec") };
        assert_eq!(e.filename, "./true");
        assert_eq!(e.image.path, "/usr/bin/true");
        assert_eq!(e.image.file.ino, 42);
        assert!(e.image.flags.unlinked && !e.image.flags.memfd);
        assert_eq!(e.interpreter, None);
        assert_eq!((e.stdin, e.stdout), (Stdio::Net, Stdio::Tty));
        assert_eq!(e.argv, vec!["true".to_string(), "a b".into(), "\u{fffd}\u{1b}".into()]);
        assert_eq!(e.parent, ProcessKey { pid: 9, start_time_ns: 4 });
    }

    #[test]
    fn exec_record_with_interpreter() {
        let mut r = exec_raw();
        r.has_interp = 1;
        r.interp.path[..8].copy_from_slice(b"/bin/sh!");
        r.interp.path_len = 7;
        let EventKind::Exec(e) = record_to_event(&bytes_of(&r), 1).unwrap().kind else { panic!() };
        assert_eq!(e.interpreter.unwrap().path, "/bin/sh");
    }

    #[test]
    fn oversized_lengths_are_clamped() {
        let mut r = exec_raw();
        r.image.path_len = u16::MAX;
        r.argv_len = u16::MAX;
        let EventKind::Exec(e) = record_to_event(&bytes_of(&r), 1).unwrap().kind else { panic!() };
        assert_eq!(e.image.path.len(), 512);
    }

    #[test]
    fn argv_without_trailing_nul_keeps_cut_argument() {
        assert_eq!(split_argv(b"a\0bc"), vec!["a".to_string(), "bc".into()]);
        assert!(split_argv(b"").is_empty());
    }

    /// The kernel side copies from the start of argv; the environment follows.
    #[test]
    fn the_environment_never_reaches_an_event() {
        let args = |argc, argv: &[u8]| {
            let mut r = exec_raw();
            r.argv = [0; ARGV_MAX];
            r.argv[..argv.len()].copy_from_slice(argv);
            r.argv_len = argv.len() as u16;
            r.argc = argc;
            let EventKind::Exec(e) = record_to_event(&bytes_of(&r), 1).unwrap().kind else { panic!() };
            (e.argv, e.argv_truncated)
        };
        assert_eq!(args(2, b"a\0\0TOKEN=x\0"), (vec!["a".to_string(), "".into()], false));
        assert_eq!(args(1, b"a\0"), (vec!["a".to_string()], false));
        assert_eq!(args(0, b"TOKEN=x\0"), (vec![], false));
        assert_eq!(args(3, b"a\0bc\0de"), (vec!["a".to_string(), "bc".into(), "de".into()], true), "cut in the third");
    }

    #[test]
    fn snapshot_record_converts() {
        let mut r = exec_raw();
        r.kind = KIND_SNAPSHOT;
        let EventKind::Snapshot(s) = record_to_event(&bytes_of(&r), 1).unwrap().kind else { panic!("not snapshot") };
        assert_eq!(s.image.path, "/usr/bin/true");
        assert_eq!(s.parent, ProcessKey { pid: 9, start_time_ns: 4 });
        assert_eq!(s.argv[0], "true");
    }

    #[test]
    fn fork_and_exit_records_convert() {
        let mut r = RawTaskRecord::zeroed();
        r.kind = KIND_FORK;
        r.tgid = 10;
        r.start_time_ns = 5;
        r.child_tgid = 11;
        r.child_start_ns = 6;
        let ev = record_to_event(&bytes_of(&r), 1).unwrap();
        assert_eq!(ev.process.key(), ProcessKey { pid: 10, start_time_ns: 5 });
        assert_eq!(ev.kind, EventKind::Fork(ForkEvent { child: ProcessKey { pid: 11, start_time_ns: 6 }, shares: false }));
        r.kind = KIND_EXIT;
        r.exit_code = 256;
        assert_eq!(record_to_event(&bytes_of(&r), 2).unwrap().kind, EventKind::Exit(ExitEvent { exit_code: 256 }));
    }

    #[test]
    fn short_exec_record_is_none() {
        assert!(record_to_event(&[KIND_EXEC; 100], 1).is_none());
    }

    #[test]
    fn ipv4_connect_converts() {
        let mut r = raw(KIND_CONNECT);
        r.family = AF_INET;
        r.port = 4444;
        r.proto = IPPROTO_TCP;
        r.addr[..4].copy_from_slice(&[203, 0, 113, 7]);
        let EventKind::Connect(n) = to_event(&r, 1).unwrap().kind else { panic!("not connect") };
        assert_eq!(n.family, Family::Inet);
        assert_eq!(n.addr, "203.0.113.7".parse::<IpAddr>().unwrap());
        assert_eq!(n.port, 4444);
        assert_eq!(n.proto, Proto::Tcp);
    }

    #[test]
    fn ipv6_bind_converts() {
        let mut r = raw(KIND_BIND);
        r.family = AF_INET6;
        r.port = 8080;
        r.proto = IPPROTO_UDP;
        r.verdict = VERDICT_DENIED;
        r.addr[15] = 1;
        let EventKind::Bind(n) = to_event(&r, 1).unwrap().kind else { panic!("not bind") };
        assert_eq!(n.family, Family::Inet6);
        assert_eq!(n.addr, "::1".parse::<IpAddr>().unwrap());
        assert_eq!(n.proto, Proto::Udp);
        assert_eq!(n.verdict, Verdict::Denied);
    }

    #[test]
    fn unknown_kind_is_none() {
        assert!(to_event(&raw(200), 1).is_none());
    }

    #[test]
    fn filename_without_nul_is_truncated_safely() {
        let mut r = exec_raw();
        r.filename = [b'a'; 256];
        let EventKind::Exec(e) = record_to_event(&bytes_of(&r), 1).unwrap().kind else { panic!("not exec") };
        assert_eq!(e.filename.len(), 256);
    }
}
