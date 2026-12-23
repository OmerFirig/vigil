/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Structures shared between the eBPF programs and user space.
 * Mirrored in Rust by crates/vigil-ebpf-common (tests pin the layout). */
#ifndef VIGIL_H
#define VIGIL_H

#define VIGIL_KIND_EXEC 1
#define VIGIL_KIND_CONNECT 2
#define VIGIL_KIND_BIND 3
#define VIGIL_KIND_FILE_IDENTITY 4
#define VIGIL_KIND_SNAPSHOT 5 /* struct vigil_exec_record, from the task iterator */
#define VIGIL_KIND_FORK 6     /* struct vigil_task_record */
#define VIGIL_KIND_EXIT 7     /* struct vigil_task_record */
#define VIGIL_KIND_LISTEN 8   /* struct vigil_event: family, port, proto, addr */
#define VIGIL_KIND_RAW_SOCKET 9    /* struct vigil_event: family, port = type, proto = protocol */
#define VIGIL_KIND_SOCKET_FILTER 10 /* struct vigil_event: family, port = optname */
#define VIGIL_KIND_LISTENER 11 /* struct vigil_event from the task_file iterator */
/* struct vigil_event: file = opened file, port = watch class, proto = open mode
 * (O_ACCMODE), family = 1 when the watched object is the parent directory,
 * filename = the file's name (directory matches only). */
#define VIGIL_KIND_FILE_ACCESS 12
/* struct vigil_payload_record: the first bytes of a DNS query or TLS ClientHello. */
#define VIGIL_KIND_NET_PAYLOAD 13
/* struct vigil_event: an executable mapping of a denied file was refused
 * (ld.so /path, LD_PRELOAD, dlopen, mprotect); file = key, filename = name. */
#define VIGIL_KIND_MAP_DENIED 14
/* struct vigil_event: a signal or ptrace access to a protected Vigil daemon
 * was refused (self-protection). family = VIGIL_TAMPER_*, port = signal
 * number or ptrace mode, suppressed = the daemon's tgid. */
#define VIGIL_KIND_TAMPER 15
/* struct vigil_event: suppressed = files destroyed, filename = name tails
 * (VIGIL_CHURN_TAILS x 8 bytes); the process is the one counted, which may
 * be the parent of the current one (tid 0, comm empty) */
#define VIGIL_KIND_FILE_CHURN 16
/* struct vigil_event: family 1 = from a file (file, filename = its path,
 * port = VIGIL_FLAG_*, proto 1 = path cut), 0 = from memory */
#define VIGIL_KIND_MODULE_LOAD 17
/* struct vigil_event: suppressed = the user the thread should have */
#define VIGIL_KIND_PRIVILEGE_JUMP 18
/* struct vigil_event: suppressed = target tgid, addr[0..8] = its start time */
#define VIGIL_KIND_MEMORY_ACCESS 19
/* struct vigil_event: port = program type, filename = program name */
#define VIGIL_KIND_BPF_LOAD 20
/* A new cgroup: cgroup_id is its own, filename its path. */
#define VIGIL_KIND_CGROUP 21
#define VIGIL_TAMPER_SIGNAL 1
#define VIGIL_TAMPER_PTRACE 2
#define VIGIL_TAMPER_CGROUP 4 /* port = 0: a control file opened for writing; 1: moved (not refused) */
#define VIGIL_TAMPER_LIMIT 5 /* port = 1 rlimit, 2 scheduler, 3 nice, 4 io priority */
#define VIGIL_TAMPER_BPF 3 /* port = VIGIL_OWN_*, suppressed = the object's id */

/* OWN map: Vigil's own BPF objects (filled with --self-protect). */
#define VIGIL_OWN_MAP 1
#define VIGIL_OWN_LINK 2
struct vigil_own_key {
	__u32 kind;
	__u32 id;
};
#define VIGIL_PAYLOAD_MAX 2048
#define VIGIL_PAYLOAD_DNS 1
#define VIGIL_PAYLOAD_TLS 2

#define VIGIL_VERDICT_ALLOWED 0
#define VIGIL_VERDICT_DENIED 1

#define VIGIL_PATH_MAX 512   /* bytes of a kernel-resolved path */
#define VIGIL_PATH_DEPTH 32  /* dentry components walked */
#define VIGIL_ARGV_MAX 1024  /* bytes of NUL-separated argv */

#define VIGIL_FLAG_UNLINKED 1 /* i_nlink == 0 */
#define VIGIL_FLAG_MEMFD 2    /* memfd_create() file */
#define VIGIL_FLAG_OTHER_MNTNS 4 /* exec'd from a mount namespace other than PID 1's:
                                  * the path may be a bind-mount disguise */
#define VIGIL_FLAG_SANDBOX 8     /* with OTHER_MNTNS: initial user namespace and
                                  * PID 1's root (a systemd service sandbox) */

/* Kernel identity of a file. Used as a hash-map key: no implicit padding. */
struct vigil_file_key {
	__u32 dev;        /* inode->i_sb->s_dev (kernel encoding) */
	__u32 generation; /* inode->i_generation */
	__u64 ino;
	__s64 ctime_sec;
	__u32 ctime_nsec;
	__u32 subvol;     /* btrfs subvolume (low 32 bits of its id); 0 elsewhere */
};

/* Offsets inside btrfs (a module: no CO-RE), set by the sensor from BTF. */
struct vigil_btrfs_layout {
	__u32 ready;
	__u32 vfs_inode; /* btrfs_inode.vfs_inode */
	__u32 root;      /* btrfs_inode.root */
	__u32 root_key;  /* btrfs_root.root_key.objectid */
};

/* WATCH map: files (or directories, VIGIL_WATCH_DIR: their direct
 * children) whose opens are reported once per process. */
#define VIGIL_WATCH_DIR 1
#define VIGIL_WATCH_WRITE 2 /* only changes count, not reads */
#define VIGIL_WATCH_NAMES 4 /* a directory where the names in WATCH_NAMES count */
#define VIGIL_WATCH_RENAMES 8 /* WATCH_NAMES: reads count, and files renamed there too */
/* Bits 8 to 11 of the flags: the guard (1 to 15) of files that only some
 * programs may open; 0: nobody is refused. */
#define VIGIL_WATCH_GUARD(flags) (((flags) >> 8) & 15)
#define VIGIL_WATCH_NAME_MAX 64
#define VIGIL_WATCH_KNOBS 65000 /* class ids: this + index in watch::KNOBS */
#define VIGIL_WATCH_INPUT 65100 /* /dev/input/event*; the event has the name */
#define VIGIL_WATCH_CAMERA 65101 /* a video4linux device */
#define VIGIL_WATCH_DISK 65104   /* a block device opened for writing; file.dev is its number */
#define VIGIL_WATCH_LIBRARY 65105 /* mapped as code, from below a directory everybody can write to; the event has the path */
#define VIGIL_WATCH_SETUID 65102 /* a file that now runs as root; the event has the path */
#define VIGIL_WATCH_CAPS 65103   /* a file that got capabilities; path inside its file system */

/* How a watched file was reached: 0-2 are open()'s access modes. */
#define VIGIL_FILE_OP_RENAME 8
#define VIGIL_FILE_OP_LINK 9
#define VIGIL_FILE_OP_SYMLINK 10
#define VIGIL_FILE_OP_MKDIR 11
#define VIGIL_FILE_OP_RIGHTS 12

struct vigil_watch_key {
	__u32 dev;
	__u32 generation;
	__u64 ino;
	__u32 subvol;
	__u32 _pad; /* always 0 */
};

#define VIGIL_CHURN_TAILS 16

/* CHURN map: files a process read and then destroyed. */
struct vigil_churn {
	__u64 start_ns;
	__u32 count;
	__u32 apart; /* of these, destroyed in bulk by a child that did not read them */
	char tails[VIGIL_CHURN_TAILS][8]; /* last 8 bytes of the names */
};

/* CREDS map key: one thread. */
struct vigil_thread_key {
	__u64 start_ns;
	__u32 pid;
	__u32 _pad;
};

/* MEMORY_SEEN map key: who read whose memory. */
struct vigil_pair_key {
	__u32 from;
	__u32 to;
};

struct vigil_read_key {
	__u64 ino;
	__u32 dev;
	__u32 subvol;
	__u32 tgid;
	__u32 _pad;
};

struct vigil_watch_name {
	struct vigil_watch_key dir;
	char name[VIGIL_WATCH_NAME_MAX]; /* NUL-padded */
};

struct vigil_watch_value {
	__u16 class;
	__u16 flags;
};

/* A program as the guard knows it: the directory its file is in and the
 * FNV-1a hash of its name. Not its inode, which every update changes, and
 * not its path, which a mount namespace can fake. */
struct vigil_program {
	struct vigil_watch_key dir;
	__u64 name;
};

/* READERS map: what a program may open. Bit g: files of guard g; bit
 * 16 + g: also the programs it starts, three generations deep. */
struct vigil_reader {
	__u64 ino; /* only this very file; 0: whatever has the name */
	__u32 may;
	__u32 _pad;
};

/* GUARD_CTL map. */
struct vigil_guard_ctl {
	/* Guards that refuse now, by bit. A class keeps its number, so what
	 * the maps know stays right when a guard is switched on or off. */
	__u32 active;
	__u32 _pad;
	__u64 loaded_ns; /* CLOCK_BOOTTIME; older processes are not refused: nobody saw them start */
	__u64 until_ns;  /* CLOCK_MONOTONIC; the guard ends by itself when core no longer renews it */
};

/* WATCH_IDENT map: the sensor learns a watched file's key synchronously
 * (no ring buffer): it sets tid, opens the file, reads key when done. */
struct vigil_ident {
	__u32 tid;
	__u32 done;
	struct vigil_file_key key;
};

struct vigil_seen_key {
	__u32 tgid;
	__u32 dev;
	__u64 start_time_ns;
	__u64 ino;
	__u32 subvol;
	__u32 _pad; /* always 0 */
};

struct vigil_event {
	__u8 kind;
	__u8 verdict;
	__u16 family;
	__u16 port;       /* host byte order */
	__u16 proto;      /* IPPROTO_* */
	__u32 tgid;
	__u32 tid;
	__u32 uid;
	__u32 gid;
	__u64 cgroup_id;
	__u64 start_time_ns; /* group leader start_boottime */
	__u64 boot_ns;       /* bpf_ktime_get_boot_ns() */
	char comm[16];
	struct vigil_file_key file;
	__u8 addr[16];
	__u8 other_netns; /* socket in a network namespace other than PID 1's */
	__u8 rate_first; /* first event of this process over its rate limit in this flood */
	__u8 _pad2[2];
	__u32 suppressed; /* connects dropped by the rate limit since the last reported one */
	char filename[248];
};

/* An executed file: kernel key plus the path built from its dentry chain.
 * path[0..path_len) is the path, not NUL-terminated. */
struct vigil_image {
	struct vigil_file_key file;
	__u16 path_len;
	__u8 flags;          /* VIGIL_FLAG_* */
	__u8 path_truncated; /* deeper than VIGIL_PATH_DEPTH or longer than VIGIL_PATH_MAX */
	__u32 _pad;
	char path[VIGIL_PATH_MAX];
};

#define VIGIL_IO_UNKNOWN 0
#define VIGIL_IO_TTY 1
#define VIGIL_IO_FILE 2
#define VIGIL_IO_PIPE 3
#define VIGIL_IO_DEVICE 4   /* /dev/null and other devices */
#define VIGIL_IO_LOCAL 5    /* a socket that is not a network connection */
#define VIGIL_IO_LOOPBACK 6 /* a connection to this machine */
#define VIGIL_IO_NET 7      /* a connection to another machine */

/* VIGIL_KIND_EXEC record. Allowed execs are reported after success
 * (bprm_committed_creds), denied ones from bprm_check_security. */
struct vigil_exec_record {
	__u8 kind;
	__u8 verdict;
	__u8 has_interp;
	__u8 argv_truncated;
	__u16 argv_len;
	__u8 in_kind;  /* VIGIL_IO_*: what fd 0 is */
	__u8 out_kind; /* fd 1 */
	__u32 tgid;
	__u32 tid;
	__u32 uid;
	__u32 gid;
	__u32 parent_tgid;
	__u32 argc; /* exec: argv may be followed by the environment, cut after this many strings */
	__u64 cgroup_id;
	__u64 start_time_ns;
	__u64 parent_start_ns;
	__u64 boot_ns;
	char comm[16];
	struct vigil_image image;  /* script or binary */
	struct vigil_image interp; /* interpreter of a #! script (has_interp) */
	char filename[256];        /* as passed to execve: untrusted */
	char argv[VIGIL_ARGV_MAX];
};

/* VIGIL_KIND_FORK / VIGIL_KIND_EXIT record; process fields are the current task. */
struct vigil_task_record {
	__u8 kind;
	__u8 shares; /* fork: one memory or one descriptor table with the parent */
	__u8 _pad0[2];
	__u32 tgid;
	__u32 tid;
	__u32 uid;
	__u32 gid;
	__u32 child_tgid;  /* fork */
	__s32 exit_code;   /* exit: raw wait status */
	__u32 _pad1;
	__u64 cgroup_id;
	__u64 start_time_ns;
	__u64 child_start_ns; /* fork */
	__u64 boot_ns;
	char comm[16];
};

/* Key of the exec deny map: inode identity without ctime, so link(2),
 * rename(2) and chmod(2) cannot escape a deny. */
struct vigil_inode_key {
	__u32 dev;
	__u32 generation;
	__u64 ino;
	__u32 subvol;
	__u32 _pad; /* always 0 */
};

/* VIGIL_KIND_NET_PAYLOAD record: header fields as for connect (family,
 * port and addr are the destination, proto the IP protocol). */
struct vigil_payload_record {
	struct vigil_event ev;
	__u16 len;  /* bytes in data */
	__u8 what;  /* VIGIL_PAYLOAD_* */
	__u8 cut;   /* the message was longer than data, or spread over buffers */
	__u32 size; /* message size */
	__u8 data[VIGIL_PAYLOAD_MAX];
};

_Static_assert(sizeof(struct vigil_program) == 32, "vigil_program layout");
_Static_assert(sizeof(struct vigil_reader) == 16, "vigil_reader layout");
_Static_assert(sizeof(struct vigil_guard_ctl) == 24, "vigil_guard_ctl layout");
_Static_assert(sizeof(struct vigil_watch_name) == 88, "vigil_watch_name layout");
_Static_assert(sizeof(struct vigil_inode_key) == 24, "vigil_inode_key layout");
_Static_assert(sizeof(struct vigil_file_key) == 32, "vigil_file_key layout");
_Static_assert(sizeof(struct vigil_event) == 368, "vigil_event layout");
_Static_assert(sizeof(struct vigil_image) == 552, "vigil_image layout");
_Static_assert(sizeof(struct vigil_exec_record) == 2464, "vigil_exec_record layout");
_Static_assert(sizeof(struct vigil_task_record) == 80, "vigil_task_record layout");
_Static_assert(sizeof(struct vigil_payload_record) == 368 + 8 + 2048, "vigil_payload_record layout");

#endif
