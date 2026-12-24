// SPDX-License-Identifier: GPL-2.0-or-later
/* Vigil LSM programs. Built with clang + CO-RE so one object runs on many kernels. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "vigil.h"

char LICENSE[] SEC("license") = "GPL";

#define AF_INET 2
#define AF_INET6 10
#define EACCES 13 /* same errno other LSMs use: "Permission denied" */
#define EEXIST 17

/* Bulk records: fork, exit, connect. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} EVENTS SEC(".maps");

/* Security-relevant records (vigil_critical()): bulk events cannot fill it. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} CRITICAL SEC(".maps");

/* Records lost per ring buffer: [0] bulk, [1] critical. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} DROPS SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct vigil_inode_key);
	__type(value, __u8);
} DENY_EXEC SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u8);
} DENY_BIND SEC(".maps");

/* Programs that may not use the network: the owner's choice, never a
 * rule's. It holds for everything such a program starts. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct vigil_inode_key);
	__type(value, __u8);
} DENY_NET SEC(".maps");

/* How many entries DENY_NET has: 0 keeps every check to one lookup. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} NET_ON SEC(".maps");

/* What each task executed, and what follows from it for the tasks it starts.
 * Written by LSM programs only: the kernel can skip the others. */
struct ran {
	struct vigil_program program;
	__u64 ino;
};

struct guard_who {
	struct ran self;
	struct ran above[3]; /* the programs of its parent and the two before */
	struct vigil_inode_key net; /* kept off the network by this entry of DENY_NET (ino 0: none) */
	__u64 old;	     /* descends, without an exec, from a process older than the sensor */
	struct vigil_watch_key env; /* `self` is a script that env(1), in this directory, is about to start */
	/* Its fork, for fork_late(). */
	__u64 up_start;
	__u32 up_tgid;
	__u32 up_euid; /* expected of its parent then (CREDS) */
	__u8 late;     /* it has done nothing yet */
	__u8 shares;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct guard_who);
} GUARD_WHO SEC(".maps");

/* Processes started by such a program, by tgid: the entry they inherit. It
 * counts while that entry exists, so lifting one needs no search here. */
struct net_mark {
	__u64 start_ns;
	struct vigil_inode_key rule;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, struct net_mark);
} NET_MARK SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} IDENTIFY_TGID SEC(".maps");

/* Self-protection: tgids of the Vigil daemons (filled by a sensor started
 * with --self-protect). Empty map: nothing is protected. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16);
	__type(key, __u32);
	__type(value, __u8);
} PROTECT SEC(".maps");

/* Image of the first bprm_check_security call (script or binary) and of
 * the last one (interpreter), keyed by the linux_binprm pointer, which stays
 * the same across the binfmt loop and is passed to bprm_committed_creds. */
struct pending_exec {
	struct vigil_image image;
	struct vigil_image interp;
	__u8 has_interp;
	__u8 _pad[7];
	char filename[256];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, struct pending_exec);
} PENDING_EXEC SEC(".maps");

#define SCRATCH_HALF VIGIL_PATH_MAX
/* LSM programs, and since Linux 7 tracepoint programs too, can be preempted
 * by another task on the same CPU that runs the same or another program.
 * A per-CPU buffer therefore has several slots, each owned while in use. */
#define SCRATCH_SLOTS 8
struct scratch {
	__u32 busy;
	__u32 slot;
	char buf[2 * SCRATCH_HALF];      /* path assembly; masked offsets stay in bounds */
	struct pending_exec pending;     /* stack is too small for this */
	struct vigil_exec_record rec;    /* snapshot records (bpf_seq_write source) */
	struct vigil_event ev;           /* listener snapshot records */
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SCRATCH_SLOTS);
	__type(key, __u32);
	__type(value, struct scratch);
} SCRATCH SEC(".maps");

/* inode ctime layouts across kernels (CO-RE flavours). */
struct inode___v611 { time64_t i_ctime_sec; __u32 i_ctime_nsec; } __attribute__((preserve_access_index));
struct inode___v66 { struct timespec64 __i_ctime; } __attribute__((preserve_access_index));
struct inode___old { struct timespec64 i_ctime; } __attribute__((preserve_access_index));

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct vigil_ident);
} WATCH_IDENT SEC(".maps");

/* Sensitive files and directories (filled by the sensor from core's list). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384); /* watch::MAX_WATCH */
	__type(key, struct vigil_watch_key);
	__type(value, struct vigil_watch_value);
} WATCH SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096); /* watch::MAX_NAMES */
	__type(key, struct vigil_watch_name);
	__type(value, struct vigil_watch_value);
} WATCH_NAMES SEC(".maps");

/* (process, file) pairs already reported: a browser opening its cookie
 * database a thousand times produces one event. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct vigil_seen_key);
	__type(value, __u8);
} SEEN SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct vigil_btrfs_layout);
} BTRFS_LAYOUT SEC(".maps");

#define BTRFS_SUPER_MAGIC 0x9123683E

/* The subvolume of a btrfs inode: snapshots copy inode numbers and
 * generations, and every subvolume has the same s_dev. 0 when unknown. */
static __always_inline __u32 subvol_of(struct inode *ino)
{
	struct vigil_btrfs_layout *l;
	__u32 zero = 0;
	__u64 at = 0, root = 0, id = 0;

	if (BPF_CORE_READ(ino, i_sb, s_magic) != BTRFS_SUPER_MAGIC)
		return 0;
	l = bpf_map_lookup_elem(&BTRFS_LAYOUT, &zero);
	if (!l || !l->ready)
		return 0;
	/* A plain number: the verifier allows no arithmetic on a typed pointer. */
	bpf_probe_read_kernel(&at, sizeof(at), &ino);
	if (bpf_probe_read_kernel(&root, sizeof(root), (void *)(at - l->vfs_inode + l->root)) || !root)
		return 0;
	if (bpf_probe_read_kernel(&id, sizeof(id), (void *)(root + l->root_key)))
		return 0;
	return (__u32)id;
}

static __always_inline void read_inode_key(struct inode *ino, struct vigil_file_key *k)
{
	k->subvol = subvol_of(ino);
	k->dev = BPF_CORE_READ(ino, i_sb, s_dev);
	k->ino = BPF_CORE_READ(ino, i_ino);
	k->generation = BPF_CORE_READ(ino, i_generation);
	if (bpf_core_field_exists(((struct inode___v611 *)ino)->i_ctime_sec)) {
		k->ctime_sec = BPF_CORE_READ((struct inode___v611 *)ino, i_ctime_sec);
		/* >= 6.13 multigrain timestamps keep I_CTIME_QUERIED in bit 31. */
		k->ctime_nsec = BPF_CORE_READ((struct inode___v611 *)ino, i_ctime_nsec) & ~(1u << 31);
	} else if (bpf_core_field_exists(((struct inode___v66 *)ino)->__i_ctime)) {
		k->ctime_sec = BPF_CORE_READ((struct inode___v66 *)ino, __i_ctime.tv_sec);
		k->ctime_nsec = BPF_CORE_READ((struct inode___v66 *)ino, __i_ctime.tv_nsec);
	} else {
		k->ctime_sec = BPF_CORE_READ((struct inode___old *)ino, i_ctime.tv_sec);
		k->ctime_nsec = BPF_CORE_READ((struct inode___old *)ino, i_ctime.tv_nsec);
	}
}

static __always_inline void read_key(struct file *f, struct vigil_file_key *k)
{
	read_inode_key(BPF_CORE_READ(f, f_inode), k);
}

static __always_inline int exec_denied(const struct vigil_file_key *key)
{
	struct vigil_inode_key ik = {
		.dev = key->dev, .generation = key->generation, .ino = key->ino, .subvol = key->subvol,
	};

	if (bpf_map_lookup_elem(&DENY_EXEC, &ik))
		return 1;
	if (!ik.subvol)
		return 0;
	/* A deny without a subvolume (recorded by an older version, or before
	 * btrfs was loaded) holds in all of them. */
	ik.subvol = 0;
	return bpf_map_lookup_elem(&DENY_EXEC, &ik) != 0;
}

/* Mirrors vigil_ebpf_common::is_critical. */
static __always_inline int vigil_critical(__u8 kind)
{
	return kind == VIGIL_KIND_EXEC || kind == VIGIL_KIND_BIND || kind == VIGIL_KIND_LISTEN ||
	       kind == VIGIL_KIND_FILE_IDENTITY || kind == VIGIL_KIND_RAW_SOCKET ||
	       kind == VIGIL_KIND_SOCKET_FILTER || kind == VIGIL_KIND_FILE_ACCESS ||
	       kind == VIGIL_KIND_MAP_DENIED || kind == VIGIL_KIND_TAMPER ||
	       kind == VIGIL_KIND_FILE_CHURN || kind == VIGIL_KIND_MODULE_LOAD ||
	       kind == VIGIL_KIND_PRIVILEGE_JUMP || kind == VIGIL_KIND_MEMORY_ACCESS ||
	       kind == VIGIL_KIND_BPF_LOAD;
}

static __always_inline void drop(__u8 kind)
{
	__u32 idx = vigil_critical(kind) ? 1 : 0;
	__u64 *d = bpf_map_lookup_elem(&DROPS, &idx);
	if (d)
		(*d)++;
}

struct path_walk {
	struct dentry *dentry;
	struct mount *mnt;
	int off;  /* start of the path in scratch.buf; SCRATCH_HALF = empty */
	int done; /* reached the root */
	__u32 slot; /* the SCRATCH slot holding buf */
};

/* A free slot of this CPU, or 0. Every caller gives it back on every path. */
static __always_inline struct scratch *scratch_get(void)
{
	for (__u32 i = 0; i < SCRATCH_SLOTS; i++) {
		__u32 slot = i;
		struct scratch *s = bpf_map_lookup_elem(&SCRATCH, &slot);

		if (s && __sync_val_compare_and_swap(&s->busy, 0, 1) == 0) {
			s->slot = i;
			return s;
		}
	}
	return 0;
}

static __always_inline void scratch_put(struct scratch *s)
{
	if (s)
		__sync_lock_test_and_set(&s->busy, 0);
}

/* One dentry step of resolve_path. A bpf_loop callback, so the verifier
 * checks it once instead of once per unrolled iteration and call site. */
static long path_step(__u32 i, void *ctx)
{
	struct path_walk *w = ctx;
	__u32 slot = w->slot;
	struct scratch *s = bpf_map_lookup_elem(&SCRATCH, &slot);
	struct dentry *dentry = w->dentry;
	struct mount *mnt = w->mnt;

	if (!s)
		return 1;
	/* Without a mount: up to the root of the file system. */
	struct dentry *root = mnt ? BPF_CORE_READ(mnt, mnt.mnt_root) : 0;
	struct dentry *parent = BPF_CORE_READ(dentry, d_parent);

	if (dentry == root || dentry == parent) {
		struct mount *up = mnt ? BPF_CORE_READ(mnt, mnt_parent) : 0;

		if (dentry != root || mnt == up || !up) {
			w->done = 1;
			return 1;
		}
		w->dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
		w->mnt = up;
		return 0;
	}
	struct qstr name;
	BPF_CORE_READ_INTO(&name, dentry, d_name);
	__u32 len = name.len;
	int off = w->off;
	if (len == 0 || len > 255 || off < 0 || off > SCRATCH_HALF || (int)len + 1 > off)
		return 1;
	off -= len + 1;
	bpf_probe_read_kernel(&s->buf[(off + 1) & (SCRATCH_HALF - 1)], len & 255, name.name);
	s->buf[off & (SCRATCH_HALF - 1)] = '/';
	w->off = off;
	w->dentry = parent;
	return 0;
}

/* Absolute path of f from its dentry chain, crossing mount points. Written
 * back to front into the scratch buffer, then copied to img->path. */
static __always_inline void resolve_dentry(struct dentry *d, struct mount *mnt, struct vigil_image *img, struct scratch *s)
{
	struct path_walk w = {
		.dentry = d,
		.mnt = mnt,
		.off = SCRATCH_HALF,
		.done = 0,
		.slot = s->slot,
	};

	bpf_loop(VIGIL_PATH_DEPTH, path_step, &w, 0);
	int off = w.off;
	img->path_truncated = !w.done;
	if (off >= SCRATCH_HALF || off < 0) {
		img->path[0] = '/';
		img->path_len = 1;
		return;
	}
	__u32 plen = SCRATCH_HALF - off;
	if (plen > VIGIL_PATH_MAX)
		plen = VIGIL_PATH_MAX;
	bpf_probe_read_kernel(img->path, plen, &s->buf[off & (SCRATCH_HALF - 1)]);
	img->path_len = plen;
}

static __always_inline void resolve_path(struct file *f, struct vigil_image *img, struct scratch *s)
{
	struct vfsmount *vfsmnt = BPF_CORE_READ(f, f_path.mnt);

	resolve_dentry(BPF_CORE_READ(f, f_path.dentry), container_of(vfsmnt, struct mount, mnt), img, s);
}

/* Mount and network namespaces of PID 1, found once by walking a task's parents. */
struct init_ns {
	__u32 mnt;
	__u32 net;
	__u32 user; /* the user namespace owning PID 1's mount namespace */
	__u32 _pad;
	__u64 root_dentry; /* PID 1's root directory */
	__u64 root_sb;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct init_ns);
} INIT_NS SEC(".maps");

struct ns_walk {
	struct task_struct *t;
	__u32 inum;
	__u32 net;
	__u32 user;
	__u64 root_dentry;
	__u64 root_sb;
};

static long ns_step(__u32 i, void *ctx)
{
	struct ns_walk *w = ctx;
	struct task_struct *t = w->t;
	struct task_struct *p;

	if (BPF_CORE_READ(t, pid) == 1) {
		w->inum = BPF_CORE_READ(t, nsproxy, mnt_ns, ns.inum);
		w->net = BPF_CORE_READ(t, nsproxy, net_ns, ns.inum);
		w->user = BPF_CORE_READ(t, nsproxy, mnt_ns, user_ns, ns.inum);
		w->root_dentry = (__u64)BPF_CORE_READ(t, fs, root.dentry);
		w->root_sb = (__u64)BPF_CORE_READ(t, fs, root.mnt, mnt_sb);
		return 1;
	}
	p = BPF_CORE_READ(t, real_parent);
	if (!p || p == t)
		return 1;
	w->t = p;
	return 0;
}

/* True when `t` runs in a mount namespace other than PID 1's. Paths seen
 * there can be bind-mount disguises (an unprivileged user namespace, a
 * container image, a setuid sandbox), so user space must not trust them;
 * see sandboxed() for the one exception user space may make. */
static __always_inline struct init_ns *init_ns(void)
{
	__u32 zero = 0;
	struct init_ns *init = bpf_map_lookup_elem(&INIT_NS, &zero);

	if (!init)
		return 0;
	if (init->mnt == 0) {
		struct ns_walk w = { .t = bpf_get_current_task_btf() };
		bpf_loop(64, ns_step, &w, 0);
		if (w.inum == 0)
			return 0;
		init->mnt = w.inum;
		init->net = w.net;
		init->user = w.user;
		init->root_dentry = w.root_dentry;
		init->root_sb = w.root_sb;
	}
	return init;
}

static __always_inline int other_mnt_ns(struct task_struct *t)
{
	struct init_ns *init = init_ns();

	return init && BPF_CORE_READ(t, nsproxy, mnt_ns, ns.inum) != init->mnt;
}

/* A mount namespace made by a privileged party for a process that keeps
 * PID 1's root: owned by the initial user namespace (no unprivileged user
 * can create one) and the same root directory and file system as PID 1
 * (not a container's or chroot's root). A systemd service sandbox looks
 * like this; so does a setuid sandbox in a user session, so user space
 * trusts it only together with a system-service cgroup. */
static __always_inline int sandboxed(struct task_struct *t)
{
	struct init_ns *init = init_ns();

	return init && init->user && BPF_CORE_READ(t, nsproxy, mnt_ns, user_ns, ns.inum) == init->user &&
	       (__u64)BPF_CORE_READ(t, fs, root.dentry) == init->root_dentry &&
	       (__u64)BPF_CORE_READ(t, fs, root.mnt, mnt_sb) == init->root_sb;
}

/* A socket in a network namespace other than PID 1's (containers,
 * `unshare -n`): its ports are not the host's ports. */
static __always_inline int other_net_ns(struct sock *sk)
{
	struct init_ns *init = init_ns();

	return init && BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum) != init->net;
}

#define IPPROTO_MPTCP_ 262
#define IPPROTO_ICMPV6_ 58

static __always_inline void fill_image(struct file *f, struct vigil_image *img, struct scratch *s, struct task_struct *task)
{
	struct inode *ino = BPF_CORE_READ(f, f_inode);
	char name[6] = {};

	read_key(f, &img->file);
	img->flags = 0;
	if (other_mnt_ns(task)) {
		img->flags |= VIGIL_FLAG_OTHER_MNTNS;
		if (sandboxed(task))
			img->flags |= VIGIL_FLAG_SANDBOX;
	}
	img->_pad = 0;
	if (BPF_CORE_READ(ino, i_nlink) == 0)
		img->flags |= VIGIL_FLAG_UNLINKED;
	bpf_probe_read_kernel(name, sizeof(name), BPF_CORE_READ(f, f_path.dentry, d_name.name));
	if (name[0] == 'm' && name[1] == 'e' && name[2] == 'm' && name[3] == 'f' && name[4] == 'd' && name[5] == ':')
		img->flags |= VIGIL_FLAG_MEMFD;
	resolve_path(f, img, s);
}

/* Fills the process part of an exec record from the current task. */
static __always_inline void exec_header(struct vigil_exec_record *r, __u8 verdict)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 uid_gid = bpf_get_current_uid_gid();
	struct task_struct *t = bpf_get_current_task_btf();

	r->kind = VIGIL_KIND_EXEC;
	r->verdict = verdict;
	r->has_interp = 0;
	r->argv_truncated = 0;
	r->argv_len = 0;
	r->in_kind = 0;
	r->out_kind = 0;
	r->argc = 0;
	r->tgid = pid_tgid >> 32;
	r->tid = (__u32)pid_tgid;
	r->uid = (__u32)uid_gid;
	r->gid = uid_gid >> 32;
	r->parent_tgid = BPF_CORE_READ(t, real_parent, tgid);
	r->parent_start_ns = BPF_CORE_READ(t, real_parent, group_leader, start_boottime);
	r->cgroup_id = bpf_get_current_cgroup_id();
	r->start_time_ns = BPF_CORE_READ(t, group_leader, start_boottime);
	r->boot_ns = bpf_ktime_get_boot_ns();
	bpf_get_current_comm(r->comm, sizeof(r->comm));
}

static __always_inline void task_header(struct vigil_task_record *r, __u8 kind)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 uid_gid = bpf_get_current_uid_gid();
	struct task_struct *t = bpf_get_current_task_btf();

	__builtin_memset(r, 0, sizeof(*r));
	r->kind = kind;
	r->tgid = pid_tgid >> 32;
	r->tid = (__u32)pid_tgid;
	r->uid = (__u32)uid_gid;
	r->gid = uid_gid >> 32;
	r->cgroup_id = bpf_get_current_cgroup_id();
	r->start_time_ns = BPF_CORE_READ(t, group_leader, start_boottime);
	r->boot_ns = bpf_ktime_get_boot_ns();
	bpf_get_current_comm(r->comm, sizeof(r->comm));
}

static __always_inline void fill_header(struct vigil_event *e, __u8 kind);

/* The per-process limits do not stop a user who starts many processes. Each
 * unprivileged user therefore has a budget on the critical ring; past it,
 * their records take the bulk ring. Nothing is hidden (limiting the reports
 * themselves would let a user bind unseen after a flood), and the critical
 * ring keeps room for everyone else. The budget grows with time, also while
 * user space is too busy to read: the last quarter of the ring is therefore
 * root's, whatever the budgets say. */
#define USER_BURST (2u << 20)      /* bytes: half of the ring */
#define USER_NS_PER_BYTE 500       /* refill: 2 MB/s, about 800 execs/s */
#define USERS_MAX_FILL (3u << 20)  /* bytes waiting in the ring */

struct user_budget {
	__u64 bytes;
	__u64 last_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, struct user_budget);
} USER_BUDGET SEC(".maps");

/* The user who pays: in user namespaces the owner of the outermost one, or
 * 65536 mapped ids would be 65536 budgets. */
static __always_inline __u32 paying_uid(void)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct user_namespace *ns = BPF_CORE_READ(t, cred, user_ns), *up;
	__u32 uid = (__u32)bpf_get_current_uid_gid();

	for (int i = 0; i < 8; i++) {
		up = ns ? BPF_CORE_READ(ns, parent) : 0;
		if (!up)
			break;
		uid = BPF_CORE_READ(ns, owner.val);
		ns = up;
	}
	return uid;
}

static __always_inline int critical_budget(__u32 size)
{
	__u32 uid = paying_uid();
	struct user_budget *u, init;
	__u64 now, bytes;

	if (uid == 0)
		return 1;
	if (bpf_ringbuf_query(&CRITICAL, BPF_RB_AVAIL_DATA) > USERS_MAX_FILL)
		return 0;
	now = bpf_ktime_get_boot_ns();
	u = bpf_map_lookup_elem(&USER_BUDGET, &uid);
	if (!u) {
		init.bytes = USER_BURST - size;
		init.last_ns = now;
		bpf_map_update_elem(&USER_BUDGET, &uid, &init, BPF_ANY);
		return 1;
	}
	bytes = u->bytes + (now > u->last_ns ? (now - u->last_ns) / USER_NS_PER_BYTE : 0);
	if (bytes > USER_BURST)
		bytes = USER_BURST;
	u->last_ns = now;
	if (bytes < size) {
		u->bytes = bytes;
		return 0;
	}
	u->bytes = bytes - size;
	return 1;
}

static __always_inline struct vigil_exec_record *reserve_exec(void)
{
	return critical_budget(sizeof(struct vigil_exec_record))
		       ? bpf_ringbuf_reserve(&CRITICAL, sizeof(struct vigil_exec_record), 0)
		       : bpf_ringbuf_reserve(&EVENTS, sizeof(struct vigil_exec_record), 0);
}

/* `critical` picks the reserved ring buffer (vigil_critical(kind), or a
 * bulk kind that must not be lost, such as the first rate-limited connect). */
static __always_inline struct vigil_event *new_event_on(__u8 kind, int critical)
{
	struct vigil_event *e = critical && critical_budget(sizeof(*e)) ? bpf_ringbuf_reserve(&CRITICAL, sizeof(*e), 0)
					 : bpf_ringbuf_reserve(&EVENTS, sizeof(*e), 0);
	if (!e) {
		__u32 idx = critical ? 1 : 0;
		__u64 *d = bpf_map_lookup_elem(&DROPS, &idx);
		if (d)
			(*d)++;
		return 0;
	}
	fill_header(e, kind);
	return e;
}

static __always_inline void fill_header(struct vigil_event *e, __u8 kind)
{
	__builtin_memset(e, 0, sizeof(*e));
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 uid_gid = bpf_get_current_uid_gid();
	struct task_struct *t = bpf_get_current_task_btf();

	e->kind = kind;
	e->tgid = pid_tgid >> 32;
	e->tid = (__u32)pid_tgid;
	e->uid = (__u32)uid_gid;
	e->gid = uid_gid >> 32;
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->start_time_ns = BPF_CORE_READ(t, group_leader, start_boottime);
	e->boot_ns = bpf_ktime_get_boot_ns();
	bpf_get_current_comm(e->comm, sizeof(e->comm));
}

static __always_inline struct vigil_event *new_event(__u8 kind)
{
	return new_event_on(kind, vigil_critical(kind));
}

/* Per-process rate limits: token buckets keyed by (tgid, class). Over the
 * limit, events are counted instead of reported; the count rides on the
 * process's next reported event of that class (`suppressed`). The first
 * event over the limit in a flood is reported on the critical ring with
 * `rate_first` set; the flag re-arms when the bucket is half full again.
 * RATE_CONNECT: connects (200/s, burst 1000). RATE_CRITICAL: bind, listen,
 * raw sockets, packet filters and file access, which any user can trigger
 * cheaply and which share the critical ring with exec (50/s, burst 200). */
#define RATE_CONNECT 0
#define RATE_CRITICAL 1
#define RATE_PAYLOAD 2 /* DNS queries and TLS ClientHellos (100/s, burst 500) */
#define RATE_LOAD 3    /* module and BPF loads: nothing cheap may use up their share */
#define RATE_MEMORY 4  /* access to other processes' memory */
#define RATE_CGROUP 5  /* new cgroups */
#define RATE_LIBRARY 6 /* libraries from temporary directories */
#define TOKEN 1000000000ULL /* one event, in ns * (events per second) */

struct vigil_rate_key {
	__u32 tgid;
	__u32 cls;
};

struct vigil_rate {
	__u64 tokens;
	__u64 last_ns;
	__u32 suppressed;
	__u32 limited;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct vigil_rate_key);
	__type(value, struct vigil_rate);
} RATE SEC(".maps");

enum { RATE_REPORT, RATE_SUPPRESS, RATE_FIRST_OVER };

static __always_inline int rate_check(__u32 cls, __u32 *suppressed, __u8 *first)
{
	struct vigil_rate_key key = { .tgid = bpf_get_current_pid_tgid() >> 32, .cls = cls };
	__u64 rate = cls == RATE_CONNECT ? 200 : cls == RATE_PAYLOAD ? 100 : 50;
	__u64 burst = cls == RATE_CONNECT ? 1000 : cls == RATE_PAYLOAD ? 500 : 200;
	__u64 now = bpf_ktime_get_boot_ns();
	struct vigil_rate *r = bpf_map_lookup_elem(&RATE, &key);
	__u64 elapsed, tokens;
	__u32 s;

	*suppressed = 0;
	*first = 0;
	if (!r) {
		struct vigil_rate init = { .tokens = (burst - 1) * TOKEN, .last_ns = now };

		bpf_map_update_elem(&RATE, &key, &init, BPF_NOEXIST);
		return RATE_REPORT;
	}
	elapsed = now > r->last_ns ? now - r->last_ns : 0;
	if (elapsed > 10000000000ULL)
		elapsed = 10000000000ULL;
	tokens = r->tokens + elapsed * rate;
	if (tokens > burst * TOKEN)
		tokens = burst * TOKEN;
	r->last_ns = now;
	if (tokens < TOKEN) {
		r->tokens = tokens;
		if (!r->limited) {
			r->limited = 1;
			*first = 1;
			return RATE_FIRST_OVER;
		}
		__sync_fetch_and_add(&r->suppressed, 1);
		return RATE_SUPPRESS;
	}
	r->tokens = tokens - TOKEN;
	if (r->limited && tokens >= burst * TOKEN / 2)
		r->limited = 0;
	s = r->suppressed;
	if (s)
		__sync_fetch_and_sub(&r->suppressed, s);
	*suppressed = s;
	return RATE_REPORT;
}

/* An event of `kind` subject to the rate limit of `cls`; 0 when it is
 * suppressed or the ring buffer is full. */
static __always_inline struct vigil_event *rated_event(__u8 kind, __u32 cls)
{
	__u32 sup;
	__u8 first;
	int rate = rate_check(cls, &sup, &first);
	struct vigil_event *e;

	if (rate == RATE_SUPPRESS)
		return 0;
	e = new_event_on(kind, vigil_critical(kind) || rate == RATE_FIRST_OVER);
	if (e) {
		e->suppressed = sup;
		e->rate_first = first;
	}
	return e;
}

/* Files a process destroyed that another one (a sibling, a child) had read. */
struct churn_foreign {
	__u64 last_ns;
	__u64 n;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, struct churn_foreign);
} CHURN_FOREIGN SEC(".maps");

/* A reused tgid must not inherit an exited process's buckets (review I5). */
static __always_inline void forget_rates(__u32 tgid)
{
	struct vigil_rate_key k = { .tgid = tgid, .cls = RATE_CONNECT };

	bpf_map_delete_elem(&RATE, &k);
	k.cls = RATE_CRITICAL;
	bpf_map_delete_elem(&RATE, &k);
	k.cls = RATE_PAYLOAD;
	bpf_map_delete_elem(&RATE, &k);
	k.cls = RATE_LOAD;
	bpf_map_delete_elem(&RATE, &k);
	k.cls = RATE_MEMORY;
	bpf_map_delete_elem(&RATE, &k);
	k.cls = RATE_CGROUP;
	bpf_map_delete_elem(&RATE, &k);
	bpf_map_delete_elem(&CHURN_FOREIGN, &tgid);
}

/* Runs once per binfmt step (script, then interpreter). Denies from the
 * inode-keyed map; remembers the images for bprm_committed_creds. */
/* Privilege jumps (spec 3C): the effective user every thread is supposed to
 * have. A kernel exploit that makes itself root changes the credentials, but
 * not through one of the hooks that keep this map. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct vigil_thread_key);
	__type(value, __u32);
} CREDS SEC(".maps");

static __always_inline void thread_key(struct task_struct *t, struct vigil_thread_key *k)
{
	k->start_ns = BPF_CORE_READ(t, start_boottime);
	k->pid = BPF_CORE_READ(t, pid);
}

static __always_inline void set_expected(struct task_struct *t, __u32 euid, __u64 flags)
{
	struct vigil_thread_key k = {};

	thread_key(t, &k);
	bpf_map_update_elem(&CREDS, &k, &euid, flags);
}

/* Reports, once, that the current thread is `euid` 0 but should not be. */
static __always_inline void check_jump(struct task_struct *t, __u32 euid)
{
	struct vigil_thread_key k = {};
	struct vigil_event *ev;
	__u32 *e;

	if (euid != 0)
		return;
	thread_key(t, &k);
	e = bpf_map_lookup_elem(&CREDS, &k);
	if (!e || *e == 0)
		return;
	ev = new_event_on(VIGIL_KIND_PRIVILEGE_JUMP, 1);
	if (!ev)
		return;
	ev->suppressed = *e;
	bpf_ringbuf_submit(ev, 0);
	*e = 0;
}

static __noinline int fork_late(void);

SEC("lsm/task_fix_setuid")
int BPF_PROG(vigil_fix_setuid, struct cred *new, const struct cred *old, int flags, int ret)
{
	struct task_struct *t = bpf_get_current_task_btf();

	if (ret)
		return ret;
	fork_late();
	/* Most exploits call setuid(0) next: look before it covers the traces. */
	check_jump(t, BPF_CORE_READ(old, euid.val));
	set_expected(t, BPF_CORE_READ(new, euid.val), BPF_ANY);
	return 0;
}

SEC("lsm/bprm_committed_creds")
void BPF_PROG(vigil_committed_creds, struct linux_binprm *bprm)
{
	struct task_struct *t = bpf_get_current_task_btf();

	set_expected(t, BPF_CORE_READ(t, real_cred, euid.val), BPF_ANY);
}

static __always_inline __u32 expected_of(struct task_struct *t)
{
	struct vigil_thread_key k = {};
	__u32 *e;

	thread_key(t, &k);
	e = bpf_map_lookup_elem(&CREDS, &k);
	return e ? *e : BPF_CORE_READ(t, real_cred, euid.val);
}

static __always_inline void fork_creds(struct task_struct *parent, struct task_struct *child)
{
	set_expected(child, expected_of(parent), BPF_ANY);
}

SEC("lsm/bprm_creds_for_exec")
int BPF_PROG(vigil_privilege_jump, struct linux_binprm *bprm, int ret)
{
	struct task_struct *t = bpf_get_current_task_btf();

	if (!ret) {
		fork_late();
		check_jump(t, BPF_CORE_READ(t, real_cred, euid.val));
	}
	return ret;
}

static __always_inline int exec_check(struct linux_binprm *bprm, struct scratch *s)
{
	struct vigil_file_key key = {};
	struct file *file = BPF_CORE_READ(bprm, file);
	__u64 pkey = (__u64)bprm;

	read_key(file, &key);
	if (exec_denied(&key)) {
		/* Decision first: a full ring buffer must not turn a deny into an allow. */
		struct vigil_exec_record *r = s ? reserve_exec() : 0;
		if (!r) {
			drop(VIGIL_KIND_EXEC);
		} else {
			exec_header(r, VIGIL_VERDICT_DENIED);
			fill_image(file, &r->image, s, bpf_get_current_task_btf());
			bpf_probe_read_kernel_str(r->filename, sizeof(r->filename), BPF_CORE_READ(bprm, filename));
			bpf_ringbuf_submit(r, 0);
		}
		bpf_map_delete_elem(&PENDING_EXEC, &pkey);
		return -EACCES;
	}
	if (!s)
		return 0;
	/* binfmt_script replaces bprm->interp; while it still equals
	 * bprm->filename this is the first step of a new exec, whatever an
	 * earlier, failed exec at the same address left behind. */
	int first = BPF_CORE_READ(bprm, interp) == BPF_CORE_READ(bprm, filename);
	struct pending_exec *p = first ? 0 : bpf_map_lookup_elem(&PENDING_EXEC, &pkey);
	if (p) {
		fill_image(file, &p->interp, s, bpf_get_current_task_btf());
		p->has_interp = 1;
		return 0;
	}
	if (!first)
		return 0;
	fill_image(file, &s->pending.image, s, bpf_get_current_task_btf());
	s->pending.has_interp = 0;
	bpf_probe_read_kernel_str(s->pending.filename, sizeof(s->pending.filename), BPF_CORE_READ(bprm, filename));
	bpf_map_update_elem(&PENDING_EXEC, &pkey, &s->pending, BPF_ANY);
	return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(vigil_exec, struct linux_binprm *bprm, int ret)
{
	struct scratch *s;

	if (ret)
		return ret;
	s = scratch_get();
	ret = exec_check(bprm, s);
	scratch_put(s);
	return ret;
}

#define IO_S_IFMT 00170000

/* What the current process has at `fd`. A shell that reads its commands from
 * a connection was started by whoever is at the other end. */
static __noinline int io_kind(__u32 fd)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct fdtable *fdt = BPF_CORE_READ(t, files, fdt);
	struct file **fds, *f = 0;
	struct inode *i;
	struct sock *sk;
	__u16 family;
	__u32 rdev;

	if (fd > 2 || !fdt)
		return VIGIL_IO_UNKNOWN;
	fds = BPF_CORE_READ(fdt, fd);
	if (!fds || bpf_probe_read_kernel(&f, sizeof(f), fds + fd) || !f)
		return VIGIL_IO_UNKNOWN;
	i = BPF_CORE_READ(f, f_inode);
	switch (BPF_CORE_READ(i, i_mode) & IO_S_IFMT) {
	case 0100000:
		return VIGIL_IO_FILE;
	case 0010000:
		return VIGIL_IO_PIPE;
	case 0020000:
		rdev = BPF_CORE_READ(i, i_rdev) >> 20;
		/* consoles and serial lines, /dev/tty, pseudo-terminals */
		return rdev == 4 || rdev == 5 || (rdev >= 136 && rdev <= 143) ? VIGIL_IO_TTY : VIGIL_IO_DEVICE;
	case 0140000:
		break;
	default:
		return VIGIL_IO_UNKNOWN;
	}
	{
		struct socket *sock = (struct socket *)BPF_CORE_READ(f, private_data);

		sk = BPF_CORE_READ(sock, sk);
	}
	if (!sk)
		return VIGIL_IO_UNKNOWN;
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family == AF_INET) {
		__u32 to = BPF_CORE_READ(sk, __sk_common.skc_daddr);

		if (!to) /* not connected */
			return VIGIL_IO_LOCAL;
		if ((bpf_ntohl(to) >> 24) == 127 || to == BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr))
			return VIGIL_IO_LOOPBACK;
		return VIGIL_IO_NET;
	}
	if (family == AF_INET6) {
		struct in6_addr to = BPF_CORE_READ(sk, __sk_common.skc_v6_daddr);
		struct in6_addr from = BPF_CORE_READ(sk, __sk_common.skc_v6_rcv_saddr);
		__u32 *a = to.in6_u.u6_addr32, *b = from.in6_u.u6_addr32;

		if (!(a[0] | a[1] | a[2] | a[3]))
			return VIGIL_IO_LOCAL;
		if (!(a[0] | a[1] | a[2]) && a[3] == bpf_htonl(1))
			return VIGIL_IO_LOOPBACK;
		if (!(a[0] | a[1]) && a[2] == bpf_htonl(0xffff) && (bpf_ntohl(a[3]) >> 24) == 127)
			return VIGIL_IO_LOOPBACK;
		if (a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3])
			return VIGIL_IO_LOOPBACK;
		return VIGIL_IO_NET;
	}
	return VIGIL_IO_LOCAL;
}

static __always_inline void exec_done(struct linux_binprm *bprm, struct scratch *s)
{
	__u64 pkey = (__u64)bprm;
	struct vigil_exec_record *r;
	struct pending_exec *pe;

	r = reserve_exec();
	if (!r) {
		drop(VIGIL_KIND_EXEC);
		bpf_map_delete_elem(&PENDING_EXEC, &pkey);
		return;
	}
	exec_header(r, VIGIL_VERDICT_ALLOWED);
	pe = bpf_map_lookup_elem(&PENDING_EXEC, &pkey);
	if (pe) {
		bpf_probe_read_kernel(&r->image, sizeof(r->image), &pe->image);
		bpf_probe_read_kernel(&r->interp, sizeof(r->interp), &pe->interp);
		bpf_probe_read_kernel(r->filename, sizeof(r->filename), pe->filename);
		r->has_interp = pe->has_interp;
		bpf_map_delete_elem(&PENDING_EXEC, &pkey);
	} else if (s) {
		fill_image(BPF_CORE_READ(bprm, file), &r->image, s, bpf_get_current_task_btf());
		bpf_probe_read_kernel_str(r->filename, sizeof(r->filename), BPF_CORE_READ(bprm, filename));
	} else {
		drop(VIGIL_KIND_EXEC);
		bpf_ringbuf_discard(r, 0);
		return;
	}
	/* The strings lie in the new stack: argv from `p`, the environment
	 * behind it, up to `exec`. mm->arg_end is not set yet; user space cuts
	 * after argc strings. */
	unsigned long start = BPF_CORE_READ(bprm, p);
	unsigned long end = BPF_CORE_READ(bprm, exec);
	__u64 len = end > start ? end - start : 0;
	if (len > VIGIL_ARGV_MAX)
		len = VIGIL_ARGV_MAX;
	r->in_kind = io_kind(0);
	r->out_kind = io_kind(1);
	r->argc = BPF_CORE_READ(bprm, argc);
	if (bpf_probe_read_user(r->argv, len, (void *)start) == 0)
		r->argv_len = len;
	bpf_ringbuf_submit(r, 0);
}

/* A successful exec: past the point of no return, the new address space and
 * credentials are in place, the program has not run yet. Not a tracepoint:
 * the kernel skips a tracepoint program while the same program, preempted,
 * is unfinished on that CPU (Linux 7 lost 37 of 1350 execs under load). It
 * makes no such check for LSM programs. */
SEC("lsm/bprm_committed_creds")
void BPF_PROG(vigil_exec_done, struct linux_binprm *bprm)
{
	struct scratch *s = scratch_get();

	exec_done(bprm, s);
	scratch_put(s);
}

/* Forks and exits have tracepoints, whose programs the kernel can skip, so
 * each is seen twice: forks by two programs on the same tracepoint, exits
 * again when the process is freed. The first to come reports. */
struct once_key {
	__u32 tgid;
	__u32 kind;
	__u64 start_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct once_key);
	__type(value, __u8);
} ONCE SEC(".maps");

static __always_inline int reported(__u32 kind, struct task_struct *t)
{
	struct once_key k = { .tgid = BPF_CORE_READ(t, tgid), .kind = kind, .start_ns = BPF_CORE_READ(t, group_leader, start_boottime) };
	__u8 one = 1;

	/* Linux 6.1 hands the 32-bit error over without extending its sign:
	 * compare it as an int, never as the long the helper declares. */
	int err = bpf_map_update_elem(&ONCE, &k, &one, BPF_NOEXIST);

	return err == -EEXIST;
}

static __always_inline int net_denied_key(struct vigil_inode_key *ik)
{
	if (bpf_map_lookup_elem(&DENY_NET, ik))
		return 1;
	if (!ik->subvol)
		return 0;
	ik->subvol = 0;
	return bpf_map_lookup_elem(&DENY_NET, ik) != 0;
}

/* May `t` not use the network? Leaves the entry that says so in `rule`. */
static __always_inline int net_off(struct task_struct *t, struct vigil_inode_key *rule)
{
	__u32 zero = 0, tgid;
	__u32 *on = bpf_map_lookup_elem(&NET_ON, &zero);
	struct net_mark *m;
	struct guard_who *w;
	struct inode *exe;

	if (!on || !*on)
		return 0;
	tgid = BPF_CORE_READ(t, tgid);
	m = bpf_map_lookup_elem(&NET_MARK, &tgid);
	if (m && m->start_ns == BPF_CORE_READ(t, group_leader, start_boottime)) {
		*rule = m->rule;
		if (bpf_map_lookup_elem(&DENY_NET, rule))
			return 1;
	}
	w = bpf_task_storage_get(&GUARD_WHO, t, 0, 0);
	if (w && w->net.ino) {
		*rule = w->net;
		if (bpf_map_lookup_elem(&DENY_NET, rule))
			return 1;
	}
	exe = BPF_CORE_READ(t, mm, exe_file, f_inode);
	if (!exe)
		return 0;
	{
		struct vigil_file_key k = {};

		read_inode_key(exe, &k);
		rule->dev = k.dev;
		rule->generation = k.generation;
		rule->ino = k.ino;
		rule->subvol = k.subvol;
		rule->_pad = 0;
	}
	return net_denied_key(rule);
}

static __always_inline void net_mark(struct task_struct *t, const struct vigil_inode_key *rule)
{
	struct net_mark m = { .start_ns = BPF_CORE_READ(t, group_leader, start_boottime), .rule = *rule };
	__u32 tgid = BPF_CORE_READ(t, tgid);

	bpf_map_update_elem(&NET_MARK, &tgid, &m, BPF_ANY);
}

/* A new process (threads are skipped). */
static __always_inline void fork_done(struct task_struct *parent, struct task_struct *child)
{
	struct vigil_task_record *r;

	struct vigil_inode_key rule = {};

	/* A thread: the child has not run yet, doing this twice changes nothing. */
	if (BPF_CORE_READ(child, pid) != BPF_CORE_READ(child, tgid)) {
		fork_creds(parent, child);
		return;
	}
	if (reported(VIGIL_KIND_FORK, child))
		return;
	fork_creds(parent, child);
	if (net_off(parent, &rule))
		net_mark(child, &rule);
	r = bpf_ringbuf_reserve(&EVENTS, sizeof(*r), 0);
	if (!r) {
		drop(VIGIL_KIND_FORK);
		return;
	}
	task_header(r, VIGIL_KIND_FORK);
	r->child_tgid = BPF_CORE_READ(child, tgid);
	r->shares = BPF_CORE_READ(child, files) == BPF_CORE_READ(parent, files) ||
		    (BPF_CORE_READ(parent, mm) && BPF_CORE_READ(child, mm) == BPF_CORE_READ(parent, mm));
	r->child_start_ns = BPF_CORE_READ(child, start_boottime);
	bpf_ringbuf_submit(r, 0);
}

#define FORK_PROG(name)                                                                      \
	SEC("tp_btf/sched_process_fork")                                                     \
	int BPF_PROG(name, struct task_struct *parent, struct task_struct *child)            \
	{                                                                                    \
		fork_done(parent, child);                                                    \
		return 0;                                                                    \
	}

/* Since tracepoints can be preempted (Linux 7), the kernel skips a program that
 * is unfinished on this CPU in another task. A second one catches most of
 * those; what both miss is reported by fork_late(). */
FORK_PROG(vigil_fork)
FORK_PROG(vigil_fork_2)

/* The current task's own fork, when the tracepoint programs were skipped.
 * Called by the LSM programs (never skipped) a new process meets first: before
 * it opens a file, uses the network, or executes. One that only computes stays
 * unknown until then; a freeze finds it in /proc. */
static __noinline int fork_late(void)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct guard_who *w = bpf_task_storage_get(&GUARD_WHO, t, 0, 0);
	struct vigil_task_record *r;

	if (!w || !w->late)
		return 0;
	w->late = 0;
	set_expected(t, w->up_euid, BPF_NOEXIST);
	if (BPF_CORE_READ(t, pid) != BPF_CORE_READ(t, tgid) || reported(VIGIL_KIND_FORK, t))
		return 0;
	r = bpf_ringbuf_reserve(&EVENTS, sizeof(*r), 0);
	if (!r) {
		drop(VIGIL_KIND_FORK);
		return 0;
	}
	task_header(r, VIGIL_KIND_FORK);
	r->child_tgid = r->tgid;
	r->child_start_ns = r->start_time_ns;
	r->tgid = r->tid = w->up_tgid;
	r->start_time_ns = w->up_start;
	r->boot_ns = r->child_start_ns; /* when it happened: user space sorts by this */
	r->shares = w->shares;
	bpf_ringbuf_submit(r, 0);
	return 0;
}

/* The last thread of a process exited. `p` need not be the current task. */
static __always_inline void exit_done(struct task_struct *p, int gone)
{
	struct vigil_task_record *r;

	if (reported(VIGIL_KIND_EXIT, p))
		return;
	forget_rates(BPF_CORE_READ(p, tgid));
	r = bpf_ringbuf_reserve(&EVENTS, sizeof(*r), 0);
	if (!r) {
		drop(VIGIL_KIND_EXIT);
		return;
	}
	task_header(r, VIGIL_KIND_EXIT);
	if (gone) {
		r->tgid = BPF_CORE_READ(p, tgid);
		r->tid = r->tgid;
		r->uid = BPF_CORE_READ(p, real_cred, uid.val);
		r->gid = BPF_CORE_READ(p, real_cred, gid.val);
		r->cgroup_id = 0; /* already left */
		r->start_time_ns = BPF_CORE_READ(p, start_boottime);
		bpf_probe_read_kernel_str(r->comm, sizeof(r->comm), p->comm);
	}
	r->exit_code = BPF_CORE_READ(p, exit_code);
	bpf_ringbuf_submit(r, 0);
}

/* signal->live already dropped to 0 for the last thread. */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(vigil_exit, struct task_struct *p)
{
	if (BPF_CORE_READ(p, signal, live.counter) == 0)
		exit_done(p, 0);
	return 0;
}

/* The kernel frees a process: the exits whose tracepoint program it skipped.
 * A fork that fails is freed too, while it is still a copy of its living
 * parent, pid and start time included: only a task that exited counts, or
 * anyone could take themselves off the process tree. */
SEC("lsm/task_free")
void BPF_PROG(vigil_task_free, struct task_struct *p)
{
	if (BPF_CORE_READ(p, exit_state) != 0 && BPF_CORE_READ(p, pid) == BPF_CORE_READ(p, tgid))
		exit_done(p, 1);
}

/* One record per process that has an address space (kernel threads have
 * none), without argv: reading another task's memory can wait forever for a
 * page (a FUSE file under the arguments), and the sensor with it. User space
 * takes argv from /proc. Records go to the iterator's seq_file. */
SEC("iter/task")
int vigil_snapshot(struct bpf_iter__task *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	struct task_struct *t = ctx->task;
	struct vigil_exec_record *r;
	struct mm_struct *mm;
	struct file *exe;
	struct scratch *s;

	if (!t || BPF_CORE_READ(t, pid) != BPF_CORE_READ(t, tgid))
		return 0;
	mm = BPF_CORE_READ(t, mm);
	if (!mm)
		return 0;
	exe = BPF_CORE_READ(mm, exe_file);
	if (!exe)
		return 0;
	s = scratch_get();
	if (!s)
		return 0;
	r = &s->rec;
	r->kind = VIGIL_KIND_SNAPSHOT;
	r->verdict = VIGIL_VERDICT_ALLOWED;
	r->has_interp = 0;
	r->argv_truncated = 0;
	r->argv_len = 0;
	r->in_kind = 0;
	r->out_kind = 0;
	r->argc = 0;
	r->tgid = BPF_CORE_READ(t, tgid);
	r->tid = BPF_CORE_READ(t, pid);
	r->uid = BPF_CORE_READ(t, cred, uid.val);
	r->gid = BPF_CORE_READ(t, cred, gid.val);
	set_expected(t, BPF_CORE_READ(t, real_cred, euid.val), BPF_NOEXIST);
	r->parent_tgid = BPF_CORE_READ(t, real_parent, tgid);
	r->parent_start_ns = BPF_CORE_READ(t, real_parent, group_leader, start_boottime);
	r->cgroup_id = BPF_CORE_READ(t, cgroups, dfl_cgrp, kn, id);
	r->start_time_ns = BPF_CORE_READ(t, start_boottime);
	r->boot_ns = bpf_ktime_get_boot_ns();
	bpf_probe_read_kernel_str(r->comm, sizeof(r->comm), t->comm);
	r->filename[0] = 0;
	fill_image(exe, &r->image, s, t);
	bpf_seq_write(seq, r, sizeof(*r));
	scratch_put(s);
	return 0;
}

#define S_IFMT 00170000
#define S_IFREG 0100000
#define S_IFSOCK 0140000
#define TCP_LISTEN 10
#define TCP_CLOSE 7

/* Every listening TCP socket and every bound, unconnected UDP socket, with
 * the thread-group leader that holds it (one record per holder). */
SEC("iter/task_file")
int vigil_listeners(struct bpf_iter__task_file *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	struct task_struct *t = ctx->task;
	struct file *f = ctx->file;
	struct vigil_event *e;
	struct socket *sock;
	struct sock *sk;
	struct scratch *s;
	__u16 family, proto, port;
	__u8 state;

	if (!t || !f || BPF_CORE_READ(t, pid) != BPF_CORE_READ(t, tgid))
		return 0;
	if ((BPF_CORE_READ(f, f_inode, i_mode) & S_IFMT) != S_IFSOCK)
		return 0;
	sock = (struct socket *)BPF_CORE_READ(f, private_data);
	sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return 0;
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return 0;
	proto = BPF_CORE_READ(sk, sk_protocol);
	if (proto == IPPROTO_MPTCP_)
		proto = IPPROTO_TCP;
	state = BPF_CORE_READ(sk, __sk_common.skc_state);
	port = BPF_CORE_READ(sk, __sk_common.skc_num);
	if (proto == IPPROTO_TCP) {
		if (state != TCP_LISTEN)
			return 0;
	} else if (proto == IPPROTO_UDP) {
		if (state != TCP_CLOSE || port == 0)
			return 0;
	} else {
		return 0;
	}
	s = scratch_get();
	if (!s)
		return 0;
	e = &s->ev;
	__builtin_memset(e, 0, sizeof(*e));
	e->kind = VIGIL_KIND_LISTENER;
	e->tgid = BPF_CORE_READ(t, tgid);
	e->tid = e->tgid;
	e->uid = BPF_CORE_READ(t, cred, uid.val);
	e->gid = BPF_CORE_READ(t, cred, gid.val);
	e->cgroup_id = BPF_CORE_READ(t, cgroups, dfl_cgrp, kn, id);
	e->start_time_ns = BPF_CORE_READ(t, start_boottime);
	e->boot_ns = bpf_ktime_get_boot_ns();
	bpf_probe_read_kernel_str(e->comm, sizeof(e->comm), t->comm);
	e->family = family;
	e->port = port;
	e->proto = proto;
	e->other_netns = other_net_ns(sk);
	if (family == AF_INET)
		bpf_probe_read_kernel(e->addr, 4, &sk->__sk_common.skc_rcv_saddr);
	else
		bpf_probe_read_kernel(e->addr, 16, &sk->__sk_common.skc_v6_rcv_saddr);
	bpf_seq_write(seq, e, sizeof(*e));
	scratch_put(s);
	return 0;
}

/* Reports the key of files opened by the sensor itself while IDENTIFY_TGID
 * names it. This is how user space learns kernel keys without stat(), whose
 * device number differs from s_dev on btrfs subvolumes. */
static __always_inline void watch_key(struct inode *i, struct vigil_watch_key *k)
{
	k->dev = BPF_CORE_READ(i, i_sb, s_dev);
	k->ino = BPF_CORE_READ(i, i_ino);
	k->generation = BPF_CORE_READ(i, i_generation);
	k->subvol = subvol_of(i);
}

/* The watch entry for the child `d` of `dir`; `in_dir` is set when the whole
 * directory is watched (the event then carries the child's name). */
static __always_inline struct vigil_watch_value *watched_child(struct inode *dir, struct dentry *d, int write, __u16 *in_dir)
{
	struct vigil_watch_name n = {};
	struct vigil_watch_value *w;

	if (!dir)
		return 0;
	watch_key(dir, &n.dir);
	w = bpf_map_lookup_elem(&WATCH, &n.dir);
	if (!w)
		return 0;
	if ((w->flags & VIGIL_WATCH_DIR) && (write || !(w->flags & VIGIL_WATCH_WRITE))) {
		*in_dir = 1;
		return w;
	}
	if (!(w->flags & VIGIL_WATCH_NAMES))
		return 0;
	if (bpf_probe_read_kernel_str(n.name, sizeof(n.name), BPF_CORE_READ(d, d_name.name)) <= 0)
		return 0;
	w = bpf_map_lookup_elem(&WATCH_NAMES, &n);
	return w && (w->flags & VIGIL_WATCH_WRITE) && !write ? 0 : w;
}

/* ---- Who may open saved secrets -------------------------------------------
 *
 * A freeze comes after the open: until then the program, and everybody it
 * hands the descriptor or the contents to, has read the file. Files with a
 * guard are therefore refused in the open itself, to every program that is
 * not on the guard's list. A process is judged by what it executed, noted at
 * that moment: mm->exe_file can be changed later (PR_SET_MM_MAP, by any user
 * in a user namespace of their own). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096); /* watch::MAX_READERS */
	__type(key, struct vigil_program);
	__type(value, struct vigil_reader);
} READERS SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct vigil_guard_ctl);
} GUARD_CTL SEC(".maps");

/* The file an exec began with (a script, not its interpreter), by the
 * linux_binprm pointer. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, struct ran);
} GUARD_EXEC SEC(".maps");

static __always_inline void program_of(struct file *file, struct ran *r)
{
	struct dentry *d = BPF_CORE_READ(file, f_path.dentry);
	char name[VIGIL_WATCH_NAME_MAX] = {};
	__u64 h = 0xcbf29ce484222325ULL;
	int i;

	watch_key(BPF_CORE_READ(d, d_parent, d_inode), &r->program.dir);
	r->ino = BPF_CORE_READ(file, f_inode, i_ino);
	bpf_probe_read_kernel_str(name, sizeof(name), BPF_CORE_READ(d, d_name.name));
	for (i = 0; i < VIGIL_WATCH_NAME_MAX; i++) {
		if (!name[i])
			break;
		h = (h ^ (__u8)name[i]) * 0x100000001b3ULL;
	}
	r->program.name = h;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(vigil_guard_exec, struct linux_binprm *bprm, int ret)
{
	__u64 key = (__u64)bprm;
	struct ran r = {};

	/* The first step of an exec; see exec_check. */
	if (ret || BPF_CORE_READ(bprm, interp) != BPF_CORE_READ(bprm, filename))
		return ret;
	program_of(BPF_CORE_READ(bprm, file), &r);
	bpf_map_update_elem(&GUARD_EXEC, &key, &r, BPF_ANY);
	return 0;
}

/* Does the script being executed begin with `#!/usr/bin/env`? By the name it
 * gives: the file can be a program of many names (coreutils). */
static __always_inline int by_env(struct linux_binprm *bprm)
{
	const char *interp = BPF_CORE_READ(bprm, interp);
	char name[13] = {};

	if (interp == BPF_CORE_READ(bprm, filename))
		return 0;
	if (bpf_probe_read_kernel_str(name, sizeof(name), interp) == 13 && !__builtin_memcmp(name, "/usr/bin/env", 12)) {
		char more = 1;

		/* 13 is also what a longer name gives. */
		return !bpf_probe_read_kernel(&more, 1, interp + 12) && !more;
	}
	return !__builtin_memcmp(name, "/bin/env", 9);
}

SEC("lsm/bprm_committed_creds")
void BPF_PROG(vigil_guard_commit, struct linux_binprm *bprm)
{
	struct guard_who *w = bpf_task_storage_get(&GUARD_WHO, bpf_get_current_task_btf(), 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	__u64 key = (__u64)bprm;
	struct ran *r = bpf_map_lookup_elem(&GUARD_EXEC, &key);
	struct task_struct *t = bpf_get_current_task_btf();
	struct vigil_inode_key rule = {};

	/* What was executed decides here too, not what exe_file says later. */
	if (net_off(t, &rule))
		net_mark(t, &rule);
	if (w) {
		struct vigil_watch_key env = w->env;
		struct ran now = {};

		w->old = 0;
		__builtin_memset(&w->env, 0, sizeof(w->env));
		if (r)
			now = *r;
		else
			program_of(BPF_CORE_READ(bprm, file), &now);
		if (by_env(bprm))
			watch_key(BPF_CORE_READ(bprm, file, f_path.dentry, d_parent, d_inode), &w->env);
		/* What env starts for a script is that script's interpreter, if it
		 * comes from env's own directory: PATH is the user's. */
		if (!env.ino || now.program.dir.ino != env.ino || now.program.dir.dev != env.dev ||
		    BPF_CORE_READ(bprm, interp) != BPF_CORE_READ(bprm, filename))
			w->self = now;
	}
	bpf_map_delete_elem(&GUARD_EXEC, &key);
}

/* Started before the sensor looked? */
static __always_inline int older_than_guard(struct task_struct *t)
{
	__u32 zero = 0;
	struct vigil_guard_ctl *c = bpf_map_lookup_elem(&GUARD_CTL, &zero);

	return !c || !c->loaded_ns || BPF_CORE_READ(t, group_leader, start_boottime) < c->loaded_ns;
}

#define CLONE_VM_ 0x100
#define CLONE_FILES_ 0x400
#define CLONE_THREAD_ 0x10000

/* Not the fork tracepoint: the kernel can skip its programs. */
SEC("lsm/task_alloc")
int BPF_PROG(vigil_guard_fork, struct task_struct *task, unsigned long clone_flags, int ret)
{
	struct task_struct *cur = bpf_get_current_task_btf();
	struct guard_who *mine, *its;
	struct vigil_inode_key rule = {};

	if (ret)
		return ret;
	mine = bpf_task_storage_get(&GUARD_WHO, cur, 0, 0);
	its = bpf_task_storage_get(&GUARD_WHO, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!its)
		return 0;
	its->up_tgid = BPF_CORE_READ(cur, tgid);
	its->up_start = BPF_CORE_READ(cur, group_leader, start_boottime);
	its->up_euid = expected_of(cur);
	its->shares = (clone_flags & (CLONE_VM_ | CLONE_FILES_)) != 0;
	its->late = 1;
	if (net_off(cur, &rule))
		its->net = rule;
	if (!mine) {
		its->old = older_than_guard(cur);
		return 0;
	}
	its->old = mine->old;
	its->self = mine->self;
	if (clone_flags & CLONE_THREAD_) {
		its->above[0] = mine->above[0];
		its->above[1] = mine->above[1];
		its->above[2] = mine->above[2];
	} else {
		its->above[0] = mine->self;
		its->above[1] = mine->above[0];
		its->above[2] = mine->above[1];
	}
	return 0;
}

static __always_inline int may_open(struct ran *r, __u32 bit)
{
	struct vigil_reader *v = bpf_map_lookup_elem(&READERS, &r->program);

	return v && (v->may & bit) && (!v->ino || v->ino == r->ino);
}

#define PF_KTHREAD_ 0x200000

/* Must the current process not open a file of guard `g`? */
static __always_inline int guard_refuses(__u32 g)
{
	struct task_struct *t = bpf_get_current_task_btf();
	__u32 zero = 0, tgid = bpf_get_current_pid_tgid() >> 32;
	struct vigil_guard_ctl *c = bpf_map_lookup_elem(&GUARD_CTL, &zero);
	struct guard_who *w;

	if (!g || !c || !(c->active & (1u << (g & 15))) || !c->loaded_ns || bpf_ktime_get_ns() > c->until_ns)
		return 0;
	if (tgid == 1 || (BPF_CORE_READ(t, flags) & PF_KTHREAD_) || bpf_map_lookup_elem(&PROTECT, &tgid))
		return 0;
	w = bpf_task_storage_get(&GUARD_WHO, t, 0, 0);
	if (!w)
		return !older_than_guard(t);
	if (w->old || may_open(&w->self, 1u << g))
		return 0;
	return !(may_open(&w->above[0], 1u << (16 + g)) || may_open(&w->above[1], 1u << (16 + g)) || may_open(&w->above[2], 1u << (16 + g)));
}

/* Files that came to a guarded name or directory, or left it, by inode: a
 * hard link, a rename or a move of a directory above must not free them.
 * `flags`: the guard, and VIGIL_WATCH_DIR when the event needs the name. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct vigil_watch_key);
	__type(value, struct vigil_watch_value);
} MOVED SEC(".maps");

static __always_inline long guard_note(struct inode *i, struct vigil_watch_value *w, int in_dir)
{
	struct vigil_watch_key k = {};
	struct vigil_watch_value v = {
		.class = w->class,
		.flags = (w->flags & 0x0f00) | (in_dir ? VIGIL_WATCH_DIR : 0),
	};

	watch_key(i, &k);
	return bpf_map_update_elem(&MOVED, &k, &v, BPF_ANY);
}

/* `old` (in `old_dir`) becomes `new`, or `new` as well, in `new_dir`. */
static __always_inline int guard_moved(struct inode *old_dir, struct dentry *old, struct inode *new_dir, struct dentry *new)
{
	struct inode *i = BPF_CORE_READ(old, d_inode);
	struct vigil_watch_value *w;
	__u16 in_dir = 0;

	/* A directory is watched itself; user space keeps it. */
	if (!i || (BPF_CORE_READ(i, i_mode) & 0170000) == 0040000)
		return 0;
	w = watched_child(old_dir, old, 0, &in_dir);
	if (w && VIGIL_WATCH_GUARD(w->flags))
		return guard_note(i, w, in_dir) && guard_refuses(VIGIL_WATCH_GUARD(w->flags)) ? -EACCES : 0;
	in_dir = 0;
	w = watched_child(new_dir, new, 0, &in_dir);
	if (w && VIGIL_WATCH_GUARD(w->flags))
		guard_note(i, w, in_dir);
	return 0;
}

SEC("lsm/inode_rename")
int BPF_PROG(vigil_guard_rename, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
	     struct dentry *new_dentry, int ret)
{
	return ret ? ret : guard_moved(old_dir, old_dentry, new_dir, new_dentry);
}

SEC("lsm/inode_link")
int BPF_PROG(vigil_guard_link, struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry, int ret)
{
	return ret ? ret : guard_moved(BPF_CORE_READ(old_dentry, d_parent, d_inode), old_dentry, dir, new_dentry);
}

/* The inode ends, and not only its place in the cache: the last name and the
 * last descriptor are gone. */
SEC("lsm/inode_free_security")
void BPF_PROG(vigil_guard_gone, struct inode *inode)
{
	struct vigil_watch_key k = {};
	struct vigil_watch_value *w;

	if (BPF_CORE_READ(inode, i_nlink))
		return;
	watch_key(inode, &k);
	bpf_map_delete_elem(&MOVED, &k);
	w = bpf_map_lookup_elem(&WATCH, &k);
	if (w && VIGIL_WATCH_GUARD(w->flags))
		bpf_map_delete_elem(&WATCH, &k);
}

/* One event for the first open of `file` by each process. */
static __always_inline void report_open(struct file *file, struct vigil_watch_key *k, __u16 class, __u16 dir, int refused)
{
	struct vigil_seen_key sk = {};
	struct task_struct *t = bpf_get_current_task_btf();
	struct vigil_event *e;
	__u8 one = 1;

	sk.tgid = bpf_get_current_pid_tgid() >> 32;
	sk.start_time_ns = BPF_CORE_READ(t, group_leader, start_boottime);
	sk.dev = k->dev;
	sk.ino = k->ino;
	sk.subvol = k->subvol;
	if (bpf_map_lookup_elem(&SEEN, &sk))
		return;
	e = rated_event(VIGIL_KIND_FILE_ACCESS, RATE_CRITICAL);
	if (!e)
		return;
	/* Only after the event got space: a full ring buffer must not hide
	 * this process's later opens of the file. */
	bpf_map_update_elem(&SEEN, &sk, &one, BPF_ANY);
	read_key(file, &e->file);
	e->port = class;
	e->proto = BPF_CORE_READ(file, f_flags) & 3; /* O_ACCMODE */
	e->family = dir;
	if (refused)
		e->verdict = VIGIL_VERDICT_DENIED;
	if (class == VIGIL_WATCH_DISK)
		e->file.dev = BPF_CORE_READ(file, f_inode, i_rdev); /* which disk, not which node */
	if (dir)
		bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), BPF_CORE_READ(file, f_path.dentry, d_name.name));
	bpf_ringbuf_submit(e, 0);
}

/* Pseudo-files that name a program the kernel starts as root. Their inodes
 * get new numbers, so file system and name tell them (spec 3E). The result
 * is the index in watch::KNOBS plus one. */
static __always_inline int kernel_knob(struct file *file)
{
	unsigned long magic = BPF_CORE_READ(file, f_inode, i_sb, s_magic);
	char n[16] = {};

	if (magic != 0x9fa0 /* proc */ && magic != 0x62656572 /* sysfs */ && magic != 0x27e0eb /* cgroup v1 */ &&
	    magic != 0x42494e4d /* binfmt_misc */)
		return 0;
	if (bpf_probe_read_kernel_str(n, sizeof(n), BPF_CORE_READ(file, f_path.dentry, d_name.name)) <= 0)
		return 0;
	if (magic == 0x9fa0) {
		if (!__builtin_memcmp(n, "core_pattern", 13))
			return 1;
		if (!__builtin_memcmp(n, "modprobe", 9))
			return 2;
		return __builtin_memcmp(n, "hotplug", 8) ? 0 : 3;
	}
	if (magic == 0x62656572)
		return __builtin_memcmp(n, "uevent_helper", 14) ? 0 : 4;
	if (magic == 0x27e0eb)
		return __builtin_memcmp(n, "release_agent", 14) ? 0 : 5;
	return __builtin_memcmp(n, "register", 9) ? 0 : 6;
}

/* Devices that hear or see the owner. The number tells them, not the path:
 * a copy made with mknod is the same device. */
static __always_inline __u16 spy_device(struct inode *inode, int write)
{
	__u32 rdev, major, minor, type = BPF_CORE_READ(inode, i_mode) & S_IFMT;

	/* A disk written past its file system. */
	if (type == 0060000 /* S_IFBLK */)
		return write ? VIGIL_WATCH_DISK : 0;
	if (type != 0020000 /* S_IFCHR */)
		return 0;
	rdev = BPF_CORE_READ(inode, i_rdev);
	major = rdev >> 20;
	minor = rdev & 0xfffff;
	if (major == 81)
		return VIGIL_WATCH_CAMERA;
	/* evdev: 64 to 95, and more from 256 on; the rest are mice and joysticks. */
	if (major == 13 && ((minor >= 64 && minor < 96) || minor >= 256))
		return VIGIL_WATCH_INPUT;
	return 0;
}

/* Reports the first open of a watched file (or of a direct child of a
 * watched directory) by each process. True: refuse it, every time. */
static __always_inline int watch_check(struct file *file)
{
	struct inode *inode = BPF_CORE_READ(file, f_inode);
	int write = !!(BPF_CORE_READ(file, f_mode) & 2 /* FMODE_WRITE */), knob;
	struct vigil_watch_key k = {};
	struct vigil_watch_value *w;
	__u16 dir = 0, device = spy_device(inode, write);
	int refused;

	watch_key(inode, &k);
	if (device) {
		report_open(file, &k, device, 1, 0);
		return 0;
	}
	if (write) {
		knob = kernel_knob(file);
		if (knob) {
			report_open(file, &k, VIGIL_WATCH_KNOBS + knob - 1, 0, 0);
			return 0;
		}
	}
	w = bpf_map_lookup_elem(&WATCH, &k);
	/* A watched directory itself (ls, a file manager): only its children count. */
	if (w && (w->flags & (VIGIL_WATCH_DIR | VIGIL_WATCH_NAMES)))
		w = 0;
	if (w && (w->flags & VIGIL_WATCH_WRITE) && !write)
		w = 0;
	if (!w) {
		struct dentry *d = BPF_CORE_READ(file, f_path.dentry);

		w = watched_child(BPF_CORE_READ(d, d_parent, d_inode), d, write, &dir);
		if (!w) {
			w = bpf_map_lookup_elem(&MOVED, &k);
			dir = w && (w->flags & VIGIL_WATCH_DIR);
		}
		if (!w)
			return 0;
	}
	refused = guard_refuses(VIGIL_WATCH_GUARD(w->flags));
	if (!refused && !write) {
		__u32 tgid = bpf_get_current_pid_tgid() >> 32;

		/* The sensor's own look at the homes. */
		if (bpf_map_lookup_elem(&PROTECT, &tgid))
			return 0;
	}
	/* Who makes the file (a backup unpacked) learns nothing from it. */
	if (VIGIL_WATCH_GUARD(w->flags) && (BPF_CORE_READ(file, f_mode) & 0x100000 /* FMODE_CREATED */)) {
		guard_note(inode, w, dir);
		if (!(w->flags & VIGIL_WATCH_RENAMES))
			return 0;
		refused = 0;
	}
	report_open(file, &k, w->class, dir, refused);
	return refused;
}

/* Ransomware (spec 3B): files a process reads and then destroys. */
#define CHURN_WINDOW_NS 30000000000ULL
#define CHURN_SIBLING_NS 5000000000ULL
#define CHURN_MIN_AGE_S 120
#define CHURN_REPORT 20
#define CHURN_READ_NS 300000000000ULL /* a read this long ago has nothing to do with it */
#define CHURN_COUNTED 1 /* value in READ_FILES instead of a time */
#define CHURN_BY_CHILD 1ULL /* lowest bit of the time: a child read it, not the process */

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct vigil_read_key);
	__type(value, __u64);
} READ_FILES SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 2048);
	__type(key, __u32);
	__type(value, struct vigil_churn);
} CHURN SEC(".maps");

/* Always zero: a new CHURN value is too large for the stack. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct vigil_churn);
} CHURN_ZERO SEC(".maps");

/* A user's file with content that has been left alone for a while. */
static __always_inline int churn_file(struct inode *i, struct vigil_read_key *rk)
{
	struct vigil_file_key k = {};

	if (!i || (BPF_CORE_READ(i, i_mode) & S_IFMT) != S_IFREG)
		return 0;
	if (BPF_CORE_READ(i, i_uid.val) == 0 || BPF_CORE_READ(i, i_size) == 0)
		return 0;
	read_inode_key(i, &k);
	rk->ino = k.ino;
	rk->dev = k.dev;
	rk->subvol = k.subvol;
	return k.ctime_sec + CHURN_MIN_AGE_S < (__s64)(bpf_ktime_get_tai_ns() / 1000000000ULL);
}

/* Counts one file for `owner`; returns its count in this window. */
static __noinline __u32 churn_count(__u32 owner, struct dentry *d, int apart)
{
	struct task_struct *t = bpf_get_current_task_btf();
	__u64 now = bpf_ktime_get_boot_ns();
	struct vigil_churn *c = bpf_map_lookup_elem(&CHURN, &owner);
	const unsigned char *name = BPF_CORE_READ(d, d_name.name);
	__u32 len = BPF_CORE_READ(d, d_name.len);
	struct vigil_event *e;
	__u32 zero = 0, n;

	if (!c) {
		struct vigil_churn *z = bpf_map_lookup_elem(&CHURN_ZERO, &zero);

		if (!z)
			return 0;
		bpf_map_update_elem(&CHURN, &owner, z, BPF_ANY);
		c = bpf_map_lookup_elem(&CHURN, &owner);
		if (!c)
			return 0;
	}
	if (now - c->start_ns > CHURN_WINDOW_NS) {
		c->start_ns = now;
		c->count = 0;
		c->apart = 0;
	}
	n = c->count;
	c->count = n + 1;
	if (apart)
		c->apart++;
	if (len >= 8)
		bpf_probe_read_kernel(c->tails[n & (VIGIL_CHURN_TAILS - 1)], 8, name + len - 8);
	else
		bpf_probe_read_kernel_str(c->tails[n & (VIGIL_CHURN_TAILS - 1)], 8, name);
	n++;
	if (n % CHURN_REPORT || (n / CHURN_REPORT) & (n / CHURN_REPORT - 1))
		return n;
	/* Rare by itself: no rate limit that other events could use up. */
	e = new_event_on(VIGIL_KIND_FILE_CHURN, 1);
	if (!e)
		return n;
	e->suppressed = n;
	e->family = c->apart * 2 > n;
	bpf_probe_read_kernel(e->filename, sizeof(c->tails), c->tails);
	if (owner != e->tgid) {
		e->tgid = owner;
		e->tid = 0;
		e->start_time_ns = BPF_CORE_READ(t, real_parent, group_leader, start_boottime);
		__builtin_memset(e->comm, 0, sizeof(e->comm));
	}
	bpf_ringbuf_submit(e, 0);
	return n;
}

static __always_inline __u32 parent_tgid(void)
{
	struct task_struct *t = bpf_get_current_task_btf();

	return BPF_CORE_READ(t, group_leader, real_parent, tgid);
}

/* A file read by another process of the family is destroyed: 1 when this one
 * is removing files that had all been read before it began (`zip -r a.zip
 * docs && rm -r docs`, perhaps somebody tidying up), 0 in a loop, which reads
 * a file after it destroyed the last one, or starts an `rm` for each. */
static __always_inline int churn_apart(__u32 self, __u64 read_ns, __u64 now)
{
	struct churn_foreign *f = bpf_map_lookup_elem(&CHURN_FOREIGN, &self), first = { .last_ns = now, .n = 1 };
	int apart;

	if (!f) {
		bpf_map_update_elem(&CHURN_FOREIGN, &self, &first, BPF_ANY);
		return 0;
	}
	apart = ++f->n > 2 && read_ns < f->last_ns;
	f->last_ns = now;
	return apart;
}

/* `i`, named `d`, is about to lose its content or its name. */
static __always_inline void churn_destroy(struct inode *i, struct dentry *d, int read_too)
{
	struct vigil_read_key rk = {};
	__u64 counted = CHURN_COUNTED, *seen, now = bpf_ktime_get_boot_ns();
	__u32 self = bpf_get_current_pid_tgid() >> 32, owner = self, parent;
	int apart = 0, own;

	if (!churn_file(i, &rk))
		return;
	rk.tgid = owner;
	seen = bpf_map_lookup_elem(&READ_FILES, &rk);
	if (seen && *seen == CHURN_COUNTED)
		return;
	own = read_too || (seen && !(*seen & CHURN_BY_CHILD) && now - *seen <= CHURN_READ_NS);
	if (!own) {
		/* Read by a child of this process, or by a sibling. */
		if (!seen || now - *seen > CHURN_SIBLING_NS) {
			owner = parent_tgid();
			if (owner <= 1)
				return;
			rk.tgid = owner;
			seen = bpf_map_lookup_elem(&READ_FILES, &rk);
			if (!seen || *seen == CHURN_COUNTED || now - *seen > CHURN_SIBLING_NS)
				return;
		}
		apart = churn_apart(self, *seen, now);
	}
	bpf_map_update_elem(&READ_FILES, &rk, &counted, BPF_ANY);
	/* One process for each file (`7z -sdel`, a pool of workers): the first
	 * files of a process also count for the one that started it. */
	if (churn_count(owner, d, apart) <= 2 && owner == self) {
		parent = parent_tgid();
		if (parent > 1)
			churn_count(parent, d, 0);
	}
}

static __always_inline void churn_open(struct file *file)
{
	struct inode *i = BPF_CORE_READ(file, f_inode);
	__u32 mode = BPF_CORE_READ(file, f_mode);
	struct vigil_read_key rk = {};
	__u64 now, *seen;

	if (mode & 2 /* FMODE_WRITE */) {
		churn_destroy(i, BPF_CORE_READ(file, f_path.dentry), mode & 1 /* FMODE_READ */);
		return;
	}
	if (!churn_file(i, &rk))
		return;
	now = bpf_ktime_get_boot_ns() & ~CHURN_BY_CHILD;
	rk.tgid = bpf_get_current_pid_tgid() >> 32;
	seen = bpf_map_lookup_elem(&READ_FILES, &rk);
	if (seen && *seen == CHURN_COUNTED)
		return;
	bpf_map_update_elem(&READ_FILES, &rk, &now, BPF_ANY);
	now |= CHURN_BY_CHILD;
	rk.tgid = parent_tgid();
	seen = rk.tgid > 1 ? bpf_map_lookup_elem(&READ_FILES, &rk) : 0;
	if (rk.tgid > 1 && !(seen && *seen == CHURN_COUNTED))
		bpf_map_update_elem(&READ_FILES, &rk, &now, BPF_ANY);
}

SEC("lsm/inode_unlink")
int BPF_PROG(vigil_inode_unlink, struct inode *dir, struct dentry *dentry, int ret)
{
	if (!ret)
		churn_destroy(BPF_CORE_READ(dentry, d_inode), dentry, 0);
	return ret;
}

/* Self-protection (phase 2C). Signals and ptrace attaches to a protected
 * Vigil daemon are refused unless they come from PID 1 (systemd: stop,
 * restart, kill) or from a protected daemon. Signal 0 (existence checks)
 * and job-control or window signals that cannot stop a daemon pass.
 * Signals the kernel sends itself (OOM killer, faults) never reach this
 * hook. Dropping the sensor empties the map: nothing stays protected. */
#define EPERM 1
#define SIGCHLD_ 17
#define SIGCONT_ 18
#define SIGURG_ 23
#define SIGWINCH_ 28

static __always_inline int protected_from_current(__u32 target)
{
	__u32 cur = bpf_get_current_pid_tgid() >> 32;

	if (!bpf_map_lookup_elem(&PROTECT, &target))
		return 0;
	if (cur == 1 || cur == target || bpf_map_lookup_elem(&PROTECT, &cur))
		return 0;
	return 1;
}

static __always_inline void report_tamper(__u16 op, __u16 detail, __u32 target)
{
	struct vigil_event *e = rated_event(VIGIL_KIND_TAMPER, RATE_CRITICAL);

	if (!e)
		return;
	e->family = op;
	e->port = detail;
	e->suppressed = target;
	e->verdict = VIGIL_VERDICT_DENIED;
	bpf_ringbuf_submit(e, 0);
}

/* The cgroup of vigil.slice (its inode number); 0: not known. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} OWN_CGROUP SEC(".maps");

#define CGROUP2_MAGIC 0x63677270
#define CGROUP_DEPTH 6

/* Is this process one of Vigil's units itself? Not the ones it froze: they
 * sit deeper, in <unit>/quarantine/<case>. */
static __always_inline int in_own_unit(__u64 slice)
{
	return bpf_get_current_ancestor_cgroup_id(1) == slice && !bpf_get_current_ancestor_cgroup_id(4);
}

#define PF_FORKNOEXEC_ 0x40
#define SYSTEMD_EXECUTOR 0x0b2b08f04ac05482ULL /* program_of()'s hash of that name */

/* A child of systemd that enters the cgroup of its service by itself: before
 * version 254 still with systemd's code, in version 255 as the program
 * systemd-executor next to it. */
static __always_inline int systemd_child(void)
{
	struct task_struct *t = bpf_get_current_task_btf(), *up = BPF_CORE_READ(t, real_parent);
	struct vigil_watch_key dir = {};
	struct dentry *mine, *its;
	struct guard_who *w;
	char name[17] = {};

	if (BPF_CORE_READ(up, tgid) != 1)
		return 0;
	mine = BPF_CORE_READ(t, mm, exe_file, f_path.dentry);
	its = BPF_CORE_READ(up, mm, exe_file, f_path.dentry);
	if (mine == its)
		return (BPF_CORE_READ(t, flags) & PF_FORKNOEXEC_) != 0;
	if (!mine || !its || BPF_CORE_READ(mine, d_parent) != BPF_CORE_READ(its, d_parent))
		return 0;
	/* Any service can change its exe_file; what it executed was noted. */
	w = bpf_task_storage_get(&GUARD_WHO, t, 0, 0);
	if (w && !w->old) {
		watch_key(BPF_CORE_READ(its, d_parent, d_inode), &dir);
		return w->self.program.name == SYSTEMD_EXECUTOR && w->self.program.dir.ino == dir.ino && w->self.program.dir.dev == dir.dev;
	}
	return bpf_probe_read_kernel_str(name, sizeof(name), BPF_CORE_READ(mine, d_name.name)) == 17 &&
	       !__builtin_memcmp(name, "systemd-executor", 16);
}

/* Writing to cgroup.freeze, cgroup.kill, cpu.max or cgroup.procs of Vigil's
 * units stops Vigil, or frees what it froze, without any signal. Only
 * systemd and Vigil itself may. */
static __always_inline int own_cgroup_write(struct file *file)
{
	__u32 zero = 0, cur = bpf_get_current_pid_tgid() >> 32;
	struct dentry *d;
	__u64 *slice;
	int i;

	if (!(BPF_CORE_READ(file, f_mode) & 2 /* FMODE_WRITE */) || BPF_CORE_READ(file, f_inode, i_sb, s_magic) != CGROUP2_MAGIC)
		return 0;
	slice = bpf_map_lookup_elem(&OWN_CGROUP, &zero);
	if (!slice || !*slice || cur == 1 || bpf_map_lookup_elem(&PROTECT, &cur) || in_own_unit(*slice) || systemd_child())
		return 0;
	d = BPF_CORE_READ(file, f_path.dentry);
	for (i = 0; i < CGROUP_DEPTH; i++) {
		d = BPF_CORE_READ(d, d_parent);
		if (BPF_CORE_READ(d, d_inode, i_ino) == *slice)
			return 1;
	}
	return 0;
}

/* Reads are frequent: their marks have a program of their own, so that the
 * watch and identity logic in vigil_file_open stays small. */
SEC("lsm/file_open")
int BPF_PROG(vigil_churn_open, struct file *file, int ret)
{
	if (ret)
		return ret;
	if (own_cgroup_write(file)) {
		report_tamper(VIGIL_TAMPER_CGROUP, 0, 0);
		return -EPERM;
	}
	churn_open(file);
	return 0;
}

/* A file that lends its rights to whoever starts it. `inode` is absent while
 * the file is being created. Containers have their own: a process with
 * another root directory is not reported. */
static __always_inline void path_told(struct dentry *d, struct vfsmount *vfsmnt, struct inode *inode, __u16 class, __u16 op, __u32 rate)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct init_ns *init = init_ns();
	struct vigil_event *e;
	struct vigil_image *img;
	struct scratch *s;
	__u32 len;

	if (!init || (__u64)BPF_CORE_READ(t, fs, root.dentry) != init->root_dentry ||
	    (__u64)BPF_CORE_READ(t, fs, root.mnt, mnt_sb) != init->root_sb)
		return;
	e = rated_event(VIGIL_KIND_FILE_ACCESS, rate);
	if (!e)
		return;
	e->port = class;
	e->proto = op;
	e->family = 1;
	e->file.dev = BPF_CORE_READ(d, d_sb, s_dev);
	if (inode) {
		e->file.ino = BPF_CORE_READ(inode, i_ino);
		e->file.generation = BPF_CORE_READ(inode, i_generation);
		e->file.subvol = subvol_of(inode);
	}
	s = scratch_get();
	if (s) {
		img = &s->pending.image;
		resolve_dentry(d, vfsmnt ? container_of(vfsmnt, struct mount, mnt) : 0, img, s);
		len = img->path_len;
		/* The 6.1 verifier must see this bound on the register it checks. */
		asm volatile("" : "+r"(len));
		if (len >= sizeof(e->filename))
			len = sizeof(e->filename) - 1;
		bpf_probe_read_kernel(e->filename, len, img->path);
		scratch_put(s);
	}
	bpf_ringbuf_submit(e, 0);
}

static __always_inline void rights_given(struct dentry *d, struct vfsmount *vfsmnt, struct inode *inode, __u16 class)
{
	path_told(d, vfsmnt, inode, class, VIGIL_FILE_OP_RIGHTS, RATE_CRITICAL);
}

/* Does `mode` make a file of these owners run as root, or as a group of the
 * system? What a user gives to their own files is no gain. */
static __always_inline int runs_as_system(__u32 mode, __u32 uid, __u32 gid)
{
	return ((mode & 04000) && uid == 0) || ((mode & 02010) == 02010 && gid < 1000);
}

SEC("lsm/path_chmod")
int BPF_PROG(vigil_chmod, const struct path *path, umode_t mode, int ret)
{
	struct dentry *d = BPF_CORE_READ(path, dentry);
	struct inode *i = BPF_CORE_READ(d, d_inode);
	__u32 old = BPF_CORE_READ(i, i_mode), uid = BPF_CORE_READ(i, i_uid.val), gid = BPF_CORE_READ(i, i_gid.val);

	if (!ret && (mode & 06000) && (old & S_IFMT) == S_IFREG && runs_as_system(mode, uid, gid) && !runs_as_system(old, uid, gid))
		rights_given(d, BPF_CORE_READ(path, mnt), i, VIGIL_WATCH_SETUID);
	return ret;
}

/* open(O_CREAT) with such a mode asks here, too. */
SEC("lsm/path_mknod")
int BPF_PROG(vigil_mknod, const struct path *dir, struct dentry *dentry, umode_t mode, unsigned int dev, int ret)
{
	struct task_struct *t = bpf_get_current_task_btf();
	__u32 type = mode & S_IFMT;

	if (!ret && (mode & 06000) && (!type || type == S_IFREG) &&
	    runs_as_system(mode, BPF_CORE_READ(t, cred, fsuid.val), BPF_CORE_READ(t, cred, fsgid.val)))
		rights_given(dentry, BPF_CORE_READ(dir, mnt), 0, VIGIL_WATCH_SETUID);
	return ret;
}

SEC("lsm/inode_setxattr")
int BPF_PROG(vigil_setxattr, void *idmap, struct dentry *dentry, const char *name, const void *value, size_t size, int flags, int ret)
{
	char n[20] = {};

	if (ret || bpf_probe_read_kernel_str(n, sizeof(n), name) != 20)
		return ret;
	if (!__builtin_memcmp(n, "security.capability", 19))
		rights_given(dentry, 0, BPF_CORE_READ(dentry, d_inode), VIGIL_WATCH_CAPS);
	return ret;
}

static __always_inline void module_load(struct file *file)
{
	struct vigil_event *e;
	struct scratch *s;
	struct vigil_image *img;
	__u32 len;

	e = rated_event(VIGIL_KIND_MODULE_LOAD, RATE_LOAD);
	if (!e)
		return;
	s = file ? scratch_get() : 0;
	if (s) {
		img = &s->pending.image;
		fill_image(file, img, s, bpf_get_current_task_btf());
		len = img->path_len;
		e->family = 1;
		e->file = img->file;
		e->port = img->flags;
		e->proto = img->path_truncated || len >= sizeof(e->filename);
		/* The 6.1 verifier must see this bound on the register it checks. */
		asm volatile("" : "+r"(len));
		if (len >= sizeof(e->filename))
			len = sizeof(e->filename) - 1;
		bpf_probe_read_kernel(e->filename, len, img->path);
		scratch_put(s);
	}
	bpf_ringbuf_submit(e, 0);
}

/* Compressed module files have an id of their own on newer kernels. */
enum kernel_read_file_id___new {
	READING_MODULE_COMPRESSED___new = 7,
};

SEC("lsm/kernel_read_file")
int BPF_PROG(vigil_kernel_read_file, struct file *file, enum kernel_read_file_id id, bool contents, int ret)
{
	if (ret)
		return ret;
	if (id == bpf_core_enum_value(enum kernel_read_file_id, READING_MODULE) ||
	    (bpf_core_enum_value_exists(enum kernel_read_file_id___new, READING_MODULE_COMPRESSED___new) &&
	     id == bpf_core_enum_value(enum kernel_read_file_id___new, READING_MODULE_COMPRESSED___new)))
		module_load(file);
	return ret;
}

SEC("lsm/kernel_load_data")
int BPF_PROG(vigil_kernel_load_data, enum kernel_load_data_id id, bool contents, int ret)
{
	if (!ret && id == bpf_core_enum_value(enum kernel_load_data_id, LOADING_MODULE))
		module_load(0);
	return ret;
}

/* A name appears in a directory without an open of the file under it: `src`
 * (0 for none) becomes `d` in `dir`. */
static __always_inline void watch_change(struct inode *dir, struct dentry *d, struct inode *src, __u16 op)
{
	struct vigil_watch_value *w;
	struct vigil_event *e;
	__u16 in_dir = 0;

	w = watched_child(dir, d, 1, &in_dir);
	if (w && !in_dir && !(w->flags & (VIGIL_WATCH_WRITE | VIGIL_WATCH_RENAMES)))
		w = 0; /* only its reads count */
	if (!w) {
		/* Renamed over a watched file whose name is not listed. */
		struct inode *target = BPF_CORE_READ(d, d_inode);
		struct vigil_watch_key k = {};

		if (!target)
			return;
		watch_key(target, &k);
		w = bpf_map_lookup_elem(&WATCH, &k);
		if (!w || w->flags != VIGIL_WATCH_WRITE)
			return;
	}
	e = rated_event(VIGIL_KIND_FILE_ACCESS, RATE_CRITICAL);
	if (!e)
		return;
	if (src)
		read_inode_key(src, &e->file);
	e->port = w->class;
	e->proto = op;
	e->family = in_dir;
	if (in_dir)
		bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), BPF_CORE_READ(d, d_name.name));
	bpf_ringbuf_submit(e, 0);
}

/* Apart from vigil_inode_rename for the verifier of 6.1. */
SEC("lsm/inode_rename")
int BPF_PROG(vigil_churn_rename, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
	     struct dentry *new_dentry, int ret)
{
	struct inode *target = BPF_CORE_READ(new_dentry, d_inode);

	if (!ret && target)
		churn_destroy(target, new_dentry, 0);
	return ret;
}

SEC("lsm/inode_rename")
int BPF_PROG(vigil_inode_rename, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
	     struct dentry *new_dentry, int ret)
{
	if (!ret)
		watch_change(new_dir, new_dentry, BPF_CORE_READ(old_dentry, d_inode), VIGIL_FILE_OP_RENAME);
	return ret;
}

SEC("lsm/inode_link")
int BPF_PROG(vigil_inode_link, struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry, int ret)
{
	if (!ret)
		watch_change(dir, new_dentry, BPF_CORE_READ(old_dentry, d_inode), VIGIL_FILE_OP_LINK);
	return ret;
}

SEC("lsm/inode_symlink")
int BPF_PROG(vigil_inode_symlink, struct inode *dir, struct dentry *dentry, const char *old_name, int ret)
{
	if (!ret)
		watch_change(dir, dentry, 0, VIGIL_FILE_OP_SYMLINK);
	return ret;
}

SEC("lsm/inode_mkdir")
int BPF_PROG(vigil_inode_mkdir, struct inode *dir, struct dentry *dentry, umode_t mode, int ret)
{
	if (!ret)
		watch_change(dir, dentry, 0, VIGIL_FILE_OP_MKDIR);
	return ret;
}

SEC("lsm/file_open")
int BPF_PROG(vigil_file_open, struct file *file, int ret)
{
	__u32 zero = 0;
	__u32 *want = bpf_map_lookup_elem(&IDENTIFY_TGID, &zero);
	struct vigil_event *e;

	if (ret)
		return ret;
	{
		struct vigil_ident *id = bpf_map_lookup_elem(&WATCH_IDENT, &zero);

		if (id && id->tid != 0 && id->tid == (__u32)bpf_get_current_pid_tgid()) {
			read_key(file, &id->key);
			id->done = 1;
			return 0;
		}
	}
	fork_late();
	if (want && *want != 0 && *want == (__u32)(bpf_get_current_pid_tgid() >> 32)) {
		e = new_event(VIGIL_KIND_FILE_IDENTITY);
		if (!e)
			return 0;
		read_key(file, &e->file);
		bpf_ringbuf_submit(e, 0);
		return 0;
	}
	return watch_check(file) ? -EACCES : 0;
}

#define AF_UNSPEC 0
/* inet6_bind/inet6 connect accept the RFC 2133 length (no sin6_scope_id). */
#define SIN6_LEN_RFC2133 24

struct net_info {
	__u16 family;
	__u16 port;
	__u16 proto;
	__u8 addr[16] __attribute__((aligned(8)));
};

#define AF_SMC 43
#define MSG_FASTOPEN 0x20000000
#define IPPROTO_SMC 256

/* SMC sockets (any user may open one) speak plain TCP with a peer that does
 * not know SMC, over a socket of the kernel's own that no hook sees. */
static __always_inline int is_smc(__u16 family, __u16 proto)
{
	return family == AF_SMC || ((family == AF_INET || family == AF_INET6) && proto == IPPROTO_SMC);
}

/* Parses the destination/bind address the way the kernel will interpret it:
 * the family comes from the socket, not from the user-supplied sockaddr
 * (an AF_INET socket accepts AF_UNSPEC + INADDR_ANY in bind). */
static __always_inline int parse_net(struct socket *sock, struct sockaddr *address, int addrlen, int is_bind,
				     struct net_info *ni)
{
	__u16 sk_family = BPF_CORE_READ(sock, sk, __sk_common.skc_family);
	__u16 sa_family = BPF_CORE_READ(address, sa_family);
	int smc = is_smc(sk_family, BPF_CORE_READ(sock, sk, sk_protocol));

	if (sk_family == AF_SMC)
		sk_family = sa_family == AF_INET6 ? AF_INET6 : AF_INET;
	if (sk_family == AF_INET) {
		struct sockaddr_in *sin = (struct sockaddr_in *)address;

		if (addrlen < (int)sizeof(struct sockaddr_in))
			return -1;
		if (sa_family != AF_INET && !(is_bind && sa_family == AF_UNSPEC))
			return -1;
		ni->port = bpf_ntohs(BPF_CORE_READ(sin, sin_port));
		bpf_probe_read_kernel(ni->addr, 4, &sin->sin_addr);
	} else if (sk_family == AF_INET6) {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)address;

		if (addrlen < SIN6_LEN_RFC2133 || sa_family != AF_INET6)
			return -1;
		ni->port = bpf_ntohs(BPF_CORE_READ(sin6, sin6_port));
		bpf_probe_read_kernel(ni->addr, 16, &sin6->sin6_addr);
	} else {
		return -1;
	}
	ni->family = sk_family;
	ni->proto = smc ? IPPROTO_TCP : BPF_CORE_READ(sock, sk, sk_protocol);
	return 0;
}

/* An address of this machine only. DNS servers do not count: a local
 * resolver would carry the names outside. */
static __always_inline int stays_here(__u16 family, const __u8 *a, __u16 port)
{
	const __u32 *w = (const __u32 *)a;

	if (port == 53)
		return 0;
	if (family == AF_INET)
		return a[0] == 127 || w[0] == 0;
	if (w[0] || w[1])
		return 0;
	if (w[2] == bpf_htonl(0xffff)) /* ::ffff:127.0.0.1 */
		return a[12] == 127 || w[3] == 0;
	return !w[2] && (w[3] == 0 || w[3] == bpf_htonl(1));
}

/* What an SMC socket was bound to: its own port field stays empty. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 256);
	__type(key, __u64);
	__type(value, struct net_info);
} SMC_BOUND SEC(".maps");

/* Decides first, then reports: a full ring buffer can lose the event but
 * never turns a deny into an allow. Returns 1 when it must be denied. */
static __always_inline int handle_net(__u8 kind, struct socket *sock, struct sockaddr *address, int addrlen)
{
	struct net_info ni = {};
	struct vigil_event *e;
	int deny = 0;

	if (parse_net(sock, address, addrlen, kind == VIGIL_KIND_BIND, &ni))
		return 0;
	if (kind == VIGIL_KIND_BIND) {
		/* An MPTCP listener also serves plain TCP clients. */
		__u16 p = ni.proto == IPPROTO_MPTCP ? IPPROTO_TCP : ni.proto;
		__u32 bkey = ((__u32)p << 16) | ni.port;

		deny = bpf_map_lookup_elem(&DENY_BIND, &bkey) != 0;
		if (!deny && is_smc(BPF_CORE_READ(sock, sk, __sk_common.skc_family), BPF_CORE_READ(sock, sk, sk_protocol))) {
			__u64 sk = (__u64)BPF_CORE_READ(sock, sk);

			bpf_map_update_elem(&SMC_BOUND, &sk, &ni, BPF_ANY);
		}
	} else if (!stays_here(ni.family, ni.addr, ni.port)) {
		struct vigil_inode_key rule = {};

		deny = net_off(bpf_get_current_task_btf(), &rule);
	}
	/* The deny decision above is final; the limit only affects reporting. */
	e = rated_event(kind, kind == VIGIL_KIND_CONNECT ? RATE_CONNECT : RATE_CRITICAL);
	if (e) {
		e->family = ni.family;
		e->port = ni.port;
		e->proto = ni.proto;
		__builtin_memcpy(e->addr, ni.addr, sizeof(e->addr));
		e->verdict = deny ? VIGIL_VERDICT_DENIED : VIGIL_VERDICT_ALLOWED;
		bpf_ringbuf_submit(e, 0);
	}
	return deny;
}

#define AF_PACKET 17
#define SOCK_RAW 3
#define SOL_SOCKET 1

/* A new listener, with the port the socket really holds (also after
 * bind(…:0)). Reports only; never denies. */
SEC("lsm/socket_listen")
int BPF_PROG(vigil_listen, struct socket *sock, int backlog, int ret)
{
	struct sock *sk = BPF_CORE_READ(sock, sk);
	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
	struct vigil_event *e;

	__u16 port = BPF_CORE_READ(sk, __sk_common.skc_num);
	__u16 proto = BPF_CORE_READ(sk, sk_protocol);

	if (!ret && is_smc(family, proto)) {
		__u64 id = (__u64)sk;
		struct net_info *ni = bpf_map_lookup_elem(&SMC_BOUND, &id);

		e = ni ? rated_event(VIGIL_KIND_LISTEN, RATE_CRITICAL) : 0;
		if (!e)
			return 0;
		e->family = ni->family;
		e->port = ni->port;
		e->proto = IPPROTO_TCP;
		e->other_netns = other_net_ns(sk);
		__builtin_memcpy(e->addr, ni->addr, sizeof(e->addr));
		e->verdict = VIGIL_VERDICT_ALLOWED;
		bpf_ringbuf_submit(e, 0);
		return 0;
	}
	/* Port 0: listen() without bind(); the kernel picks the port after this
	 * hook. The periodic listener snapshot reports the real one. */
	if (ret || (family != AF_INET && family != AF_INET6) || port == 0)
		return ret;
	e = rated_event(VIGIL_KIND_LISTEN, RATE_CRITICAL);
	if (!e)
		return 0;
	e->family = family;
	e->port = port;
	e->proto = proto == IPPROTO_MPTCP_ ? IPPROTO_TCP : proto; /* MPTCP listeners serve TCP */
	e->other_netns = other_net_ns(sk);
	if (family == AF_INET)
		bpf_probe_read_kernel(e->addr, 4, &sk->__sk_common.skc_rcv_saddr);
	else
		bpf_probe_read_kernel(e->addr, 16, &sk->__sk_common.skc_v6_rcv_saddr);
	e->verdict = VIGIL_VERDICT_ALLOWED;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

static __always_inline int judged_socket(int family, int protocol)
{
	if (family == 1 /* AF_UNIX */ || family == 16 /* AF_NETLINK */ || family == 38 /* AF_ALG */)
		return 1;
	if (family != AF_INET && family != AF_INET6)
		return 0;
	return protocol == 0 || protocol == IPPROTO_TCP || protocol == IPPROTO_UDP || protocol == IPPROTO_ICMP || protocol == IPPROTO_ICMPV6_ || protocol == IPPROTO_MPTCP_;
}

/* Packet and raw sockets can listen without a port (portless backdoors). */
SEC("lsm/socket_create")
int BPF_PROG(vigil_socket_create, int family, int type, int protocol, int kern, int ret)
{
	struct vigil_inode_key rule = {};
	struct vigil_event *e;

	fork_late();
	/* A program kept off the network gets only sockets whose traffic the
	 * hooks below can judge: SCTP, RDS and others connect in ways of their own. */
	if (!ret && !kern && !judged_socket(family, protocol) && net_off(bpf_get_current_task_btf(), &rule))
		return -EACCES;

	/* Packet sockets and raw IP sockets; netlink sockets are SOCK_RAW too. */
	if (ret || kern || !(family == AF_PACKET || ((family == AF_INET || family == AF_INET6) && (type & 0xf) == SOCK_RAW)))
		return ret;
	e = rated_event(VIGIL_KIND_RAW_SOCKET, RATE_CRITICAL);
	if (!e)
		return 0;
	e->family = family;
	e->port = type & 0xf;
	e->proto = protocol;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* Attaching a packet filter to a socket (the "magic packet" trigger). */
SEC("lsm/socket_setsockopt")
int BPF_PROG(vigil_setsockopt, struct socket *sock, int level, int optname, int ret)
{
	struct vigil_event *e;

	if (ret || level != SOL_SOCKET || (optname != 26 && optname != 50 && optname != 51 && optname != 52))
		return ret;
	e = rated_event(VIGIL_KIND_SOCKET_FILTER, RATE_CRITICAL);
	if (!e)
		return 0;
	e->family = BPF_CORE_READ(sock, sk, __sk_common.skc_family);
	e->port = optname;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(vigil_connect, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	if (ret)
		return ret;
	fork_late();
	return handle_net(VIGIL_KIND_CONNECT, sock, address, addrlen) ? -EACCES : 0;
}

/* The program that replaces a shut-out one stays shut out. Marked before the
 * exec: one that fails changes nothing for a process already kept off. */
SEC("lsm/bprm_check_security")
int BPF_PROG(vigil_net_exec, struct linux_binprm *bprm, int ret)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct vigil_inode_key rule = {};

	if (!ret && net_off(t, &rule))
		net_mark(t, &rule);
	return ret;
}

/* What was open before, sockets handed over by others, and datagrams and
 * TCP data sent without connect(). */
SEC("lsm/socket_sendmsg")
int BPF_PROG(vigil_net_send, struct socket *sock, struct msghdr *msg, int size, int ret)
{
	struct vigil_inode_key rule = {};
	struct sockaddr *to;
	struct sock *sk;
	__u8 a[16] __attribute__((aligned(8))) = {};
	__u16 family, port;

	fork_late();
	if (ret || !net_off(bpf_get_current_task_btf(), &rule))
		return ret;
	sk = BPF_CORE_READ(sock, sk);
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (is_smc(family, BPF_CORE_READ(sk, sk_protocol)))
		return -EACCES; /* from before the block; its peer cannot be read here */
	if (family != AF_INET && family != AF_INET6)
		return 0;
	/* The peer, when there is one; the address given with the data counts
	 * too, as the kernel uses one or the other. */
	port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	if (family == AF_INET)
		bpf_probe_read_kernel(a, 4, &sk->__sk_common.skc_daddr);
	else
		bpf_probe_read_kernel(a, 16, &sk->__sk_common.skc_v6_daddr);
	if (!stays_here(family, a, port))
		return -EACCES;
	to = BPF_CORE_READ(msg, msg_name);
	if (!to)
		return 0;
	__builtin_memset(a, 0, sizeof(a));
	if (BPF_CORE_READ(to, sa_family) == AF_INET6 && family == AF_INET6) {
		port = bpf_ntohs(BPF_CORE_READ((struct sockaddr_in6 *)to, sin6_port));
		bpf_probe_read_kernel(a, 16, &((struct sockaddr_in6 *)to)->sin6_addr);
	} else {
		family = AF_INET;
		port = bpf_ntohs(BPF_CORE_READ((struct sockaddr_in *)to, sin_port));
		bpf_probe_read_kernel(a, 4, &((struct sockaddr_in *)to)->sin_addr);
	}
	return stays_here(family, a, port) ? 0 : -EACCES;
}

SEC("lsm/socket_bind")
int BPF_PROG(vigil_bind, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	if (ret)
		return ret;
	return handle_net(VIGIL_KIND_BIND, sock, address, addrlen) ? -EACCES : 0;
}

/* Copies the first bytes of DNS queries (to port 53) and TLS
 * ClientHellos (the first bytes a TCP socket sends) for name and
 * fingerprint reporting (spec 1E). Never denies. */
/* Payload records are built here and sent with only the bytes copied: a
 * 40-byte DNS query must not take 2.4 KiB of the bulk ring (review 1E C1). */
struct payload_slot {
	__u32 busy; /* as in struct scratch */
	__u32 _pad;
	struct vigil_payload_record rec;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SCRATCH_SLOTS);
	__type(key, __u32);
	__type(value, struct payload_slot);
} PAYLOAD_SCRATCH SEC(".maps");

static __always_inline struct payload_slot *payload_get(void)
{
	for (__u32 i = 0; i < SCRATCH_SLOTS; i++) {
		__u32 slot = i;
		struct payload_slot *p = bpf_map_lookup_elem(&PAYLOAD_SCRATCH, &slot);

		if (p && __sync_val_compare_and_swap(&p->busy, 0, 1) == 0)
			return p;
	}
	return 0;
}

#define VIGIL_DNS_MAX 512

struct iov_iter___old {
	const struct iovec *iov;
} __attribute__((preserve_access_index));

struct iov_iter___new {
	const struct iovec *__iov;
} __attribute__((preserve_access_index));

/* `framed`: DNS over TCP, whose length often is a buffer of its own; then
 * the next one is meant. */
static __always_inline const void *first_user_buffer(struct msghdr *msg, __u64 *len, __u8 *cut, __u8 framed)
{
	struct iov_iter *it = &msg->msg_iter;
	__u8 type = BPF_CORE_READ(it, iter_type);
	__u64 off = BPF_CORE_READ(it, iov_offset);
	__u64 count = BPF_CORE_READ(it, count);
	const struct iovec *iov;

	if (bpf_core_enum_value_exists(enum iter_type, ITER_UBUF) && type == bpf_core_enum_value(enum iter_type, ITER_UBUF)) {
		*len = count;
		return (const char *)BPF_CORE_READ(it, ubuf) + off;
	}
	if (type != bpf_core_enum_value(enum iter_type, ITER_IOVEC))
		return 0;
	if (bpf_core_field_exists(((struct iov_iter___new *)0)->__iov))
		iov = BPF_CORE_READ((struct iov_iter___new *)it, __iov);
	else
		iov = BPF_CORE_READ((struct iov_iter___old *)it, iov);
	if (!iov)
		return 0;
	__u64 seg = BPF_CORE_READ(iov, iov_len);
	if (framed && seg == 2 && off == 0 && BPF_CORE_READ(it, nr_segs) > 1) {
		iov++;
		seg = BPF_CORE_READ(iov, iov_len);
		count -= 2;
	}
	if (seg <= off)
		return 0;
	*len = seg - off;
	if (*len < count)
		*cut = 1;
	return (const char *)BPF_CORE_READ(iov, iov_base) + off;
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(vigil_sendmsg, struct socket *sock, struct msghdr *msg, int size, int ret)
{
	struct sock *sk;
	struct payload_slot *slot;
	struct vigil_payload_record *r;
	const void *buf;
	__u64 len = 0, n, max;
	__u8 cut = 0, what = 0, addr[16] = {};
	__u16 family, proto, dport = 0;
	struct sockaddr *fast = 0;

	if (ret)
		return ret;
	sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return 0;
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return 0;
	proto = BPF_CORE_READ(sk, sk_protocol);
	/* Data in the first packet: this call is the connect(). */
	if (proto != IPPROTO_UDP && (BPF_CORE_READ(msg, msg_flags) & MSG_FASTOPEN)) {
		fast = BPF_CORE_READ(msg, msg_name);
		if (fast && handle_net(VIGIL_KIND_CONNECT, sock, fast, BPF_CORE_READ(msg, msg_namelen)))
			return -EACCES;
	}
	if (size < 6)
		return 0;
	if (proto == IPPROTO_UDP) {
		struct sockaddr *to = BPF_CORE_READ(msg, msg_name);
		int tolen = BPF_CORE_READ(msg, msg_namelen);

		if (to && tolen >= (int)sizeof(struct sockaddr_in)) {
			__u16 af = BPF_CORE_READ(to, sa_family);

			if (af == AF_INET) {
				family = AF_INET; /* an AF_INET6 socket may send to an IPv4 address */
				dport = bpf_ntohs(BPF_CORE_READ((struct sockaddr_in *)to, sin_port));
				bpf_probe_read_kernel(addr, 4, &((struct sockaddr_in *)to)->sin_addr);
			} else if (af == AF_INET6 && tolen >= SIN6_LEN_RFC2133) {
				dport = bpf_ntohs(BPF_CORE_READ((struct sockaddr_in6 *)to, sin6_port));
				bpf_probe_read_kernel(addr, 16, &((struct sockaddr_in6 *)to)->sin6_addr);
			}
		} else if (!to) {
			dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
			if (family == AF_INET)
				bpf_probe_read_kernel(addr, 4, &sk->__sk_common.skc_daddr);
			else
				bpf_probe_read_kernel(addr, 16, &sk->__sk_common.skc_v6_daddr);
		}
		if (dport != 53)
			return 0;
		what = VIGIL_PAYLOAD_DNS;
	} else if (proto == IPPROTO_TCP) {
		struct tcp_sock *tp = (struct tcp_sock *)sk;

		dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
		/* A hello comes first; questions may come at any time. */
		if (BPF_CORE_READ(tp, bytes_sent) == 0)
			what = VIGIL_PAYLOAD_TLS;
		else if (dport == 53)
			what = VIGIL_PAYLOAD_DNS;
		else
			return 0;
		if (fast && !dport) {
			/* sin_port and sin6_port are at the same place. */
			dport = bpf_ntohs(BPF_CORE_READ((struct sockaddr_in *)fast, sin_port));
			if (family == AF_INET)
				bpf_probe_read_kernel(addr, 4, &((struct sockaddr_in *)fast)->sin_addr);
			else
				bpf_probe_read_kernel(addr, 16, &((struct sockaddr_in6 *)fast)->sin6_addr);
		} else if (family == AF_INET)
			bpf_probe_read_kernel(addr, 4, &sk->__sk_common.skc_daddr);
		else
			bpf_probe_read_kernel(addr, 16, &sk->__sk_common.skc_v6_daddr);
	} else {
		return 0;
	}
	buf = first_user_buffer(msg, &len, &cut, proto == IPPROTO_TCP && dport == 53);
	if (!buf || len < 6)
		return 0;
	if (what == VIGIL_PAYLOAD_TLS) {
		__u8 hdr[6];

		/* A handshake record (0x16, version 3.x) holding a ClientHello (1). */
		if (bpf_probe_read_user(hdr, sizeof(hdr), buf))
			return 0;
		if (hdr[0] != 0x16 || hdr[1] != 3 || hdr[5] != 1) {
			if (dport != 53)
				return 0;
			what = VIGIL_PAYLOAD_DNS;
		}
	}
	{
		__u32 sup;
		__u8 first;

		if (rate_check(RATE_PAYLOAD, &sup, &first) == RATE_SUPPRESS)
			return 0;
	}
	slot = payload_get();
	if (!slot) {
		drop(VIGIL_KIND_NET_PAYLOAD);
		return 0;
	}
	r = &slot->rec;
	fill_header(&r->ev, VIGIL_KIND_NET_PAYLOAD);
	r->ev.family = family;
	r->ev.port = dport;
	r->ev.proto = proto;
	__builtin_memcpy(r->ev.addr, addr, sizeof(addr));
	max = what == VIGIL_PAYLOAD_DNS ? VIGIL_DNS_MAX : VIGIL_PAYLOAD_MAX;
	n = len < max ? len : max;
	if (len > max || (__u64)size > len)
		cut = 1;
	r->what = what;
	r->cut = cut;
	r->size = size;
	r->len = 0;
	if (n > 0 && n <= VIGIL_PAYLOAD_MAX && bpf_probe_read_user(r->data, n, buf) == 0)
		r->len = n;
	n = r->len;
	if (n > VIGIL_PAYLOAD_MAX)
		n = VIGIL_PAYLOAD_MAX;
	if (bpf_ringbuf_output(&EVENTS, r, sizeof(*r) - VIGIL_PAYLOAD_MAX + n, 0))
		drop(VIGIL_KIND_NET_PAYLOAD);
	__sync_lock_test_and_set(&slot->busy, 0);
	return 0;
}

/* Exec denies also cover executable mappings of the same inode: the
 * dynamic loader run directly (`ld.so /path`), LD_PRELOAD, dlopen and
 * mprotect(PROT_EXEC) never pass bprm_check_security. */
#define PROT_EXEC 0x4

static __always_inline int deny_mapping(struct file *file)
{
	struct vigil_file_key key = {};
	struct vigil_event *e;

	if (!file)
		return 0;
	read_key(file, &key);
	if (!exec_denied(&key))
		return 0;
	/* Decided; a flood of refused mappings is rate-limited in reporting only. */
	e = rated_event(VIGIL_KIND_MAP_DENIED, RATE_CRITICAL);
	if (e) {
		e->file = key;
		e->verdict = VIGIL_VERDICT_DENIED;
		bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), BPF_CORE_READ(file, f_path.dentry, d_name.name));
		bpf_ringbuf_submit(e, 0);
	}
	return -EACCES;
}

#define SHARED_DIR 01002 /* sticky, and anybody may write: /tmp and its kind */

/* Code from below such a directory that is not the program itself: a library
 * given with LD_PRELOAD, or a plugin. Reported only. */
static __always_inline void library_mapped(struct file *file)
{
	struct dentry *d = BPF_CORE_READ(file, f_path.dentry), *p;
	struct inode *i = BPF_CORE_READ(file, f_inode);

	for (int n = 0; n < 8; n++) {
		p = BPF_CORE_READ(d, d_parent);
		if (!p || p == d)
			return;
		if ((BPF_CORE_READ(p, d_inode, i_mode) & SHARED_DIR) == SHARED_DIR) {
			struct task_struct *t = bpf_get_current_task_btf();

			if (BPF_CORE_READ(t, mm, exe_file, f_inode) != i)
				path_told(BPF_CORE_READ(file, f_path.dentry), BPF_CORE_READ(file, f_path.mnt), i, VIGIL_WATCH_LIBRARY, 0, RATE_LIBRARY);
			return;
		}
		d = p;
	}
}

SEC("lsm/mmap_file")
int BPF_PROG(vigil_mmap_file, struct file *file, unsigned long reqprot, unsigned long prot, unsigned long flags, int ret)
{
	if (ret)
		return ret;
	if (!(prot & PROT_EXEC) || !file)
		return 0;
	if (deny_mapping(file))
		return -EACCES;
	library_mapped(file);
	return 0;
}

SEC("lsm/file_mprotect")
int BPF_PROG(vigil_file_mprotect, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot, int ret)
{
	if (ret)
		return ret;
	if (!(prot & PROT_EXEC))
		return 0;
	return deny_mapping(BPF_CORE_READ(vma, vm_file));
}

SEC("lsm/task_kill")
int BPF_PROG(vigil_task_kill, struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred, int ret)
{
	__u32 target;

	if (ret)
		return ret;
	if (sig == 0 || sig == SIGCHLD_ || sig == SIGCONT_ || sig == SIGURG_ || sig == SIGWINCH_)
		return 0;
	target = BPF_CORE_READ(p, tgid);
	if (!protected_from_current(target))
		return 0;
	report_tamper(VIGIL_TAMPER_SIGNAL, (__u16)sig, target);
	return -EPERM;
}

/* `prlimit --cpu=1` has the kernel itself kill a process; the others leave it
 * no time to run. */
static __always_inline int own_limit(struct task_struct *p, __u16 what)
{
	__u32 target = BPF_CORE_READ(p, tgid);

	if (!protected_from_current(target))
		return 0;
	report_tamper(VIGIL_TAMPER_LIMIT, what, target);
	return -EPERM;
}

SEC("lsm/task_setrlimit")
int BPF_PROG(vigil_setrlimit, struct task_struct *p, unsigned int resource, struct rlimit *new_rlim, int ret)
{
	return ret ? ret : own_limit(p, 1);
}

SEC("lsm/task_setscheduler")
int BPF_PROG(vigil_setscheduler, struct task_struct *p, int ret)
{
	return ret ? ret : own_limit(p, 2);
}

SEC("lsm/task_setnice")
int BPF_PROG(vigil_setnice, struct task_struct *p, int nice, int ret)
{
	return ret ? ret : own_limit(p, 3);
}

SEC("lsm/task_setioprio")
int BPF_PROG(vigil_setioprio, struct task_struct *p, int ioprio, int ret)
{
	return ret ? ret : own_limit(p, 4);
}

/* The name of every new cgroup, told before anything runs in it: that of a
 * service which ends within a millisecond is gone when core looks for it. */
SEC("tp_btf/cgroup_mkdir")
int BPF_PROG(vigil_cgroup_new, struct cgroup *cgrp, const char *path)
{
	struct vigil_event *e = rated_event(VIGIL_KIND_CGROUP, RATE_CGROUP);

	if (!e)
		return 0;
	e->cgroup_id = BPF_CORE_READ(cgrp, kn, id);
	/* As long as the buffer: cut, and left out by the sensor. */
	bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), path);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* A Vigil process moved to another cgroup, which may then be frozen. No hook
 * can refuse this; it is told, and systemd's watchdog starts it again. */
SEC("tp_btf/cgroup_attach_task")
int BPF_PROG(vigil_cgroup_attach, struct cgroup *dst, const char *path, struct task_struct *p, bool threadgroup)
{
	__u32 target = BPF_CORE_READ(p, tgid);

	if (BPF_CORE_READ(p, pid) == target && protected_from_current(target))
		report_tamper(VIGIL_TAMPER_CGROUP, 1, target);
	return 0;
}

#define PTRACE_MODE_ATTACH_ 0x02

/* Debuggers read the same process thousands of times: one event per pair a
 * minute. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct vigil_pair_key);
	__type(value, __u64);
} MEMORY_SEEN SEC(".maps");

static __always_inline void memory_access(struct task_struct *child, __u32 target)
{
	struct vigil_pair_key k = { .from = bpf_get_current_pid_tgid() >> 32, .to = target };
	__u64 now = bpf_ktime_get_boot_ns(), *seen, start;
	struct vigil_event *e;

	if (k.from == target)
		return;
	seen = bpf_map_lookup_elem(&MEMORY_SEEN, &k);
	if (seen && now - *seen < 60000000000ULL)
		return;
	e = rated_event(VIGIL_KIND_MEMORY_ACCESS, RATE_MEMORY);
	if (!e)
		return;
	bpf_map_update_elem(&MEMORY_SEEN, &k, &now, BPF_ANY);
	start = BPF_CORE_READ(child, group_leader, start_boottime);
	e->suppressed = target;
	__builtin_memcpy(e->addr, &start, sizeof(start));
	bpf_ringbuf_submit(e, 0);
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(vigil_ptrace_check, struct task_struct *child, unsigned int mode, int ret)
{
	__u32 target;

	if (ret)
		return ret;
	/* Reads (/proc/<pid>/fd for ss -p, lsof) pass; attaching and writing
	 * memory need ATTACH. */
	if (!(mode & PTRACE_MODE_ATTACH_))
		return 0;
	target = BPF_CORE_READ(child, tgid);
	if (!protected_from_current(target)) {
		memory_access(child, target);
		return 0;
	}
	report_tamper(VIGIL_TAMPER_PTRACE, (__u16)mode, target);
	return -EPERM;
}

/* Self-protection of Vigil's BPF objects (phase 2E). Without it, root could
 * open Vigil's maps by id and delete denies or protections
 * (`bpftool map update/delete`), or open its links and detach the LSM
 * programs. Only processes in PROTECT may open a Vigil map for writing or a
 * Vigil link at all; read-only map access (inspection) passes. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct vigil_own_key);
	__type(value, __u8);
} OWN SEC(".maps");

#define FMODE_WRITE_ 0x2

static __always_inline int current_protected(void)
{
	__u32 cur = bpf_get_current_pid_tgid() >> 32;

	return bpf_map_lookup_elem(&PROTECT, &cur) != 0;
}

SEC("lsm/bpf_map")
int BPF_PROG(vigil_bpf_map, struct bpf_map *map, fmode_t fmode)
{
	struct vigil_own_key k = { .kind = VIGIL_OWN_MAP };

	if (!(fmode & FMODE_WRITE_))
		return 0;
	k.id = BPF_CORE_READ(map, id);
	if (!bpf_map_lookup_elem(&OWN, &k) || current_protected())
		return 0;
	report_tamper(VIGIL_TAMPER_BPF, VIGIL_OWN_MAP, k.id);
	return -EPERM;
}

SEC("lsm/bpf")
int BPF_PROG(vigil_bpf, int cmd, union bpf_attr *attr, unsigned int size)
{
	struct vigil_own_key k = { .kind = VIGIL_OWN_LINK };

	if (cmd == bpf_core_enum_value(enum bpf_cmd, BPF_PROG_LOAD)) {
		struct vigil_event *e = current_protected() ? 0 : rated_event(VIGIL_KIND_BPF_LOAD, RATE_LOAD);

		if (e) {
			e->port = BPF_CORE_READ(attr, prog_type);
			bpf_probe_read_kernel_str(e->filename, 16, attr->prog_name);
			bpf_ringbuf_submit(e, 0);
		}
		return 0;
	}
	if (cmd != bpf_core_enum_value(enum bpf_cmd, BPF_LINK_GET_FD_BY_ID))
		return 0;
	k.id = BPF_CORE_READ(attr, link_id);
	if (!bpf_map_lookup_elem(&OWN, &k) || current_protected())
		return 0;
	report_tamper(VIGIL_TAMPER_BPF, VIGIL_OWN_LINK, k.id);
	return -EPERM;
}
