# ADR 0001 — eBPF programs are written in C with CO-RE, loaded by Aya

- Status: accepted
- Date: 2026-12-07
- Phase: 0, Tasks 4–5

## Context

DESIGN.md §20 planned eBPF programs in Rust (Aya) with C as a fallback. The programs must read kernel structures (`linux_binprm`, `file`, `inode`, `super_block`, `sock`, `task_struct`) whose layouts change between kernels, so one binary must work on every supported kernel (minimum 5.15) through CO-RE relocations.

Evidence gathered before writing code:

- Aya's loader applies CO-RE relocations against the running kernel's BTF.
- Rust cannot emit BTF field relocations yet (Aya FOSDEM 2026 slides list it as a to-do; a Rust pre-RFC for a `btf_preserve_access` attribute exists, not implemented). The only workaround is an experimental `bpf-linker` + proc-macro path.
- Without relocations, a Rust object built against the host's 7.3 headers would read wrong offsets on Debian's 6.1/6.12 kernels.

## Decision

- eBPF programs are C (`crates/vigil-ebpf/*.bpf.c`), compiled by `clang -O2 -g -target bpf` in `vigil-sensor/build.rs`, using `BPF_CORE_READ` and `bpf_core_field_exists`. `vmlinux.h` is generated at build time from the build machine's BTF (`bpftool btf dump`), or taken from `VIGIL_VMLINUX_H`.
- Aya (Rust) loads and attaches them and owns all maps. No `aya-ebpf`, no nightly toolchain, no `bpf-linker`.
- Shared structures live in `crates/vigil-ebpf/vigil.h` with `_Static_assert` sizes, mirrored in `crates/vigil-ebpf-common` with Rust tests pinning sizes and offsets.

## Results

One musl release binary, built on the host (kernel 7.x), run unchanged:

| Kernel | Monitor (exec/bind/connect, IPv4/IPv6) | 20 000-exec flood | identify (tmpfs + ext4) | ctime field used |
|---|---|---|---|---|
| Debian 12, 6.1.0-57 | pass | 20 006 events, 0 drops | pass | `i_ctime` (timespec64) |
| Debian 13, 6.12.118 | pass | 20 002 events, 0 drops | pass | `i_ctime_sec`/`i_ctime_nsec` |
| Host, 7.x (btrfs) | pass (311 events in 10 s, 0 drops, sensor RSS 4.8 MB) | not run on the host | pass (btrfs; `I_CTIME_QUERIED` masked) | `i_ctime_sec`/`i_ctime_nsec` |

## Consequences

- Kernel-side code is GPL-2.0-or-later C; the rest stays Rust.
- Build needs `clang`, `bpftool` and libbpf headers (`/usr/include/bpf`).
- If Rust gains BTF relocations, programs can be ported one by one; the loader side does not change.
- Timestamps are coarse (ctime granularity was 4 ms in the VMs); tests that expect a ctime change sleep briefly first.
