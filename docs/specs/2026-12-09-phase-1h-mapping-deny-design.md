# Phase 1H — Exec denies cover executable mappings (design)

- Date: 2026-12-09.
- Parent: DESIGN.md §7.3 (known limit: ELF interpreter invocation; library loads), §22 phase 3 (library loads), pulled forward in its smallest form.

## 1. Intent

`deny_exec` refuses `execve` of a denied inode, but the same file still runs as `/lib64/ld-linux-x86-64.so.2 /path` (the kernel executes only `ld.so`, which maps the file itself) and still loads as a library (`LD_PRELOAD`, `dlopen`). A contained attacker can re-run the denied payload that way.

## 2. Goals

1. `lsm/mmap_file` and `lsm/file_mprotect` refuse mappings with `PROT_EXEC` of an inode in `DENY_EXEC` (same key as exec denies) with `EACCES`.
2. Each refusal is reported (`map_denied` event: file key and name; critical ring, rate-limited like other cheap critical kinds).

## 3. Non-goals

- Scanning unknown libraries (phase 3 file sensor, fanotify).
- Interpreter file arguments (`python3 /tmp/x.py`): a script is read, not mapped executable.

## 4. Testing

- VM test 24: a denied copy of `true` does not run directly or through `ld.so`; a denied copy of libc is not preloaded; `ld.so /usr/bin/true` still runs; a `map_denied` event is reported.
