# Phase 1H — rulings and deferred findings

Built on 2026-12-09. Spec: `docs/specs/2026-12-09-phase-1h-mapping-deny-design.md`. VM test 24 failed before the change on Debian 12 ("ld.so ran the denied file") and is part of the full suite after it.

## Rulings

- No separate plan file for a one-task change; the spec names the test.
- `deny_exec` is never proposed for system binaries, libraries or the dynamic loader (`/usr/lib*`, `/usr/libexec`, `/lib*`, `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `ld-linux*`, `ld-musl*`, `libc.so*`): an exec deny now also refuses executable mappings, so denying `ld.so` or libc would stop every new program on the machine. The reviewer proposed refusing keys mapped by PID 1 (read through `/proc/1/maps`); path-based refusal was chosen because core cannot read other processes' maps and kernel-resolved paths outside private mount namespaces are trustworthy — cost: a trojaned system binary is frozen/killed but not exec-denied; a btrfs key collision with a system file is not covered.

## Final review (separate AI reviewer)

- I1 a bad deny (custom rule on a process started as `ld.so ./x`, a manual deny, a btrfs key collision) would brick every dynamic exec, and recorded denies are re-applied at boot — guard above — `system_binaries_and_libraries_are_never_exec_denied`.
- I2 the programs had not run in a VM — test 24 red/green and the full suite on all five VMs.
- Test 24 now checks the loader's message (`LC_ALL=C`, "failed to map segment") and covers `dlopen`.

## Deferred minors

- M1 mappings made before the deny keep working; a userland loader (`read` + anonymous `mmap` + `mprotect`) and copies (new inode) are not covered — freeze/kill remain the answer.
- M2 a `PROT_EXEC` request on a `noexec` mount for a denied inode gets `EACCES` and a `map_denied` event (the kernel refuses it anyway).
- No `mprotect` case in test 24.
