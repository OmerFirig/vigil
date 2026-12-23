# Phase 3Z: libraries from temporary directories

**Why.** A web page that may not start programs (`disable_functions` in PHP) sets `LD_PRELOAD=/tmp/x.so` and calls `mail()`: PHP itself starts `sendmail`, and the library runs the attacker's commands in a program everybody trusts. No exec rule sees a file in `/tmp`.

**Sensor.** `lsm/mmap_file` already runs for every mapping of code. It now walks up to eight directories from the mapped file; one that is sticky and writable for everybody (`/tmp`, `/var/tmp`, `/dev/shm`, a private `/tmp`) makes it a `file_access` event of class `temp_library` with the path. The program itself lying there is no library. The share of events per process is its own, so that a flood of mappings hides nothing else. Processes with another root directory (containers) are left out.

**Rules.**
- `temp_library_in_server` (high; freeze): a system program below a web server or database.
- `temp_library_in_service` (medium; notify, second signal): a system program in any other service.

Java, Python, Node, Ruby, Perl, .NET, R and `rustc` unpack or build libraries there and are left out (`library_unpackers`), as is the loader itself (`ldd` in initramfs tools). Programs outside `/usr` are not judged.

**Not covered.** Libraries from a home directory or a web root; a library more than eight directories deep; libraries from memory (`memfd`), which .NET uses for all its code; user sessions.

**Tests.** `library_rules.rs`, `97w-temp-library.sh`.
