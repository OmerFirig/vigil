# Fuzzing

libFuzzer targets for the code that reads what others wrote:

| Target | Reads | Runs as |
|---|---|---|
| `archive` | zip, tar, gzip, xz, bzip2, deb, rpm, cpio | scanner (root) |
| `webshell` | uploaded pages | scanner (root) |
| `yara` | downloaded rules, and the files they search | scanner (root) |
| `net` | DNS questions, TLS ClientHellos | sensor |
| `record` | records of the kernel programs | sensor |
| `text` | command lines, lines of the journal | core, `vigil` |

```bash
rustup toolchain install nightly
fuzz/run.sh archive -max_total_time=600    # any libFuzzer option
```

Inputs that crash, hang (over 20 s) or need more than 1.5 GB are kept in
`target/fuzz/found/<target>/`. Run one again with
`target/fuzz/x86_64-unknown-linux-gnu/release/<target> <file>`. Every one that
is fixed becomes an ordinary test next to the code, so that `cargo test` finds
it again without nightly.

`seeds.py` writes the first inputs. The crate is not part of the workspace.
There is no AddressSanitizer: the parsers are safe Rust, except for the copy of a
fixed-size record out of the ring buffer (`from_bytes` in `vigil-ebpf-common`).
What is looked for is panics, arithmetic overflow, endless work and memory
without a limit.
