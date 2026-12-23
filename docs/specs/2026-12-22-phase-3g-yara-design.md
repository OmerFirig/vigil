# Phase 3G — YARA rules, archives, and containing known files

## YARA rules without a C library

YARA-X and libyara need a C toolchain (or a WebAssembly runtime) that the
static musl build has no room for. `crates/vigil-yara` reads the language
itself: text strings (`nocase wide ascii fullword xor base64 base64wide
private`), hex strings (wildcards, jumps, alternatives, `~`), regular
expressions, all conditions of YARA 4.5 except modules, of which only
`math.entropy/mean/deviation` exist. A rule that needs anything else (`pe`,
mostly) is skipped alone and named with the reason.

One Aho-Corasick automaton holds a rare piece of every string; a regular
expression runs only when a text it cannot do without was found; cheap parts
of a condition are asked first. 3748 rules: 0.3 s to load, about 31 MB in
memory, about 25 MB/s.

Checked against yara-python 4.5.4 with files put together from the strings of
6700 public rules (8000 files): nothing YARA finds is missed. In a few files
ours finds a `nocase` string that YARA does not ("zhoupin eXpLOIT crew");
there YARA is wrong. 9000 programs and scripts of a real desktop: no match.

Rules and files are hostile input: nesting, strings, matches per string and
loop steps are bounded (`tests/rules.rs`, `hostile_input_ends`).

## Where rules come from

- `/etc/vigil/yara/*.yar`: the owner's, all of them are used. `vigil
  signatures` names those that cannot be.
- Downloaded with the lists, on request only: Elastic protections-artifacts
  (Elastic License 2.0, Linux and Multi rules) and Neo23x0 signature-base
  (DRL 1.1). Rules only about Windows programs (`uint16(0) == 0x5A4D`) and
  those with a score below 50 are left out.

## Archives

zip (also jar, war, whl, apk), tar, `.deb` (ar), `.rpm`, cpio, gzip, zstd, xz
and bzip2 are read in memory (an xz dictionary may take 80 MiB, what `xz -9`
needs), three levels deep, 256 MiB unpacked and 20 000 members at most per file. Only the
first 32 MiB of a file are looked at by rules and as an archive. A scan by
hand says when a part was not read (encrypted, too large, damaged). Not read:
7z, rar.

## What a match does

| match | severity | response |
|---|---|---|
| SHA-256 on a list | critical, rule `known_malware` | freeze; deny new starts when the program itself is the file |
| byte signature, YARA rule | medium or high, rule `malware_signature` | notify |

A hash names exactly one file, so a false alarm needs a wrong list; both
actions are undoable, system directories are never scanned on the host, and
protected processes stay protected. A listed script or library freezes the
process that runs it, but never denies the interpreter. `listed_hash =
"notify"` in `vigil.toml` turns it off; `vigil signatures allow FILE` exempts
one file.: contain is the default.
