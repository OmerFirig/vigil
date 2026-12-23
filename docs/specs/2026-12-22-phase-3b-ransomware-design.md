# Phase 3B — ransomware shield and module loads

Status: built 2026-12-22.

## Ransomware

What every encryptor does to a file: it reads the content, then the original
is gone — overwritten in place, deleted, or replaced by a rename. Deleting
without reading (`rm -rf`, a package upgrade) and reading without deleting
(a backup) are both ordinary. The kernel counts the combination.

- Counted files: regular, not empty, not owned by root, unchanged for two
  minutes before the program came (its own temporary files do not count),
  each file once.
- Read: `file_open` for reading leaves a mark (`READ_FILES`, LRU) for the
  process and for its parent. Destroyed: an open for writing after a read,
  an open for reading and writing, `inode_unlink`, or being the target of
  `inode_rename`. When one child reads and another deletes within five
  seconds (`openssl enc …; rm …`), the parent script is the one counted. A
  process's own mark is good for five minutes. The first two files of every
  process also count for its parent, so one process per file (a worker pool,
  `7z -sdel` in a loop) adds up.
- At 20 files within 30 seconds, and at every doubling, a `file_churn` event
  names the process and carries the ends of the last 16 file names. User
  space turns them into kinds (`.docx`, `.jpg`).
- Kinds come in two lists: personal ones (`docx`, `pdf`, `psd`, `kdbx`) that
  programs do not ship, and media (`png`, `mp4`, `zip`) that games do.
- Rule `ransomware_pattern`: at least three kinds from the lists, one of them
  personal, by a program that does not manage files for a living. Response:
  freeze. A frozen process still has its key in memory.
- Rule `bulk_file_destruction` (notify): media only (a game update looks the
  same), one or two kinds from 160 files on (a converter), or a file service
  (`smbd`, `sftp-server`, FUSE file systems). Freezing a file service would
  hang every client, and the culprit is elsewhere. The same rule takes the
  shell a person types into: `cp -r docs copy && rm -r docs` counts for it,
  and freezing it would freeze the person's terminal. And it takes files read
  by one child and removed by another in one go (`churn.apart`: `zip -r a.zip
  docs && rm -r docs` in a script). A loop is told apart by order: it reads a
  file after it destroyed the one before, or starts an `rm` for each. An
  encryptor that keeps every original
  until the end and then runs one `rm` looks the same and is only named.

Formatters and version control rewrite many files, but source text is no
document kind. The rule freezes on desktops too.

Limits: about 20 files are lost before the freeze; a program that changes
the files' metadata first (chmod), waits, or destroys fewer than 20 files in
30 seconds stays below the threshold; a read counts for the process and its
parent, not for a grandparent; files without extensions are not
documents; restoring files needs snapshots, which Vigil does not make yet.

## Module loads

`kernel_read_file` (a module file) and `kernel_load_data` (`init_module`,
bytes from memory) become `module_load` events with the file's path. Rule
`module_from_unusual_place`: not below the distribution's module
directories, or from memory by a program other than the module tools. Freeze
on servers, notify on desktops (people build drivers). Vigil sees the load,
it does not refuse it. Compressed files count too (`READING_MODULE_COMPRESSED`
on newer kernels). From a private mount namespace the path proves nothing, and
network plugins of container hosts load modules that way: rule
`module_from_container` only notifies.
