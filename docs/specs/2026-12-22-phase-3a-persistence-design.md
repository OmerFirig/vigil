# Phase 3A — persistence watch

Status: built 2026-12-22.

## Why

Malware wants to survive a reboot. Until now Vigil saw that only in command
lines (`persistence_by_server` matches the text of an exec). A program that
writes `~/.config/autostart/x.desktop`, `authorized_keys` or a unit file
itself left no trace.

## What the kernel reports

`watch.toml` gets two abilities:

- `write = true`: only changes count, not reads.
- absolute patterns (`/etc/cron.d`) for system files, owned by root.

The `WATCH` map gets flags: `DIR` (direct children, as before), `WRITE`
(changes only) and `NAMES` (particular names in this directory count, listed
in the new map `WATCH_NAMES`, keyed by directory and name). Names matter
because the usual way to change a file is to write a new one and rename it
over the old: the new inode is unknown, the name is not. They also cover
files that do not exist yet.

A change is an open for writing (`file_open`), or an entry appearing through
`inode_rename`, `inode_link`, `inode_symlink` or `inode_mkdir`. All arrive as
`file_access` events with `write = true` and an `op`.

Every directory on the way to a watched file or directory is also watched by
name in its parent, whether it exists or not. Creating it on a fresh account,
or swapping it for another (`mv autostart x; mkdir autostart`), is reported,
and the watch list is refreshed at once. An empty directory made on the way
(the first `~/.local`) refreshes the list but is no finding.

## Rules

| rule | when | response |
|---|---|---|
| `persistence_write_by_server` | anything below a server | freeze |
| `persistence_write_from_temp` | the program, or one that started it, is in a temporary directory, deleted or in memory | freeze |
| `ld_preload_changed` | `/etc/ld.so.preload`, not by a package manager | freeze |
| `autostart_added` | a user's start files, by a program that is not known to manage them, outside an interactive session | notify |
| `system_start_changed` | the system's start files, same exclusions | notify |

The notifications say what macOS says when an app adds a login item.
 They are on by default.

## Known limits

- Symbolic links are never followed: start files managed as links into a
  dotfiles repository are not watched.
- Files written into a directory within milliseconds of creating it are
  represented by the event of the directory.
- Changes made while Vigil is off are not seen (system units are covered by
  the boot manifest, phase 2F).
- Package directories (`/usr/lib/systemd/system`) are not watched: only root
  writes there, and package managers do so all the time.
