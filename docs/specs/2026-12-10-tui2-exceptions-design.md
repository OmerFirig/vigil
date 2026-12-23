# TUI 2 and owner exceptions

Status: built 2026-12-10.


## TUI 2

Eight tabs (`1`–`8`, Tab, Shift-Tab), a help overlay (`?`), per-tab key
hints and a read-only view for members of `vigil-view`:

| Tab | Shows | Keys |
|---|---|---|
| Overview | cards (mode, open cases, active actions, exceptions), daemons, health, event-rate sparkline, latest decisions | |
| Events | live events, coloured by type | `f` filter, `/` search, space pause, `g`/`G` |
| Cases | cases by severity, detail | `u` undo case, `x` add exception (rule picker) |
| Decisions | decision log, coloured by kind | `/` search, `t` language |
| Ports | listeners by class | |
| Actions | every action, status, reversible | `u` undo one action |
| Exceptions | rule, program, pinned, hits, last hit, note | `a` add (rule → path → note), `d` remove |
| Control | mode buttons, panic-off, access, config paths | ←→, Enter, `p` |

Every change asks for `y`; Ctrl/Alt keys never confirm. Text typed into an
input never triggers a command (`q` in an input is a letter).

## Exceptions

An exception silences one rule for one program (`rule`, kernel-resolved
`exe`). Core keeps them in `<state_dir>/exceptions.json`, records every
add and remove in the decision log, and counts hits.

- Never matches an image from a private mount namespace, a deleted file, a
  memfd or a truncated path.
- From a case (`x`, `vigil exceptions add --case`): the program is the
  subject of that case's finding for the rule; a program in a user-writable
  directory (`/home`, `/root`, `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user`)
  is pinned to its file `(dev, ino, generation)`, so replacing it ends the
  exception.
- By path (`a`, `--exe`): only outside user-writable directories.
- Shells, interpreters and launchers (`bash`, `python*`,
  `perl*`, `node`, `env`, `nc`, `socat`, `sudo`, `nohup`, …) are refused:
  an exception for them would cover every script they run. The owner
  writes a rule with argv conditions in `/etc/vigil/rules.d` instead. A
  renamed copy of an interpreter is not recognised by this list; it still
  needs the owner to except it explicitly.
- Exceptions live in core's state directory, not in
  `/etc/vigil`: core runs unprivileged and must not write `/etc`. They are
  listed by `vigil exceptions` and the TUI; `rules.d` stays the place for
  hand-written rules.
- The view socket lists exceptions and actions but cannot change them.
