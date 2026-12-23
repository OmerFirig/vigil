# Approvals and conditional protection

Status: built 2026-12-22.

Actions over a rate limit were logged as `approval_required`, and an alarm
said Vigil was holding them, but no request could release them. Decoys of
one rule could therefore keep a later payload of the same rule and origin
running for good.

- A held action is listed (`vigil actions`, status `held`, id `h-…`) and
  counted in `vigil status`; the headline of the TUI and the desktop app says
  so before anything else.
- `vigil approve <id>` or `--case <n>` (root; polkit in the app; `a` in the
  TUI). Every check but the rate limits runs again on the state of now:
  ended processes are left out, new children taken in, shadow mode refuses.
  The approval is recorded, with the user, before anything is sent.
- The responder takes whole process trees, so an approval is refused when a
  protected process (the owner's own login session) runs below the target. A
  refused action stays held, unless its processes ended or its case closed.
- The same action coming up again when the limit has room runs by itself and
  replaces the held entry. While held, there is one entry per case, action and
  subject; its target list follows the tree.
- Protection by path (configured paths, session managers, the `sshd`
  listener) covers a program's normal behaviour. A critical finding about
  the protected process itself is held for the owner instead of refused
  (DESIGN §12.4), with the alarm `protected_suspect`. PID 1, Vigil's own
  processes and session leaders stay untouchable.
