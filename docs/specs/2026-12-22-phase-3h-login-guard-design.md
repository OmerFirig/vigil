# Phase 3H — login guard

## What it does

`vigil logins --watch` (`vigil-logins.service`) follows the journal lines of
sshd, sudo and su and tells core four things over the admin socket:

| News | When | Core does |
|---|---|---|
| `brute_force` | 10 failures of one address (IPv6: /64) in 10 minutes, or 40 in a day; again after 10 more | keeps the address out |
| `after_failures` | a login from an address with 5 or more failures in the last hour | alarm |
| `new_source` | a user with known logins comes from a public network (/16, /32) not seen for them in 180 days | alarm |
| `local` | 6 wrong passwords for sudo or su by one user in 10 minutes | alarm |

One connection counts as many times as it sent a wrong password, or once when
it sent none.

## Keeping an address out

New action `BlockSource { addr }`: the sets `banned_v4` and `banned_v6` of
`table inet vigil`, dropped in prerouting for packets to this host. Answers to
connections this host opened still come in. Undoable, with an end: 1 hour,
then 6, then 24 (`login_block_minutes` × 1, 6, 24; forgotten after 7 quiet
days). It passes the arbiter like every action (module `logins`, at most
`contain`, ten a minute); a refused one is told again by the helper after ten
more failures. At most 500 at once. An address the owner lets in with
`vigil undo` is left alone for 7 days.

Never kept out: private addresses, addresses of `protected.toml`, resolvers
and gateways, the peer of a session that is logged in now (systemd-logind),
and an address somebody logged in from in the last 30 days: that is mostly the
owner with a forgotten password, and gets an alarm only. An open connection to
the SSH port protects nobody here, unlike for `block_remote`: the attacker has
one too.

Shadow mode records what would have been blocked and blocks nothing.

## Whom to believe

- sshd lines count only with `_UID=0` (journald sets it), so
  `logger -t sshd …` of a user does nothing. sudo and su lines count only from
  a program in a system directory (`_EXE`).
- The user name is typed by the attacker and may contain " from 198.51.100.1
  port 22". The address is read from the end of the line.
- The helper has no power of its own: no network, `CAP_DAC_OVERRIDE` only,
  its state (`/var/lib/vigil-logins/known`) holds time, address and user name
  of past logins.

## Limits

- Only sshd, sudo and su, and only through journald. Web logins, mail and
  databases are not read.
- Slow guessing from many addresses (a botnet with a few tries each) is not
  met; keys instead of passwords are the answer to that.
- When the table is new, a connection that was open before may finish its
  tries (sshd ends it after `MaxAuthTries`).
- Client addresses behind a NAT or a proxy are blocked together.

Test: `tests/vm/19-logins.sh` with a real sshd.

 Blocking is on by default in enforce mode, on desktops too;
`login_block_minutes = 0` in `/etc/vigil/vigil.toml` only tells.
