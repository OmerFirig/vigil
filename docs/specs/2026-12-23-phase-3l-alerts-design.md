# Phase 3L: alerts that leave the machine

Desktop notifications reach nobody on a server. `vigil-alerts.service` sends
decisions and alarms to the places the owner names.

## What is done

- `/etc/vigil/alerts.toml` (0600, root; never replaced by an upgrade). Shipped
  without a target: nothing is sent and the service ends at once.
- Targets: ntfy, Slack, Discord, Telegram, a webhook (JSON with the records),
  mail (SMTP over TLS or STARTTLS), and `ping`: an address asked for every few
  minutes while Vigil is well, so that an outside service notices when the
  whole machine falls silent.
- Sent: alarms, decisions from `min_severity` on, every decision Vigil acted
  on, and changes of mode, settings and exceptions (`changes`).
- One message a minute per target at most; what gathers meanwhile goes in one
  message (10 lines, the rest counted).
- Each target remembers the last record it has (`/var/lib/vigil-alerts`). An
  outage of the network or a restart loses nothing; retries wait 15 seconds to
  15 minutes. Of more than 500 waiting records the older ones are only
  counted, unless none of the newest 500 is worth a message.
- Core not answering for `silent_seconds` (120) is an alert, and so is its
  return.
- `sudo vigil alerts --test` sends a test message and says what failed.

## Safety

- The service runs as a user of its own (`DynamicUser`), reads only the view
  socket and gets the file through systemd (`LoadCredential`).
- Addresses, tokens and passwords go to curl through an anonymous file, never
  through its command line; curl's errors are cleared of them.
- Without `plain = true` only encrypted addresses are taken. Redirects are not
  followed: the token would go with them.
- Alerts are one way. Nothing can be approved or undone by an answer
  (DESIGN §17.1).
- Text from the attacker (paths, names) is escaped; it cannot call a Slack
  channel or a Discord group, or add headers to a mail.

## What leaves the machine

Its name and the text of the records: programs, paths, addresses, ports. The
owner of the target (for ntfy.sh: anyone who knows the topic) can read it.

## Found on the way

- `vigil-scan` and `vigil-logins` start again when core goes away, and their
  `Wants=vigil-core.service` brought back a core the owner had stopped.
- After a restart of core, Vigil reported "lost N events: something may be
  flooding it". The sensor now tells these apart (`Health.away`), and the
  alarm is `core_was_away`: a pause in the watch that somebody caused.

## Not done

Matrix, SMS, remote approval with a signed challenge, a page in the desktop
app. Real services were not contacted in the tests: a local web and mail
server took the messages (`tests/vm/97f-alerts.sh`).
