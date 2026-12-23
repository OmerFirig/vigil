# Phase 3M: data inside DNS names, and io_uring

## DNS tunnel (`dns_tunnel`, notify)

Whoever runs the name server of a domain reads every name asked for beneath
it. A file leaves a machine as `<piece>.evil.example`, also through a
resolver and where a firewall lets nothing else out.

`crates/vigil-core/src/rules/dns_data.rs` counts, for each registered domain
and hour, the characters in labels that look encoded (16 or more characters,
an eighth of them digits; or 40 or more of any kind). Every name counts once.
50 characters in one name count fully, 24 to 49 for a quarter: honest programs
ask for hashes and ids. NULL queries, used by iodine and hardly anything else,
are told at once. Told at 1000 and at each doubling.

- Counted over all programs, because a script starts `dig` for every piece.
  The program named in the finding asked for the last name; it can be the
  system's resolver.
- Exempt: services that work this way (`dns_data_services`: block lists,
  antivirus clouds, local names). An attacker cannot read what is asked
  beneath these domains. Browsers are exempt as well.
- Notify only: the data is gone when the pattern shows. With another finding
  it raises the case.
- New rule field: `dns.data`.

DNS over TCP (port 53) is read as well: in one piece with its length, with the
length in a buffer of its own, or sent before it. A TLS hello to port 53 stays
a TLS hello.

Not seen: DNS over HTTPS and TLS; pieces written as ordinary words;
less than about 4000 characters an hour in names of 24 to 49 characters.
The rule has not run on a real mail server or a company's network.

## io_uring

Programs can open files, connect and send through io_uring without a system
call per action. Vigil's hooks sit in the kernel's own functions, so they
should see all of it. `tests/vm/97g-io-uring.sh` now shows this for a key that
is opened, `authorized_keys` that is written, a connection and a DNS query,
each done directly, by the kernel's workers and by its polling thread. No
change of the sensor was needed.
