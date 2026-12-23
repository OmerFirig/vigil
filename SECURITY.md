# Security policy

Vigil is alpha software and has had no independent security audit. Reports are
very welcome, also about the design: see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
for what Vigil trusts and which gaps are known.

**Please do not open a public issue for a vulnerability.** Use GitHub's private
form: *Security* tab of this repository, then *Report a vulnerability*.

Helpful in a report: the version (commit), kernel and distribution, what an
attacker needs to start with (a user account, a process below a server, root),
and what they gain. A proof of concept helps, but is not required.

Especially interesting:

- a user or a contained process that gains root through Vigil;
- making Vigil freeze, kill or block something it should not;
- hiding a program start, a connection or a listener from the sensor;
- reaching `vigil-responder` or changing Vigil's BPF maps without root.

This is a one-person project, so an answer can take some days. Only the newest
commit on `main` is supported.

## Türkçe

Güvenlik açıklarını lütfen herkese açık bir issue ile değil, GitHub'da
*Security* sekmesindeki *Report a vulnerability* formuyla bildirin. Tasarımla
ilgili eleştiriler de çok değerlidir.
