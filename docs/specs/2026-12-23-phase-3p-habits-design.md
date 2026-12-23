# Phase 3P: what each service usually does

**Why.** Rules know bad behaviour that somebody described. A web server that suddenly runs `id`, or a database that connects to the internet for the first time, breaks no rule. DESIGN §7 calls this the baseline of "self".

**What is learned.** For every system service (`/system.slice/**/NAME.service`; instances of a template together): the programs that run in it, and the kinds of places it connects to (`internet` or `local network`, protocol, port; ports from 32768 are one kind; loopback and multicast are left out). Addresses are not learned: they change. Digits in paths count as one, so `app-1.2.3` and `app-1.2.10` are the same program; not in `/tmp`, `/var/tmp` and `/dev/shm`.

**When something is told.** A service is *settled*, separately for programs and connections, after seven days on which it ran and did nothing new. A day on which the service does not run does not count, so a weekly job needs seven weeks. The first new thing of a settled service is a finding (`service_new_program`, `service_new_connection`; medium, notify only, no second signal). Up to five more within the hour belong to the same story and are told too. Then everything told is known and the service learns again for seven days.

**What is not told.**
- Services that always do something new (build runners, cron with changing jobs): they never settle. More than 200 different things: given up (`restless`).
- Anything a package manager starts, below its process.
- A helper in its package's own directory whose file is younger than three days: it came with an upgrade. Programs in `/usr/bin` and the like are told also then, because an intruder's tools are there.
- Sessions, containers, and units made for one command (`run-*.service`).

**Owner.** `vigil habits [SERVICE]` shows it, `sudo vigil habits SERVICE --forget` learns one again, `service_habits = "off"` (vigil.toml, desktop app) keeps learning and tells nothing. The state is `/var/lib/vigil/habits.json`, written at most every five minutes.

**Limits.**
- What an intruder already did during the first week is learned as usual. The installer's look for signs of a break-in comes before that, and rules hold all the time.
- For seven days after a finding this module says nothing about that service.
- A web server that always ran `sh` for its own scripts is not told about when an intruder runs `sh`.
- Not measured on a machine in real use over weeks: how often it speaks there is unknown.

**Tests.** `crates/vigil-core/tests/habits.rs`, `tests/vm/97k-habits.sh` (with days of four seconds).
