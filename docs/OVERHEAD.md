# What Vigil costs

[README](../README.md) · [Threat model](THREAT_MODEL.md)

Measured on 2026-12-24 with `tests/vm/measure-overhead.sh`: VMs with **one**
CPU, server profile, shadow mode, services started and stopped in turns, five
rounds each. Medians, in microseconds for one call.

| One call | Debian 12, 6.1 | Debian 13, 6.12 | Arch, 7.3 |
|---|---|---|---|
| read 4 KiB from an open file | 0.37, no change | 0.38, no change | 0.35, no change |
| `stat()` | 0.74, no change | 0.81, no change | 0.82, no change |
| open and close a file | 0.99 → 1.38 | 1.14 → 1.43 | 0.83 → 1.13 |
| create and delete a file | 6.7 → 7.9 | 6.9 → 8.1 | 12.1 → 13.3 |
| rename a file twice | 6.2 → 7.2 | 7.0 → 7.9 | 13.7 → 15.6 |
| UDP packet to itself | 1.93 → 2.09 | 1.91 → 2.07 | 1.91 → 2.01 |
| TCP connection to itself | 21 → 23 | 21 → 22 | 22 → 32 |
| fork, exit, wait | 407 → 597 | 415 → 516 | 483 → 645 |
| start `/usr/bin/true` | 228 → 408 | 216 → 485 | 220 → 705 |

An open costs about 0.3 to 0.4 µs more, a read nothing: there is no hook on it.

The last two rows are the worst case. The services have to share the only CPU
with the program that is measured, so their work counts in full; the rounds
differ a lot (Debian 13: 241 to 666 µs for a start). An older measurement
gave 30 to 45 µs more for a program start; its conditions were not written down.

## The services

On Arch, for each started program, about 0.2 ms of processor time in all
services together (core 0.11, sensor 0.06, scanner 0.04). At rest about 0.5 ms a
second, 0.05 % of one CPU; checks that run every few minutes come on top. In the
first minutes after a start the scanner looks at what runs already, which costs
more.

The resident memory of sensor, core and responder is 34 to 36 MiB in total. The
kernel charges the sensor's unit with up to 137 MiB, most of it file cache that
it can take back.

## What this does not tell

- No enforce mode, no desktop profile, no real server load, no hardware without a
  hypervisor.
- Repeated connections of one process are over the limit for reports (200 a
  second), after which each costs less than the first.
- Processor time measured inside a VM is wrong when the host gives it only a part
  of a CPU and the guest does not count stolen time
  (`CONFIG_PARAVIRT_TIME_ACCOUNTING`, off in Debian's kernels). The same loop was
  booked with 148 or 1958 µs. That is why the times of the services come from
  Arch only.
