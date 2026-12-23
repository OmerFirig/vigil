# Phase 3E — kernel helpers, Vigil's own files, changes while Vigil was off

Status: built 2026-12-22.

## Programs the kernel starts

A few pseudo-files name a program that the kernel later runs as root, outside
every container: `core_pattern`, `modprobe` and `hotplug` in
`/proc/sys/kernel`, `uevent_helper` in sysfs, a cgroup v1 `release_agent`,
and `register` of `binfmt_misc`. Writing one is the usual way out of a
privileged container, and a quiet way to come back as root.

`lsm/file_open` reports a write open of these as `file_access`, class
`kernel_helper`. They are recognised by file system type and name: procfs
gives their inodes new numbers, so the `WATCH` map cannot hold them.

| rule | when | response |
|---|---|---|
| `container_changes_kernel_helper` | the program runs in a container or private file view, below a server, or from a temporary directory; not `binfmt_misc` | freeze |
| `kernel_helper_changed` | any other program that is not known to do it (systemd, `sysctl`, apport, ABRT, Docker) nor typed by hand | notify |

`binfmt_misc` only notifies: images for foreign architectures register
themselves from a privileged container.

## Vigil's own files

`/etc/vigil`, its `rules.d` and the installed binaries are watched for
changes (class `vigil`). Rule `vigil_files_changed` notifies when anything
but Vigil, a package manager or the owner's shell changes them. Below a
server or from a temporary directory the persistence rules freeze, as for
start files.

## Changes while Vigil was off

The sensor's boot manifest gets a second list, `start`: cron, profile
scripts, sudoers, PAM, polkit, udev, sshd settings, root's
`authorized_keys`. Core keeps the last list. The first manifest after a start
is compared with it; new and changed files raise the alarm
`changed_while_off`, once. While Vigil runs, the persistence rules judge
changes, so files changed live are remembered and not reported again.

Limits: homes are not covered (their files are only watched live); removed
files are not reported; a change made while only core was down is found when
the sensor's next scan (10 minutes) comes too late for the comparison, and
is then missed.
