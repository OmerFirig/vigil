# Phase 3Y: programs that write to a disk past its file system

**Why.** Wipers and some ransomware open `/dev/sda` and overwrite the partition table or the start of the file system. No file is opened, so no rule on files sees it.

**What.** `lsm/file_open` reports every block device opened for writing (the device number, not the path: a node made with `mknod` is the same disk). The sensor looks up whether the disk is in use: the device itself, one of its partitions, or a volume built on them (LVM, LUKS, RAID through `holders/`) holds a mounted file system or swap. The class is then `disk_in_use`, else `disk`.

`disk_overwritten` (critical, freeze, both profiles) fires for `disk_in_use` unless the program is one of the tools made for disks (`disk_tools`: mkfs, fsck, partitioning, LVM, boot loaders, virtual machines), a package manager, or `dd` and its like typed in a terminal.

**Limits.** The freeze follows the open by some milliseconds: a program that writes at once gets some data through, possibly the partition table. Refusing the open in the kernel would need a list of allowed programs there; not done, because a wrong refusal can stop a repair. File systems whose source is not a `/dev` path (ZFS) count as not in use.

**Test.** `97u-disk-overwrite.sh`, `a_disk_is_in_use_through_partitions_and_volumes`.
