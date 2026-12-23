# Phase 2F — boot-chain integrity monitoring

Status: built 2026-12-10.

## Why

DESIGN §12.7: `vigil.disable=1` and other boot changes (an initramfs with a
backdoor, a bootloader entry without `lsm=…bpf`, a unit that starts at boot)
take effect at the next boot, when Vigil may not run at all. They must be
noticed while Vigil still runs.

## What

- The sensor (it can read root-only files with `CAP_DAC_READ_SEARCH`)
  builds a manifest: `/proc/cmdline`; regular files and symlinks directly in
  `/boot`; GRUB and systemd-boot configuration
  (`/boot/grub{,2}/grub.cfg`, `/boot/loader/loader.conf`,
  `{/boot,/boot/efi,/efi}/loader/entries/*`); `/etc/default/grub`,
  `/etc/kernel/cmdline`, mkinitcpio/dracut/initramfs-tools settings;
  `/etc/modules-load.d/*`, `/etc/modprobe.d/*`; `/etc/rc.local`,
  `/etc/ld.so.preload`; `/etc/systemd/system/*` and its `*.wants`/
  `*.requires` links. Files are sha256-hashed (larger than 512 MiB: size
  only); symlinks are recorded by target, never followed; at most 4000
  entries. A file is hashed again only when its inode, size, mtime or ctime
  changed.
- Sent at subscription and then every 10 minutes when it changed.
- Core keeps the first manifest as the baseline
  (`<state_dir>/boot-baseline.json`). A new set of differences raises one
  `boot_changed` alarm (command-line change, changed/added/removed files);
  the same set does not alarm again. `vigil boot` lists the differences;
  `sudo vigil boot accept` makes the current chain the baseline and is
  logged. The TUI overview shows "BOOT CHAIN CHANGED".

## Open questions

- Kernel and bootloader updates change the chain too: every update needs
  `sudo vigil boot accept`. Telling an update from an attack needs package
  database checks (phase 3, with file scanning).
- Only an alarm, never an action: Vigil does not restore boot files.
- `/boot/grub/grubenv` (rewritten at boot) is left out.

## After the review (2026-12-11)

- A new alarm comes for every new state of the chain: core compares with
  the manifest it last alarmed on, not with the text of the differences
  (I4).
- Also in the manifest: unit drop-ins (`/etc/systemd/system/*.d/`), the
  ESP (`/boot/EFI`, `/boot/efi/EFI`, `/efi/EFI`: shim, bootloaders, unified
  kernel images), GRUB's directories (modules; `grubenv` is left out),
  `/etc/dracut.conf.d`, `/etc/mkinitcpio.conf.d`,
  `/etc/initramfs-tools/{hooks,scripts}`, `/etc/systemd/system-generators`
  (I6).
- `BOOT_IMAGE=` and `initrd=` on the command line are ignored when
  comparing (every kernel update changed them; M7).

## Not covered

- A boot without Vigil (`vigil.disable=1`) leaves no trace Vigil itself
  can see later; that needs the off-host heartbeat (DESIGN §22).
- Package-owned units and generators (`/usr/lib/systemd/system`,
  `/usr/lib/systemd/system-generators`) change with every package update;
  verifying them needs the package database (phase 3).
