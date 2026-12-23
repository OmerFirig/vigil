# Phase 3N: keyboards that were not here before

A USB stick can say it is a keyboard and type commands as whoever sits at the
machine. No file is written and no hole is used, so nothing else in Vigil sees
how it began.

## What is done

- `vigil-keyboards.service` (root, one capability, no network) listens to the
  kernel's device events and looks at what is attached. A device with at least
  five letter keys counts as a keyboard, whatever it calls itself. What is
  typed is never read.
- Attached at the first start: known. Anything later is told once (alarm
  `new_keyboard`), USB and Bluetooth. A second device that says it is a known
  keyboard while that one is attached is new as well.
- `new_keyboard = "hold"` (default `notify`; also in the desktop app): a new
  USB keyboard is switched off (`authorized` in sysfs) until
  `sudo vigil keyboards allow ID`. Only in enforce mode, and only while
  another keyboard is left: built in, or a USB one that is not new.
- `vigil keyboards` lists what is attached and held.

## Limits

- A stick that copies vendor, product, serial number and descriptors of a
  keyboard you own, while that one is unplugged, is taken for it.
- Between plugging in and switching off lie about 50 milliseconds or more;
  the service waits until the device reads the same twice.
- Whoever can unplug the only other keyboard gets the new one accepted, with
  an alarm.
- Mice and receivers with letter keys are told as keyboards.
- Bluetooth keyboards are only told: they had to be paired.
- Other USB dangers (network adapters, storage) are not covered.

## Tests

`tests/vm/97i-keyboards.sh` makes a USB keyboard with the kernel's gadget
emulation. Ubuntu's kernel in the test image has none; there it is skipped.
No real stick was tried.
