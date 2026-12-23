# Phase 3S: programs that listen or watch

**Why.** On a desktop the most private things are not files: what is typed, and the camera. A user in the group `input` (many key remappers ask for it) lets every program they start read every key, passwords too, also under Wayland. Vigil saw none of it.

## What is seen

The sensor tells devices by their number in `lsm/file_open`, not by their path: a copy made with `mknod` is the same device. One event for each process and device.

| Class | Device | Note |
|---|---|---|
| `keyboard` | `/dev/input/event*` that has letters | by `/sys/class/input/*/device/capabilities/key`; one the kernel says nothing about counts |
| `input_device` | the other `event*` | no rule: games look at all of them for a controller |
| `camera` | video4linux (major 81) | |

## Rules

- `keyboard_read` (high, notify, second signal): not for logind, X, compositors, key remappers and screen readers at their system paths.
- `camera_opened` (medium, notify, second signal): not for browsers, PipeWire, OBS, video-call programs. `camera_opened_sandboxed` (low) for Flatpak, Snap and containers.
- `vigil audit`: `input_group`, users in the group `input`.

**Never frozen.** A key remapper Vigil does not know holds the keyboard for itself (`EVIOCGRAB`). Frozen, it would take the keyboard with it, and the owner could not even type `vigil undo`.

## Not covered

- X11: every program in an X session can ask the X server for all keys, without opening a device.
- A Wayland compositor's plugins, accessibility interfaces, screenshots and screen recording through the portal.
- Microphones: programs talk to PipeWire, which opens the device for all of them. The same holds for a camera used through PipeWire.
- A descriptor passed on by a program that may read the keyboard.
- Programs that had the device open before Vigil started.

**Tests.** `tests/vm/97n-spying.sh`, `crates/vigil-core/tests/file_rules.rs`, `crates/vigil-sensor/tests/watch.rs`. A real camera and key remappers were not tried.
