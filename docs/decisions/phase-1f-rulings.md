# Phase 1F — rulings and deferred findings

Built on 2026-12-08. Spec: `docs/specs/2026-12-08-phase-1f-desktop-shield-design.md`.

## Rulings

- Task 1: non-root CLI commands use the read-only view socket; write commands still need root — cost if wrong: none.
- Task 1: `/run/vigil` becomes 0750 vigil:vigil-view (each socket keeps its own 0660/0600 mode) — cost if wrong: viewers can list the directory.
- Task 2: the sensor, not core, expands patterns per home (core runs with `ProtectHome=yes`) — cost if wrong: none.
- Task 2: kernel keys are learned through a `WATCH_IDENT` array, so refreshes never use the ring buffer — cost if wrong: none.
- Task 4: Flatpak/Snap browser profiles are not watched: those browsers run in private mount namespaces, where a path cannot tell the browser from an impostor — cost if wrong: an infostealer reading a Flatpak/Snap profile is not seen.
- Task 4: `cp`, `tar`, `zip` do not own browser secrets (stealers use them) — cost if wrong: copying a browser profile by hand is frozen (undoable, notified).
- VM: the core unit's `~@privileged` seccomp filter killed vigil-core when it handed the view socket to `vigil-view`; `chown`, `fchown`, `fchownat` are allowed again (core has no `CAP_CHOWN`) — cost if wrong: none.
- Final: Firefox Developer Edition/Nightly being frozen (M2) and unwatched wallet-extension vaults and "Login Data For Account" (M5) were re-graded Important by effect and fixed; pass(1) subdirectories are watched one level deep (M3) — cost if wrong: deeper password-store trees are not watched.
- Final: a watch cap hit is shown in `vigil status` and the journal, not as a finding (no process to blame) — cost if wrong: decoy flooding is visible only to someone who looks at the status.
- Final: transfer tools (`rsync`, `rclone`, `syncthing`, `unison`) are quiet in system services and only notify elsewhere (`credentials_synced`, second signal) — cost if wrong: a stealer using rclone is reported, not frozen, unless another finding joins the case.
- Final: an opener whose program is unknown (lost fork/exec events) is only reported — cost if wrong: a stealer that manages to lose its exec event is not frozen by file rules.

## Final review (separate AI reviewer)

Critical:

- C1 a user could swap a home directory for a symlink between the check and the open and make the sensor watch system files (TLS bundles, apt keyrings), freezing system processes — the walk now opens one component at a time with `openat2` (`RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH | RESOLVE_NO_XDEV`), lists through descriptors and keeps only objects the home's owner owns — `patterns_expand_per_component_without_following_symlinks`, `files_the_home_owner_does_not_own_are_not_watched`, VM test 72.

Important, all fixed with a test that failed first:

- I1 4096 decoy files disabled every later class and user — caps per pattern/home/directory, larger map, cap hits reported — `many_matches_of_one_pattern_do_not_crowd_out_the_others`, `status_warns_when_watch_caps_were_hit`.
- I2 class ids were list positions; a refresh could relabel in-flight events (Firefox as a keyring reader) — stable ids — `entry_ids_are_stable_and_never_reused`.
- I3 `ln`/`mv` out of a watched directory escaped it — the directory's files are also watched by inode — `watched_directories_also_watch_their_files_by_inode`, VM test 72.
- I4 curl/wget/scp/sftp/rsync/rclone owned credentials; `ancestors(2)` exempted npm/pip install scripts — `transfer_tools_are_not_credential_owners`.
- I5 an unknown image failed every `not trusted_exe` exemption and froze browsers after lost events — `an_opener_whose_image_is_unknown_is_only_reported`.
- I6 viewers could stall core with `Verify`; unbounded view threads — `the_view_socket_serves_reads_only`, `view_connections_are_capped`.
- I7 a hanging home filesystem stalled the sensor loop — the refresh runs on its own thread (VM test 72).

Minor fixed in the same pass: M1 `SEEN` is set only after the event got ring-buffer space; M6 key sets are hashed.

## Deferred minors

- M4 homes come from `/etc/passwd` only: systemd-homed, SSSD and LDAP users are not watched.
- M7 `vigil notify` does not coalesce notification floods.
- M8 for a moved file, `file.path` shows the path learned at the last refresh.
- Reviewer's "declined to judge" items were checks that passed (verifier idioms, the `WATCH_IDENT` handshake, overlayfs, SEEN dedup, the view allow-list, escaping) or known limits (btrfs snapshot keys, Flatpak/Snap).
