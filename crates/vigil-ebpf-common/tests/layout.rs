// SPDX-License-Identifier: Apache-2.0
// Pins the layout that crates/vigil-ebpf/vigil.h asserts with _Static_assert.
use core::mem::{offset_of, size_of};
use vigil_ebpf_common::*;

#[test]
fn file_key_layout_matches_c() {
    assert_eq!(size_of::<RawFileKey>(), 32);
    assert_eq!(offset_of!(RawFileKey, dev), 0);
    assert_eq!(offset_of!(RawFileKey, generation), 4);
    assert_eq!(offset_of!(RawFileKey, ino), 8);
    assert_eq!(offset_of!(RawFileKey, ctime_sec), 16);
    assert_eq!(offset_of!(RawFileKey, ctime_nsec), 24);
    assert_eq!(offset_of!(RawFileKey, subvol), 28);
    assert_eq!(size_of::<RawBtrfsLayout>(), 16);
}

#[test]
fn event_layout_matches_c() {
    assert_eq!(size_of::<RawEvent>(), 368);
    assert_eq!(offset_of!(RawEvent, family), 2);
    assert_eq!(offset_of!(RawEvent, tgid), 8);
    assert_eq!(offset_of!(RawEvent, cgroup_id), 24);
    assert_eq!(offset_of!(RawEvent, boot_ns), 40);
    assert_eq!(offset_of!(RawEvent, comm), 48);
    assert_eq!(offset_of!(RawEvent, file), 64);
    assert_eq!(offset_of!(RawEvent, addr), 96);
    assert_eq!(offset_of!(RawEvent, other_netns), 112);
    assert_eq!(offset_of!(RawEvent, rate_first), 113);
    assert_eq!(offset_of!(RawEvent, suppressed), 116);
    assert_eq!(offset_of!(RawEvent, filename), 120);
}

#[test]
fn security_events_use_the_critical_ring() {
    for k in [KIND_EXEC, KIND_BIND, KIND_LISTEN, KIND_FILE_IDENTITY, KIND_RAW_SOCKET, KIND_SOCKET_FILTER, KIND_FILE_ACCESS, KIND_MAP_DENIED] {
        assert!(is_critical(k), "{k}");
    }
    for k in [KIND_CONNECT, KIND_FORK, KIND_EXIT, KIND_SNAPSHOT, KIND_LISTENER] {
        assert!(!is_critical(k), "{k}");
    }
}

#[test]
fn bind_key_packs_proto_and_port() {
    assert_eq!(bind_key(IPPROTO_TCP, 48124), (6u32 << 16) | 48124);
}

#[test]
fn inode_key_layout_matches_c() {
    assert_eq!(size_of::<RawWatchValue>(), 4);
    assert_eq!(offset_of!(RawWatchValue, flags), 2);
    assert_eq!(size_of::<RawIdent>(), 40);
    assert_eq!(offset_of!(RawIdent, done), 4);
    assert_eq!(offset_of!(RawIdent, key), 8);
    assert_eq!(size_of::<RawInodeKey>(), 24);
    assert_eq!(size_of::<RawWatchName>(), 88);
    assert_eq!(offset_of!(RawWatchName, name), 24);
    assert_eq!(offset_of!(RawInodeKey, subvol), 16);
    assert_eq!(offset_of!(RawInodeKey, dev), 0);
    assert_eq!(offset_of!(RawInodeKey, generation), 4);
    assert_eq!(offset_of!(RawInodeKey, ino), 8);
}

#[test]
fn image_layout_matches_c() {
    assert_eq!(size_of::<RawImage>(), 552);
    assert_eq!(offset_of!(RawImage, path_len), 32);
    assert_eq!(offset_of!(RawImage, flags), 34);
    assert_eq!(offset_of!(RawImage, path_truncated), 35);
    assert_eq!(offset_of!(RawImage, path), 40);
}

#[test]
fn exec_record_layout_matches_c() {
    assert_eq!(size_of::<RawExecRecord>(), 2464);
    assert_eq!(offset_of!(RawExecRecord, argv_len), 4);
    assert_eq!(offset_of!(RawExecRecord, tgid), 8);
    assert_eq!(offset_of!(RawExecRecord, parent_tgid), 24);
    assert_eq!(offset_of!(RawExecRecord, cgroup_id), 32);
    assert_eq!(offset_of!(RawExecRecord, parent_start_ns), 48);
    assert_eq!(offset_of!(RawExecRecord, boot_ns), 56);
    assert_eq!(offset_of!(RawExecRecord, comm), 64);
    assert_eq!(offset_of!(RawExecRecord, image), 80);
    assert_eq!(offset_of!(RawExecRecord, interp), 632);
    assert_eq!(offset_of!(RawExecRecord, filename), 1184);
    assert_eq!(offset_of!(RawExecRecord, argv), 1440);
}

#[test]
fn task_record_layout_matches_c() {
    assert_eq!(size_of::<RawTaskRecord>(), 80);
    assert_eq!(offset_of!(RawTaskRecord, tgid), 4);
    assert_eq!(offset_of!(RawTaskRecord, child_tgid), 20);
    assert_eq!(offset_of!(RawTaskRecord, exit_code), 24);
    assert_eq!(offset_of!(RawTaskRecord, cgroup_id), 32);
    assert_eq!(offset_of!(RawTaskRecord, child_start_ns), 48);
    assert_eq!(offset_of!(RawTaskRecord, comm), 64);
}

#[test]
fn payload_record_layout_matches_c() {
    assert_eq!(size_of::<RawPayloadRecord>(), 368 + 8 + 2048);
    assert_eq!(offset_of!(RawPayloadRecord, len), 368);
    assert_eq!(offset_of!(RawPayloadRecord, what), 370);
    assert_eq!(offset_of!(RawPayloadRecord, cut), 371);
    assert_eq!(offset_of!(RawPayloadRecord, size), 372);
    assert_eq!(offset_of!(RawPayloadRecord, data), 376);
    assert!(!is_critical(KIND_NET_PAYLOAD));
}

#[test]
fn guard_layouts_match_c() {
    assert_eq!((size_of::<RawProgram>(), offset_of!(RawProgram, name)), (32, 24));
    assert_eq!((size_of::<RawReader>(), offset_of!(RawReader, may)), (16, 8));
    assert_eq!((size_of::<RawGuardCtl>(), offset_of!(RawGuardCtl, until_ns)), (24, 16));
    assert_eq!(offset_of!(RawTaskRecord, shares), 1);
    // FNV-1a's published values.
    assert_eq!(name_hash(b""), 0xcbf29ce484222325);
    assert_eq!(name_hash(b"foobar"), 0x85944171f73967e8);
    assert_eq!(name_hash(&[b'a'; 63]), name_hash(&[b'a'; 200]), "cut where the kernel cuts");
}
