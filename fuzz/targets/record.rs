// SPDX-License-Identifier: Apache-2.0
//! Records as the kernel programs send them, with contents of any kind.
#![no_main]
use vigil_sensor::convert::{record_to_event, split_argv};

libfuzzer_sys::fuzz_target!(|d: &[u8]| {
    split_argv(d);
    if let Some(e) = record_to_event(d, 1) {
        let json = serde_json::to_string(&e).expect("every event can be written");
        assert_eq!(serde_json::from_str::<vigil_proto::Event>(&json).expect("and read again"), e);
    }
});
