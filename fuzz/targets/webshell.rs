// SPDX-License-Identifier: Apache-2.0
//! Pages a visitor may have uploaded. The first byte chooses the kind.
#![no_main]
use std::path::Path;
use vigil_cli::webshell;

libfuzzer_sys::fuzz_target!(|d: &[u8]| {
    let Some((kind, page)) = d.split_first() else { return };
    let name = ["a.php", "a.jsp", ".htaccess", "a.jpg", "a", ".user.ini"][usize::from(kind % 6)];
    webshell::worth_a_look(Path::new(name), page);
    webshell::look(Path::new(name), page);
});
