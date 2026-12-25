// SPDX-License-Identifier: Apache-2.0
//! Compiles the C eBPF programs with clang (CO-RE). vmlinux.h is generated from
//! the build machine's BTF; CO-RE relocations adapt the object to the target kernel.
use std::{env, path::PathBuf, process::Command};

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let src = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../vigil-ebpf");
    println!("cargo:rerun-if-changed={}", src.join("vigil.bpf.c").display());
    println!("cargo:rerun-if-changed={}", src.join("vigil.h").display());
    println!("cargo:rerun-if-env-changed=VIGIL_VMLINUX_H");

    let vmlinux = out.join("vmlinux.h");
    match env::var("VIGIL_VMLINUX_H") {
        Ok(p) => {
            std::fs::copy(p, &vmlinux).expect("copy VIGIL_VMLINUX_H");
        }
        Err(_) => {
            let dump = Command::new("bpftool")
                .args(["btf", "dump", "file", "/sys/kernel/btf/vmlinux", "format", "c"])
                .output()
                .expect("bpftool is required to build (or set VIGIL_VMLINUX_H)");
            assert!(dump.status.success(), "bpftool btf dump failed");
            std::fs::write(&vmlinux, dump.stdout).unwrap();
        }
    }

    // v3 has the 32-bit atomic operations. It is the default only since clang 20,
    // and Linux 5.12 already knows it.
    let status = Command::new("clang")
        .args(["-O2", "-g", "-target", "bpf", "-mcpu=v3", "-D__TARGET_ARCH_x86", "-Wall", "-Werror", "-Wno-missing-declarations"])
        .arg("-I").arg(&out)
        .arg("-I").arg(&src)
        .arg("-c").arg(src.join("vigil.bpf.c"))
        .arg("-o").arg(out.join("vigil.bpf.o"))
        .status()
        .expect("clang is required to build the eBPF programs");
    assert!(status.success(), "clang failed to compile vigil.bpf.c");
}
