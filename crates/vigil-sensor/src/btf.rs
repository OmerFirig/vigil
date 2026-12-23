// SPDX-License-Identifier: Apache-2.0
//! Member offsets from kernel BTF, for one purpose: the subvolume of a btrfs
//! inode. btrfs is usually a module, and neither clang's CO-RE relocations
//! nor Aya resolve types of modules, so the sensor reads the offsets here
//! and hands them to the eBPF programs (`BTRFS_LAYOUT`).
//!
//! The input is the kernel's own `/sys/kernel/btf`; it is still parsed with
//! bounds checks, and anything unexpected means "no layout": file keys then
//! carry no subvolume, as on every other file system.

use std::path::Path;
use vigil_ebpf_common::RawBtrfsLayout;

const MAGIC: u16 = 0xeb9f;
const KIND_STRUCT: u32 = 4;

struct Blob<'a> {
    types: &'a [u8],
    strings: &'a [u8],
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn blob(b: &[u8]) -> Option<Blob<'_>> {
    if u16::from_ne_bytes(b.get(..2)?.try_into().ok()?) != MAGIC {
        return None;
    }
    let body = b.get(u32_at(b, 4)? as usize..)?;
    let part = |off: u32, len: u32| body.get(off as usize..(off as usize).checked_add(len as usize)?);
    Some(Blob { types: part(u32_at(b, 8)?, u32_at(b, 12)?)?, strings: part(u32_at(b, 16)?, u32_at(b, 20)?)? })
}

/// Bytes after the 12-byte type header; `None` for a kind this parser does
/// not know (its length is unknown, so nothing after it can be read).
fn extra(kind: u32, vlen: usize) -> Option<usize> {
    Some(match kind {
        1 | 14 | 17 => 4,                    // int, var, decl_tag
        2 | 7..=12 | 16 | 18 => 0,           // ptr, fwd, typedef, cv, func, float, type_tag
        3 => 12,                             // array
        KIND_STRUCT | 5 | 15 | 19 => vlen * 12, // struct, union, datasec, enum64
        6 | 13 => vlen * 8,                  // enum, func_proto
        _ => return None,
    })
}

/// Byte offsets of direct members of structs. `base` is vmlinux when
/// `module` is a module's split BTF, whose string offsets continue there.
struct Kernel<'a> {
    base: Option<Blob<'a>>,
    module: Blob<'a>,
}

impl Kernel<'_> {
    fn name_is(&self, off: u32, want: &str) -> bool {
        let off = off as usize;
        let split = self.base.as_ref().map_or(0, |b| b.strings.len());
        let s = match &self.base {
            Some(b) if off < split => b.strings.get(off..),
            _ => self.module.strings.get(off - split..),
        };
        s.and_then(|s| s.strip_prefix(want.as_bytes())).is_some_and(|rest| rest.first() == Some(&0))
    }

    fn member(&self, name: &str, member: &str) -> Option<u32> {
        let t = self.module.types;
        let mut at = 0;
        while at < t.len() {
            let info = u32_at(t, at + 4)?;
            let (kind, vlen) = ((info >> 24) & 0x1f, (info & 0xffff) as usize);
            let body = at + 12;
            if kind == KIND_STRUCT && vlen > 0 && self.name_is(u32_at(t, at)?, name) {
                for m in 0..vlen {
                    if self.name_is(u32_at(t, body + m * 12)?, member) {
                        // With kind_flag the top byte is a bit-field size.
                        let bits = u32_at(t, body + m * 12 + 8)? & if info >> 31 == 1 { 0x00ff_ffff } else { u32::MAX };
                        return (bits % 8 == 0).then_some(bits / 8);
                    }
                }
                return None;
            }
            at = body.checked_add(extra(kind, vlen)?)?;
        }
        None
    }

    fn btrfs(&self) -> Option<RawBtrfsLayout> {
        // `objectid`, the subvolume's id, is the first member of the key.
        if self.member("btrfs_key", "objectid")? != 0 {
            return None;
        }
        Some(RawBtrfsLayout {
            ready: 1,
            vfs_inode: self.member("btrfs_inode", "vfs_inode")?,
            root: self.member("btrfs_inode", "root")?,
            root_key: self.member("btrfs_root", "root_key")?,
        })
    }
}

/// Where btrfs keeps an inode's subvolume, when btrfs is loaded.
pub fn btrfs_layout(dir: &Path) -> Option<RawBtrfsLayout> {
    let module = std::fs::read(dir.join("btrfs")).ok();
    if module.is_none() && !std::fs::read_to_string("/proc/filesystems").ok()?.contains("btrfs") {
        return None;
    }
    let vmlinux = std::fs::read(dir.join("vmlinux")).ok()?;
    match &module {
        Some(m) => Kernel { base: Some(blob(&vmlinux)?), module: blob(m)? }.btrfs(),
        None => Kernel { base: None, module: blob(&vmlinux)? }.btrfs(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (name offset, info, size or type, extra words)
    type Type<'a> = (u32, u32, u32, &'a [u32]);

    fn btf(types: &[Type], strings: &[u8]) -> Vec<u8> {
        let mut t = Vec::new();
        for (name, info, size, rest) in types {
            for w in [name, info, size].into_iter().chain(rest.iter()) {
                t.extend_from_slice(&w.to_ne_bytes());
            }
        }
        let mut out = MAGIC.to_ne_bytes().to_vec();
        out.extend_from_slice(&[1, 0]);
        for w in [24, 0, t.len() as u32, t.len() as u32, strings.len() as u32] {
            out.extend_from_slice(&w.to_ne_bytes());
        }
        out.extend(t);
        out.extend_from_slice(strings);
        out
    }

    const fn info(kind: u32, vlen: u32) -> u32 {
        kind << 24 | vlen
    }

    #[test]
    fn a_member_is_found_across_module_and_kernel_strings() {
        // "root" lives in vmlinux's strings, "btrfs_inode" in the module's.
        let base = btf(&[(1, info(1, 0), 4, &[32])], b"\0root\0");
        let module = btf(
            &[(0, info(2, 0), 1, &[]), (6 + 1, info(4, 2), 96, &[0, 1, 0, 1, 1, 64])],
            b"\0btrfs_inode\0",
        );
        let k = Kernel { base: blob(&base), module: blob(&module).unwrap() };
        assert_eq!(k.member("btrfs_inode", "root"), Some(8));
        assert_eq!(k.member("btrfs_inode", "roo"), None, "whole names only");
        assert_eq!(k.member("btrfs_root", "root"), None);
    }

    #[test]
    fn broken_input_is_no_layout() {
        assert!(blob(b"").is_none());
        assert!(blob(&[0; 64]).is_none());
        let mut cut = btf(&[(1, info(4, 40), 4, &[])], b"\0btrfs_key\0");
        let k = Kernel { base: None, module: blob(&cut).unwrap() };
        assert_eq!(k.member("btrfs_key", "objectid"), None);
        let unknown = btf(&[(0, info(30, 0), 4, &[]), (1, info(4, 1), 4, &[1, 1, 0])], b"\0btrfs_key\0");
        assert_eq!(Kernel { base: None, module: blob(&unknown).unwrap() }.member("btrfs_key", "btrfs_key"), None);
        cut.truncate(30);
        assert!(blob(&cut).is_none());
    }

    #[test]
    fn this_kernel_is_understood_when_it_has_btrfs() {
        let dir = Path::new("/sys/kernel/btf");
        let has = dir.join("vmlinux").exists() && std::fs::read_to_string("/proc/filesystems").unwrap_or_default().contains("btrfs");
        if has {
            let l = btrfs_layout(dir).expect("btrfs layout");
            assert!(l.ready == 1 && l.vfs_inode > 0 && l.root_key > 0 && l.vfs_inode < 4096 && l.root_key < 8192, "{l:?}");
        }
    }
}
