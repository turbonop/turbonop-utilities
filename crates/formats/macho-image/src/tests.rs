//! Hermetic tests: arm64e dylibs built in memory, with dyld info and
//! chained fixups; library short names.
#![allow(clippy::cast_possible_truncation, reason = "small test files")]

use alloc::vec;
use alloc::vec::Vec;

use turbonop_core::Endian;
use turbonop_macho::{CpuSubtype, CpuType, FileType, LoadCommandType, magic};

use super::*;

struct B {
    out: Vec<u8>,
    endian: Endian,
}

impl B {
    fn u(&mut self, v: u64, n: usize) -> &mut Self {
        let b = v.to_le_bytes();
        if self.endian == Endian::Little {
            self.out.extend_from_slice(&b[..n]);
        } else {
            self.out.extend(b[..n].iter().rev());
        }
        self
    }
    fn name(&mut self, s: &[u8]) -> &mut Self {
        let mut b = [0u8; 16];
        b[..s.len()].copy_from_slice(s);
        self.out.extend_from_slice(&b);
        self
    }
}

#[test]
fn library_short_names_as_llvm_gives_them() {
    for (name, short) in [
        ("/usr/lib/libSystem.B.dylib", Some("libSystem")),
        // (A one-character version, letter or digit, is taken off.)
        ("/usr/lib/libc++.1.dylib", Some("libc++")),
        ("/usr/lib/libobjc.A.dylib", Some("libobjc")),
        ("@rpath/libsecond.dylib", Some("libsecond")),
        ("libfoo.dylib", Some("libfoo")),
        ("/usr/lib/libfoo_debug.dylib", Some("libfoo")),
        ("/usr/lib/libfoo_profile.A.dylib", Some("libfoo")),
        ("/usr/lib/libATS.A_profile.dylib", Some("libATS")),
        ("/usr/lib/lib_x.dylib", Some("lib_x")),
        (
            "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation",
            Some("Foundation"),
        ),
        (
            "/System/Library/Frameworks/AppKit.framework/AppKit",
            Some("AppKit"),
        ),
        (
            "/System/Library/Frameworks/AppKit.framework/AppKit_debug",
            Some("AppKit"),
        ),
        ("/Library/QuickTime/QT.A.qtx", Some("QT")),
        ("/usr/lib/libfoo.so", None),
        ("/usr/lib/noextension", None),
        ("noslash", None),
    ] {
        assert_eq!(
            library_short_name(name.as_bytes()),
            short.map(str::as_bytes),
            "{name}"
        );
    }
}

/// An arm64e dylib: `__TEXT` (0..0x4000, from the file's start),
/// `__DATA` (0x4000.., `data` at file offset 0x4000), `__LINKEDIT`
/// (`linkedit` at file offset 0x5000), and `command` (its payload after
/// cmd and cmdsize).
fn arm64e_dylib(command: (u32, Vec<u8>), data: &[u8], linkedit: &[u8]) -> Vec<u8> {
    let mut b = B {
        out: Vec::new(),
        endian: Endian::Little,
    };
    let cmds = 3 * 72 + 8 + command.1.len();
    b.u(u64::from(magic::MH_MAGIC_64), 4)
        .u(u64::from(CpuType::ARM64.0), 4)
        .u(u64::from(CpuSubtype::ARM64E.0 | CpuSubtype::LIB64), 4)
        .u(u64::from(FileType::DYLIB.0), 4)
        .u(4, 4)
        .u(cmds as u64, 4)
        .u(0, 4)
        .u(0, 4);
    for (name, vm, vmsize, off, size) in [
        (&b"__TEXT"[..], 0u64, 0x4000u64, 0u64, 0x4000u64),
        (b"__DATA", 0x4000, 0x4000, 0x4000, 0x1000),
        (b"__LINKEDIT", 0x8000, 0x4000, 0x5000, linkedit.len() as u64),
    ] {
        b.u(u64::from(LoadCommandType::SEGMENT_64.0), 4)
            .u(72, 4)
            .name(name);
        b.u(vm, 8).u(vmsize, 8).u(off, 8).u(size, 8);
        b.u(3, 4).u(3, 4).u(0, 4).u(0, 4);
    }
    b.u(u64::from(command.0), 4)
        .u(8 + command.1.len() as u64, 4);
    b.out.extend_from_slice(&command.1);
    b.out.resize(0x4000, 0);
    b.out.extend_from_slice(data);
    b.out.resize(0x5000, 0);
    b.out.extend_from_slice(linkedit);
    b.out
}

fn le_u32s(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Threaded binds (arm64e's first ABI): the binds after the ordinal
/// table's size fill the table; APPLY walks a chain of arm64e pointers
/// from the segment and offset set: rebases (plain and authenticated) and
/// binds of the table (with an addend, and authenticated), each signed
/// pointer's signing kept.
#[test]
fn threaded_binds() {
    use crate::fixups::{FixupKind, PtrAuth, PtrAuthKey};
    let next = |n: u64| n << 51;
    let data: Vec<u8> = [
        // A bind of _b (ordinal 1), addend 5.
        1u64 << 62 | 5 << 32 | 1 | next(1),
        // A rebase to 0x1234.
        0x1234 | next(1),
        // An authenticated rebase: base + 0x40, DA, diversity 0x77, address.
        1u64 << 63 | 0x40 | 0x77 << 32 | 1 << 48 | 2 << 49 | next(1),
        // An authenticated bind of _a (ordinal 0), IA, diversity 1; the end.
        1u64 << 63 | 1 << 62 | 1 << 32,
    ]
    .iter()
    .flat_map(|v| v.to_le_bytes())
    .collect();
    let mut bind = vec![0x11u8]; // library 1
    bind.extend_from_slice(&[0xD0, 2]); // threaded: a table of 2
    bind.extend_from_slice(b"\x40_a\0\x90\x40_b\0\x90");
    bind.extend_from_slice(&[0x71, 0]); // segment 1, offset 0
    bind.extend_from_slice(&[0xD1, 0x00]); // apply; done
    let info = le_u32s(&[0, 0, 0x5000, bind.len() as u32, 0, 0, 0, 0, 0, 0]);
    let file = arm64e_dylib((LoadCommandType::DYLD_INFO_ONLY.0, info), &data, &bind);
    let m = ImageFile::parse(&file).unwrap();
    let f = m.fixups();
    assert_eq!(f.len(), 4, "{f:#?}");
    let bind_of = |k: &FixupKind<'_>| match *k {
        FixupKind::Bind {
            symbol,
            library,
            addend,
            ..
        } => Some((symbol.to_vec(), library, addend)),
        FixupKind::Rebase { .. } => None,
    };
    assert_eq!(f[0].address, 0x4000);
    assert_eq!(bind_of(&f[0].kind), Some((b"_b".to_vec(), 1, 5)));
    assert_eq!(f[0].auth, None);
    assert_eq!(f[1].kind, FixupKind::Rebase { target: 0x1234 });
    assert_eq!(f[2].kind, FixupKind::Rebase { target: 0x40 });
    assert_eq!(
        f[2].auth,
        Some(PtrAuth {
            key: PtrAuthKey::DA,
            diversity: 0x77,
            address: true
        })
    );
    assert_eq!(bind_of(&f[3].kind), Some((b"_a".to_vec(), 1, 0)));
    assert_eq!(
        f[3].auth,
        Some(PtrAuth {
            key: PtrAuthKey::IA,
            diversity: 1,
            address: false
        })
    );
    assert!(
        f.iter()
            .all(|x| x.format == crate::fixups::DYLD_CHAINED_PTR_ARM64E)
    );
}

/// DYLD_CHAINED_PTR_ARM64E_SEGMENTED (firmware's): rebases by segment
/// index and offset, plain and authenticated, a stride of 4.
#[test]
fn segmented_chained_fixups() {
    use crate::fixups::{DYLD_CHAINED_PTR_ARM64E_SEGMENTED, FixupKind, PtrAuth, PtrAuthKey};
    let data: Vec<u8> = [
        // __TEXT + 0x100; the next 8 bytes on (two strides).
        0x100u64 | 2 << 51,
        // __DATA + 0x10, authenticated: IB, diversity 0x1234; the end.
        1u64 << 63 | 1 << 28 | 0x10 | 0x1234 << 32 | 1 << 49,
    ]
    .iter()
    .flat_map(|v| v.to_le_bytes())
    .collect();
    // The header; the starts in the image (two segments, the second's at
    // 12); the second segment's starts (one 16 KiB page, from 0).
    let mut blob = le_u32s(&[0, 32, 72, 72, 0, 1, 0, 0]);
    blob.extend_from_slice(&le_u32s(&[3, 0, 16, 0]));
    let mut seg = 24u32.to_le_bytes().to_vec();
    seg.extend_from_slice(&0x4000u16.to_le_bytes());
    seg.extend_from_slice(&DYLD_CHAINED_PTR_ARM64E_SEGMENTED.to_le_bytes());
    seg.extend_from_slice(&0x4000u64.to_le_bytes());
    seg.extend_from_slice(&0u32.to_le_bytes());
    seg.extend_from_slice(&1u16.to_le_bytes());
    seg.extend_from_slice(&0u16.to_le_bytes());
    blob.extend_from_slice(&seg);
    let cmd = le_u32s(&[0x5000, blob.len() as u32]);
    let file = arm64e_dylib((LoadCommandType::DYLD_CHAINED_FIXUPS.0, cmd), &data, &blob);
    let m = ImageFile::parse(&file).unwrap();
    let f = m.fixups();
    assert_eq!(f.len(), 2, "{f:#?}");
    assert_eq!(
        (f[0].address, f[0].kind),
        (0x4000, FixupKind::Rebase { target: 0x100 })
    );
    assert_eq!(f[0].auth, None);
    assert_eq!(
        (f[1].address, f[1].kind),
        (0x4008, FixupKind::Rebase { target: 0x4010 })
    );
    assert_eq!(
        f[1].auth,
        Some(PtrAuth {
            key: PtrAuthKey::IB,
            diversity: 0x1234,
            address: false
        })
    );
}
