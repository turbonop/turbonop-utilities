//! What is put in a relocation's fields is read back from them, and no
//! other bit of theirs changes. (Which bits those are is checked against a
//! linker's: see the crate's Evidence.)

use turbonop_global_alloc as _;

use turbonop_core::Endian;
use turbonop_elf::Machine;

use crate::field::{Field, sign_extended};
use crate::rules;

const MACHINES: [Machine; 9] = [
    Machine::I386,
    Machine::X86_64,
    Machine::AARCH64,
    Machine::ARM,
    Machine::RISCV,
    Machine::LOONGARCH,
    Machine::PPC,
    Machine::PPC64,
    Machine::MIPS,
];

/// Every field any relocation type has.
fn fields() -> Vec<&'static Field> {
    let elf = MACHINES.iter().flat_map(|&machine| {
        (0..2048).flat_map(move |kind| rules::elf::rule(machine, kind, [0; 2]).fields)
    });
    elf.collect()
}

#[test]
fn fields_hold_what_is_put_in_them() {
    let fields = fields();
    assert!(fields.len() > 300, "{}", fields.len());
    for f in fields {
        for endian in [Endian::Little, Endian::Big] {
            for value in [
                0u64,
                0x1000,
                0x7_6540,
                0x1234_5678,
                0u64.wrapping_sub(0x4_3210),
            ] {
                for before in [0u8, 0xFF] {
                    let mut bytes = [before; 16];
                    if !f.put(&mut bytes, endian, value) {
                        assert_ne!(f.range, 0);
                        assert_eq!(bytes, [before; 16]);
                        continue;
                    }
                    let rounded = value.wrapping_add(f.rounding);
                    let (mut held, mut top) = (0u64, 0u32);
                    for p in f.pieces {
                        let mask = 1u64.checked_shl(p.width.into()).map_or(u64::MAX, |m| m - 1);
                        held |= rounded & mask << p.value;
                        top = top.max(u32::from(p.value + p.width));
                    }
                    if f.pieces.is_empty() {
                        held = rounded;
                        top = 8 * u32::from(f.unit.size());
                    }
                    let want = sign_extended(held, top);
                    assert_eq!(f.get(&bytes, endian), Some(want), "{f:?} {value:#x}");
                    // (What it holds, put back in what was there, is all
                    // that changed.)
                    let mut again = [before; 16];
                    let raw = want.cast_unsigned().wrapping_sub(f.rounding);
                    assert!(f.put(&mut again, endian, raw), "{f:?} {value:#x}");
                    assert_eq!(again, bytes);
                }
            }
        }
    }
}

#[test]
fn nothing_is_put_past_the_end() {
    for f in fields() {
        for n in 0..usize::from(f.offset) {
            let mut bytes = [0u8; 16];
            assert!(!f.put(&mut bytes[..n], Endian::Little, 0));
            assert_eq!(f.get(&bytes[..n], Endian::Little), None);
        }
    }
}
