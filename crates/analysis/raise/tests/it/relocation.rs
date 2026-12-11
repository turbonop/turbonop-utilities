//! The relocation maps: every row's field holds its type's addend as the
//! instruction set's `patch` writes it; decoding an instruction with that
//! field asks the symbolizer at the field; and encoding it gives the field
//! back as a fixup, which the map reads back to a type of the same
//! relation and part.

use core::cell::Cell;

use turbonop_core::Arch;
use turbonop_isa::{Fixup, Part, Reference, Referent, Relation, Symbolizer, Unresolved};
use turbonop_isa_any::{AnyField, AnyIsa, Config};
use turbonop_isa_code::DataField;
use turbonop_isa_code::any::{AnyEncode, VisitCode};
use turbonop_raise::relocation::{
    Addend, COFF_AMD64, COFF_ARM64, COFF_I386, Mapping, RelocationMap, pc_after,
};

use turbonop_arm64::Field as A64;
use turbonop_x86::Field as X86;

/// An instruction with a field a reference fills: its bytes, the field's
/// offset, and the field.
struct Sample {
    arch: Arch,
    bytes: &'static [u8],
    offset: u32,
    field: AnyField,
    /// An ARM64 load or store (whose 12-bit offset is scaled).
    load_or_store: bool,
}

const fn x64(bytes: &'static [u8], offset: u32, field: X86) -> Sample {
    Sample {
        arch: Arch::X64,
        bytes,
        offset,
        field: AnyField::X86(field),
        load_or_store: false,
    }
}

const fn x86(bytes: &'static [u8], offset: u32, field: X86) -> Sample {
    Sample {
        arch: Arch::X86,
        bytes,
        offset,
        field: AnyField::X86(field),
        load_or_store: false,
    }
}

const fn a64(word: &'static [u8; 4], field: A64, load_or_store: bool) -> Sample {
    Sample {
        arch: Arch::Arm64,
        bytes: word,
        offset: 0,
        field: AnyField::Arm64(field),
        load_or_store,
    }
}

const SAMPLES: &[Sample] = &[
    // call rel32
    x64(&[0xE8, 0, 0, 0, 0], 1, X86::Relative32),
    x86(&[0xE8, 0, 0, 0, 0], 1, X86::Relative32),
    // call rel16 (32-bit code, operand-size prefix)
    x86(&[0x66, 0xE8, 0, 0], 2, X86::Relative16),
    // lea rax, [rip]
    x64(
        &[0x48, 0x8D, 0x05, 0, 0, 0, 0],
        3,
        X86::RipRelative { after: 0 },
    ),
    // cmp byte [rip], 1
    x64(
        &[0x80, 0x3D, 0, 0, 0, 0, 1],
        2,
        X86::RipRelative { after: 1 },
    ),
    // cmp word [rip], 0x1234
    x64(
        &[0x66, 0x81, 0x3D, 0, 0, 0, 0, 0x34, 0x12],
        3,
        X86::RipRelative { after: 2 },
    ),
    // cmp dword [rip], 0x12345678
    x64(
        &[0x81, 0x3D, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12],
        2,
        X86::RipRelative { after: 4 },
    ),
    // mov rax, imm32 (sign-extended)
    x64(
        &[0x48, 0xC7, 0xC0, 0, 0, 0, 0],
        3,
        X86::Immediate {
            size: 4,
            signed: true,
        },
    ),
    // mov eax, imm32
    x64(
        &[0xB8, 0, 0, 0, 0],
        1,
        X86::Immediate {
            size: 4,
            signed: false,
        },
    ),
    x86(
        &[0xB8, 0, 0, 0, 0],
        1,
        X86::Immediate {
            size: 4,
            signed: false,
        },
    ),
    // movabs rax, imm64
    x64(
        &[0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0],
        2,
        X86::Immediate {
            size: 8,
            signed: false,
        },
    ),
    // mov ax, imm16
    x64(
        &[0x66, 0xB8, 0, 0],
        2,
        X86::Immediate {
            size: 2,
            signed: false,
        },
    ),
    x86(
        &[0x66, 0xB8, 0, 0],
        2,
        X86::Immediate {
            size: 2,
            signed: false,
        },
    ),
    // mov eax, [abs32] (SIB, no base)
    x64(
        &[0x8B, 0x04, 0x25, 0, 0, 0, 0],
        3,
        X86::Displacement { size: 4 },
    ),
    // mov eax, [eax + disp32]
    x86(&[0x8B, 0x80, 0, 0, 0, 0], 2, X86::Displacement { size: 4 }),
    // mov eax, [bx + si + disp16] (16-bit addressing)
    x86(&[0x67, 0x8B, 0x80, 0, 0], 3, X86::Displacement { size: 2 }),
    // mov rax, moffs64
    x64(
        &[0x48, 0xA1, 0, 0, 0, 0, 0, 0, 0, 0],
        2,
        X86::MemoryOffset { size: 8 },
    ),
    // mov eax, moffs32 (64-bit code, address-size prefix)
    x64(&[0x67, 0xA1, 0, 0, 0, 0], 2, X86::MemoryOffset { size: 4 }),
    // mov eax, moffs32
    x86(&[0xA1, 0, 0, 0, 0], 1, X86::MemoryOffset { size: 4 }),
    // mov eax, moffs16 (address-size prefix)
    x86(&[0x67, 0xA1, 0, 0], 2, X86::MemoryOffset { size: 2 }),
    // jmp far ptr16:32
    x86(&[0xEA, 0, 0, 0, 0, 0, 0], 1, X86::FarOffset { size: 4 }),
    x86(&[0xEA, 0, 0, 0, 0, 0, 0], 5, X86::FarSegment),
    // jmp far ptr16:16
    x86(&[0x66, 0xEA, 0, 0, 0, 0], 2, X86::FarOffset { size: 2 }),
    // bl 0
    a64(&0x9400_0000u32.to_le_bytes(), A64::Branch26, false),
    // b.eq 0
    a64(&0x5400_0000u32.to_le_bytes(), A64::Branch19, false),
    // tbz w0, #0, 0
    a64(&0x3600_0000u32.to_le_bytes(), A64::Branch14, false),
    // adr x0, 0
    a64(&0x1000_0000u32.to_le_bytes(), A64::Adr21, false),
    // adrp x0, 0
    a64(&0x9000_0000u32.to_le_bytes(), A64::Page21, false),
    // add x0, x0, #0
    a64(
        &0x9100_0000u32.to_le_bytes(),
        A64::Low12 { scale: 0 },
        false,
    ),
    // ldrb w0, [x0]
    a64(&0x3940_0000u32.to_le_bytes(), A64::Low12 { scale: 0 }, true),
    // ldrh w0, [x0]
    a64(&0x7940_0000u32.to_le_bytes(), A64::Low12 { scale: 1 }, true),
    // ldr w0, [x0]
    a64(&0xB940_0000u32.to_le_bytes(), A64::Low12 { scale: 2 }, true),
    // ldr x0, [x0]
    a64(&0xF940_0000u32.to_le_bytes(), A64::Low12 { scale: 3 }, true),
    // ldr q0, [x0]
    a64(&0x3DC0_0000u32.to_le_bytes(), A64::Low12 { scale: 4 }, true),
];

/// Fields no instruction has (in that mode), that only the patch test
/// covers.
const NO_INSTRUCTION: &[(Arch, AnyField)] = &[
    (Arch::X64, AnyField::X86(X86::RipRelative { after: 3 })),
    (Arch::X64, AnyField::X86(X86::RipRelative { after: 5 })),
    (
        Arch::X64,
        AnyField::X86(X86::Immediate {
            size: 8,
            signed: true,
        }),
    ),
    (Arch::X64, AnyField::X86(X86::FarOffset { size: 4 })),
    (Arch::X64, AnyField::X86(X86::FarSegment)),
    (
        Arch::X64,
        AnyField::X86(X86::Immediate {
            size: 2,
            signed: true,
        }),
    ),
    (
        Arch::X86,
        AnyField::X86(X86::Immediate {
            size: 2,
            signed: true,
        }),
    ),
    (
        Arch::X86,
        AnyField::X86(X86::Immediate {
            size: 4,
            signed: true,
        }),
    ),
];

const MAPS: [(&RelocationMap, Arch); 3] = [
    (&COFF_AMD64, Arch::X64),
    (&COFF_I386, Arch::X86),
    (&COFF_ARM64, Arch::Arm64),
];

/// Addends to try for a mapping (in its field's range and alignment).
fn addends(m: &Mapping) -> Vec<i64> {
    match m.addend {
        Addend::Little(1) => vec![0, 1, 0x7F, -1],
        Addend::Little(2) => vec![0, 1, 0x1234, -2],
        Addend::Little(_) => vec![0, 1, 0x1234_5678, -16],
        Addend::Branch26 | Addend::Branch19 | Addend::Branch14 => vec![0, 4, 0x100, -8],
        Addend::Adr21 => vec![0, 1, 0x1_2345, -3],
        Addend::Low12 { scaled: true } => vec![0, 16, 0x800],
        Addend::Low12 { scaled: false } => vec![0, 1, 0xFFF],
    }
}

/// The value `patch` writes as the addend `a`, at a field `offset` bytes
/// into an instruction at `place`.
fn value_for(field: AnyField, a: i64, place: u64, offset: u32, m: &Mapping) -> i64 {
    let place = place as i64;
    match field {
        AnyField::X86(f) => match pc_after(DataField::Instruction(field)) {
            Some(y) => {
                let size = match f {
                    X86::Relative8 => 1,
                    X86::Relative16 => 2,
                    _ => 4,
                };
                // (The type's PC is the field's: `y` is its own `after`.)
                assert_eq!(Some(y), m.after, "{field:?} in {:#x}", m.kind);
                place + i64::from(offset) + size + i64::from(y) + a
            }
            None => a,
        },
        AnyField::Arm64(A64::Page21) => (place & !0xFFF) + (a << 12),
        AnyField::Arm64(A64::Low12 { .. } | A64::MoveWide | A64::Immediate) => a,
        AnyField::Arm64(_) => place + a,
        _ => unreachable!(),
    }
}

/// The sample for `field`, as `m`'s addend reads it.
fn sample(arch: Arch, field: AnyField, m: &Mapping) -> Option<&'static Sample> {
    SAMPLES.iter().find(|s| {
        s.arch == arch
            && s.field == field
            && (!matches!(m.addend, Addend::Low12 { scaled: true }) || s.load_or_store)
            && (!matches!(m.addend, Addend::Low12 { scaled: false }) || !s.load_or_store)
    })
}

/// Every row: its addends round-trip through its bytes, and are where the
/// instruction set's `patch` puts them.
#[test]
fn every_row_round_trips_through_patch() {
    let mut rows = 0;
    for (map, arch) in MAPS {
        let isa = AnyIsa::new(arch, &Config::default()).unwrap();
        for m in map.mappings {
            for &field in m.fields {
                rows += 1;
                match field {
                    DataField::Width(w) | DataField::Relative(w) => {
                        assert_eq!(m.addend, Addend::Little(w), "{} {:#x}", map.name, m.kind);
                        for a in addends(m) {
                            let mut b = [0xEEu8; 8];
                            assert!(m.addend.write(&mut b, a));
                            assert_eq!(m.addend.read(&b), Some(a));
                            assert!(b[usize::from(w)..].iter().all(|&x| x == 0xEE));
                        }
                    }
                    DataField::Instruction(f) => {
                        let place = 0x12_3000u64 + 0x104;
                        let (bytes, offset) = match sample(arch, f, m) {
                            Some(s) => (s.bytes.to_vec(), s.offset),
                            None => {
                                assert!(
                                    NO_INSTRUCTION.contains(&(arch, f)),
                                    "{} {:#x}: no sample for {f:?}",
                                    map.name,
                                    m.kind
                                );
                                (vec![0u8; 16], 2)
                            }
                        };
                        for a in addends(m) {
                            let mut ours = bytes.clone();
                            assert!(
                                m.addend.write(&mut ours[offset as usize..], a),
                                "{} {:#x} {f:?}: {a:#x}",
                                map.name,
                                m.kind
                            );
                            assert_eq!(m.addend.read(&ours[offset as usize..]), Some(a));
                            let mut patched = bytes.clone();
                            let fixup = Fixup {
                                offset,
                                field: f,
                                operand: 0,
                                reference: Reference::address(Referent::Image, 0),
                            };
                            turbonop_isa_code::any::patch(
                                &isa,
                                &fixup,
                                place,
                                value_for(f, a, place, offset, m),
                                &mut patched,
                            )
                            .unwrap_or_else(|e| {
                                panic!("{} {:#x} {f:?} {a:#x}: {e}", map.name, m.kind)
                            });
                            assert_eq!(
                                patched, ours,
                                "{} {:#x} {f:?}: addend {a:#x}",
                                map.name, m.kind
                            );
                        }
                    }
                }
            }
        }
    }
    assert!(rows > 60, "{rows} rows");
}

/// Answers at one field.
struct One {
    at: u64,
    reference: Reference,
    asked: Cell<bool>,
}

impl Symbolizer for One {
    fn number(&self, at: u64, _: i64) -> Option<Reference> {
        (at == self.at).then(|| {
            self.asked.set(true);
            self.reference
        })
    }

    #[allow(clippy::cast_possible_wrap)]
    fn address(&self, address: u64) -> Reference {
        Reference::address(Referent::Image, address as i64)
    }
}

/// Decodes a sample with a reference at its field, and encodes it back:
/// whether the field was asked about, and the fixups.
struct Probe<'a> {
    sample: &'a Sample,
    reference: Reference,
}

impl VisitCode for Probe<'_> {
    type Output = (bool, Vec<(u32, AnyField, Reference)>);

    fn visit<I: AnyEncode>(self, isa: &I) -> Self::Output {
        let place = 0x40_0000u64;
        let cx = isa.context(self.sample.bytes, place);
        let i = isa
            .decode(&cx, self.sample.bytes, place)
            .unwrap_or_else(|_| panic!("{:02x?} decodes", self.sample.bytes));
        let one = One {
            at: place + u64::from(self.sample.offset),
            reference: self.reference,
            asked: Cell::new(false),
        };
        let m = isa.machine_instruction(&cx, &i, place, &one);
        let mut out = vec![0u8; 64];
        let mut fixups = Vec::new();
        let encoded = isa.encode(&cx, &m, place, &Unresolved, &mut out, |f| {
            fixups.push((f.offset, I::any_field(f.field), f.reference));
        });
        assert!(encoded.is_ok(), "{:02x?}: {encoded:?}", self.sample.bytes);
        (one.asked.get(), fixups)
    }
}

/// Every sample: decoding asks about its field, encoding gives it back as
/// a fixup of that field, and each mapping with the field reads back to a
/// type of its relation and part.
#[test]
fn decoding_asks_at_every_field() {
    for (map, arch) in MAPS {
        let isa = AnyIsa::new(arch, &Config::default()).unwrap();
        for m in map.mappings {
            for &field in m.fields {
                let DataField::Instruction(f) = field else {
                    continue;
                };
                let Some(s) = sample(arch, f, m) else {
                    continue;
                };
                let reference = Reference {
                    referent: Referent::Symbol(turbonop_isa::SymbolId(7)),
                    addend: 0,
                    relation: m.relation,
                    part: m.part,
                    certainty: turbonop_isa::Certainty::Certain,
                };
                let (asked, fixups) = turbonop_isa_code::any::visit(
                    &isa,
                    Probe {
                        sample: s,
                        reference,
                    },
                );
                let what = format!("{} {:#x} {f:?} {:02x?}", map.name, m.kind, s.bytes);
                assert!(asked, "{what}: not asked");
                let fixup = fixups
                    .iter()
                    .find(|x| x.0 == s.offset)
                    .unwrap_or_else(|| panic!("{what}: no fixup in {fixups:?}"));
                assert_eq!(fixup.1, f, "{what}");
                assert_eq!(fixup.2.referent, reference.referent, "{what}");
                let back = map
                    .kind(field, fixup.2.relation, fixup.2.part)
                    .unwrap_or_else(|| panic!("{what}: no type for {fixup:?}"));
                assert_eq!((back.relation, back.part), (m.relation, m.part), "{what}");
            }
        }
    }
}

/// A type with no mapping has none, and each table's types are its own.
#[test]
fn lookups() {
    use turbonop_coff::relocation::{amd64, arm64};
    assert!(COFF_AMD64.mapping(amd64::ABSOLUTE).is_none());
    assert!(COFF_AMD64.mapping(amd64::PAIR).is_none());
    assert!(COFF_AMD64.mapping(200).is_none());
    assert_eq!(
        COFF_AMD64
            .kind(
                DataField::Instruction(AnyField::X86(X86::RipRelative { after: 4 })),
                Relation::Address,
                Part::Whole
            )
            .map(|m| m.kind),
        Some(amd64::REL32_4)
    );
    assert_eq!(
        COFF_ARM64
            .kind(
                DataField::Instruction(AnyField::Arm64(A64::Page21)),
                Relation::Address,
                Part::Page
            )
            .map(|m| m.kind),
        Some(arm64::PAGEBASE_REL21)
    );
    assert_eq!(
        COFF_ARM64
            .kind(DataField::Width(4), Relation::ImageRelative, Part::Whole)
            .map(|m| m.kind),
        Some(arm64::ADDR32NB)
    );
    for (map, _) in MAPS {
        for m in map.mappings {
            assert_eq!(map.mapping(m.kind), Some(m));
        }
    }
}
