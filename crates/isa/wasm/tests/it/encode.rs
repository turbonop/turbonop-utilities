//! Round trips: every opcode with representative immediates, every
//! LEB128 width, and every instruction of testdata/wasm's modules and
//! objects (their relocations as references).

#![allow(
    clippy::cast_possible_truncation,
    reason = "LEB128s' bytes, and the tests' small numbers"
)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::vec;
use std::vec::Vec;

use turbonop_isa::testing::{Mismatch, canonical, exact, fixups, moved};
use turbonop_isa::{
    Encode, EncodeError, FunctionIndex, Isa, Numeric, Reference, Referent, Resolver, Symbolizer,
    TagIndex, TypeIndex, Unresolved,
};
use turbonop_wasm_isa::code::{BlockType, HeapType, ValType, locals};
use turbonop_wasm_isa::ops::Kind;
use turbonop_wasm_isa::{
    CatchClause, Context, EncodedInstruction, Encoding, Field, MachineInstruction, MachineOperand,
    Opcode, Wasm,
};

fn uleb(mut v: u64, width: usize, out: &mut Vec<u8>) {
    for i in 0..width {
        let low = (v & 0x7F) as u8;
        v >>= 7;
        out.push(if i + 1 < width { low | 0x80 } else { low });
    }
}

fn uleb_min(v: u64, out: &mut Vec<u8>) {
    uleb(v, leb_width_unsigned(v), out);
}

fn sleb(mut v: i64, width: usize, out: &mut Vec<u8>) {
    for i in 0..width {
        let low = (v & 0x7F) as u8;
        v >>= 7;
        out.push(if i + 1 < width { low | 0x80 } else { low });
    }
}

fn sleb_min(v: i64, out: &mut Vec<u8>) {
    sleb(v, leb_width_signed(v), out);
}

fn leb_width_unsigned(v: u64) -> usize {
    (((64 - v.leading_zeros()) as usize).max(1)).div_ceil(7)
}

fn leb_width_signed(v: i64) -> usize {
    let bits = 65
        - if v < 0 {
            v.leading_ones()
        } else {
            v.leading_zeros()
        } as usize;
    bits.div_ceil(7)
}

/// The opcode's bytes, its number `width` bytes wide (prefixed ones).
fn opcode_bytes(o: Opcode, width: usize) -> Vec<u8> {
    if o.prefix() == 0 {
        vec![o.code() as u8]
    } else {
        let mut b = vec![o.prefix()];
        uleb(u64::from(o.code()), width, &mut b);
        b
    }
}

fn index_variants() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (v, w) in [
        (0u64, 1),
        (5, 1),
        (127, 1),
        (300, 2),
        (5, 5),
        (0, 3),
        (u64::from(u32::MAX), 5),
    ] {
        let mut b = Vec::new();
        uleb(v, w, &mut b);
        out.push(b);
    }
    out
}

fn small_index_variants() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (v, w) in [(0u64, 1), (3, 1), (200, 2), (1, 5)] {
        let mut b = Vec::new();
        uleb(v, w, &mut b);
        out.push(b);
    }
    out
}

fn block_variants() -> Vec<Vec<u8>> {
    vec![
        vec![0x40],
        vec![0x7F],
        vec![0x7B],
        vec![0x70],
        vec![0x63, 0x6E],
        vec![0x64, 0x05],
        vec![0x63, 0x80, 0x01],
        vec![0x05],
        vec![0x80, 0x01],
        vec![0x85, 0x80, 0x00],
    ]
}

fn heap_variants() -> Vec<Vec<u8>> {
    vec![
        vec![0x70],
        vec![0x6F],
        vec![0x6E],
        vec![0x71],
        vec![0x73],
        vec![0x05],
        vec![0x80, 0x01],
        vec![0x82, 0x80, 0x00],
    ]
}

/// Every pair of a and b.
fn pairs(a: &[Vec<u8>], b: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for x in a {
        for y in b {
            let mut v = x.clone();
            v.extend_from_slice(y);
            out.push(v);
        }
    }
    out
}

fn mem_arg_variants(natural: u32) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for align in [natural, 0] {
        for (offset, w) in [
            (0u64, 1),
            (16, 1),
            (300, 2),
            (8, 5),
            (u64::from(u32::MAX), 5),
            (1 << 40, 6),
        ] {
            let mut b = Vec::new();
            uleb_min(u64::from(align), &mut b);
            uleb(offset, w, &mut b);
            out.push(b);
        }
        // Another memory (bit 6), its index then the offset.
        for (memory, w) in [(1u64, 1), (0, 1), (2, 5)] {
            let mut b = Vec::new();
            uleb_min(u64::from(align | 0x40), &mut b);
            uleb(memory, w, &mut b);
            uleb_min(4, &mut b);
            out.push(b);
        }
    }
    // The alignment padded.
    let mut b = Vec::new();
    uleb(u64::from(natural), 3, &mut b);
    b.push(0);
    out.push(b);
    out
}

fn i32_variants() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for v in [
        0i64,
        -1,
        5,
        -5,
        63,
        64,
        -64,
        -65,
        1 << 20,
        i64::from(i32::MIN),
        i64::from(i32::MAX),
    ] {
        let mut b = Vec::new();
        sleb_min(v, &mut b);
        out.push(b);
        let mut b = Vec::new();
        sleb(v, 5, &mut b);
        out.push(b);
    }
    out
}

fn i64_variants() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for v in [0i64, -1, 300, -300, 1 << 40, i64::MIN, i64::MAX] {
        let mut b = Vec::new();
        sleb_min(v, &mut b);
        out.push(b);
        let mut b = Vec::new();
        sleb(v, 10, &mut b);
        out.push(b);
    }
    out
}

/// Representative immediates for `o`'s kind.
fn immediates(o: Opcode) -> Vec<Vec<u8>> {
    let natural = o.natural_alignment();
    let lane = |n: u8| vec![vec![0], vec![n]];
    let lanes = |o: Opcode| match o.name() {
        n if n.contains("8x16") || n.contains("8_lane") => 15,
        n if n.contains("16x8") || n.contains("16_lane") => 7,
        n if n.contains("32x4") || n.contains("32_lane") => 3,
        _ => 1,
    };
    match o.kind() {
        Kind::None => vec![vec![]],
        Kind::Block => block_variants(),
        Kind::Label => small_index_variants(),
        Kind::BrTable => vec![
            vec![0x00, 0x07],
            vec![0x02, 0x00, 0x01, 0x02],
            vec![0x81, 0x00, 0x00, 0x03],
        ],
        Kind::Func
        | Kind::Type
        | Kind::Tag
        | Kind::Local
        | Kind::Global
        | Kind::Table
        | Kind::Data
        | Kind::Elem => index_variants(),
        Kind::Memory => small_index_variants(),
        Kind::CallIndirect
        | Kind::MemoryInit
        | Kind::TypeField
        | Kind::TypeType
        | Kind::TypeData
        | Kind::TypeElem
        | Kind::TypeN
        | Kind::MemoryCopy
        | Kind::TableCopy
        | Kind::TableInit => pairs(&index_variants(), &small_index_variants()),
        Kind::SelectT => vec![
            vec![0x01, 0x7F],
            vec![0x01, 0x64, 0x03],
            vec![0x81, 0x00, 0x7E],
        ],
        Kind::TryTable => {
            let mut out = Vec::new();
            for b in [vec![0x40], vec![0x7E], vec![0x05]] {
                for catches in [
                    vec![0x00],
                    vec![0x01, 0x00, 0x01, 0x00],
                    vec![
                        0x04, 0x00, 0x01, 0x00, 0x01, 0x02, 0x03, 0x02, 0x04, 0x03, 0x05,
                    ],
                    vec![0x01, 0x01, 0x85, 0x80, 0x80, 0x80, 0x00, 0x80, 0x00],
                ] {
                    let mut v = b.clone();
                    v.extend_from_slice(&catches);
                    out.push(v);
                }
            }
            out
        }
        Kind::MemArg => mem_arg_variants(natural),
        Kind::MemArgLane => pairs(&mem_arg_variants(natural), &lane(lanes(o))),
        Kind::Lane => lane(lanes(o)),
        Kind::I32 => i32_variants(),
        Kind::I64 => i64_variants(),
        Kind::F32 => vec![
            1.5f32.to_bits().to_le_bytes().to_vec(),
            0x7FC0_0001u32.to_le_bytes().to_vec(),
        ],
        Kind::F64 => vec![
            (-2.25f64).to_bits().to_le_bytes().to_vec(),
            0x7FF0_0000_0000_0002u64.to_le_bytes().to_vec(),
        ],
        Kind::V128 => vec![(0..16).collect(), vec![0xFF; 16]],
        Kind::Shuffle => vec![(0..16).collect(), (16..32).rev().collect()],
        Kind::HeapType | Kind::NullHeapType => heap_variants(),
        Kind::Fence => vec![vec![0x00]],
        Kind::BrOnCast => {
            let mut out = Vec::new();
            for flags in 0..4u8 {
                for (l, a, b) in [
                    (vec![0], vec![0x6E], vec![0x6C]),
                    (vec![0x80, 0x01], vec![0x05], vec![0x81, 0x00]),
                ] {
                    let mut v = vec![flags];
                    v.extend(l);
                    v.extend(a);
                    v.extend(b);
                    out.push(v);
                }
            }
            out
        }
    }
}

/// Every opcode, with each of its representative immediates (and a
/// prefixed opcode's number padded).
fn every_instruction() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for o in Opcode::all() {
        let widths: &[usize] = if o.prefix() == 0 { &[1] } else { &[0, 5] };
        for &w in widths {
            let w = if w == 0 {
                leb_width_unsigned(u64::from(o.code()))
            } else {
                w
            };
            for imm in immediates(o) {
                let mut b = opcode_bytes(o, w);
                b.extend_from_slice(&imm);
                out.push(b);
            }
        }
    }
    out
}

/// Each number field a reference to the image's address, its value: a
/// relocation's.
struct Relocated;

impl Symbolizer for Relocated {
    fn number(&self, _: u64, value: i64) -> Option<Reference> {
        Some(Reference::address(Referent::Image, value))
    }

    fn address(&self, address: u64) -> Reference {
        Numeric.address(address)
    }
}

/// `bytes`' instruction, its machine instruction by `symbols`, encodes
/// back to `bytes` resolved by `Numeric`, and its fixups patched give
/// the same.
fn exact_with<S: Symbolizer>(
    cx: &Context,
    bytes: &[u8],
    place: u64,
    symbols: &S,
) -> MachineInstruction {
    let i = Wasm.decode(cx, bytes, place).unwrap();
    let m = Wasm.machine_instruction(cx, &i, place, symbols);
    let mut out = vec![0; m.len()];
    let mut fx = Vec::new();
    let e = Wasm
        .encode(cx, &m, place, &Numeric, &mut out, |f| fx.push(f))
        .unwrap_or_else(|e| panic!("{bytes:02x?}: {e}"));
    assert_eq!(out, &bytes[..i.len()], "{m:?}");
    assert!(fx.is_empty(), "{bytes:02x?}: {fx:?}");
    assert_eq!(e.len(), i.len());
    let mut unresolved = vec![0; m.len()];
    Wasm.encode(cx, &m, place, &Unresolved, &mut unresolved, |f| fx.push(f))
        .unwrap();
    for f in &fx {
        Wasm.patch(
            f,
            place,
            Numeric.value(&f.reference).unwrap(),
            &mut unresolved,
        )
        .unwrap();
    }
    assert_eq!(unresolved, &bytes[..i.len()], "{m:?}: fixups {fx:?}");
    m
}

#[test]
fn sizes() {
    assert_eq!(size_of::<EncodedInstruction>(), 36);
    assert_eq!(size_of::<MachineInstruction>(), 88);
    assert_eq!(size_of::<Field>(), 2);
}

#[test]
fn every_opcode_round_trips() {
    let cx = Context::default();
    let all = every_instruction();
    let mut decoded = 0;
    let mut rejected = Vec::new();
    for bytes in &all {
        let Ok(i) = Wasm.decode(&cx, bytes, 0x100) else {
            rejected.push(bytes.clone());
            continue;
        };
        assert_eq!(i.len(), bytes.len(), "{bytes:02x?}");
        decoded += 1;
        // Exactly, numbers as numbers and as relocations.
        exact(&Wasm, &cx, bytes, 0x100).unwrap_or_else(|e| panic!("{bytes:02x?}: {e}"));
        moved(&Wasm, &cx, bytes, 0x100, 0x9000).unwrap_or_else(|e| panic!("{bytes:02x?}: {e}"));
        exact_with(&cx, bytes, 0x100, &Numeric);
        let relocated = exact_with(&cx, bytes, 0x100, &Relocated);
        // Canonically: the operands built again, and their fixups.
        let m = Wasm.machine_instruction(&cx, &i, 0x100, &Numeric);
        let c = MachineInstruction::new(m.opcode(), &m.operands())
            .unwrap_or_else(|e| panic!("{bytes:02x?}: {m:?}: {e}"));
        assert_eq!(c.operands(), m.operands(), "{bytes:02x?}");
        assert!(c.len() <= m.len(), "{bytes:02x?}: {c:?}");
        assert_eq!(c.encoding(), Encoding::default(), "{c:?}");
        canonical(&Wasm, &cx, &c, 0x100).unwrap_or_else(|e| panic!("{bytes:02x?}: {e}"));
        fixups(&Wasm, &cx, &c, 0x100).unwrap_or_else(|e| panic!("{bytes:02x?}: {e}"));
        // The encoding taken back to the decoded bytes.
        let mut back = c.clone();
        back.set_encoding(&m.encoding());
        assert_eq!(back.bytes(), &bytes[..], "{m:?} {:?}", m.encoding());
        // With relocations: canonically padded, and resolved again.
        let cr = MachineInstruction::new(relocated.opcode(), &relocated.operands())
            .unwrap_or_else(|e| panic!("{bytes:02x?}: {relocated:?}: {e}"));
        assert_eq!(cr.operands(), relocated.operands());
        if let Err(e) = fixups(&Wasm, &cx, &cr, 0x100) {
            // (A relocation's value past the padded field's 5 bytes: a
            // 64-bit memory's offset. Its own width holds it.)
            assert_eq!(
                e,
                Mismatch::Encode(EncodeError::OutOfRange { operand: 2 }),
                "{bytes:02x?}"
            );
            let mut wide = cr.clone();
            wide.set_encoding(&relocated.encoding());
            fixups(&Wasm, &cx, &wide, 0x100).unwrap_or_else(|e| panic!("{bytes:02x?}: {e}"));
        }
    }
    std::println!(
        "{} opcodes, {} instructions, {decoded} decoded",
        Opcode::all().count(),
        all.len()
    );
    // Only the alignments past what a memory access takes, an
    // `i32.const`'s or alignment's LEB128s whose padding isn't
    // sign-or-zero, ... none are generated: every one decodes.
    assert!(
        rejected.is_empty(),
        "{} rejected, e.g. {:02x?}",
        rejected.len(),
        &rejected[..rejected.len().min(8)]
    );
}

#[test]
fn every_leb_width() {
    let cx = Context::default();
    // An index: each width it may have.
    for v in [0u64, 1, 127, 128, 16383, 16384, u64::from(u32::MAX)] {
        for w in leb_width_unsigned(v)..=5 {
            let mut b = vec![0x10];
            uleb(v, w, &mut b);
            exact(&Wasm, &cx, &b, 0).unwrap();
            let m = exact_with(&cx, &b, 0, &Numeric);
            assert_eq!(
                m.operands(),
                [MachineOperand::from(Referent::Function(FunctionIndex(
                    v as u32
                )))]
            );
            let canonical_width = leb_width_unsigned(v);
            let e = m.encoding();
            assert_eq!(
                e.width(0)[0] as usize,
                if w == canonical_width { 0 } else { w }
            );
            // Every width, chosen.
            for to in canonical_width..=5 {
                let mut e = Encoding::default();
                e.set_width(0, [to as u8, 0]);
                let mut c = m.clone();
                c.set_encoding(&e);
                assert_eq!(c.len(), 1 + to);
            }
        }
    }
    // A constant: each signed width.
    for v in [
        0i64,
        -1,
        63,
        64,
        -64,
        -65,
        i64::from(i32::MIN),
        i64::from(i32::MAX),
    ] {
        for w in leb_width_signed(v)..=5 {
            let mut b = vec![0x41];
            sleb(v, w, &mut b);
            exact(&Wasm, &cx, &b, 0).unwrap();
            exact_with(&cx, &b, 0, &Relocated);
        }
    }
    for v in [0i64, -1, i64::MIN, i64::MAX, 1 << 50] {
        for w in leb_width_signed(v)..=10 {
            let mut b = vec![0x42];
            sleb(v, w, &mut b);
            exact(&Wasm, &cx, &b, 0).unwrap();
            exact_with(&cx, &b, 0, &Relocated);
        }
    }
    // A memory offset, to 64 bits.
    for v in [0u64, 300, u64::from(u32::MAX), 1 << 40, u64::MAX] {
        for w in leb_width_unsigned(v)..=10 {
            let mut b = vec![0x28, 0x02];
            uleb(v, w, &mut b);
            exact(&Wasm, &cx, &b, 0).unwrap();
            exact_with(&cx, &b, 0, &Relocated);
        }
    }
    // Too wide, or a 5th byte's unused bits set: not an instruction.
    assert!(
        Wasm.decode(&cx, &[0x10, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00], 0)
            .is_err()
    );
    assert!(
        Wasm.decode(&cx, &[0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x1F], 0)
            .is_err()
    );
    assert!(
        Wasm.decode(&cx, &[0x41, 0xFF, 0xFF, 0xFF, 0xFF, 0x4F], 0)
            .is_err()
    );
}

#[test]
fn references_are_typed() {
    let cx = Context::default();
    let m = |b: &[u8]| {
        let i = Wasm.decode(&cx, b, 0).unwrap();
        Wasm.machine_instruction(&cx, &i, 0, &Numeric).operands()
    };
    use turbonop_isa::{
        DataSegmentIndex, ElementSegmentIndex, FieldIndex, GlobalIndex, LocalIndex, MemoryIndex,
        TableIndex,
    };
    let r = |r: Referent| MachineOperand::from(r);
    assert_eq!(m(&[0x10, 0x05]), [r(Referent::Function(FunctionIndex(5)))]);
    assert_eq!(
        m(&[0x11, 0x02, 0x01]),
        [
            r(Referent::Type(TypeIndex(2))),
            r(Referent::Table(TableIndex(1)))
        ]
    );
    assert_eq!(m(&[0x20, 0x03]), [r(Referent::Local(LocalIndex(3)))]);
    assert_eq!(m(&[0x23, 0x01]), [r(Referent::Global(GlobalIndex(1)))]);
    assert_eq!(m(&[0x08, 0x04]), [r(Referent::Tag(TagIndex(4)))]);
    assert_eq!(
        m(&[0xFC, 0x08, 0x03, 0x01]),
        [
            r(Referent::DataSegment(DataSegmentIndex(3))),
            r(Referent::Memory(MemoryIndex(1)))
        ]
    );
    assert_eq!(
        m(&[0xFC, 0x0C, 0x02, 0x00]),
        [
            r(Referent::ElementSegment(ElementSegmentIndex(2))),
            r(Referent::Table(TableIndex(0)))
        ]
    );
    assert_eq!(
        m(&[0xFB, 0x02, 0x04, 0x01]),
        [
            r(Referent::Type(TypeIndex(4))),
            r(Referent::Field(FieldIndex(1)))
        ]
    );
    assert_eq!(
        m(&[0x1F, 0x40, 0x01, 0x00, 0x02, 0x00]),
        [
            MachineOperand::Block(BlockType::Empty),
            MachineOperand::Catch(CatchClause::Catch {
                tag: Reference::index(Referent::Tag(TagIndex(2))),
                depth: 0
            })
        ]
    );
    assert_eq!(m(&[0x41, 0x7B]), [MachineOperand::Immediate(-5)]);
    assert_eq!(
        m(&[0x28, 0x02, 0x10]),
        [
            MachineOperand::Alignment(2),
            MachineOperand::Reference(Reference::index(Referent::Memory(MemoryIndex(0)))),
            MachineOperand::Offset(16)
        ]
    );
    // A reference of another space isn't an index there.
    assert!(
        MachineInstruction::new(
            Opcode::new(0, 0x10).unwrap(),
            &[r(Referent::Global(GlobalIndex(1)))]
        )
        .is_err()
    );
    // Built: `select (result i32 (ref null 3))`.
    let s = MachineInstruction::new(
        Opcode::new(0, 0x1C).unwrap(),
        &[
            ValType::I32.into(),
            ValType::Ref {
                nullable: true,
                heap: HeapType::Index(3),
            }
            .into(),
        ],
    )
    .unwrap();
    assert_eq!(s.bytes(), [0x1C, 0x02, 0x7F, 0x63, 0x03]);
}

#[test]
fn a_relocation_is_held_padded() {
    let cx = Context::default();
    // `call` of a symbol, unresolved: its field padded, a fixup.
    let symbol = Reference::address(Referent::Image, 0x4000);
    let mut m = MachineInstruction::new(
        Opcode::new(0, 0x10).unwrap(),
        &[MachineOperand::Reference(Reference::index(
            Referent::Function(FunctionIndex(1)),
        ))],
    )
    .unwrap();
    assert_eq!(m.bytes(), [0x10, 0x01]);
    // An object's function: a symbol's index, the linker's to give.
    let function = Reference::address(Referent::Symbol(turbonop_isa::SymbolId(7)), 0);
    m.set_operand(0, MachineOperand::Reference(function))
        .unwrap();
    assert_eq!(m.bytes(), [0x10, 0x80, 0x80, 0x80, 0x80, 0x00]);
    let mut out = [0; 6];
    let mut fx = Vec::new();
    Wasm.encode(&cx, &m, 0, &Numeric, &mut out, |f| fx.push(f))
        .unwrap();
    assert_eq!(fx.len(), 1);
    assert_eq!(fx[0].field, Field::Unsigned32 { width: 5 });
    assert_eq!(fx[0].reference, function);
    // An index of another space isn't a function.
    m.set_operand(0, Referent::Type(TypeIndex(1)).into())
        .unwrap_err();
    // A constant's address.
    let mut c = MachineInstruction::new(
        Opcode::new(0, 0x41).unwrap(),
        &[MachineOperand::Immediate(1)],
    )
    .unwrap();
    assert_eq!(c.bytes(), [0x41, 0x01]);
    c.set_operand(0, MachineOperand::Reference(symbol)).unwrap();
    assert_eq!(c.bytes(), [0x41, 0x80, 0x80, 0x80, 0x80, 0x00]);
    fx.clear();
    Wasm.encode(&cx, &c, 0, &Unresolved, &mut out, |f| fx.push(f))
        .unwrap();
    assert_eq!(fx.len(), 1);
    assert_eq!(fx[0].offset, 1);
    assert_eq!(fx[0].field, Field::Signed32 { width: 5 });
    assert_eq!(fx[0].reference, symbol);
    Wasm.encode(&cx, &c, 0, &Numeric, &mut out, |_| panic!())
        .unwrap();
    assert_eq!(out, [0x41, 0x80, 0x80, 0x81, 0x80, 0x00]);
    // A function with an addend is held too.
    let mut f = Reference::index(Referent::Function(FunctionIndex(3)));
    f.addend = 2;
    m.set_operand(0, MachineOperand::Reference(f)).unwrap();
    assert_eq!(m.bytes(), [0x10, 0x80, 0x80, 0x80, 0x80, 0x00]);
    Wasm.encode(&cx, &m, 0, &Unresolved, &mut out, |_| panic!())
        .unwrap();
    assert_eq!(out, [0x10, 0x85, 0x80, 0x80, 0x80, 0x00]);
    // Two relocations: `call_indirect`'s type and table.
    let relocated = exact_with(
        &cx,
        &[
            0x11, 0x82, 0x80, 0x80, 0x80, 0x00, 0x81, 0x80, 0x80, 0x80, 0x00,
        ],
        0,
        &Relocated,
    );
    assert_eq!(relocated.references().count(), 2);
    // A value past its field: out of range.
    c.set_operand(0, MachineOperand::Immediate(1 << 40))
        .unwrap_err();
    let big = Reference::address(Referent::Image, 1 << 40);
    c.set_operand(0, MachineOperand::Reference(big)).unwrap();
    assert!(Wasm.encode(&cx, &c, 0, &Numeric, &mut out, |_| {}).is_err());
}

#[test]
fn a_long_branch_table() {
    // `block` × 40, `br_table` of each, `end` × 40, the function's `end`.
    let mut code = [0x02, 0x40].repeat(40);
    let at = code.len();
    let mut table = vec![0x0E];
    uleb_min(39, &mut table);
    for d in 0..40u64 {
        uleb_min(d, &mut table);
    }
    code.extend_from_slice(&table);
    code.extend(std::iter::repeat_n(0x0B, 41));
    let base = 0x1000;
    let cx = Wasm.context(&code, base);
    let place = base + at as u64;
    let i = Wasm.decode(&cx, &code[at..], place).unwrap();
    assert!(!i.is_whole());
    assert_eq!(i.len(), table.len());
    exact(&Wasm, &cx, &code[at..], place).unwrap();
    let m = exact_with(&cx, &code[at..], place, &Numeric);
    assert_eq!(m.operands().len(), 40);
    assert_eq!(m.operand(39), Some(MachineOperand::Depth(39)));
    let mut targets = Vec::new();
    Wasm.table_targets(&cx, &i, place, &mut |t| targets.push(t));
    assert_eq!(targets.len(), 40);
    // Each label `d` goes to the `end` of the `d`-th block out.
    let end = base + table.len() as u64 + at as u64;
    for (d, t) in targets.iter().enumerate() {
        assert_eq!(*t, end + d as u64);
    }
    // Built from its operands: the same.
    let c = MachineInstruction::new(m.opcode(), &m.operands()).unwrap();
    assert_eq!(c, m);
    // Without its function's context: its head only.
    let none = Context::default();
    let head = Wasm.machine_instruction(&none, &i, place, &Numeric);
    let mut out = vec![0; m.len()];
    assert_eq!(
        Wasm.encode(&none, &head, place, &Numeric, &mut out, |_| {}),
        Err(EncodeError::InvalidOperands)
    );
}

/// Each function body of each of testdata/wasm's modules and objects:
/// every instruction exactly, its relocations references (an object's).
#[test]
fn corpus() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/wasm");
    let mut total = 0usize;
    let mut relocated = 0usize;
    let mut files = 0;
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    names.sort();
    for path in names {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "wasm" && ext != "o" {
            continue;
        }
        let data = std::fs::read(&path).unwrap();
        let module = turbonop_wasm::Module::parse(&data).unwrap();
        files += 1;
        let (count, held) = round_trip_module(&module);
        total += count;
        relocated += held;
    }
    std::println!("{files} files, {total} instructions, {relocated} relocated fields");
    assert!(files >= 10);
    assert!(total > 2000);
    assert!(relocated > 20);
}

/// The code section's relocations, by the offset of each field in the
/// file: a reference for each.
struct Relocations(HashMap<u64, Reference>);

impl Symbolizer for Relocations {
    fn number(&self, at: u64, _: i64) -> Option<Reference> {
        self.0.get(&at).copied()
    }

    fn address(&self, address: u64) -> Reference {
        Numeric.address(address)
    }
}

/// What a relocation's value is: its own number's (an index's),
/// as the object holds it.
struct ObjectValues(HashMap<Reference, i64>);

impl Resolver for ObjectValues {
    fn value(&self, r: &Reference) -> Option<i64> {
        self.0.get(r).copied().or_else(|| r.own_value())
    }
}

fn round_trip_module(module: &turbonop_wasm::Module<'_>) -> (usize, usize) {
    let Some((code_section, code)) = module
        .sections()
        .iter()
        .enumerate()
        .find(|(_, s)| s.id == turbonop_wasm::SECTION_CODE)
    else {
        return (0, 0);
    };
    let code_section = code_section as u32;
    let code_offset = code.contents_offset;
    let mut relocations = HashMap::new();
    let mut values = HashMap::new();
    for (section, rs) in module.relocations() {
        if section != code_section {
            continue;
        }
        for (k, r) in rs.iter().enumerate() {
            // (Each a symbol of its own: what was there, its value.)
            let reference =
                Reference::address(Referent::Symbol(turbonop_isa::SymbolId(k as u32)), 0);
            let at = code_offset + r.offset;
            relocations.insert(at, reference);
            values.insert(reference, 0);
        }
    }
    let symbols = Relocations(relocations);
    let mut count = 0;
    let mut held = 0;
    for f in module.functions() {
        let Some((body_offset, body)) = module.body(&f) else {
            continue;
        };
        let Ok(l) = locals(body) else { continue };
        let code = &body[l.code_start..];
        let base = body_offset + l.code_start as u64;
        let cx = Wasm.context(code, base);
        let mut at = 0;
        while at < code.len() {
            let place = base + at as u64;
            let i = Wasm.decode(&cx, &code[at..], place).unwrap();
            let len = i.len();
            let m = Wasm.machine_instruction(&cx, &i, place, &symbols);
            // The value each holds is what the bytes held.
            let mut v = values.clone();
            let mut probe = vec![0; len];
            let mut fixups = Vec::new();
            Wasm.encode(&cx, &m, place, &Unresolved, &mut probe, |f| fixups.push(f))
                .unwrap();
            for f in &fixups {
                let field = &code[at + f.offset as usize..];
                v.insert(f.reference, read_field(f.field, field));
                held += 1;
            }
            let mut out = vec![0; len];
            Wasm.encode(&cx, &m, place, &ObjectValues(v), &mut out, |f| {
                panic!("{f:?}")
            })
            .unwrap();
            assert_eq!(out, &code[at..at + len], "{m:?}");
            exact(&Wasm, &cx, &code[at..], place).unwrap();
            count += 1;
            at += len;
        }
    }
    (count, held)
}

/// The value of a LEB128 field.
fn read_field(field: Field, bytes: &[u8]) -> i64 {
    let signed = matches!(field, Field::Signed32 { .. } | Field::Signed64 { .. });
    let mut v: i64 = 0;
    let mut shift = 0;
    for &b in &bytes[..field.width() as usize] {
        v |= i64::from(b & 0x7F) << shift;
        shift += 7;
    }
    if signed && shift < 64 && bytes[field.width() as usize - 1] & 0x40 != 0 {
        v |= -1i64 << shift;
    }
    if matches!(field, Field::Signed32 { .. }) {
        i64::from(v as i32)
    } else {
        v
    }
}

#[test]
fn flow_and_context() {
    use turbonop_isa::{ControlFlow, FlowKind, Target};
    let code = [
        0x02, 0x40, // 0: block
        0x03, 0x40, // 2: loop
        0x41, 0x00, // 4: i32.const 0
        0x0D, 0x00, // 6: br_if 0 (the loop)
        0x41, 0x01, // 8: i32.const 1
        0x04, 0x40, // 10: if
        0x0C, 0x02, // 12: br 2 (the block)
        0x05, // 14: else
        0x0C, 0x03, // 15: br 3 (the function)
        0x0B, // 17: end (if)
        0x0B, // 18: end (loop)
        0x0B, // 19: end (block)
        0x10, 0x04, // 20: call 4
        0x0F, // 22: return
        0x00, // 23: unreachable
        0x0B, // 24: end (the function)
    ];
    let base = 0x500;
    let cx = Wasm.context(&code, base);
    let flow = |at: u64| {
        let i = Wasm.decode(&cx, &code[at as usize..], base + at).unwrap();
        Wasm.flow(&cx, &i, base + at)
    };
    let jump = |to: u64| ControlFlow::new(FlowKind::Jump, Target::Direct(base + to));
    assert_eq!(flow(0), ControlFlow::NEXT);
    assert_eq!(flow(6), jump(2).when(true));
    assert_eq!(flow(10), jump(15).when(true));
    assert_eq!(flow(12), jump(19));
    assert_eq!(flow(14), jump(17));
    assert_eq!(flow(15), jump(24));
    assert_eq!(flow(17), ControlFlow::NEXT);
    assert_eq!(flow(20), ControlFlow::new(FlowKind::Call, Target::None));
    assert_eq!(flow(22), ControlFlow::RETURN);
    assert_eq!(flow(23), ControlFlow::TRAP);
    assert_eq!(flow(24), ControlFlow::RETURN);
    assert_eq!(cx.function_end(), Some(base + 24));
    // Every instruction: exactly.
    let mut at = 0;
    while at < code.len() {
        exact(&Wasm, &cx, &code[at..], base + at as u64).unwrap();
        at += Wasm.decode(&cx, &code[at..], 0).unwrap().len();
    }
}
