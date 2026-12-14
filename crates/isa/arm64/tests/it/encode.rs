//! The encoder: round trips over a sample of every word, machine
//! instructions built by hand (every kind of operand), references and
//! their fixups, symbolizing, and errors. (`examples/roundtrip_all.rs`
//! checks all 2^32 words.)

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use turbonop_arm64::{
    AddressingMode, Arm64, Arrangement, Condition, Element, Field, MachineInstruction,
    MachineOperand as M, MemoryOperand, Opcode, Predication, Register, RegisterList,
    RegisterOperand, ShiftKind, SystemRegister, ZaSlice, names, opcodes,
};
use turbonop_isa::testing::{self, Mismatch};
use turbonop_isa::{
    Encode, EncodeError, Fixup, Isa, Label, Lengths, Numeric, Part, Reference, Referent, Resolver,
    SymbolId, Symbolizer, Unresolved,
};

/// Where hand-built instructions are encoded.
const PLACE: u64 = 0x40_1000;

/// Every `STRIDE`th word: about a million, of which some 420,000 decode.
const STRIDE: u64 = 4099;

#[allow(clippy::cast_possible_truncation, reason = "words of the 32-bit space")]
#[test]
fn sampled_words_round_trip() {
    let decoded = AtomicU64::new(0);
    let failures = Mutex::new(Vec::new());
    let next = AtomicU64::new(0);
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let first = next.fetch_add(1 << 24, Ordering::Relaxed);
                    if first >= 1 << 32 {
                        break;
                    }
                    let mut w = first.div_ceil(STRIDE) * STRIDE;
                    while w < first + (1 << 24) {
                        let bytes = (w as u32).to_le_bytes();
                        if turbonop_arm64::decode(w as u32).is_ok() {
                            decoded.fetch_add(1, Ordering::Relaxed);
                            let exact = testing::exact(&Arm64, &(), &bytes, PLACE);
                            let moved = match testing::moved(
                                &Arm64,
                                &(),
                                &bytes,
                                PLACE,
                                PLACE + 0x8_0000,
                            ) {
                                Err(Mismatch::Encode(EncodeError::OutOfRange { .. })) => Ok(()),
                                r => r,
                            };
                            if let Err(e) = exact.and(moved) {
                                let mut f = failures.lock().unwrap();
                                if f.len() < 20 {
                                    f.push(format!("{w:08x}: {e}"));
                                }
                            }
                        }
                        w += STRIDE;
                    }
                }
            });
        }
    });
    let failures = failures.into_inner().unwrap();
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(decoded.load(Ordering::Relaxed) > 400_000);
}

fn x(n: u8) -> M {
    Register::X(n).into()
}

fn m(opcode: Opcode, operands: &[M]) -> MachineInstruction {
    MachineInstruction::new(opcode, operands).unwrap_or_else(|e| panic!("{}: {e}", opcode.name()))
}

fn encode_with<R: Resolver>(
    i: &MachineInstruction,
    resolver: &R,
) -> Result<(u32, Vec<Fixup<Field>>), EncodeError> {
    let mut out = [0u8; 4];
    let mut fixups = Vec::new();
    Arm64.encode(&(), i, PLACE, resolver, &mut out, |f| fixups.push(f))?;
    Ok((u32::from_le_bytes(out), fixups))
}

fn encode(i: &MachineInstruction) -> Result<u32, EncodeError> {
    encode_with(i, &Numeric).map(|e| e.0)
}

/// Built and encoded: what can't be says why, as it is built or encoded.
fn built(opcode: Opcode, operands: &[M]) -> Result<u32, EncodeError> {
    encode(&MachineInstruction::new(opcode, operands)?)
}

/// An address in the image (as [`Numeric`] symbolizes and resolves them).
#[allow(clippy::cast_possible_wrap, reason = "addresses' bits")]
fn image(address: u64) -> Reference {
    Reference::address(Referent::Image, address as i64)
}

fn vector(r: Register, lanes: u8, element: Element) -> M {
    RegisterOperand::new(r)
        .with_arrangement(Arrangement::new(lanes, element))
        .into()
}

/// Built by hand, each kind of operand: encodes as llvm-mc encodes it,
/// decodes back to itself, and (where it has references) its fixups say
/// where their bits are.
#[test]
fn built_by_hand() {
    use ShiftKind::Lsl;
    let near = image(PLACE + 0x40);
    let page = image((PLACE & !0xFFF) + 0x5000).part(Part::Page);
    let cases: Vec<(MachineInstruction, u32)> = vec![
        (
            m(
                opcodes::ADD_64_ADDSUB_SHIFT,
                &[x(0), x(1), x(2), M::Shift(Lsl, 3)],
            ),
            0x8b02_0c20,
        ),
        (
            m(
                opcodes::ADD_64_ADDSUB_IMM,
                &[x(0), x(1), M::Immediate(12), M::Shift(Lsl, 0)],
            ),
            0x9100_3020,
        ),
        (
            m(
                opcodes::MOV_MOVZ_64_MOVEWIDE,
                &[x(0), M::Immediate(0x1234_0000)],
            ),
            0xd2a2_4680,
        ),
        (
            m(
                opcodes::MOVK_64_MOVEWIDE,
                &[x(0), M::Immediate(0x5678), M::Shift(Lsl, 0)],
            ),
            0xf28a_cf00,
        ),
        (
            m(
                opcodes::CSEL_64_CONDSEL,
                &[x(0), x(1), x(2), Condition::Eq.into()],
            ),
            0x9a82_0020,
        ),
        (
            m(
                opcodes::LDR_64_LDST_POS,
                &[x(0), MemoryOperand::offset(Register::X(1), 8).into()],
            ),
            0xf940_0420,
        ),
        (
            m(
                opcodes::LDR_64_LDST_IMMPOST,
                &[x(0), MemoryOperand::post_index(Register::X(1), 8).into()],
            ),
            0xf840_8420,
        ),
        (
            m(
                opcodes::LDR_64_LDST_IMMPRE,
                &[x(0), MemoryOperand::pre_index(Register::X(1), 8).into()],
            ),
            0xf840_8c20,
        ),
        (
            m(
                opcodes::LDR_64_LDST_REGOFF,
                &[
                    x(0),
                    MemoryOperand::indexed(Register::X(1), Register::X(2), Some((Lsl, 3))).into(),
                ],
            ),
            0xf862_7820,
        ),
        (
            m(opcodes::DMB_BO_BARRIERS, &[names::ISH.into()]),
            0xd503_3bbf,
        ),
        (
            m(
                opcodes::MRS_RS_SYSTEMMOVE,
                &[
                    x(0),
                    SystemRegister {
                        op0: 3,
                        op1: 3,
                        crn: 13,
                        crm: 0,
                        op2: 2,
                    }
                    .into(),
                ],
            ),
            0xd53b_d040,
        ),
        (
            m(
                opcodes::PRFM_P_LDST_POS,
                &[
                    names::PLDL1KEEP.into(),
                    MemoryOperand::offset(Register::X(0), 0).into(),
                ],
            ),
            0xf980_0000,
        ),
        (
            m(
                opcodes::FMOV_D_FLOATIMM,
                &[Register::D(0).into(), M::float(1.5)],
            ),
            0x1e6f_1000,
        ),
        (
            m(
                opcodes::LD1_ASISDLSE_R2_2V,
                &[
                    RegisterList::new(Register::V(0), 2, Some(Arrangement::new(16, Element::B)))
                        .into(),
                    MemoryOperand::offset(Register::X(0), 0).into(),
                ],
            ),
            0x4c40_a000,
        ),
        (
            m(
                opcodes::CNTD_R_S,
                &[x(0), names::ALL.into(), M::Multiplier(4)],
            ),
            0x04e3_e3e0,
        ),
        (m(opcodes::ZERO_ZA_I, &[M::ZaTiles(0xFF)]), 0xc008_00ff),
        (
            m(
                opcodes::MOV_ZA_P_RZ_B_MOVA_ZA_P_RZ_B,
                &[
                    ZaSlice {
                        tile: Some(0),
                        element: Some(Element::B),
                        vertical: Some(false),
                        index: Register::W(12),
                        offset: 0,
                        last: None,
                        vgx: 0,
                    }
                    .into(),
                    RegisterOperand::new(Register::P(0))
                        .with_predication(Predication::Merging)
                        .into(),
                    vector(Register::Z(0), 0, Element::B),
                ],
            ),
            0xc000_0000,
        ),
        (
            m(
                opcodes::ADD_Z_ZZ,
                &[
                    vector(Register::Z(0), 0, Element::D),
                    vector(Register::Z(1), 0, Element::D),
                    vector(Register::Z(2), 0, Element::D),
                ],
            ),
            0x04e2_0020,
        ),
        (
            m(opcodes::AND_64_LOG_IMM, &[x(0), x(1), M::Immediate(0xFF)]),
            0x9240_1c20,
        ),
        (m(opcodes::BTI_HB_HINTS, &[names::C.into()]), 0xd503_245f),
        (m(opcodes::RET_64R_BRANCH_REG, &[x(30)]), 0xd65f_03c0),
        (m(opcodes::NOP_HI_HINTS, &[]), 0xd503_201f),
        (m(opcodes::B_ONLY_BRANCH_IMM, &[near.into()]), 0x1400_0010),
        (m(opcodes::BL_ONLY_BRANCH_IMM, &[near.into()]), 0x9400_0010),
        (
            m(
                opcodes::B_ONLY_CONDBRANCH,
                &[near.into(), Condition::Eq.into()],
            ),
            0x5400_0200,
        ),
        (
            m(opcodes::CBZ_64_COMPBRANCH, &[x(0), near.into()]),
            0xb400_0200,
        ),
        // (Bit 3 of a W register: a bit below 32 is of W.)
        (
            m(
                opcodes::TBZ_ONLY_TESTBRANCH,
                &[Register::W(0).into(), M::Immediate(3), near.into()],
            ),
            0x3618_0200,
        ),
        (
            m(opcodes::ADR_ONLY_PCRELADDR, &[x(0), near.into()]),
            0x1000_0200,
        ),
        (
            m(opcodes::ADRP_ONLY_PCRELADDR, &[x(0), page.into()]),
            0xb000_0020,
        ),
        (
            m(opcodes::LDR_64_LOADLIT, &[x(0), near.into()]),
            0x5800_0200,
        ),
    ];
    for (i, word) in &cases {
        let name = i.opcode().name();
        assert_eq!(encode(i), Ok(*word), "{name}: {i:?}");
        testing::canonical(&Arm64, &(), i, PLACE).unwrap_or_else(|e| panic!("{name}: {e}"));
        testing::fixups(&Arm64, &(), i, PLACE).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(Arm64.lengths(&(), i), Lengths::exactly(4));
    }
}

/// What a symbol resolves to, as the resolver of a linked image would say.
struct Symbols;

/// Symbol 1's address (in reach of an ADR at [`PLACE`]).
const SYMBOL: i64 = 0x40_5678;

impl Resolver for Symbols {
    fn value(&self, r: &Reference) -> Option<i64> {
        match r.referent {
            Referent::Symbol(SymbolId(1)) => Some(SYMBOL + r.addend),
            #[allow(clippy::cast_possible_wrap, reason = "addresses' bits")]
            Referent::Label(Label(7)) => Some(PLACE as i64 + 0x100 + r.addend),
            _ => None,
        }
    }
}

/// Encoded with nothing resolved, each reference is a fixup at its field
/// (an absolute one even when it resolves); patching in the values gives
/// what encoding with them resolved gives.
#[test]
fn references_and_fixups() {
    use ShiftKind::Lsl;
    let symbol = Reference::address(Referent::Symbol(SymbolId(1)), 0x10);
    let low = symbol.part(Part::PageOffset);
    let group = |shift: u8| {
        symbol.part(Part::Bits {
            shift,
            width: 16,
            adjusted: false,
            checked: false,
        })
    };
    let label = Reference::to(Label(7));
    let cases = [
        (
            m(opcodes::BL_ONLY_BRANCH_IMM, &[label.into()]),
            Field::Branch26,
        ),
        (
            m(
                opcodes::B_ONLY_CONDBRANCH,
                &[label.into(), Condition::Ne.into()],
            ),
            Field::Branch19,
        ),
        (
            m(
                opcodes::TBZ_ONLY_TESTBRANCH,
                &[x(1), M::Immediate(35), label.into()],
            ),
            Field::Branch14,
        ),
        (
            m(opcodes::ADR_ONLY_PCRELADDR, &[x(0), symbol.into()]),
            Field::Adr21,
        ),
        (
            m(
                opcodes::ADRP_ONLY_PCRELADDR,
                &[x(0), symbol.part(Part::Page).into()],
            ),
            Field::Page21,
        ),
        (
            m(
                opcodes::ADD_64_ADDSUB_IMM,
                &[x(0), x(0), M::Reference(low), M::Shift(Lsl, 0)],
            ),
            Field::Low12 { scale: 0 },
        ),
        (
            m(
                opcodes::LDR_64_LDST_POS,
                &[
                    x(1),
                    M::MemoryReference(MemoryOperand::offset(Register::X(0), 0), low),
                ],
            ),
            Field::Low12 { scale: 3 },
        ),
        (
            m(
                opcodes::MOVZ_64_MOVEWIDE,
                &[x(0), M::Reference(group(16)), M::Shift(Lsl, 16)],
            ),
            Field::MoveWide,
        ),
        (
            m(
                opcodes::MOVK_64_MOVEWIDE,
                &[x(0), M::Reference(group(0)), M::Shift(Lsl, 0)],
            ),
            Field::MoveWide,
        ),
    ];
    for (i, field) in &cases {
        let name = i.opcode().name();
        let (resolved, absolute) =
            encode_with(i, &Symbols).unwrap_or_else(|e| panic!("{name}: {e}"));
        let (mut word, fixups) =
            encode_with(i, &Unresolved).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(fixups.len(), 1, "{name}");
        let f = fixups[0];
        assert_eq!(
            (f.offset, f.field, f.operand),
            (0, *field, f.operand),
            "{name}"
        );
        // PC-relative references that resolve are encoded; absolute ones
        // are fixups still.
        let relative = !matches!(field, Field::Low12 { .. } | Field::MoveWide);
        assert_eq!(absolute.len(), usize::from(!relative), "{name}");
        let mut bytes = word.to_le_bytes();
        let value = Symbols.value(&f.reference).unwrap();
        Arm64
            .patch(&f, PLACE, value, &mut bytes)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        word = u32::from_le_bytes(bytes);
        assert_eq!(
            word, resolved,
            "{name}: patched {word:08x}, resolved {resolved:08x}"
        );
    }
    // The values, as llvm-mc encodes them (bl to +0x100; add :lo12: of
    // 0x405688; movz's :abs_g1:, 0x40).
    assert_eq!(encode_with(&cases[0].0, &Symbols).unwrap().0, 0x9400_0040);
    assert_eq!(encode_with(&cases[5].0, &Symbols).unwrap().0, 0x911a_2000);
    assert_eq!(encode_with(&cases[7].0, &Symbols).unwrap().0, 0xd2a0_0800);
}

/// A symbolizer that knows the relocations of an object: a reference at
/// the instruction makes its field's number one.
#[test]
fn symbolized() {
    struct Relocated;
    impl Symbolizer for Relocated {
        fn number(&self, at: u64, value: i64) -> Option<Reference> {
            (at == PLACE).then(|| Reference::address(Referent::Symbol(SymbolId(3)), value))
        }
        #[allow(clippy::cast_possible_wrap, reason = "addresses' bits")]
        fn address(&self, address: u64) -> Reference {
            image(address)
        }
    }
    let machine = |word: u32, place: u64| {
        let i = Arm64.decode(&(), &word.to_le_bytes(), place).unwrap();
        Arm64.machine_instruction(&(), &i, place, &Relocated)
    };
    let sym = |v: i64| Reference::address(Referent::Symbol(SymbolId(3)), v);
    // bl: its distance is the relocation's addend.
    assert_eq!(
        machine(0x9400_0000, PLACE).operands(),
        &[M::Address(sym(0))]
    );
    // Elsewhere, the address's.
    assert_eq!(
        machine(0x9400_0010, PLACE + 4).operands(),
        &[M::Address(image(PLACE + 0x44))]
    );
    // adrp: a page.
    assert_eq!(
        machine(0x9000_0000, PLACE).operands(),
        &[x(0), M::Address(sym(0).part(Part::Page))]
    );
    // add's immediate, a load's offset.
    assert_eq!(
        machine(0x9100_3020, PLACE).operands(),
        &[
            x(0),
            x(1),
            M::Reference(sym(12)),
            M::Shift(ShiftKind::Lsl, 0)
        ]
    );
    assert_eq!(
        machine(0xf940_0420, PLACE).operands(),
        &[
            x(0),
            // (The offset is the reference's: the operand's reads as 0.)
            M::MemoryReference(MemoryOperand::offset(Register::X(1), 0), sym(8))
        ]
    );
    // Not a relocatable field: a number.
    assert_eq!(
        machine(0x9240_1c20, PLACE).operands(),
        &[x(0), x(1), M::Immediate(0xFF)]
    );
}

/// What can't be encoded says why.
#[test]
fn errors_say_why() {
    use ShiftKind::Lsl;
    let far = image(PLACE + 0x1000_0000);
    assert_eq!(
        built(opcodes::B_ONLY_BRANCH_IMM, &[far.into()]),
        Err(EncodeError::OutOfRange { operand: 0 })
    );
    assert_eq!(
        built(opcodes::B_ONLY_BRANCH_IMM, &[image(PLACE + 2).into()]),
        Err(EncodeError::Misaligned { operand: 0 })
    );
    assert_eq!(
        built(
            opcodes::ADD_64_ADDSUB_IMM,
            &[x(0), x(1), M::Immediate(0x1000), M::Shift(Lsl, 0)]
        ),
        Err(EncodeError::OutOfRange { operand: 2 })
    );
    assert_eq!(
        built(
            opcodes::LDR_64_LDST_POS,
            &[x(0), MemoryOperand::offset(Register::X(1), 3).into()]
        ),
        Err(EncodeError::Misaligned { operand: 1 })
    );
    assert_eq!(
        built(
            opcodes::LDR_64_LDST_POS,
            &[
                x(0),
                MemoryOperand::offset(Register::X(1), 0x10_0000).into()
            ]
        ),
        Err(EncodeError::OutOfRange { operand: 1 })
    );
    // The zero register where only SP can be, a register of the wrong
    // file, a shift the form doesn't have.
    assert_eq!(
        built(
            opcodes::ADD_64_ADDSUB_IMM,
            &[
                Register::Xzr.into(),
                x(1),
                M::Immediate(1),
                M::Shift(Lsl, 0)
            ]
        ),
        Err(EncodeError::InvalidOperands)
    );
    assert_eq!(
        built(
            opcodes::ADD_64_ADDSUB_SHIFT,
            &[Register::W(0).into(), x(1), x(2), M::Shift(Lsl, 0)]
        ),
        Err(EncodeError::InvalidOperands)
    );
    assert_eq!(
        built(
            opcodes::ADD_64_ADDSUB_SHIFT,
            &[x(0), x(1), x(2), M::Shift(ShiftKind::Ror, 0)]
        ),
        Err(EncodeError::InvalidOperands)
    );
    // Not a logical immediate.
    assert_eq!(
        built(opcodes::AND_64_LOG_IMM, &[x(0), x(1), M::Immediate(0)]),
        Err(EncodeError::OutOfRange { operand: 2 })
    );
    // Kinds no encoding of the opcode takes.
    assert_eq!(
        MachineInstruction::new(opcodes::ADD_64_ADDSUB_SHIFT, &[x(0), M::Immediate(1)]),
        Err(EncodeError::InvalidOperands)
    );
    assert_eq!(
        MachineInstruction::new(opcodes::B_ONLY_BRANCH_IMM, &[M::Immediate(4)]),
        Err(EncodeError::InvalidOperands)
    );
    // A reference whose part the field can't hold: adrp's is a page, a
    // branch's whole.
    assert_eq!(
        built(opcodes::ADRP_ONLY_PCRELADDR, &[x(0), image(PLACE).into()]),
        Err(EncodeError::InvalidOperands)
    );
    assert_eq!(
        built(
            opcodes::B_ONLY_BRANCH_IMM,
            &[image(PLACE).part(Part::Page).into()]
        ),
        Err(EncodeError::InvalidOperands)
    );
    assert_eq!(
        built(
            opcodes::B_ONLY_BRANCH_IMM,
            &[Reference::index(Referent::Symbol(SymbolId(1))).into()]
        ),
        Err(EncodeError::InvalidOperands)
    );
    // A second reference.
    let symbol = Reference::address(Referent::Symbol(SymbolId(1)), 0);
    assert_eq!(
        MachineInstruction::new(
            opcodes::UBFM_64M_BITFIELD,
            &[x(0), x(1), M::Reference(symbol), M::Reference(symbol)]
        ),
        Err(EncodeError::InvalidOperands)
    );
    // Too little room.
    let nop = m(opcodes::NOP_HI_HINTS, &[]);
    let mut short = [0u8; 3];
    assert_eq!(
        Arm64.encode(&(), &nop, PLACE, &Numeric, &mut short, |_| {}),
        Err(EncodeError::Truncated { needed: 4 })
    );
}

/// Padding is `nop`s, of whole instructions.
#[test]
fn padding() {
    let mut out = [0u8; 8];
    Arm64.padding(&(), &mut out).unwrap();
    assert_eq!(out, [0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5]);
    assert_eq!(
        Arm64.padding(&(), &mut [0u8; 6]),
        Err(EncodeError::Unsupported)
    );
}

/// Decoded instructions edited (an operand at an extreme, of another kind,
/// a register of another file) don't panic the encoder; and where they
/// encode, they decode to what was encoded.
#[allow(clippy::cast_possible_truncation, reason = "words of the 32-bit space")]
#[test]
fn edits_never_panic() {
    let edits: [fn(&mut M); 6] = [
        |o| {
            if let M::Immediate(v) = o {
                *v = i64::MIN;
            }
        },
        |o| {
            if let M::Immediate(v) = o {
                *v = v.wrapping_add(1);
            }
        },
        |o| {
            if let M::Register(r) = o {
                r.register = Register::Ffr;
            }
        },
        |o| {
            if let M::Memory(mem) = o {
                mem.displacement = i64::MAX;
                mem.mode = AddressingMode::PreIndex;
            }
        },
        |o| *o = M::Name(names::SY),
        |o| *o = M::float(f64::NAN),
    ];
    let mut w = 0u64;
    let mut encoded = 0;
    while w < 1 << 32 {
        let word = w as u32;
        w += 65_537 * 7;
        let Ok(i) = Arm64.decode(&(), &word.to_le_bytes(), PLACE) else {
            continue;
        };
        let original = Arm64.machine_instruction(&(), &i, PLACE, &Numeric);
        for k in 0..original.operands().len() {
            for edit in &edits {
                let mut e = original;
                let mut o = original.operands()[k];
                edit(&mut o);
                if e.set_operand(k, o).is_err() {
                    // (Unchanged.)
                    assert_eq!(e, original);
                    continue;
                }
                if let Ok(word) = encode(&e) {
                    encoded += 1;
                    let back = Arm64.decode(&(), &word.to_le_bytes(), PLACE).unwrap();
                    let back = Arm64.machine_instruction(&(), &back, PLACE, &Numeric);
                    assert_eq!(back.operands(), e.operands(), "{word:08x}");
                }
            }
        }
    }
    assert!(encoded > 0);
}

/// Every opcode, with operands of every kind it takes (other instructions'
/// operands, as decoded), encodes or says why: no panic.
#[allow(clippy::cast_possible_truncation, reason = "words of the 32-bit space")]
#[test]
fn every_opcode_never_panics() {
    // Operands, from a sample of words: two lists of each sequence of
    // kinds.
    let mut pool = Vec::new();
    let mut kinds: std::collections::HashMap<Vec<std::mem::Discriminant<M>>, u32> =
        std::collections::HashMap::new();
    let mut w = 0u64;
    while w < 1 << 32 {
        if let Ok(i) = Arm64.decode(&(), &(w as u32).to_le_bytes(), PLACE) {
            let m = Arm64.machine_instruction(&(), &i, PLACE, &Numeric);
            let n = kinds
                .entry(m.operands().iter().map(std::mem::discriminant).collect())
                .or_default();
            *n += 1;
            if *n <= 2 {
                pool.push(m);
            }
        }
        w += 65_537;
    }
    let mut tried = 0;
    for opcode in Opcode::all() {
        for p in &pool {
            // (Each operand list in turn, and its first operands.)
            for n in [p.operands().len(), p.operands().len().saturating_sub(1)] {
                if let Ok(i) = MachineInstruction::new(opcode, &p.operands()[..n]) {
                    tried += 1;
                    let _ = encode(&i);
                    let _ = encode_with(&i, &Unresolved);
                }
            }
        }
    }
    assert!(tried > 1_000, "{tried}");
}

/// Machine instructions are values of a known size.
#[test]
fn sizes() {
    assert_eq!(size_of::<M>(), 64);
    assert_eq!(size_of::<MachineInstruction>(), 48);
}
