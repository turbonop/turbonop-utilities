//! Words the tables or the generator had wrong (found by the LLVM checks
//! of the decoder and the encoder, tools/arm32/oracle.py and
//! examples/llvm_encode.rs): words that don't decode, how others are
//! written (as llvm-objdump writes them), and what their canonical
//! encodings are (as LLVM's assembler encodes their text). dumpbin
//! (14.44, Thumb only) agrees where it is quoted.

use turbonop_arm32::format::{Targets, format};
use turbonop_arm32::{A32, Context, EncodedInstruction, Encoding, T32, decode_a32, decode_t32};
use turbonop_isa::{Encode, Isa, Numeric, testing};

/// Where instructions are decoded and encoded.
const PLACE: u64 = 0x1000;

/// An instruction set and a word (T32: the first halfword in the top
/// half; T16: the halfword).
#[derive(Clone, Copy, Debug)]
enum Set {
    A32,
    T16,
    T32,
}

fn decode(set: Set, word: u32) -> Option<EncodedInstruction> {
    match set {
        Set::A32 => decode_a32(word),
        Set::T16 => decode_t32(word as u16, None),
        Set::T32 => decode_t32((word >> 16) as u16, Some(word as u16)),
    }
}

fn bytes(set: Set, word: u32) -> Vec<u8> {
    match set {
        Set::A32 => word.to_le_bytes().to_vec(),
        Set::T16 => (word as u16).to_le_bytes().to_vec(),
        Set::T32 => [(word >> 16) as u16, word as u16]
            .iter()
            .flat_map(|h| h.to_le_bytes())
            .collect(),
    }
}

/// UNDEFINED, or CONSTRAINED UNPREDICTABLE with no assembler syntax (the
/// Arm ARM's decode pseudocode; tables/aarch32-decode.txt): not decoded.
/// (word, what it was decoded as, and why not.)
const NOT_DECODED: &[(Set, u32, &str)] = &[
    // Advanced SIMD single lane: index_align's reserved values (UNDEFINED;
    // LLVM rejects them).
    (
        Set::A32,
        0xF4AD_F0FF,
        "vld1.8 {d15[7]}: index_align<0> != 0",
    ),
    // Q registers with an odd D:Vd (UNDEFINED; LLVM rejects them).
    (Set::A32, 0xF252_18C3, "vadd.i16 q8, q9, q1: Vd<0> == 1"),
    (Set::A32, 0xF2A0_DF72, "vcvt.s32.f32 q6, q9: Vd<0> == 1"),
    // Reserved sizes (UNDEFINED; LLVM rejects them).
    (
        Set::T32,
        0xFF28_E956,
        "vmul q7, q4, q3: polynomial, size 10",
    ),
    (Set::A32, 0xF23B_CB99, "vpadd d12, d27, d9: size 11"),
    // AESD, VREV16, VCNT, VMVN: size 00 only (UNDEFINED).
    (Set::T32, 0xFFF8_6369, "aesd.8 q11, q12: size 10"),
    (Set::T32, 0xFFB8_55C2, "vmvn q2, q1: size 10"),
    (Set::A32, 0xF3F6_660D, "vcvt.f16.f32 d22, q6: Vm<0> == 1"),
    // SHA1C: Q 0 (UNDEFINED).
    (Set::T32, 0xEF08_6C8F, "sha1c.32 q3, q12, q7: Q 0"),
    // VEXT (doublewords): imm4<3> 1 (UNDEFINED).
    (Set::A32, 0xF2B9_5B06, "vext.8 d5, d9, d6, #11"),
    // VDUP (scalar): imm4 x000; VDUP (register): B:E 11 (UNDEFINED).
    (Set::A32, 0xF3F0_6C23, "vdup.32 d22, d19[0]: imm4 0000"),
    (Set::T32, 0xEEE2_0B31, "vdup q1, r0: B:E 11"),
    // VMOV (scalar): opc1:opc2 0x10 (UNDEFINED).
    (Set::A32, 0x5E28_4BDC, "vmov.32 d24[1], r4: opc 0x10"),
    (Set::T32, 0xEE35_0BD0, "vmov r0, d21[1]: opc 0x10"),
    // VLDM, VSTM, FLDMX: past D31 or S31, or more than 16 doublewords
    // (UNPREDICTABLE; LLVM soft-fails and clamps the list, dumpbin
    // writes `?vldmia ...`).
    (
        Set::A32,
        0xECD7_3B9C,
        "vldmia r7, {d19, ...}: 78 doublewords",
    ),
    (
        Set::A32,
        0xEC92_CBBB,
        "fldmiax r2, {d12, ...}: 93 doublewords",
    ),
    (
        Set::A32,
        0xCD75_2AAC,
        "vldmdbgt r5!, {s5, ...}: 172 singles",
    ),
    (Set::T32, 0xECAE_CA82, "vstmia lr!, {s24, ...}: 130 singles"),
    // VTBL: a list past D31 (UNPREDICTABLE; LLVM writes D32 as fpinst2,
    // its list wrapping into the system registers).
    (Set::A32, 0xF3FE_9AA7, "vtbl.8 d25, {d30, d31, d32}, d23"),
    // BFI, BFC: msb < lsb (UNPREDICTABLE; LLVM writes a width of 1,
    // dumpbin `?bfi ...,#-0xB`).
    (Set::A32, 0x77C3_BC9A, "bfivc r11, r10: msb 3, lsb 25"),
    (Set::T32, 0xF36F_3E49, "bfc lr: msb 9, lsb 13"),
    // MSR: mask 0000 (UNPREDICTABLE; dumpbin `?msr cpsr,r8`).
    (Set::A32, 0x1360_79EB, "msrne spsr_, #...: no fields"),
    (Set::T32, 0xF390_8080, "msr spsr_, r0: no fields"),
    // MRS, MSR (banked register): an unallocated register (UNPREDICTABLE).
    (Set::A32, 0x9168_6609, "msrls <banked_reg>, r9"),
    (Set::T32, 0xF3F9_8E29, "mrs lr, <banked_reg>"),
    // VMSR, VMRS: an unnamed register (UNPREDICTABLE).
    (Set::A32, 0xEEEE_2A38, "vmsr <spec_reg>, r2"),
    (Set::T32, 0xEEFB_EA5E, "vmrs lr, <spec_reg>"),
    // VCVT (fixed-point): a negative #<fbits> (UNPREDICTABLE; LLVM writes
    // `#-2`, which its assembler refuses).
    (Set::A32, 0xEEFA_7B49, "vcvt.f64.s16 d23, d23, #-2"),
    // VMOV (two singles): Sm S31 (UNPREDICTABLE: Sm1 would be S32).
    (Set::A32, 0x7C40_8A3F, "vmovvc s31, s32, r8, r0"),
    // CLZ (T32): its two copies of Rm differ (UNPREDICTABLE; LLVM ORs
    // them: `clz r0, r3`).
    (Set::T32, 0xFAB1_F082, "clz r0, r1|r2"),
];

#[test]
fn not_decoded() {
    for &(set, word, why) in NOT_DECODED {
        assert!(
            decode(set, word).is_none(),
            "{set:?} {word:08x} ({why}) decodes as {:?}",
            decode(set, word).map(|i| i.encoding().name())
        );
    }
}

/// (word, llvm-objdump's text.)
const TEXT: &[(Set, u32, &str)] = &[
    // DMB, DSB, ISB: the option by its value, a number where there is no
    // name (dumpbin: `dmb #0xC`).
    (Set::A32, 0xF57F_F05F, "dmb sy"),
    (Set::A32, 0xF57F_F05D, "dmb ld"),
    (Set::A32, 0xF57F_F050, "dmb #0x0"),
    (Set::A32, 0xF57F_F04E, "dsb st"),
    (Set::A32, 0xF57F_F06F, "isb sy"),
    (Set::A32, 0xF57F_F069, "isb #0x9"),
    (Set::T32, 0xF3BF_8F5F, "dmb sy"),
    (Set::T32, 0xF3BF_8F58, "dmb #0x8"),
    (Set::T32, 0xF3BF_8F4B, "dsb ish"),
    (Set::T32, 0xF3BF_8F63, "isb #0x3"),
    // DBG: no braces.
    (Set::A32, 0xE320_F0F1, "dbg #1"),
    (Set::T32, 0xF3AF_80F7, "dbg #7"),
    // LDREX, STREX: no offset.
    (Set::A32, 0xE193_1F9F, "ldrex r1, [r3]"),
    (Set::A32, 0xE183_2F91, "strex r2, r1, [r3]"),
    // The T32 negative-offset forms: #-0 shown.
    (Set::T32, 0xF931_5C00, "ldrsh r5, [r1, #-0]"),
    // CPSID, LDM (T16) and their 32-bit forms.
    (Set::T16, 0xB671, "cpsid f"),
    (Set::T16, 0xB662, "cpsie i"),
    (Set::T32, 0xF3AF_8620, "cpsid.w f"),
    (Set::T16, 0xC90C, "ldm r1!, {r2, r3}"),
    (Set::T16, 0xC906, "ldm r1, {r1, r2}"),
    (Set::T32, 0xE8B1_000C, "ldm.w r1!, {r2, r3}"),
    (Set::T32, 0xE891_0006, "ldm.w r1, {r1, r2}"),
    (Set::T32, 0xE891_000C, "ldm.w r1, {r2, r3}"),
    // Banked and special registers that are allocated.
    (Set::A32, 0xE10E_1300, "mrs r1, elr_hyp"),
    (Set::A32, 0xEEE9_1A10, "vmsr fpinst, r1"),
    (Set::A32, 0xEEF7_1A10, "vmrs r1, mvfr0"),
    // FSTMDBX past D15: kept (expressible, UNPREDICTABLE all the same).
    (
        Set::T32,
        0xED68_7B13,
        "fstmdbx r8!, {d23, d24, d25, d26, d27, d28, d29, d30, d31}",
    ),
];

#[test]
fn text() {
    for &(set, word, want) in TEXT {
        let i = decode(set, word).unwrap_or_else(|| panic!("{set:?} {word:08x}: doesn't decode"));
        let got = format(&i, PLACE, Targets::Addresses);
        let got = got.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(got, want, "{set:?} {word:08x} ({})", i.encoding().name());
    }
}

/// The word encoded again: exactly, and canonically (its encoding
/// choices dropped).
fn encodings(set: Set, word: u32) -> (Vec<u8>, Vec<u8>) {
    let held = bytes(set, word);
    let mut out = [0u8; 4];
    let canonical = match set {
        Set::A32 => {
            testing::exact(&A32, &Context::new(), &held, PLACE)
                .unwrap_or_else(|e| panic!("{word:08x}: {e}"));
            let i = A32.decode(&Context::new(), &held, PLACE).unwrap();
            let mut m = A32.machine_instruction(&Context::new(), &i, PLACE, &Numeric);
            m.set_encoding(Encoding::default());
            A32.encode(&Context::new(), &m, PLACE, &Numeric, &mut out, |_| {})
                .unwrap_or_else(|e| panic!("{word:08x}: {e}"));
            out.to_vec()
        }
        Set::T16 | Set::T32 => {
            let cx = Context::new();
            testing::exact(&T32, &cx, &held, PLACE).unwrap_or_else(|e| panic!("{word:08x}: {e}"));
            let i = T32.decode(&cx, &held, PLACE).unwrap();
            let mut m = T32.machine_instruction(&cx, &i, PLACE, &Numeric);
            m.set_encoding(Encoding::default());
            let e = T32
                .encode(&cx, &m, PLACE, &Numeric, &mut out, |_| {})
                .unwrap_or_else(|e| panic!("{word:08x}: {e}"));
            T32::bytes(&e).to_vec()
        }
    };
    (held, canonical)
}

/// (word, its canonical encoding: LLVM's for the same text.)
const CANONICAL: &[(Set, u32, Set, u32)] = &[
    // CPS: the UNPREDICTABLE values of bits no operand reads, encoding
    // choices (LLVM's 0 canonical).
    (Set::A32, 0xF102_0093, Set::A32, 0xF102_0013),
    // SUBS PC, LR (T32): Rn's, likewise (LLVM's 1110).
    (Set::T32, 0xF3D7_A29C, Set::T32, 0xF3DE_8F9C),
    // CPSID.W: the 16-bit form (LLVM's `cpsid f`).
    (Set::T32, 0xF3AF_8620, Set::T16, 0xB671),
    // LDM.W: the 16-bit form, writeback where Rn isn't listed.
    (Set::T32, 0xE8B1_000C, Set::T16, 0xC90C),
    (Set::T32, 0xE891_0006, Set::T16, 0xC906),
    // ... and none where Rn isn't listed but there is no writeback.
    (Set::T32, 0xE891_000C, Set::T32, 0xE891_000C),
    // FSTMDBX r8!, {d23-d31}: LLVM's assembler writes ed287b13, dropping
    // the D bit of a list from D16 up (LLVM's bug: that is d7-d15).
    (Set::T32, 0xED68_7B13, Set::T32, 0xED68_7B13),
    // `mov lr, #35584` (MOV_i_T2): LLVM's assembler, given the text
    // without `.w`, prefers MOVW (f6483e00); the encoding is kept.
    (Set::T32, 0xF44F_4E0B, Set::T32, 0xF44F_4E0B),
    // `vmvn.i32 d27, #0xffff`: LLVM's assembler writes the equivalent
    // `vmov.i32 d27, #0xffff0000` (ffc7bc3f); the encoding is kept.
    (Set::T32, 0xEFC0_BD30, Set::T32, 0xEFC0_BD30),
];

#[test]
fn canonical() {
    for &(set, word, canonical_set, canonical_word) in CANONICAL {
        let (held, got) = encodings(set, word);
        assert_eq!(held, bytes(set, word));
        assert_eq!(
            got,
            bytes(canonical_set, canonical_word),
            "{set:?} {word:08x}: canonical"
        );
    }
}
