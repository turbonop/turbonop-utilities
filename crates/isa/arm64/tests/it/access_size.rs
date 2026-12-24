//! How many bytes loads and stores access: against instructions llvm-mc
//! assembled, and against what LLVM's operand types say every encoding's
//! offset is a multiple of.

use turbonop_arm64::decode;

fn size(word: u32) -> Option<Option<u32>> {
    let i = decode(word).ok()?;
    Some(i.memory_accesses(0x1000).next()?.size)
}

/// Assembled by llvm-mc; the sizes, from the instructions' descriptions in
/// the Arm ARM. None: a prefetch's, a tag's, and SVE's.
#[rustfmt::skip]
const CASES: [(u32, Option<u32>); 55] = [
    (0x085f_7c20, Some(1)), // ldxrb w0,[x1]
    (0x485f_fc20, Some(2)), // ldaxrh w0,[x1]
    (0x8802_fc20, Some(4)), // stlxr w2,w0,[x1]
    (0xc85f_7c20, Some(8)), // ldxr x0,[x1]
    (0x887f_0820, Some(8)), // ldxp w0,w2,[x1]
    (0xc823_0820, Some(16)), // stxp w3,x0,x2,[x1]
    (0xc8df_fc20, Some(8)), // ldar x0,[x1]
    (0x089f_fc20, Some(1)), // stlrb w0,[x1]
    (0x88e0_fc22, Some(4)), // casal w0,w2,[x1]
    (0x0820_7c82, Some(8)), // casp w0,w1,w2,w3,[x4]
    (0x4860_fc82, Some(16)), // caspal x0,x1,x2,x3,[x4]
    (0x78e0_0022, Some(2)), // ldaddalh w0,w2,[x1]
    (0xf820_8022, Some(8)), // swp x0,x2,[x1]
    (0x38bf_c020, Some(1)), // ldaprb w0,[x1]
    (0xd940_8020, Some(8)), // ldapur x0,[x1,#8]
    (0x5900_2020, Some(2)), // stlurh w0,[x1,#2]
    (0xf820_1420, Some(8)), // ldraa x0,[x1,#8]
    (0xf83f_d020, Some(64)), // ld64b x0,[x1]
    (0xf822_b020, Some(64)), // st64bv x2,x0,[x1]
    (0x1800_0000, Some(4)), // ldr w0,.
    (0x5800_0000, Some(8)), // ldr x0,.
    (0x9800_0000, Some(4)), // ldrsw x0,.
    (0x9c00_0000, Some(16)), // ldr q0,.
    (0x1c00_0000, Some(4)), // ldr s0,.
    (0x6940_0820, Some(8)), // ldpsw x0,x2,[x1]
    (0x6900_0820, Some(16)), // stgp x0,x2,[x1]
    (0xa8c1_0820, Some(16)), // ldp x0,x2,[x1],#16
    (0x29bf_0820, Some(8)), // stp w0,w2,[x1,#-8]!
    (0xad40_0820, Some(32)), // ldp q0,q2,[x1]
    (0x6c40_0820, Some(16)), // ldnp d0,d2,[x1]
    (0x3980_0020, Some(1)), // ldrsb x0,[x1]
    (0x78e2_7820, Some(2)), // ldrsh w0,[x1,x2,lsl #1]
    (0xb880_4420, Some(4)), // ldrsw x0,[x1],#4
    (0xf840_0820, Some(8)), // ldtr x0,[x1]
    (0x3800_0820, Some(1)), // sttrb w0,[x1]
    (0x3cc0_1020, Some(16)), // ldur q0,[x1,#1]
    (0x3d00_0420, Some(1)), // str b0,[x1,#1]
    (0x7c00_2420, Some(2)), // str h0,[x1],#2
    (0x3ce2_7820, Some(16)), // ldr q0,[x1,x2,lsl #4]
    (0x4c40_7020, Some(16)), // ld1 {v0.16b},[x1]
    (0x0c40_6020, Some(24)), // ld1 {v0.8b,v1.8b,v2.8b},[x1]
    (0x4c9f_0820, Some(64)), // st4 {v0.4s,v1.4s,v2.4s,v3.4s},[x1],#64
    (0x4c40_8c20, Some(32)), // ld2 {v0.2d,v1.2d},[x1]
    (0x0d40_0c20, Some(1)), // ld1 {v0.b}[3],[x1]
    (0x0d40_6820, Some(6)), // ld3 {v0.h,v1.h,v2.h}[1],[x1]
    (0x0d20_9020, Some(8)), // st2 {v0.s,v1.s}[1],[x1]
    (0x4d60_a420, Some(32)), // ld4 {v0.d,v1.d,v2.d,v3.d}[1],[x1]
    (0x4d40_c820, Some(4)), // ld1r {v0.4s},[x1]
    (0x4de2_e420, Some(8)), // ld4r {v0.8h,v1.8h,v2.8h,v3.8h},[x1],x2
    (0xf980_0020, None), // prfm pldl1keep,[x1]
    (0xf8a2_6820, None), // prfm pldl1keep,[x1,x2]
    (0xf880_1020, None), // prfum pldl1keep,[x1,#1]
    (0xa400_a020, None), // ld1b {z0.b},p0/z,[x1]
    (0x8580_4020, None), // ldr z0,[x1]
    (0xd920_0820, None), // stg x0,[x1]
];

#[test]
fn assembled() {
    for (word, expected) in CASES {
        let i = decode(word).unwrap();
        // (A prefetch, or a tag's store, may be no access at all.)
        let got = i.memory_accesses(0x1000).next().and_then(|m| m.size);
        assert_eq!(got, expected, "{word:#010x}");
        if expected.is_some() {
            assert_eq!(i.memory_accesses(0x1000).count(), 1, "{word:#010x}");
        }
    }
}

/// `uimm12s8`: an unsigned offset in multiples of 8, the register's size;
/// `simm7s8`, of 8, each of two registers'; `ro_Xextend64`, an index that
/// may be shifted to a multiple of 64 bits.
#[test]
fn as_llvm_scales_offsets() {
    let table = include_str!("../../tables/a64.txt");
    let (mut pattern, mut checked) = ("", 0);
    for line in table.lines() {
        if let Some(bits) = line.strip_prefix("  bits ") {
            pattern = bits.trim();
            continue;
        }
        let Some((_, operand)) = line.trim().split_once("attr src=llvm:") else {
            continue;
        };
        let name = operand.split(' ').next().unwrap();
        let Some((instruction, operand)) = name.split_once(':') else {
            continue;
        };
        let number = |prefix: &str| operand.strip_prefix(prefix)?.parse::<u32>().ok();
        let expected = number("uimm12s")
            .or_else(|| {
                number("simm7s").map(|n| {
                    if n == 16 && instruction.starts_with("STG") {
                        16
                    } else {
                        2 * n
                    }
                })
            })
            .or_else(|| number("ro_Xextend").map(|n| n / 8))
            .or_else(|| number("ro_Wextend").map(|n| n / 8));
        let Some(expected) = expected else { continue };
        // (The fields: zeros, or, where that isn't valid, others.)
        let word = [0u32, 0x0022_0801, 0x0002_4801, 0x0002_6801]
            .into_iter()
            .map(|fill| {
                pattern.chars().enumerate().fold(0, |w, (i, c)| {
                    let given = fill >> (31 - i) & 1;
                    w << 1 | if c == 'x' { given } else { u32::from(c == '1') }
                })
            })
            .find(|&w| size(w).is_some());
        let Some(word) = word else {
            // (Prefetches access nothing.)
            assert!(instruction.starts_with("PRFM"), "{name}: {pattern}");
            continue;
        };
        let got = size(word).unwrap();
        if instruction.starts_with("PRFM") {
            assert_eq!(got, None, "{name}");
        } else {
            assert_eq!(got, Some(expected), "{name}: {word:#010x}");
            checked += 1;
        }
    }
    assert!(checked > 140, "{checked}");
}
