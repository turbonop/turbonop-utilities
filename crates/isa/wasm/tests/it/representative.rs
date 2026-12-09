//! Representative instructions: every opcode with representative
//! immediates (LEB128s at several widths among them), as bytes. The
//! round-trip tests' and `examples/wat2wasm_check.rs`'.

#![allow(
    clippy::cast_possible_truncation,
    reason = "LEB128s' bytes, and the tests' small numbers"
)]

use turbonop_wasm_isa::Opcode;
use turbonop_wasm_isa::ops::Kind;

pub fn uleb(mut v: u64, width: usize, out: &mut Vec<u8>) {
    for i in 0..width {
        let low = (v & 0x7F) as u8;
        v >>= 7;
        out.push(if i + 1 < width { low | 0x80 } else { low });
    }
}

pub fn uleb_min(v: u64, out: &mut Vec<u8>) {
    uleb(v, leb_width_unsigned(v), out);
}

pub fn sleb(mut v: i64, width: usize, out: &mut Vec<u8>) {
    for i in 0..width {
        let low = (v & 0x7F) as u8;
        v >>= 7;
        out.push(if i + 1 < width { low | 0x80 } else { low });
    }
}

pub fn sleb_min(v: i64, out: &mut Vec<u8>) {
    sleb(v, leb_width_signed(v), out);
}

pub fn leb_width_unsigned(v: u64) -> usize {
    (((64 - v.leading_zeros()) as usize).max(1)).div_ceil(7)
}

pub fn leb_width_signed(v: i64) -> usize {
    let bits = 65
        - if v < 0 {
            v.leading_ones()
        } else {
            v.leading_zeros()
        } as usize;
    bits.div_ceil(7)
}

/// The opcode's bytes, its number `width` bytes wide (prefixed ones).
pub fn opcode_bytes(o: Opcode, width: usize) -> Vec<u8> {
    if o.prefix() == 0 {
        vec![o.code() as u8]
    } else {
        let mut b = vec![o.prefix()];
        uleb(u64::from(o.code()), width, &mut b);
        b
    }
}

pub fn index_variants() -> Vec<Vec<u8>> {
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

pub fn small_index_variants() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (v, w) in [(0u64, 1), (3, 1), (200, 2), (1, 5)] {
        let mut b = Vec::new();
        uleb(v, w, &mut b);
        out.push(b);
    }
    out
}

pub fn block_variants() -> Vec<Vec<u8>> {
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

pub fn heap_variants() -> Vec<Vec<u8>> {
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
pub fn pairs(a: &[Vec<u8>], b: &[Vec<u8>]) -> Vec<Vec<u8>> {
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

pub fn mem_arg_variants(natural: u32) -> Vec<Vec<u8>> {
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

pub fn i32_variants() -> Vec<Vec<u8>> {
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

pub fn i64_variants() -> Vec<Vec<u8>> {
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
pub fn immediates(o: Opcode) -> Vec<Vec<u8>> {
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
pub fn every_instruction() -> Vec<Vec<u8>> {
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
