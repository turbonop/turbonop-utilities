//! Explains how words decode and encode: for each (hexadecimal; `t` before
//! a T32 one, its first halfword in the top half of a 32-bit one; `it`
//! after: in an IT block), its instruction, its machine instruction, its
//! encoding choices, and what it encodes to, canonically and moved.
//!
//!     cargo run -p turbonop-arm32 --example explain_encoding -- e24f01f2 tf85f0701 tbf00 t4408it

#![allow(clippy::cast_possible_truncation)]

use turbonop_global_alloc as _;

use turbonop_arm32::{A32, Condition, Context, Encoding, MachineInstruction, T32};
use turbonop_isa::{Encode, Numeric};

const PLACE: u64 = 0x1000_0000;

fn show<I: Encode<MachineInstruction = MachineInstruction>>(isa: &I, cx: &I::Context, bytes: &[u8])
where
    I::EncodedInstruction: core::fmt::Debug,
{
    let i = match isa.decode(cx, bytes, PLACE) {
        Ok(i) => i,
        Err(e) => {
            println!("  doesn't decode: {e}");
            return;
        }
    };
    println!("  decoded: {i:?}");
    let m = isa.machine_instruction(cx, &i, PLACE, &Numeric);
    println!("  machine: {m:?}");
    println!("  encoding: {:?}", m.encoding());
    let encode = |m: &MachineInstruction, place: u64| {
        let mut out = [0u8; 4];
        isa.encode(cx, m, place, &Numeric, &mut out, |f| {
            println!("  fixup {f:?}");
        })
        .map(|e| format!("{e:?}"))
    };
    println!("  exact: {:?}", encode(&m, PLACE));
    let mut plain = m;
    plain.set_encoding(Encoding::default());
    println!("  canonical: {plain:?}");
    println!("  canonical encodes: {:?}", encode(&plain, PLACE));
    println!("  moved: {:?}", encode(&m, PLACE + 0x10_0000));
}

fn main() {
    for a in std::env::args().skip(1) {
        let (thumb, rest) = a
            .strip_prefix('t')
            .map_or((false, a.as_str()), |r| (true, r));
        let (it, rest) = rest.strip_suffix("it").map_or((false, rest), |r| (true, r));
        let w = u32::from_str_radix(rest, 16).expect("hexadecimal");
        println!("{a}:");
        if thumb {
            let mut cx = Context::new();
            if it {
                cx.insert(PLACE, Condition::Eq);
            }
            let bytes: Vec<u8> = if w >> 16 == 0 {
                (w as u16).to_le_bytes().to_vec()
            } else {
                [((w >> 16) as u16).to_le_bytes(), (w as u16).to_le_bytes()].concat()
            };
            show(&T32, &cx, &bytes);
        } else {
            show(&A32, &turbonop_arm32::Context::new(), &w.to_le_bytes());
        }
    }
}
