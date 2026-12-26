//! A packed record as the prolog and epilog it stands for.

use std::io::{self, Write};

use turbonop_pe_image::exception::Arm64PackedUnwind;

use super::Listing;

/// A packed record's prolog and epilog, rebuilt from its fields as
/// dumpbin does (its own spelling: two spaces after the mnemonic, and
/// local allocations without `0x`).
pub(super) fn packed(
    out: &mut dyn Write,
    listing: &Listing<'_, '_>,
    p: &Arm64PackedUnwind,
) -> io::Result<()> {
    let (prolog, epilog) = packed_ops(p);
    let mut offset = 0;
    for text in &prolog {
        let (_, actual) = listing.actual(offset);
        writeln!(out, "      +{offset:04X} {text:<25}; Actual={actual}")?;
        offset = offset.wrapping_add(4);
    }
    let start = p
        .function_length
        .wrapping_sub(4 * u32::try_from(epilog.len()).unwrap_or(0));
    writeln!(out, "   Epilog #1 unwind:  (Offset={start:X})")?;
    let mut offset = start;
    for text in &epilog {
        let (_, actual) = listing.actual(offset);
        writeln!(out, "      +{offset:04X} {text:<25}; Actual={actual}")?;
        offset = offset.wrapping_add(4);
    }
    Ok(())
}

/// The canonical prolog and epilog of a packed record.
fn packed_ops(p: &Arm64PackedUnwind) -> (Vec<String>, Vec<String>) {
    let reg_i = u32::from(p.reg_i);
    let cr = p.cr;
    let fp_count = if p.reg_f > 0 {
        u32::from(p.reg_f) + 1
    } else {
        0
    };
    let int_size = reg_i * 8 + if cr == 1 { 8 } else { 0 };
    let fp_size = fp_count * 8;
    let save_size = (int_size + fp_size + if p.h { 64 } else { 0 } + 15) & !15;
    let local = p.frame_size.saturating_sub(save_size);
    let chained = cr == 2 || cr == 3;

    let mut prolog = Vec::new();
    let mut epilog = Vec::new();
    if cr == 2 {
        prolog.push("pacibsp".to_string());
    }
    // Integer registers (and lr, unchained).
    let mut first = true;
    if cr == 1 && reg_i == 1 {
        prolog.push(format!("sub  sp,sp,#{save_size:X}"));
        prolog.push("stp  x19,lr,[sp,#0x0]".into());
        epilog.push(format!("add  sp,sp,#0x{save_size:X}"));
        epilog.push("ldp  x19,lr,[sp]".into());
        first = false;
    } else {
        let mut i = 0;
        while i + 1 < reg_i {
            let (a, b) = (19 + i, 20 + i);
            if first {
                prolog.push(format!("stp  x{a},x{b},[sp,#-0x{save_size:X}]!"));
                epilog.push(format!("ldp  x{a},x{b},[sp],#0x{save_size:X}"));
            } else {
                prolog.push(format!("stp  x{a},x{b},[sp,#0x{:X}]", i * 8));
                epilog.push(format!("ldp  x{a},x{b},[sp,#0x{:X}]", i * 8));
            }
            first = false;
            i += 2;
        }
        let at = i * 8;
        if reg_i % 2 == 1 {
            let r = 19 + reg_i - 1;
            if cr == 1 {
                prolog.push(format!("stp  x{r},lr,[sp,#0x{at:X}]"));
                epilog.push(format!("ldp  x{r},lr,[sp,#0x{at:X}]"));
            } else if first {
                prolog.push(format!("str  x{r},[sp,#-0x{save_size:X}]!"));
                epilog.push(format!("ldr  x{r},[sp],#0x{save_size:X}"));
            } else {
                prolog.push(format!("str  x{r},[sp,#0x{at:X}]"));
                epilog.push(format!("ldr  x{r},[sp,#0x{at:X}]"));
            }
            first = false;
        } else if cr == 1 {
            if first {
                prolog.push(format!("str  lr,[sp,#-0x{save_size:X}]!"));
                epilog.push(format!("ldr  lr,[sp],#0x{save_size:X}"));
            } else {
                prolog.push(format!("str  lr,[sp,#0x{at:X}]"));
                epilog.push(format!("ldr  lr,[sp,#0x{at:X}]"));
            }
            first = false;
        }
    }
    // Floating-point registers, after the integer ones.
    let mut j = 0;
    while j + 1 < fp_count {
        let (a, b) = (8 + j, 9 + j);
        if first {
            prolog.push(format!("stp  d{a},d{b},[sp,#-0x{save_size:X}]!"));
            epilog.push(format!("ldp  d{a},d{b},[sp],#0x{save_size:X}"));
        } else {
            let at = int_size + j * 8;
            prolog.push(format!("stp  d{a},d{b},[sp,#0x{at:X}]"));
            epilog.push(format!("ldp  d{a},d{b},[sp,#0x{at:X}]"));
        }
        first = false;
        j += 2;
    }
    if fp_count % 2 == 1 {
        let at = int_size + j * 8;
        prolog.push(format!("str  d{},[sp,#0x{at:X}]", 8 + j));
        epilog.push(format!("ldr  d{},[sp,#0x{at:X}]", 8 + j));
    }
    // Homed arguments (not restored).
    if p.h {
        let at = int_size + fp_size;
        for (k, regs) in (0u32..).zip(["x0,x1", "x2,x3", "x4,x5", "x6,x7"]) {
            prolog.push(format!("stp  {regs},[sp,#0x{:X}]", at + 16 * k));
        }
    }
    // Locals (and fp/lr, chained).
    let mut tail_prolog = Vec::new();
    let mut tail_epilog = Vec::new();
    let sub = |n: u32, v: &mut Vec<String>, mnemonic: &str| {
        if n > 0xFFF {
            v.push(format!("{mnemonic}  sp,sp,#{:X}, LSL #12", n >> 12));
            if n & 0xFFF != 0 {
                v.push(format!("{mnemonic}  sp,sp,#{:X}", n & 0xFFF));
            }
        } else {
            v.push(format!("{mnemonic}  sp,sp,#{n:X}"));
        }
    };
    if chained {
        if local <= 512 {
            tail_prolog.push(format!("stp  fp,lr,[sp,#-0x{local:X}]!"));
            tail_epilog.push(format!("ldp  fp,lr,[sp],#0x{local:X}"));
        } else {
            sub(local, &mut tail_prolog, "sub");
            tail_prolog.push("stp  fp,lr,[sp]".into());
            tail_epilog.push("ldp  fp,lr,[sp]".into());
            let mut adds = Vec::new();
            sub(local, &mut adds, "add");
            adds.reverse();
            tail_epilog.extend(adds);
        }
        tail_prolog.push("mov  fp,sp".into());
    } else if local > 0 {
        sub(local, &mut tail_prolog, "sub");
        let mut adds = Vec::new();
        sub(local, &mut adds, "add");
        adds.reverse();
        tail_epilog.extend(adds);
    }
    prolog.extend(tail_prolog);
    epilog.reverse();
    let mut full_epilog = tail_epilog;
    full_epilog.extend(epilog);
    if cr == 2 {
        full_epilog.push("autibsp".into());
    }
    full_epilog.push("ret".into());
    (prolog, full_epilog)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packed(word: u32) -> (Vec<String>, Vec<String>) {
        packed_ops(&Arm64PackedUnwind::decode(word).unwrap())
    }

    // Expected listings from dumpbin.
    #[test]
    fn packed_lr_with_one_register() {
        let (prolog, epilog) = packed(0x00A1_0171);
        assert_eq!(prolog, ["sub  sp,sp,#10", "stp  x19,lr,[sp,#0x0]"]);
        assert_eq!(epilog, ["ldp  x19,lr,[sp]", "add  sp,sp,#0x10", "ret"]);
    }

    #[test]
    fn packed_chained_with_fp_registers() {
        let (prolog, epilog) = packed(0x0241_60C1);
        assert_eq!(
            prolog,
            [
                "pacibsp",
                "str  x19,[sp,#-0x30]!",
                "stp  d8,d9,[sp,#0x8]",
                "stp  d10,d11,[sp,#0x18]",
                "stp  fp,lr,[sp,#-0x10]!",
                "mov  fp,sp"
            ]
        );
        assert_eq!(
            epilog,
            [
                "ldp  fp,lr,[sp],#0x10",
                "ldp  d10,d11,[sp,#0x18]",
                "ldp  d8,d9,[sp,#0x8]",
                "ldr  x19,[sp],#0x30",
                "autibsp",
                "ret"
            ]
        );
    }

    #[test]
    fn packed_unchained_odd_registers_with_lr() {
        let (prolog, epilog) = packed(0x02A3_4099);
        assert_eq!(
            prolog,
            [
                "stp  x19,x20,[sp,#-0x40]!",
                "stp  x21,lr,[sp,#0x10]",
                "stp  d8,d9,[sp,#0x20]",
                "str  d10,[sp,#0x30]",
                "sub  sp,sp,#10"
            ]
        );
        assert_eq!(
            epilog,
            [
                "add  sp,sp,#10",
                "ldr  d10,[sp,#0x30]",
                "ldp  d8,d9,[sp,#0x20]",
                "ldp  x21,lr,[sp,#0x10]",
                "ldp  x19,x20,[sp],#0x40",
                "ret"
            ]
        );
    }
}
