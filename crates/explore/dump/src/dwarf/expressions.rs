//! DWARF expressions, and registers' names.

use super::*;

/// A DWARF register's name as llvm-dwarfdump prints it: LLVM's (`RSP`;
/// on AArch64, `W29`, `WSP`, `B0`), else `reg<n>`.
pub fn register_name(arch: Arch, n: u16) -> String {
    if arch == Arch::Arm64 {
        // (LLVM names a DWARF register by the first of its registers with
        // the number: W0 before X0, B0 before V0.)
        return match n {
            0..=30 => format!("W{n}"),
            31 => "WSP".into(),
            64..=95 => format!("B{}", n - 64),
            _ => turbonop_dwarf::registers::name(arch, n)
                .map_or_else(|| format!("reg{n}"), |s| s.to_ascii_uppercase()),
        };
    }
    turbonop_dwarf::registers::name(arch, n)
        .map_or_else(|| format!("reg{n}"), |s| s.to_ascii_uppercase())
}

/// The most operations of one expression shown (and bytes of a value in
/// one): far more than any has, but a damaged file's location lists can
/// name one over and over. And the deepest nesting
/// (`DW_OP_entry_value`'s expressions) followed.
pub(super) const MAX_OPS: usize = 4096;

pub(super) const MAX_NESTING: usize = 8;

/// An expression, operation by operation, as llvm-dwarfdump prints it.
pub fn expression(
    expr: &[u8],
    endian: turbonop_core::Endian,
    addr_size: u8,
    dwarf64: bool,
    arch: Arch,
    nesting: usize,
) -> String {
    expression_with(expr, endian, addr_size, dwarf64, arch, nesting, &|_| None)
}

/// A base type an operation names (`DW_OP_convert`'s), by its offset in
/// the unit: its offset in the section, and its name.
pub type BaseTypes<'a> = dyn Fn(u64) -> Option<(u64, String)> + 'a;

/// [`expression`], naming base types (`DW_OP_convert (0x0000287b)
/// "DW_ATE_signed_32"`) by `base`.
#[allow(clippy::too_many_arguments)]
pub fn expression_with(
    expr: &[u8],
    endian: turbonop_core::Endian,
    addr_size: u8,
    dwarf64: bool,
    arch: Arch,
    nesting: usize,
    base: &BaseTypes<'_>,
) -> String {
    let mut r = Reader::new(expr, 0, endian);
    let mut parts: Vec<String> = Vec::new();
    while !r.is_empty() {
        if parts.len() >= MAX_OPS {
            parts.push("... (more operations)".into());
            break;
        }
        let Some(op) = r.u8() else { break };
        let name = spelling::operation(u64::from(op))
            .map_or_else(|| format!("DW_OP_unknown_{op:x}"), str::to_string);
        let Some(text) = operands(
            &mut r, op, &name, addr_size, dwarf64, arch, endian, nesting, base,
        ) else {
            parts.push(format!("{name} <decoding error>"));
            break;
        };
        parts.push(text);
    }
    parts.join(", ")
}

#[allow(
    clippy::too_many_arguments,
    clippy::cast_possible_truncation,
    reason = "operands are read at their encoded width, then reinterpreted"
)]
pub(super) fn operands(
    r: &mut Reader<'_>,
    op: u8,
    name: &str,
    addr_size: u8,
    dwarf64: bool,
    arch: Arch,
    endian: turbonop_core::Endian,
    nesting: usize,
    base: &BaseTypes<'_>,
) -> Option<String> {
    // A base type reference, as LLVM prints one (0: the generic type).
    let base_ref = |v: u64| -> String {
        if v == 0 {
            return " 0x0".into();
        }
        match base(v) {
            Some((at, name)) if name.is_empty() => format!(" (0x{at:08x})"),
            Some((at, name)) => format!(" (0x{at:08x}) \"{name}\""),
            None => format!(" <invalid base_type ref: 0x{v:x}>"),
        }
    };
    let hex = |v: u64| format!("{name} 0x{v:x}");
    let signed = |v: i64| format!("{name} {v:+}");
    let offset_size = if dwarf64 { 8 } else { 4 };
    Some(match op {
        DW_OP_ADDR => hex(r.uint(usize::from(addr_size))?),
        0x08 => hex(r.uint(1)?),
        0x09 => signed(i64::from(r.uint(1)? as u8 as i8)),
        0x0a => hex(r.uint(2)?),
        0x0b => signed(i64::from(r.uint(2)? as u16 as i16)),
        0x0c => hex(r.uint(4)?),
        0x0d => signed(i64::from(r.uint(4)? as u32 as i32)),
        0x0e => hex(r.uint(8)?),
        0x0f => signed(r.uint(8)? as i64),
        0x10 => hex(r.uleb()?),
        0x11 => signed(r.sleb()?),
        0x15 => hex(r.uint(1)?),
        0x23 => hex(r.uleb()?),
        0x2f | 0x28 => format!("{name} {}", r.uint(2)? as u16 as i16),
        0x50..=0x6f => format!("{name} {}", register_name(arch, u16::from(op - 0x50))),
        0x70..=0x8f => {
            let o = r.sleb()?;
            format!("{name} {}{o:+}", register_name(arch, u16::from(op - 0x70)))
        }
        0x90 => format!(
            "{name} {}",
            register_name(arch, u16::try_from(r.uleb()?).ok()?)
        ),
        0x91 => signed(r.sleb()?),
        0x92 => {
            let reg = u16::try_from(r.uleb()?).ok()?;
            let o = r.sleb()?;
            format!("{name} {}{o:+}", register_name(arch, reg))
        }
        0x93 => hex(r.uleb()?),
        0x94 | 0x95 => hex(r.uint(1)?),
        0x98 => hex(r.uint(2)?),
        0x99 => hex(r.uint(4)?),
        0x9a => hex(r.uint(offset_size)?),
        0x9d => {
            let a = r.uleb()?;
            let b = r.uleb()?;
            format!("{name} 0x{a:x} 0x{b:x}")
        }
        0x9e => {
            let n = r.uleb()?;
            let bytes = r.bytes(n)?;
            let mut s = format!("{name} 0x{n:x}");
            for b in bytes.iter().take(MAX_OPS) {
                let _ = write!(s, " 0x{b:02x}");
            }
            if bytes.len() > MAX_OPS {
                let _ = write!(s, " ... ({} more bytes)", bytes.len() - MAX_OPS);
            }
            s
        }
        0xa0 | 0xf2 => {
            let o = r.uint(offset_size)?;
            let v = r.sleb()?;
            format!("{name} 0x{o:x} {v:+}")
        }
        0xa1 | 0xa2 | 0xfb | 0xfc => hex(r.uleb()?),
        // DW_OP_WASM_location: a kind (0 a local, 1 a global, 2 the operand
        // stack, 3 a global by a fixed 4-byte index), then the index.
        0xed => {
            let kind = r.uint(1)?;
            let index = if kind == 3 { r.uint(4)? } else { r.uleb()? };
            format!("{name} 0x{kind:x} 0x{index:x}")
        }
        0xa3 | 0xf3 => {
            let n = r.uleb()?;
            let inner = r.bytes(n)?;
            let text = if nesting < MAX_NESTING {
                expression_with(inner, endian, addr_size, dwarf64, arch, nesting + 1, base)
            } else {
                "...".into()
            };
            format!("{name}({text})")
        }
        0xa4 => {
            let t = r.uleb()?;
            let n = r.uint(1)?;
            let bytes = r.bytes(n)?;
            let mut s = format!("{name}{} 0x{n:02x}", base_ref(t));
            for b in bytes {
                let _ = write!(s, " 0x{b:02x}");
            }
            s
        }
        0xa5 => {
            let reg = r.uleb()?;
            let t = r.uleb()?;
            format!(
                "{name} {}{}",
                register_name(arch, u16::try_from(reg).ok()?),
                base_ref(t)
            )
        }
        0xa6 | 0xa7 => {
            let n = r.uint(1)?;
            let t = r.uleb()?;
            format!("{name} 0x{n:02x}{}", base_ref(t))
        }
        0xa8 | 0xa9 => format!("{name}{}", base_ref(r.uleb()?)),
        0xfa => hex(r.uint(4)?),
        _ => name.to_string(),
    })
}
