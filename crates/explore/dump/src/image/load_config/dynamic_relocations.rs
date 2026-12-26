//! The dynamic value relocation table: what the loader patches by what the
//! system has.

use std::io::{self, Write};

use turbonop_pe_image::relocation::{
    DynamicRelocationTable, FunctionOverride, FunctionOverrides, RelocationBlock, dynamic_symbol,
};

/// The dynamic value relocation table.
pub(super) fn dump(
    out: &mut dyn Write,
    table: DynamicRelocationTable<'_>,
    ptr: usize,
) -> io::Result<()> {
    writeln!(
        out,
        "\n    Dynamic Value Relocation Table (version: {})\n",
        table.version
    )?;
    for reloc in table.iter() {
        let name = dynamic_symbol::name(reloc.symbol)
            .map(|n| format!(" {n}"))
            .unwrap_or_default();
        writeln!(out, "    Symbol VA: {:0ptr$X}{name}", reloc.symbol)?;
        if table.version >= 2 {
            writeln!(out, "    Symbol Group: {:08X}", reloc.symbol_group)?;
            writeln!(out, "    Flags: {:08X}", reloc.flags)?;
        }
        if let Some(overrides) = reloc.function_overrides() {
            function_overrides(out, &overrides)?;
            writeln!(out)?;
            continue;
        }
        writeln!(out, "    Fixup RVAs:")?;
        let mut j = 0;
        for block in reloc.blocks() {
            match reloc.symbol {
                dynamic_symbol::GUARD_IMPORT_CONTROL_TRANSFER => {
                    import_transfers(out, &block, &mut j)?;
                }
                dynamic_symbol::ARM64_KERNEL_IMPORT_CALL_TRANSFER => {
                    arm64_import_transfers(out, &block, &mut j)?;
                }
                dynamic_symbol::ARM64X => arm64x_fixups(out, &block, &mut j)?,
                symbol => other_fixups(out, &block, symbol, &mut j)?,
            }
        }
        writeln!(out)?;
    }
    Ok(())
}

/// The functions that others may take the place of, by the processor's
/// features.
fn function_overrides(out: &mut dyn Write, overrides: &FunctionOverrides<'_>) -> io::Result<()> {
    writeln!(
        out,
        "    Total function overrides size: {:X} bytes",
        overrides.overrides_size()
    )?;
    writeln!(out, "    BDD data: {:X} bytes", overrides.bdd_size())?;
    for (i, o) in overrides.iter().enumerate() {
        writeln!(out, "\n    Function Override ({:X})\n", i + 1)?;
        function_override(out, overrides, &o)?;
    }
    Ok(())
}

/// One function's overrides, and the decision diagram that picks one.
fn function_override(
    out: &mut dyn Write,
    overrides: &FunctionOverrides<'_>,
    o: &FunctionOverride<'_>,
) -> io::Result<()> {
    writeln!(out, "        Original RVA:    {:08X}", o.original_rva.get())?;
    writeln!(out, "        BDD Offset:      {:8X}", o.bdd_offset)?;
    writeln!(out, "        RVA array size:  {:8X}", o.rvas.len())?;
    writeln!(out, "        Reloc size:      {:8X}", o.fixups.len())?;
    writeln!(out, "\n        RVAs:\n")?;
    for (j, rva) in o.rvas().enumerate() {
        writeln!(out, "            [{j:08X}] {:08X}", rva.get())?;
    }
    if let Some((version, block)) = overrides.bdd_at(o.bdd_offset) {
        writeln!(
            out,
            "\n        BDD (version: {version:X}, {:X} bytes):\n",
            block.len()
        )?;
        for (j, d) in FunctionOverrides::descriptors(block).enumerate() {
            writeln!(
                out,
                "            [{j:08X}] {:04X}, {:04X}, {:08X}",
                d.left, d.right, d.value
            )?;
        }
    }
    writeln!(out, "\n        Fixup RVAs:\n")?;
    let mut j = 0;
    for block in o.blocks() {
        for e in block.entries_u16() {
            let e = e.get();
            if e == 0 {
                continue;
            }
            let page = block.page.get();
            writeln!(
                out,
                "            [{j:08X}] = page {page:08X} rva {:08X} type {:X}",
                page.wrapping_add(u32::from(e & 0xFFF)),
                e >> 12
            )?;
            j += 1;
        }
    }
    Ok(())
}

/// Calls and jumps through the import address table, in x86 and x64 code.
fn import_transfers(
    out: &mut dyn Write,
    block: &RelocationBlock<'_>,
    j: &mut usize,
) -> io::Result<()> {
    let page = block.page.get();
    for e in block.entries_u32() {
        if e == 0 {
            continue;
        }
        let kind = if e & 0x1000 != 0 { "call  " } else { "branch" };
        writeln!(
            out,
            "        [{j:08X}] = page {page:08X} rva {:08X} {kind} import index {:05X}",
            page.wrapping_add(e & 0xFFF),
            e >> 13
        )?;
        *j += 1;
    }
    Ok(())
}

/// Calls and jumps through the import address table, in the ARM64 kernel.
fn arm64_import_transfers(
    out: &mut dyn Write,
    block: &RelocationBlock<'_>,
    j: &mut usize,
) -> io::Result<()> {
    let page = block.page.get();
    for e in block.entries_u32() {
        if e == 0 {
            continue;
        }
        let instr = if e & 0x400 != 0 { "blr" } else { "br " };
        let reg = (e >> 11) & 0x1F;
        let delay = if e & 0x1_0000 != 0 { "yes" } else { "no" };
        writeln!(
            out,
            "        [{j:08X}] = page ({page:08X}), rva ({:08X}), instr ({instr} x{reg:<2}), delayload ({delay:<3}), IAT index ({:04X})",
            page.wrapping_add((e & 0x3FF) * 4),
            e >> 17
        )?;
        *j += 1;
    }
    Ok(())
}

/// What an ARM64X image is changed by for processes of the other kind.
fn arm64x_fixups(
    out: &mut dyn Write,
    block: &RelocationBlock<'_>,
    j: &mut usize,
) -> io::Result<()> {
    let page = block.page.get();
    let entries = block.entries_u16();
    let mut k = 0;
    while k < entries.len() {
        let e = entries[k].get();
        k += 1;
        if e == 0 {
            continue;
        }
        let rva = page.wrapping_add(u32::from(e & 0xFFF));
        let kind = (e >> 12) & 3;
        let meta = e >> 14;
        let line = format!("        [{j:08x}] page {page:08X} rva {rva:08X}, ");
        match kind {
            0 => writeln!(out, "{line}{} bytes, zero fill", 1u32 << meta)?,
            1 => {
                let size = 1usize << meta;
                let mut value = 0u64;
                for w in 0..size.div_ceil(2) {
                    let part = entries.get(k + w).map_or(0, |v| v.get());
                    value |= u64::from(part) << (16 * w);
                }
                k += size.div_ceil(2);
                writeln!(out, "{line}{size} bytes, target value {value:X}")?;
            }
            _ => {
                // dumpbin shows the fields as they are:
                // the scale (4 or 8) as the size, and
                // the unscaled delta.
                let delta = entries.get(k).map_or(0, |v| v.get());
                k += 1;
                let scale = if meta & 2 != 0 { 8 } else { 4 };
                let sign = if meta & 1 != 0 { '-' } else { ' ' };
                writeln!(out, "{line}{scale} bytes, delta {sign}0x{delta:X}")?;
            }
        }
        *j += 1;
    }
    Ok(())
}

const X64_REGISTERS: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

/// The rest: a type or a register, and an offset in the page.
fn other_fixups(
    out: &mut dyn Write,
    block: &RelocationBlock<'_>,
    symbol: u64,
    j: &mut usize,
) -> io::Result<()> {
    let page = block.page.get();
    for (n, e) in block.entries_u16().iter().enumerate() {
        let e = e.get();
        // A trailing zero pads the block to a multiple of 4 bytes.
        if e == 0 && n + 1 == block.entries_u16().len() {
            continue;
        }
        let rva = page.wrapping_add(u32::from(e & 0xFFF));
        if symbol == dynamic_symbol::GUARD_SWITCHTABLE_BRANCH {
            let reg = X64_REGISTERS[usize::from(e >> 12)];
            writeln!(
                out,
                "        [{j:08X}] = page {page:08X} rva {rva:08X} register {reg}"
            )?;
        } else {
            writeln!(
                out,
                "        [{j:08X}] = page {page:08X} rva {rva:08X} type {:X}",
                e >> 12
            )?;
        }
        *j += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use turbonop_core::Rva;

    use super::*;

    /// A damaged image's page can be the address space's last: what is past
    /// it wraps, and nothing overflows.
    #[test]
    fn a_page_at_the_end_of_the_address_space() {
        let block = RelocationBlock {
            page: Rva(0xFFFF_FFFF),
            size: 12,
            entries: &[0x02, 0x03, 0x01, 0x00],
        };
        let shown = |f: &dyn Fn(&mut dyn Write, &mut usize) -> io::Result<()>| {
            let mut out = Vec::new();
            f(&mut out, &mut 0).unwrap();
            String::from_utf8(out).unwrap()
        };
        let text = shown(&|out, j| import_transfers(out, &block, j));
        assert!(text.contains("rva 00000301"), "{text}");
        let text = shown(&|out, j| arm64_import_transfers(out, &block, j));
        assert!(text.contains("rva (00000C07)"), "{text}");
        let text = shown(&|out, j| arm64x_fixups(out, &block, j));
        assert!(text.contains("rva 00000301"), "{text}");
        let text = shown(&|out, j| other_fixups(out, &block, 0, j));
        assert!(text.contains("rva 00000301"), "{text}");
    }
}
