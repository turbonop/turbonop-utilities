//! The lines `tools/diadump` prints, for comparison with DIA.

use std::io::{self, Write};

use turbonop_codeview::symbols::Symbol;
use turbonop_codeview::types::leaf;
use turbonop_pdb::Pdb;

use super::{err, s};

/// Prints the same lines as `tools/diadump`, for comparison with DIA.
pub(super) fn dia_format(out: &mut dyn Write, pdb: &Pdb<'_>) -> io::Result<()> {
    let dbi = pdb.dbi().map_err(err)?;
    let sections = pdb.sections().map_err(err)?;
    let names = pdb.names().map_err(err)?;
    let rva = |sec: u16, off: u32| pdb.rva(&sections, sec, off);
    for m in dbi.modules() {
        writeln!(out, "MODULE {}", m.name_str())?;
        let Some(stream) = pdb.module_stream(m).map_err(err)? else {
            continue;
        };
        lines(out, &stream, &names, &rva)?;
        functions(out, &stream, &rva)?;
    }
    publics(out, pdb)?;
    data(out, pdb, &rva)?;
    udts(out, pdb)
}

/// A module's lines.
///
/// A line extends to the next line of its block (which may be at the
/// same address); the last line of a block extends to the first line
/// of the next block of the subsection if that is higher, or to the
/// end of the subsection's code. (This is how DIA computes lengths.)
fn lines(
    out: &mut dyn Write,
    stream: &turbonop_pdb::ModuleStream<'_>,
    names: &turbonop_pdb::StringTable<'_>,
    rva: &dyn Fn(u16, u32) -> Option<u32>,
) -> io::Result<()> {
    let blocks = stream.line_blocks();
    let mut i = 0;
    while i < blocks.len() {
        let key = (blocks[i].segment, blocks[i].offset, blocks[i].code_size);
        let first = i;
        while i < blocks.len() && (blocks[i].segment, blocks[i].offset, blocks[i].code_size) == key
        {
            i += 1;
        }
        let group = &blocks[first..i];
        for (bi, b) in group.iter().enumerate() {
            let next_block = group
                .get(bi + 1)
                .and_then(|n| n.lines.first())
                .map(|l| l.offset.get());
            let file = stream
                .file_checksum(b.file)
                .and_then(|c| names.get(c.name))
                .map(s)
                .unwrap_or_default();
            for (j, l) in b.lines.iter().enumerate() {
                let start = l.offset.get();
                let end = match b.lines.get(j + 1) {
                    Some(n) => n.offset.get(),
                    None => next_block.filter(|&o| o > start).unwrap_or(key.2),
                };
                if let Some(r) = rva(key.0, key.1.wrapping_add(start)) {
                    writeln!(
                        out,
                        "LINE {r:X} {:X} {} {file}",
                        end.saturating_sub(start),
                        l.line()
                    )?;
                }
            }
        }
    }
    Ok(())
}

/// A module's functions.
fn functions(
    out: &mut dyn Write,
    stream: &turbonop_pdb::ModuleStream<'_>,
    rva: &dyn Fn(u16, u32) -> Option<u32>,
) -> io::Result<()> {
    for rec in stream.symbols() {
        if let Ok(Symbol::Procedure {
            offset,
            segment,
            len,
            name,
            ..
        }) = rec.parse()
            && let Some(r) = rva(segment, offset)
        {
            writeln!(out, "FUNC {r:X} {len:X} {}", s(name))?;
        }
    }
    Ok(())
}

/// The public symbols, by address.
fn publics(out: &mut dyn Write, pdb: &Pdb<'_>) -> io::Result<()> {
    let records = pdb.symbol_records();
    for off in pdb.publics().map_err(err)?.address_map() {
        if let Some(Ok(Symbol::Public {
            offset,
            segment,
            name,
            ..
        })) = turbonop_pdb::gsi::symbol_at(records, off.get()).map(|r| r.parse())
        {
            writeln!(out, "PUBLIC {segment:X}:{offset:X} {}", s(name))?;
        }
    }
    Ok(())
}

/// The global variables.
fn data(
    out: &mut dyn Write,
    pdb: &Pdb<'_>,
    rva: &dyn Fn(u16, u32) -> Option<u32>,
) -> io::Result<()> {
    let records = pdb.symbol_records();
    for h in pdb.globals().map_err(err)?.records() {
        if let Some(Ok(Symbol::Data {
            offset,
            segment,
            name,
            thread: false,
            ..
        })) = turbonop_pdb::gsi::symbol_at(records, h.offset.get().wrapping_sub(1) as u32)
            .map(|r| r.parse())
            && let Some(r) = rva(segment, offset)
        {
            writeln!(out, "DATA {r:X} {}", s(name))?;
        }
    }
    Ok(())
}

/// The user-defined types.
///
/// DIA lists each UDT name once, with the size of its definition (or 0 if
/// there is only a forward reference).
fn udts(out: &mut dyn Write, pdb: &Pdb<'_>) -> io::Result<()> {
    let types = pdb.types().map_err(err)?;
    type UdtKey<'a> = (&'a [u8], u32);
    let mut udts: std::collections::BTreeMap<UdtKey<'_>, (&[u8], u64)> =
        std::collections::BTreeMap::new();
    for (ti, rec) in types.iter() {
        if let Some(u) = rec.udt().filter(|u| u.kind != leaf::LF_ENUM) {
            // Anonymous types without a unique name are each distinct.
            let anonymous = u.name.starts_with(b"<");
            if anonymous && u.is_forward_ref() {
                continue;
            }
            let key = (
                u.unique_name.unwrap_or(u.name),
                if anonymous { ti.0 } else { 0 },
            );
            let e = udts.entry(key).or_insert((u.name, 0));
            if !u.is_forward_ref() {
                e.1 = u.size;
            }
        }
    }
    for (name, size) in udts.into_values() {
        writeln!(out, "UDT {size:X} {}", s(name))?;
    }
    Ok(())
}
