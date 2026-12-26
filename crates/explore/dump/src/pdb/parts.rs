//! Each part of the dump: a function for each option.

use std::io::{self, Write};

use turbonop_codeview::symbols::{Symbol, kind};
use turbonop_codeview::types::{TypeFormatter, leaf};
use turbonop_pdb::{Pdb, info::format_guid};

use super::describe::{describe, describe_field, describe_type};
use super::{Options, err, s};

/// Writes each part that is asked for, in a fixed order.
pub(super) fn dump_parts(out: &mut dyn Write, pdb: &Pdb<'_>, o: &Options) -> io::Result<()> {
    let dbi = pdb.dbi().map_err(err)?;
    if o.summary {
        summary(out, pdb, &dbi)?;
    }
    if o.streams {
        streams(out, pdb)?;
    }
    if o.sizes {
        super::sizes::sizes(out, pdb, &dbi)?;
    }
    if o.modules {
        modules(out, &dbi)?;
    }
    if o.contribs {
        contributions(out, &dbi)?;
    }
    if o.publics {
        publics(out, pdb)?;
    }
    let tf = TypeFormatter {
        types: pdb.types().map_err(err)?,
    };
    if o.globals {
        globals(out, pdb, &tf)?;
    }
    if o.symbols || o.lines {
        module_streams(out, pdb, &dbi, &tf, o)?;
    }
    if o.types {
        types(out, pdb, &tf)?;
    }
    if o.ids {
        ids(out, pdb)?;
    }
    for name in &o.find {
        find(out, pdb, &tf, name)?;
    }
    for &(section, offset) in &o.addr {
        address(out, pdb, section, offset)?;
    }
    Ok(())
}

/// What the PDB is, and how much it holds.
fn summary(
    out: &mut dyn Write,
    pdb: &Pdb<'_>,
    dbi: &turbonop_pdb::DbiStream<'_>,
) -> io::Result<()> {
    let info = pdb.info();
    writeln!(out, "Summary")?;
    writeln!(out, "  Block size:        {}", pdb.msf().block_size())?;
    writeln!(out, "  Streams:           {}", pdb.msf().stream_count())?;
    writeln!(out, "  Version:           {}", info.version())?;
    writeln!(out, "  GUID:              {}", format_guid(&info.guid()))?;
    writeln!(out, "  Age:               {}", info.age())?;
    writeln!(out, "  Machine:           {:#06x}", dbi.machine())?;
    writeln!(out, "  Modules:           {}", dbi.modules().len())?;
    let types = pdb.types().map_err(err)?;
    let ids = pdb.ids().map_err(err)?;
    writeln!(
        out,
        "  Types:             {} ({:#x}..{:#x})",
        types.len(),
        types.begin().0,
        types.end().0
    )?;
    writeln!(
        out,
        "  Ids:               {} ({:#x}..{:#x})",
        ids.len(),
        ids.begin().0,
        ids.end().0
    )?;
    writeln!(
        out,
        "  Public symbols:    {}",
        pdb.publics().map_err(err)?.address_map().len()
    )?;
    writeln!(
        out,
        "  Global symbols:    {}",
        pdb.globals().map_err(err)?.records().len()
    )?;
    for (name, index) in info.named_streams() {
        writeln!(out, "  Named stream:      {} = {index}", s(name))?;
    }
    writeln!(out)
}

/// The stream directory.
fn streams(out: &mut dyn Write, pdb: &Pdb<'_>) -> io::Result<()> {
    writeln!(out, "Streams")?;
    for i in 0..u32::try_from(pdb.msf().stream_count()).unwrap_or(u32::MAX) {
        match pdb.msf().stream_size(i) {
            Some(size) => writeln!(out, "  {i:5}: {size:10} bytes")?,
            None => writeln!(out, "  {i:5}: (nil)")?,
        }
    }
    writeln!(out)
}

/// The modules, with their source files.
fn modules(out: &mut dyn Write, dbi: &turbonop_pdb::DbiStream<'_>) -> io::Result<()> {
    writeln!(out, "Modules")?;
    for m in dbi.modules() {
        writeln!(out, "  [{:4}] {}", m.index, m.name_str())?;
        writeln!(out, "         obj: {}", s(m.object_name))?;
        for f in dbi.module_files(m.index).map_err(err)? {
            writeln!(out, "         src: {}", s(f))?;
        }
    }
    writeln!(out)
}

/// The section contributions.
fn contributions(out: &mut dyn Write, dbi: &turbonop_pdb::DbiStream<'_>) -> io::Result<()> {
    writeln!(out, "Section contributions")?;
    for c in dbi.section_contribs().map_err(err)?.iter() {
        writeln!(
            out,
            "  {:04X}:{:08X} size {:8X} chars {:08X} module {} crcs {:08X} {:08X}",
            c.section.get(),
            c.offset.get(),
            c.size.get(),
            c.characteristics.get(),
            c.module_index.get(),
            c.data_crc.get(),
            c.reloc_crc.get()
        )?;
    }
    writeln!(out)
}

/// The public symbols, by address.
fn publics(out: &mut dyn Write, pdb: &Pdb<'_>) -> io::Result<()> {
    let records = pdb.symbol_records();
    writeln!(out, "Public symbols")?;
    for off in pdb.publics().map_err(err)?.address_map() {
        if let Some(Ok(Symbol::Public {
            flags,
            offset,
            segment,
            name,
        })) = turbonop_pdb::gsi::symbol_at(records, off.get()).map(|r| r.parse())
        {
            writeln!(
                out,
                "  {segment:04X}:{offset:08X} flags {flags:X} {}",
                s(name)
            )?;
        }
    }
    writeln!(out)
}

/// The global symbols.
fn globals(out: &mut dyn Write, pdb: &Pdb<'_>, tf: &TypeFormatter<'_>) -> io::Result<()> {
    let records = pdb.symbol_records();
    writeln!(out, "Global symbols")?;
    for h in pdb.globals().map_err(err)?.records() {
        if let Some(rec) =
            turbonop_pdb::gsi::symbol_at(records, h.offset.get().wrapping_sub(1) as u32)
        {
            writeln!(out, "  {}", describe(&rec, tf))?;
        }
    }
    writeln!(out)
}

/// Each module's symbols, or lines, or both.
fn module_streams(
    out: &mut dyn Write,
    pdb: &Pdb<'_>,
    dbi: &turbonop_pdb::DbiStream<'_>,
    tf: &TypeFormatter<'_>,
    o: &Options,
) -> io::Result<()> {
    let names = pdb.names().map_err(err)?;
    for m in dbi.modules() {
        let Some(stream) = pdb.module_stream(m).map_err(err)? else {
            continue;
        };
        writeln!(out, "Module {} ({})", m.index, m.name_str())?;
        if o.symbols {
            module_symbols(out, &stream, tf)?;
        }
        if o.lines {
            module_lines(out, &stream, &names)?;
        }
        writeln!(out)?;
    }
    Ok(())
}

/// How deep the symbol dump indents nested scopes; deeper ones say their
/// depth.
const MAX_INDENT: usize = 32;

/// A module's symbols, indented by their scopes.
fn module_symbols(
    out: &mut dyn Write,
    stream: &turbonop_pdb::ModuleStream<'_>,
    tf: &TypeFormatter<'_>,
) -> io::Result<()> {
    let mut depth = 0usize;
    for rec in stream.symbols() {
        if kind::closes_scope(rec.kind) {
            depth = depth.saturating_sub(1);
        }
        // (Indented by depth up to a point: a hostile stream can
        // open scope after scope, and the output would grow as
        // its square.)
        let indent = if depth <= MAX_INDENT {
            "  ".repeat(depth)
        } else {
            format!("{}[depth {depth}] ", "  ".repeat(MAX_INDENT))
        };
        writeln!(out, "  {:08X} {indent}{}", rec.offset, describe(&rec, tf))?;
        if kind::opens_scope(rec.kind) {
            depth += 1;
        }
    }
    Ok(())
}

/// A module's lines, by block.
fn module_lines(
    out: &mut dyn Write,
    stream: &turbonop_pdb::ModuleStream<'_>,
    names: &turbonop_pdb::StringTable<'_>,
) -> io::Result<()> {
    for block in stream.line_blocks() {
        let file = stream
            .file_checksum(block.file)
            .and_then(|c| names.get(c.name))
            .map(s)
            .unwrap_or_default();
        writeln!(
            out,
            "  lines {:04X}:{:08X}+{:X} {file}",
            block.segment, block.offset, block.code_size
        )?;
        for l in block.lines {
            writeln!(
                out,
                "    {:08X} line {}",
                // (Both from the file: shown as they add up.)
                block.offset.wrapping_add(l.offset.get()),
                l.line()
            )?;
        }
    }
    Ok(())
}

/// The type records.
fn types(out: &mut dyn Write, pdb: &Pdb<'_>, tf: &TypeFormatter<'_>) -> io::Result<()> {
    writeln!(out, "Types")?;
    for (ti, rec) in pdb.types().map_err(err)?.iter() {
        writeln!(
            out,
            "  {:#x} {} {}",
            ti.0,
            leaf::name(rec.kind),
            describe_type(ti, &rec, tf)
        )?;
    }
    writeln!(out)
}

/// The id records.
fn ids(out: &mut dyn Write, pdb: &Pdb<'_>) -> io::Result<()> {
    writeln!(out, "Ids")?;
    let ids = pdb.ids().map_err(err)?;
    for (ti, rec) in ids.iter() {
        let name = rec.name().map(s).unwrap_or_default();
        writeln!(out, "  {:#x} {} {name}", ti.0, leaf::name(rec.kind))?;
    }
    writeln!(out)
}

/// What has a name: globals, a public symbol, and a type.
fn find(out: &mut dyn Write, pdb: &Pdb<'_>, tf: &TypeFormatter<'_>, name: &str) -> io::Result<()> {
    writeln!(out, "Lookup {name}")?;
    for g in pdb.find_globals(name).map_err(err)? {
        writeln!(out, "  global: {}", describe(&g, tf))?;
    }
    if let Some(p) = pdb.find_public(name).map_err(err)? {
        writeln!(out, "  public: {}", describe(&p, tf))?;
    }
    let types = pdb.types().map_err(err)?;
    if let Some(ti) = types.find_udt(name) {
        writeln!(out, "  type:   {:#x} {}", ti.0, tf.name(ti))?;
        if let Some(udt) = types.record(ti).and_then(|r| r.udt()) {
            writeln!(out, "          size {}", udt.size)?;
            if let Some(fl) = types.record(udt.field_list) {
                for f in fl.fields() {
                    writeln!(out, "          {}", describe_field(&f, tf))?;
                }
            }
        }
    }
    Ok(())
}

/// The public symbol and the source line at an address.
fn address(out: &mut dyn Write, pdb: &Pdb<'_>, sec: u16, off: u32) -> io::Result<()> {
    writeln!(out, "Address {sec:04X}:{off:08X}")?;
    if let Some((p, delta)) = pdb.public_at(sec, off).map_err(err)? {
        writeln!(
            out,
            "  public: {}+{delta:#x}",
            p.name().map(s).unwrap_or_default()
        )?;
    }
    if let Some(l) = pdb.line_at(sec, off).map_err(err)? {
        writeln!(out, "  line:   {}({})", l.file, l.line)?;
    }
    Ok(())
}
