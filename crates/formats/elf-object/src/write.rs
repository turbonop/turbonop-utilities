//! Writing the model: re-encoded into the layout read while every part
//! keeps its size, else laid out afresh.

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use turbonop_elf::{SectionType, section_index};

use crate::read::sizes;
use turbonop_core::{Error, ErrorKind, Result};

use crate::{Class, Data, Endian, Object, Section, Symbol};

/// A value that doesn't fit its field (a 32-bit object's, a 16-bit
/// index).
fn too_large(what: &'static str) -> Error {
    Error::new(ErrorKind::Overflow, 0, what)
}

/// A reference that names nothing.
fn names_nothing(what: &'static str) -> Error {
    Error::new(ErrorKind::Malformed, 0, what)
}

/// `SHN_XINDEX` as the 16-bit fields hold it (`st_shndx`, `e_shstrndx`).
const XINDEX: u16 = section_index::XINDEX as u16;

/// Appends fields in the object's class and byte order.
struct Out {
    bytes: Vec<u8>,
    class: Class,
    endian: Endian,
}

impl Out {
    fn u8(&mut self, v: u8) {
        self.bytes.push(v);
    }

    fn u16(&mut self, v: u16) {
        match self.endian {
            Endian::Little => self.bytes.extend_from_slice(&v.to_le_bytes()),
            Endian::Big => self.bytes.extend_from_slice(&v.to_be_bytes()),
        }
    }

    fn u32(&mut self, v: u32) {
        match self.endian {
            Endian::Little => self.bytes.extend_from_slice(&v.to_le_bytes()),
            Endian::Big => self.bytes.extend_from_slice(&v.to_be_bytes()),
        }
    }

    fn u64(&mut self, v: u64) {
        match self.endian {
            Endian::Little => self.bytes.extend_from_slice(&v.to_le_bytes()),
            Endian::Big => self.bytes.extend_from_slice(&v.to_be_bytes()),
        }
    }

    /// A class-sized word, checked to fit a 32-bit object's.
    fn word(&mut self, v: u64, what: &'static str) -> Result<()> {
        match self.class {
            Class::Elf32 => self.u32(u32::try_from(v).map_err(|_| too_large(what))?),
            Class::Elf64 => self.u64(v),
        }
        Ok(())
    }
}

/// Whether each of `names` is what the reader reads at its offset in
/// `table`: the bytes to a NUL (or the table's end), or nothing past the
/// table (as a damaged file's names are read).
fn found<'n>(table: &[u8], mut names: impl Iterator<Item = (&'n [u8], u32)>) -> bool {
    names.all(|(n, at)| crate::read::string(table, at).unwrap_or_default() == n)
}

/// A string table of `names` after a NUL, each once, a name that ends
/// another sharing its tail (as LLVM's tables share `.rela.text.f`,
/// `.text.f`, and `f`, and GNU `as`'s a symbol's tail with another's);
/// and each name's offset: turbonop-core's [`string_table`] of the ELF
/// kind.
///
/// [`string_table`]: turbonop_core::string_table
fn build(names: &[&[u8]]) -> (Vec<u8>, Vec<u32>) {
    let table = turbonop_core::string_table::build(turbonop_core::string_table::Kind::Elf, names);
    (table.bytes, table.offsets)
}

/// The string tables to write: each section's name offset, each symbol
/// table's names' offsets, and the tables rebuilt.
struct Strings {
    /// Each section's name offset.
    section_names: Vec<u32>,
    /// Rebuilt tables, by section index.
    rebuilt: BTreeMap<usize, Vec<u8>>,
    /// Each symbol table's names' offsets, by its section index.
    symbol_names: BTreeMap<usize, Vec<u32>>,
}

fn table_bytes<'b>(sections: &'b [Section<'_>], i: usize) -> Option<&'b [u8]> {
    match &sections.get(i)?.data {
        Data::Bytes(b) => Some(b),
        _ => None,
    }
}

/// Plans the string tables. A table is kept while every name its users
/// (the section names, if it is `shstrndx`; each symbol table linked to
/// it) look for is at its offset; else it is rebuilt from them all: the
/// section names first, then each symbol table's, in section order.
fn strings(o: &Object<'_>) -> Strings {
    let shstr = o.shstrndx as usize;
    let mut tables: Vec<usize> = Vec::new();
    if shstr != 0 {
        tables.push(shstr);
    }
    let symtabs: Vec<usize> = o
        .sections
        .iter()
        .enumerate()
        .filter(|(_, s)| matches!(s.data, Data::Symbols(_)))
        .map(|(i, _)| i)
        .collect();
    for &t in &symtabs {
        let link = o.sections[t].link as usize;
        if !tables.contains(&link) {
            tables.push(link);
        }
    }
    let symbols_of = |t: usize| match &o.sections[t].data {
        Data::Symbols(s) => s.as_slice(),
        _ => &[],
    };
    let mut out = Strings {
        section_names: o.sections.iter().map(|s| s.name_offset).collect(),
        rebuilt: BTreeMap::new(),
        symbol_names: symtabs
            .iter()
            .map(|&t| (t, symbols_of(t).iter().map(|s| s.name_offset).collect()))
            .collect(),
    };
    for table in tables {
        // (A table that isn't a section of bytes, as a damaged file's link
        // may name, is none: its users' names are empty, and kept so;
        // [`check_names`] refuses names to write without one.)
        if table_bytes(&o.sections, table).is_none() {
            continue;
        }
        let names_here = table == shstr;
        let users: Vec<usize> = symtabs
            .iter()
            .copied()
            .filter(|&t| o.sections[t].link as usize == table)
            .collect();
        let kept = table_bytes(&o.sections, table).is_some_and(|bytes| {
            (!names_here
                || found(
                    bytes,
                    o.sections.iter().skip(1).map(|s| (&*s.name, s.name_offset)),
                ))
                && users.iter().all(|&t| {
                    found(
                        bytes,
                        symbols_of(t)
                            .iter()
                            .skip(1)
                            .map(|s| (&*s.name, s.name_offset)),
                    )
                })
        });
        if kept {
            continue;
        }
        let section_names = names_here.then(|| o.sections.iter().skip(1).map(|s| &*s.name));
        let symbol_names = users
            .iter()
            .flat_map(|&t| symbols_of(t).iter().skip(1).map(|s| &*s.name));
        let all: Vec<&[u8]> = section_names
            .into_iter()
            .flatten()
            .chain(symbol_names)
            .collect();
        let (bytes, offsets) = build(&all);
        let mut at = offsets.into_iter();
        if names_here {
            for s in out.section_names.iter_mut().skip(1) {
                *s = at.next().unwrap_or(0);
            }
        }
        for &t in &users {
            let names = out
                .symbol_names
                .get_mut(&t)
                .expect("a symbol table's names");
            for n in names.iter_mut().skip(1) {
                *n = at.next().unwrap_or(0);
            }
            if let Some(first) = names.first_mut() {
                *first = 0;
            }
        }
        out.rebuilt.insert(table, bytes);
    }
    out
}

/// Each section's bytes in the file.
/// (`tables`: the rebuilt string tables, by section index.)
fn encode<'s>(
    o: &'s Object<'_>,
    strings: &Strings,
    tables: &'s BTreeMap<usize, Vec<u8>>,
) -> Result<Vec<Cow<'s, [u8]>>> {
    let class = o.class();
    let endian = o.endian();
    let mut out = Vec::with_capacity(o.sections.len());
    for (i, s) in o.sections.iter().enumerate() {
        let mut w = Out {
            bytes: Vec::new(),
            class,
            endian,
        };
        match &s.data {
            // (Not copied: written once, into the file.)
            Data::Bytes(b) => {
                out.push(Cow::Borrowed(match tables.get(&i) {
                    Some(t) => &t[..],
                    None => &b[..],
                }));
                continue;
            }
            Data::NoBits => {}
            Data::Symbols(symbols) => {
                let names = &strings.symbol_names[&i];
                for (s, &name) in symbols.iter().zip(names) {
                    let shndx = if s.xindex {
                        XINDEX
                    } else {
                        u16::try_from(s.shndx).map_err(|_| too_large("a symbol's section index"))?
                    };
                    match class {
                        Class::Elf32 => {
                            w.u32(name);
                            w.word(s.value, "a symbol's value")?;
                            w.word(s.size, "a symbol's size")?;
                            w.u8(s.info);
                            w.u8(s.other);
                            w.u16(shndx);
                        }
                        Class::Elf64 => {
                            w.u32(name);
                            w.u8(s.info);
                            w.u8(s.other);
                            w.u16(shndx);
                            w.u64(s.value);
                            w.u64(s.size);
                        }
                    }
                }
            }
            Data::Relocations(rs) if s.kind == SectionType::CREL => {
                if let Some(b) = rs.crel_bytes() {
                    out.push(Cow::Borrowed(b));
                    continue;
                }
                // Encoded as LLVM's assembler does (with addends, unless the
                // section read had none).
                let addends = rs.crel_addends().unwrap_or(true);
                let mut entries = Vec::with_capacity(rs.len());
                for r in rs {
                    if o.crel_info(o.relocation_symbol(r), o.relocation_type(r)) != Some(r.info)
                        || (!addends && r.addend != 0)
                        || (class == Class::Elf32
                            && (u32::try_from(r.offset).is_err()
                                || i32::try_from(r.addend).is_err()))
                    {
                        return Err(too_large("a CREL entry"));
                    }
                    entries.push(crate::CrelEntry {
                        offset: r.offset,
                        symbol: o.relocation_symbol(r).0,
                        kind: o.relocation_type(r),
                        addend: r.addend,
                    });
                }
                out.push(Cow::Owned(crate::encode_crel(&entries, class, addends)));
                continue;
            }
            Data::Relocations(rs) => {
                let rela = s.kind == SectionType::RELA;
                // Still the file's entries in this form: written as they are.
                if let Some(b) = rs.bytes_as(o.relocation_form(rela)) {
                    out.push(Cow::Borrowed(b));
                    continue;
                }
                for r in rs {
                    w.word(r.offset, "a relocation's offset")?;
                    w.word(r.info, "a relocation's info")?;
                    if rela {
                        match class {
                            Class::Elf32 => w
                                .u32(i32::try_from(r.addend).map_err(|_| too_large("an addend"))?
                                    as u32),
                            Class::Elf64 => w.u64(r.addend as u64),
                        }
                    }
                }
            }
            Data::Group(g) => {
                w.u32(g.flags);
                for &m in &g.members {
                    w.u32(m.0);
                }
            }
            Data::SymtabShndx => {
                let Some(Data::Symbols(symbols)) = o.sections.get(s.link as usize).map(|t| &t.data)
                else {
                    return Err(names_nothing("an SHT_SYMTAB_SHNDX's link"));
                };
                for sym in symbols {
                    w.u32(if sym.xindex { sym.shndx } else { 0 });
                }
            }
        }
        out.push(Cow::Owned(w.bytes));
    }
    Ok(out)
}

/// Fails if a name has no string table to go in: a section's, with no
/// section-name table, or a symbol's, its table linked to none (as a
/// damaged file read gives, its names empty, which are written as they
/// were).
fn check_names(o: &Object<'_>) -> Result<()> {
    let no_table = |t: u32| t == 0 || table_bytes(&o.sections, t as usize).is_none();
    if no_table(o.shstrndx) && o.sections.iter().skip(1).any(|s| !s.name.is_empty()) {
        return Err(names_nothing("section names without a string table"));
    }
    for s in &o.sections {
        if let Data::Symbols(symbols) = &s.data
            && no_table(s.link)
            && symbols.iter().skip(1).any(|s| !s.name.is_empty())
        {
            return Err(names_nothing("symbol names without a string table"));
        }
    }
    Ok(())
}

/// Whether the object, written now, keeps the layout it was read with.
pub(crate) fn keeps_layout(o: &Object<'_>) -> bool {
    if check_names(o).is_err() {
        return false;
    }
    let strings = strings(o);
    match encode(o, &strings, &strings.rebuilt) {
        Ok(bytes) => fits(o, &bytes),
        Err(_) => false,
    }
}

fn fits(o: &Object<'_>, bytes: &[Cow<'_, [u8]>]) -> bool {
    let Some(orig) = &o.original else {
        return false;
    };
    orig.sections.len() == o.sections.len()
        && o.sections
            .iter()
            .zip(bytes)
            .zip(&orig.sections)
            .enumerate()
            .all(|(i, ((s, b), &(_, size)))| i == 0 || no_contents(s) || b.len() as u64 == size)
}

/// Whether a section has no contents in the file, only a size:
/// `SHT_NOBITS`, and an inactive section (`SHT_NULL`), as the reader
/// reads them ([`Data::NoBits`]).
fn no_contents(s: &Section<'_>) -> bool {
    s.kind == SectionType::NOBITS || s.kind == SectionType::NULL
}

/// A symbol whose index needs the extended table, if any.
fn needs_xindex(symbols: &[Symbol<'_>]) -> bool {
    symbols.iter().any(|s| s.xindex)
}

/// Where the object's parts go: each section's offset, the section
/// headers', and the file's size; and whether that is the layout read.
struct Placement {
    keep: bool,
    offsets: Vec<u64>,
    shoff: u64,
    size: u64,
}

fn check_xindex(o: &Object<'_>) -> Result<()> {
    for s in &o.sections {
        if let Data::Symbols(symbols) = &s.data
            && needs_xindex(symbols)
            && !o
                .sections
                .iter()
                .any(|t| t.kind == SectionType::SYMTAB_SHNDX)
        {
            return Err(names_nothing("SHN_XINDEX without SHT_SYMTAB_SHNDX"));
        }
    }
    Ok(())
}

/// Where the parts go: the layout read, or a fresh one (which fails if a
/// section's alignment puts it past 2^64).
fn place(o: &Object<'_>, bytes: &[Cow<'_, [u8]>]) -> Result<Placement> {
    let class = o.class();
    let (ehsize, shentsize, ..) = sizes(class);
    let n = o.sections.len();
    let keep = fits(o, bytes);
    match (&o.original, keep) {
        (Some(orig), true) => Ok(Placement {
            keep,
            offsets: orig.sections.iter().map(|&(off, _)| off).collect(),
            shoff: orig.shoff,
            size: orig.file.len() as u64,
        }),
        _ => {
            let past = || too_large("the object");
            let mut at = ehsize;
            let mut offsets = vec![0u64; n];
            for (i, s) in o.sections.iter().enumerate().skip(1) {
                let align = s.addralign.max(1);
                at = at.div_ceil(align).checked_mul(align).ok_or_else(past)?;
                offsets[i] = at;
                if !no_contents(s) {
                    at = at.checked_add(bytes[i].len() as u64).ok_or_else(past)?;
                }
            }
            let align = match class {
                Class::Elf32 => 4,
                Class::Elf64 => 8,
            };
            let shoff = at.div_ceil(align) * align;
            Ok(Placement {
                keep,
                offsets,
                shoff,
                size: shoff.checked_add(n as u64 * shentsize).ok_or_else(past)?,
            })
        }
    }
}

/// The ELF header's bytes.
fn header_bytes(o: &Object<'_>, p: &Placement) -> Result<Vec<u8>> {
    let class = o.class();
    let endian = o.endian();
    let (ehsize, shentsize, ..) = sizes(class);
    let n = o.sections.len();
    let keep = p.keep;
    let extended = n >= section_index::LORESERVE as usize;
    let shstrndx_ext = o.shstrndx >= section_index::LORESERVE;
    let (shnum_field, shstrndx_field) = match (&o.original, keep) {
        (Some(orig), true) => (orig.shnum, orig.shstrndx),
        _ => (
            if extended { 0 } else { n as u16 },
            if shstrndx_ext {
                XINDEX
            } else {
                o.shstrndx as u16
            },
        ),
    };
    let mut h = Out {
        bytes: Vec::with_capacity(ehsize as usize),
        class,
        endian,
    };
    h.bytes.extend_from_slice(&o.header.ident);
    h.u16(o.header.kind.value());
    h.u16(o.header.machine.0);
    h.u32(o.header.version);
    h.word(o.header.entry, "the entry point")?;
    let (phoff, phentsize) = match (&o.original, keep) {
        (Some(orig), true) => (orig.phoff, orig.phentsize),
        _ => (0, 0),
    };
    h.word(phoff, "e_phoff")?;
    h.word(p.shoff, "e_shoff")?;
    h.u32(o.header.flags);
    h.u16(ehsize as u16);
    h.u16(phentsize);
    h.u16(0);
    h.u16(shentsize as u16);
    h.u16(shnum_field);
    h.u16(shstrndx_field);
    Ok(h.bytes)
}

/// The section headers' bytes.
fn section_headers(
    o: &Object<'_>,
    strings: &Strings,
    bytes: &[Cow<'_, [u8]>],
    p: &Placement,
) -> Result<Vec<u8>> {
    let class = o.class();
    let endian = o.endian();
    let (_, shentsize, ..) = sizes(class);
    let n = o.sections.len();
    let keep = p.keep;
    let extended = n >= section_index::LORESERVE as usize;
    let shstrndx_ext = o.shstrndx >= section_index::LORESERVE;
    let mut sh = Out {
        bytes: Vec::with_capacity(n * shentsize as usize),
        class,
        endian,
    };
    for (i, s) in o.sections.iter().enumerate() {
        let (size, link) = if i == 0 {
            let size = if extended && !keep {
                n as u64
            } else {
                s.nobits_size
            };
            let link = if shstrndx_ext && !keep {
                o.shstrndx
            } else {
                s.link
            };
            (size, link)
        } else if no_contents(s) {
            (s.nobits_size, s.link)
        } else {
            (bytes[i].len() as u64, s.link)
        };
        let offset = match (&o.original, keep) {
            (Some(orig), true) => orig.sections[i].0,
            _ if i == 0 => 0,
            _ => p.offsets[i],
        };
        sh.u32(strings.section_names[i]);
        sh.u32(s.kind.0);
        sh.word(s.flags, "a section's flags")?;
        sh.word(s.addr, "a section's address")?;
        sh.word(offset, "a section's offset")?;
        sh.word(size, "a section's size")?;
        sh.u32(link);
        sh.u32(s.info);
        sh.word(s.addralign, "a section's alignment")?;
        sh.word(s.entsize, "a section's entry size")?;
    }
    Ok(sh.bytes)
}

pub(crate) fn write(o: &Object<'_>) -> Result<Vec<u8>> {
    check_names(o)?;
    let strings = strings(o);
    let bytes = encode(o, &strings, &strings.rebuilt)?;
    check_xindex(o)?;
    let p = place(o, &bytes)?;
    let keep = p.keep;
    let mut file = match (&o.original, keep) {
        (Some(orig), true) => orig.file.to_vec(),
        _ => zeroed(p.size)?,
    };
    let h = header_bytes(o, &p)?;
    file[..h.len()].copy_from_slice(&h);
    // The sections.
    for (i, b) in bytes.iter().enumerate() {
        if i == 0 || no_contents(&o.sections[i]) || b.is_empty() {
            continue;
        }
        let at = usize::try_from(p.offsets[i]).map_err(|_| too_large("an offset"))?;
        // In the layout read, bytes still the file's own, at their place,
        // are there already.
        if let (Some(orig), true) = (&o.original, keep)
            && orig.file.get(at..at + b.len()).map(<[u8]>::as_ptr) == Some(b.as_ptr())
        {
            continue;
        }
        file[at..at + b.len()].copy_from_slice(b);
    }
    let sh = section_headers(o, &strings, &bytes, &p)?;
    let at = usize::try_from(p.shoff).map_err(|_| too_large("e_shoff"))?;
    let end = at + sh.len();
    if end > file.len() {
        return Err(too_large("the section headers"));
    }
    file[at..end].copy_from_slice(&sh);
    Ok(file)
}

/// `n` zero bytes, or an error if they can't be had (a fresh layout's
/// alignments can ask for more than there is).
fn zeroed(n: u64) -> Result<Vec<u8>> {
    let n = usize::try_from(n).map_err(|_| too_large("the object"))?;
    let mut v = Vec::new();
    v.try_reserve_exact(n)
        .map_err(|_| too_large("the object"))?;
    v.resize(n, 0);
    Ok(v)
}

/// No rebuilt tables (for [`encode`]).
static NO_TABLES: BTreeMap<usize, Vec<u8>> = BTreeMap::new();

/// The object's bytes as parts in order (see [`crate::Object::write_parts`]).
pub(crate) fn write_parts<'s>(o: &'s Object<'_>) -> Result<Parts<'s>> {
    check_names(o)?;
    let mut strings = strings(o);
    // (Rebuilt tables are moved into the parts, not copied.)
    let mut rebuilt = core::mem::take(&mut strings.rebuilt);
    let mut bytes = encode(o, &strings, &NO_TABLES)?;
    for (&i, t) in &mut rebuilt {
        bytes[i] = Cow::Owned(core::mem::take(t));
    }
    check_xindex(o)?;
    let p = place(o, &bytes)?;
    if p.keep {
        // The layout read: the original file with parts re-encoded in
        // place, which may lie anywhere. (Not what an edit that removes
        // sections makes.)
        drop(bytes);
        let offsets = p.offsets.clone();
        return Ok(Parts {
            parts: vec![Cow::Owned(write(o)?)],
            offsets,
            size: p.size,
        });
    }
    let h = header_bytes(o, &p)?;
    let sh = section_headers(o, &strings, &bytes, &p)?;
    let zeros = |n: u64| -> Result<Cow<'s, [u8]>> { Ok(Cow::Owned(zeroed(n)?)) };
    let mut parts: Vec<Cow<'s, [u8]>> = Vec::with_capacity(2 * bytes.len() + 2);
    let mut at = h.len() as u64;
    parts.push(Cow::Owned(h));
    for (i, b) in bytes.into_iter().enumerate() {
        if i == 0 || no_contents(&o.sections[i]) || b.is_empty() {
            continue;
        }
        let off = p.offsets[i];
        if off > at {
            parts.push(zeros(off - at)?);
        }
        at = off + b.len() as u64;
        parts.push(b);
    }
    if p.shoff > at {
        parts.push(zeros(p.shoff - at)?);
    }
    parts.push(Cow::Owned(sh));
    Ok(Parts {
        parts,
        offsets: p.offsets,
        size: p.size,
    })
}

/// An object's bytes as parts (see [`crate::Object::write_parts`]).
#[derive(Clone, Debug)]
pub struct Parts<'s> {
    /// The bytes, in order: sections' contents borrowed from the model
    /// where it holds them as written, the rest made by the writer.
    pub parts: Vec<Cow<'s, [u8]>>,
    /// Each section's offset in the file.
    pub offsets: Vec<u64>,
    /// The file's size (the parts' total).
    pub size: u64,
}
