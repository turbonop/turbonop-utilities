//! Reading an object into the model.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use turbonop_elf::{
    FileType, Machine, SectionType, endian_from_identification, identification, section_index,
};

use turbonop_core::{Error, ErrorKind, Result};

use crate::{
    Class, Data, Endian, Group, Header, Object, Original, RelocationForm, Relocations, Section,
    SectionId, Symbol, SymbolId,
};

/// A cursor over the file's fields in its class and byte order.
#[derive(Clone, Copy)]
pub(crate) struct Fields<'a> {
    pub data: &'a [u8],
    pub class: Class,
    pub endian: Endian,
}

impl Fields<'_> {
    fn bytes<const N: usize>(&self, at: u64) -> Option<[u8; N]> {
        let at = usize::try_from(at).ok()?;
        self.data.get(at..at.checked_add(N)?)?.try_into().ok()
    }

    pub fn u8(&self, at: u64) -> Option<u8> {
        self.bytes::<1>(at).map(|[b]| b)
    }

    pub fn u16(&self, at: u64) -> Option<u16> {
        turbonop_core::u16_at(self.data, usize::try_from(at).ok()?, self.endian)
    }

    pub fn u32(&self, at: u64) -> Option<u32> {
        turbonop_core::u32_at(self.data, usize::try_from(at).ok()?, self.endian)
    }

    pub fn u64(&self, at: u64) -> Option<u64> {
        turbonop_core::u64_at(self.data, usize::try_from(at).ok()?, self.endian)
    }

    /// A class-sized word.
    pub fn word(&self, at: u64) -> Option<u64> {
        match self.class {
            Class::Elf32 => self.u32(at).map(u64::from),
            Class::Elf64 => self.u64(at),
        }
    }
}

/// The NUL-terminated string at `at` in `table` (to its end if none).
pub(crate) fn string(table: &[u8], at: u32) -> Option<&[u8]> {
    let rest = table.get(at as usize..)?;
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    Some(&rest[..end])
}

/// A raw section header.
struct Raw {
    name: u32,
    kind: SectionType,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    addralign: u64,
    entsize: u64,
}

fn section_header(f: &Fields<'_>, at: u64) -> Option<Raw> {
    Some(match f.class {
        Class::Elf32 => Raw {
            name: f.u32(at)?,
            kind: SectionType(f.u32(at + 4)?),
            flags: u64::from(f.u32(at + 8)?),
            addr: u64::from(f.u32(at + 12)?),
            offset: u64::from(f.u32(at + 16)?),
            size: u64::from(f.u32(at + 20)?),
            link: f.u32(at + 24)?,
            info: f.u32(at + 28)?,
            addralign: u64::from(f.u32(at + 32)?),
            entsize: u64::from(f.u32(at + 36)?),
        },
        Class::Elf64 => Raw {
            name: f.u32(at)?,
            kind: SectionType(f.u32(at + 4)?),
            flags: f.u64(at + 8)?,
            addr: f.u64(at + 16)?,
            offset: f.u64(at + 24)?,
            size: f.u64(at + 32)?,
            link: f.u32(at + 40)?,
            info: f.u32(at + 44)?,
            addralign: f.u64(at + 48)?,
            entsize: f.u64(at + 56)?,
        },
    })
}

/// The standard sizes: the header, a section header, a symbol, a REL and a
/// RELA relocation.
pub(crate) fn sizes(class: Class) -> (u64, u64, u64, u64, u64) {
    match class {
        Class::Elf32 => (52, 40, 16, 8, 12),
        Class::Elf64 => (64, 64, 24, 16, 24),
    }
}

pub(crate) fn parse(data: &[u8]) -> Result<Object<'_>> {
    let not_elf = |at| Error::new(ErrorKind::BadMagic, at, "an ELF identification");
    if !data.starts_with(&identification::ELFMAG) || data.len() < identification::EI_NIDENT {
        return Err(not_elf(0));
    }
    let class = Class::from_identification(data[identification::EI_CLASS])
        .ok_or(not_elf(identification::EI_CLASS as u64))?;
    let endian = endian_from_identification(data[identification::EI_DATA])
        .ok_or(not_elf(identification::EI_DATA as u64))?;
    let f = Fields {
        data,
        class,
        endian,
    };
    let (ehsize_std, shentsize_std, symsize, relsize, relasize) = sizes(class);
    // (Each failure is at the offset of what it reads: the file header's
    // fields at 0, a section's at its header or its contents.)
    let bad = |what| Error::new(ErrorKind::Malformed, 0, what);
    let bad_at = |at: u64, what| Error::new(ErrorKind::Malformed, at, what);
    let unsupported = |at: u64, what| Error::new(ErrorKind::Unsupported, at, what);
    let w = match class {
        Class::Elf32 => 4,
        Class::Elf64 => 8,
    };
    let mut ident = [0u8; 16];
    ident.copy_from_slice(&data[..16]);
    let kind = FileType::from_value(f.u16(16).ok_or(bad("header"))?);
    let machine = Machine(f.u16(18).ok_or(bad("header"))?);
    let version = f.u32(20).ok_or(bad("header"))?;
    let entry = f.word(24).ok_or(bad("header"))?;
    let phoff = f.word(24 + w).ok_or(bad("header"))?;
    let shoff = f.word(24 + 2 * w).ok_or(bad("header"))?;
    let rest = 24 + 3 * w;
    let flags = f.u32(rest).ok_or(bad("header"))?;
    let ehsize = f.u16(rest + 4).ok_or(bad("header"))?;
    let phentsize = f.u16(rest + 6).ok_or(bad("header"))?;
    let phnum = f.u16(rest + 8).ok_or(bad("header"))?;
    let shentsize = f.u16(rest + 10).ok_or(bad("header"))?;
    let shnum_raw = f.u16(rest + 12).ok_or(bad("header"))?;
    let shstrndx_raw = f.u16(rest + 14).ok_or(bad("header"))?;
    if phnum != 0 {
        return Err(unsupported(rest + 8, "program headers"));
    }
    if u64::from(ehsize) != ehsize_std {
        return Err(unsupported(rest + 4, "a header size not the standard one"));
    }
    if shoff == 0 {
        return Err(unsupported(24 + 2 * w, "no section headers"));
    }
    if u64::from(shentsize) != shentsize_std {
        return Err(unsupported(
            rest + 10,
            "a section header size not the standard one",
        ));
    }
    let header = Header {
        ident,
        kind,
        machine,
        version,
        entry,
        flags,
    };

    // Section 0 holds the extended count and string table index.
    let s0 = section_header(&f, shoff).ok_or_else(|| bad_at(shoff, "section header 0"))?;
    let shnum = if shnum_raw == 0 {
        s0.size
    } else {
        u64::from(shnum_raw)
    };
    let shstrndx = if u32::from(shstrndx_raw) == section_index::XINDEX {
        s0.link
    } else {
        u32::from(shstrndx_raw)
    };
    // (No sections at all, not even section 0: as without a section
    // header table, which the model always has.)
    if shnum == 0 {
        return Err(unsupported(rest + 12, "no section headers"));
    }
    if shnum > (data.len() as u64) / shentsize_std {
        return Err(bad_at(rest + 12, "section count"));
    }
    let mut raws =
        Vec::with_capacity(usize::try_from(shnum).map_err(|_| bad_at(rest + 12, "section count"))?);
    for i in 0..shnum {
        let at = shoff + i * shentsize_std;
        raws.push(section_header(&f, at).ok_or_else(|| bad_at(at, "section headers"))?);
    }
    let contents = |r: &Raw| -> Result<&[u8]> {
        if r.kind == SectionType::NOBITS || r.kind == SectionType::NULL {
            return Ok(&[]);
        }
        let start = usize::try_from(r.offset).map_err(|_| bad_at(r.offset, "section offset"))?;
        let len = usize::try_from(r.size).map_err(|_| bad_at(r.offset, "section size"))?;
        data.get(
            start
                ..start
                    .checked_add(len)
                    .ok_or_else(|| bad_at(r.offset, "section size"))?,
        )
        .ok_or_else(|| Error::new(ErrorKind::Truncated, r.offset, "a section past the file"))
    };
    let names: &[u8] = match raws.get(shstrndx as usize) {
        Some(r) if shstrndx != 0 && r.kind != SectionType::NOBITS => contents(r)?,
        _ => &[],
    };

    // The extended index tables, by the symbol table they serve.
    let mut shndx_of: Vec<Option<&[u8]>> = alloc::vec![None; raws.len()];
    // (Section 0 is never one, whatever its type: see below.)
    for r in raws.iter().skip(1) {
        if r.kind == SectionType::SYMTAB_SHNDX
            && let Some(slot) = shndx_of.get_mut(r.link as usize)
        {
            *slot = Some(contents(r)?);
        }
    }

    let mut sections = Vec::with_capacity(raws.len());
    let mut placed = Vec::with_capacity(raws.len());
    for (i, r) in raws.iter().enumerate() {
        let name: &[u8] = if i == 0 {
            &[]
        } else {
            string(names, r.name).unwrap_or(&[])
        };
        // (Section 0 is reserved: it has no contents, whatever its type
        // says, and its size field holds the extended section count. Read
        // as contents, it couldn't be written back: the writer writes
        // section 0's size from the count, or as it was read.)
        let bytes = if i == 0 { &[][..] } else { contents(r)? };
        let data = match r.kind {
            _ if i == 0 => Data::NoBits,
            // (An inactive section, `SHT_NULL`, has no contents either,
            // whatever its size says.)
            SectionType::NULL | SectionType::NOBITS => Data::NoBits,
            SectionType::SYMTAB | SectionType::DYNSYM
                if r.entsize == symsize && r.size % symsize == 0 =>
            {
                let strings: &[u8] = match raws.get(r.link as usize) {
                    Some(s) if r.link != 0 => contents(s)?,
                    _ => &[],
                };
                let ext = shndx_of[i];
                let mut symbols = Vec::with_capacity((r.size / symsize) as usize);
                for k in 0..r.size / symsize {
                    let at = r.offset + k * symsize;
                    let (name_offset, value, size, info, other, shndx) = match class {
                        Class::Elf32 => (
                            f.u32(at),
                            f.u32(at + 4).map(u64::from),
                            f.u32(at + 8).map(u64::from),
                            f.u8(at + 12),
                            f.u8(at + 13),
                            f.u16(at + 14),
                        ),
                        Class::Elf64 => (
                            f.u32(at),
                            f.u64(at + 8),
                            f.u64(at + 16),
                            f.u8(at + 4),
                            f.u8(at + 5),
                            f.u16(at + 6),
                        ),
                    };
                    let (
                        Some(name_offset),
                        Some(value),
                        Some(size),
                        Some(info),
                        Some(other),
                        Some(shndx),
                    ) = (name_offset, value, size, info, other, shndx)
                    else {
                        return Err(bad_at(at, "symbols"));
                    };
                    let xindex = u32::from(shndx) == section_index::XINDEX;
                    let shndx = if xindex {
                        let table =
                            ext.ok_or_else(|| bad_at(at, "SHN_XINDEX without SHT_SYMTAB_SHNDX"))?;
                        let i = usize::try_from(k * 4).map_err(|_| bad_at(at, "symbols"))?;
                        let b: [u8; 4] = table
                            .get(i..i + 4)
                            .and_then(|b| b.try_into().ok())
                            .ok_or_else(|| bad_at(at, "SHT_SYMTAB_SHNDX"))?;
                        match endian {
                            Endian::Little => u32::from_le_bytes(b),
                            Endian::Big => u32::from_be_bytes(b),
                        }
                    } else {
                        u32::from(shndx)
                    };
                    symbols.push(Symbol {
                        name: Cow::Borrowed(if name_offset == 0 && k == 0 {
                            &[][..]
                        } else {
                            string(strings, name_offset)
                                .ok_or_else(|| bad_at(at, "a symbol's name"))?
                        }),
                        name_offset,
                        value,
                        size,
                        info,
                        other,
                        shndx,
                        xindex,
                    });
                }
                Data::Symbols(symbols)
            }
            // CREL: decoded as read (its entries' sizes vary), the bytes
            // kept to write back while nothing changes them; left as bytes
            // where the entries don't fit a `Relocation`'s `r_info`.
            SectionType::CREL => {
                let probe = Object {
                    header,
                    sections: Vec::new(),
                    shstrndx: 0,
                    original: None,
                };
                let decoded = crate::decode_crel(bytes, class).and_then(|(entries, addends)| {
                    let values = entries
                        .iter()
                        .map(|e| {
                            Some(crate::Relocation {
                                offset: e.offset,
                                info: probe.crel_info(SymbolId(e.symbol), e.kind)?,
                                addend: e.addend,
                            })
                        })
                        .collect::<Option<Vec<_>>>()?;
                    Some((values, addends))
                });
                match decoded {
                    Some((values, addends)) => {
                        Data::Relocations(Relocations::crel(Cow::Borrowed(bytes), values, addends))
                    }
                    None => Data::Bytes(Cow::Borrowed(bytes)),
                }
            }
            SectionType::REL | SectionType::RELA => {
                let rela = r.kind == SectionType::RELA;
                let entry = if rela { relasize } else { relsize };
                let form = RelocationForm {
                    class,
                    endian: f.endian,
                    rela,
                };
                // (Kept as the file's bytes: decoded entry by entry as read.)
                match Relocations::encoded(Cow::Borrowed(bytes), form) {
                    Some(rs) if r.entsize == entry && form.entry() as u64 == entry => {
                        Data::Relocations(rs)
                    }
                    _ => Data::Bytes(Cow::Borrowed(bytes)),
                }
            }
            SectionType::GROUP if r.size >= 4 && r.size % 4 == 0 => {
                let flags = f.u32(r.offset).ok_or_else(|| bad_at(r.offset, "a group"))?;
                let mut members = Vec::with_capacity((r.size / 4 - 1) as usize);
                for k in 1..r.size / 4 {
                    let at = r.offset + k * 4;
                    members.push(SectionId(f.u32(at).ok_or_else(|| bad_at(at, "a group"))?));
                }
                Data::Group(Group { flags, members })
            }
            SectionType::SYMTAB_SHNDX
                if raws.get(r.link as usize).is_some_and(|t| {
                    t.kind == SectionType::SYMTAB && r.size == t.size / symsize * 4
                }) =>
            {
                Data::SymtabShndx
            }
            _ => Data::Bytes(Cow::Borrowed(bytes)),
        };
        let nobits_size = if matches!(data, Data::NoBits) {
            r.size
        } else {
            0
        };
        sections.push(Section {
            name: Cow::Borrowed(name),
            name_offset: r.name,
            kind: r.kind,
            flags: r.flags,
            addr: r.addr,
            link: r.link,
            info: r.info,
            addralign: r.addralign,
            entsize: r.entsize,
            nobits_size,
            data,
        });
        placed.push((r.offset, r.size));
    }
    // Section 0's name field and offset are kept as they were.
    Ok(Object {
        header,
        sections,
        shstrndx,
        original: Some(Original {
            file: data,
            sections: placed,
            shoff,
            shnum: shnum_raw,
            shstrndx: shstrndx_raw,
            phoff,
            phentsize,
        }),
    })
}
