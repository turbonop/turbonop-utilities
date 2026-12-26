//! Reading an object into the model.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use turbonop_core::{Error, ErrorKind, Result};

use crate::{
    Command, Contents, Dysymtab, Endian, Header, Object, Original, Placed, PlacedSection,
    Relocation, Section, Segment, Symbol,
};
use turbonop_macho::{
    CpuSubtype, CpuType, FileType, LoadCommandType, SectionType, SymbolType, magic, nlist,
};

/// A cursor over the file's fields in its byte order.
#[derive(Clone, Copy)]
pub(crate) struct Fields<'a> {
    pub data: &'a [u8],
    pub endian: Endian,
}

impl<'a> Fields<'a> {
    fn bytes<const N: usize>(&self, at: u64) -> Option<[u8; N]> {
        let at = usize::try_from(at).ok()?;
        self.data.get(at..at.checked_add(N)?)?.try_into().ok()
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

    /// A pointer-sized word.
    pub fn word(&self, at: u64, wide: bool) -> Option<u64> {
        if wide {
            self.u64(at)
        } else {
            self.u32(at).map(u64::from)
        }
    }

    pub fn name(&self, at: u64) -> Option<[u8; 16]> {
        self.bytes(at)
    }

    pub fn slice(&self, at: u64, len: u64) -> Option<&'a [u8]> {
        let at = usize::try_from(at).ok()?;
        let len = usize::try_from(len).ok()?;
        self.data.get(at..at.checked_add(len)?)
    }
}

/// The NUL-terminated string at `at` in `table` (to its end if none).
fn string(table: &[u8], at: u32) -> Option<&[u8]> {
    let rest = table.get(at as usize..)?;
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    Some(&rest[..end])
}

/// A relocation entry's two words, of a CPU whose entries may be
/// scattered (`turbonop_macho::CpuType::scatters`) or not.
pub(crate) fn decode_relocation(w0: u32, w1: u32, endian: Endian, scatters: bool) -> Relocation {
    if scatters && w0 & 0x8000_0000 != 0 {
        // Scattered: the same bit positions in either byte order.
        return Relocation {
            address: w0 & 0x00FF_FFFF,
            symbolnum: 0,
            pcrel: w0 & 0x4000_0000 != 0,
            length: ((w0 >> 28) & 3) as u8,
            external: false,
            kind: ((w0 >> 24) & 0xF) as u8,
            value: Some(w1),
        };
    }
    match endian {
        Endian::Little => Relocation {
            address: w0,
            symbolnum: w1 & 0x00FF_FFFF,
            pcrel: w1 & (1 << 24) != 0,
            length: ((w1 >> 25) & 3) as u8,
            external: w1 & (1 << 27) != 0,
            kind: (w1 >> 28) as u8,
            value: None,
        },
        Endian::Big => Relocation {
            address: w0,
            symbolnum: w1 >> 8,
            pcrel: w1 & (1 << 7) != 0,
            length: ((w1 >> 5) & 3) as u8,
            external: w1 & (1 << 4) != 0,
            kind: (w1 & 0xF) as u8,
            value: None,
        },
    }
}

// Each failure is at the offset of what it reads: the header's fields at
// 0, a load command's at its start.

fn bad(what: &'static str) -> Error {
    bad_at(0, what)
}

fn bad_at(at: u64, what: &'static str) -> Error {
    Error::new(ErrorKind::Malformed, at, what)
}

fn unsupported(at: u64, what: &'static str) -> Error {
    Error::new(ErrorKind::Unsupported, at, what)
}

pub(crate) fn parse(data: &[u8]) -> Result<Object<'_>> {
    let not_macho = Error::new(ErrorKind::BadMagic, 0, "a Mach-O header");
    let magic_le = data
        .get(..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or(not_macho)?;
    let (endian, magic) = match magic_le {
        magic::MH_MAGIC => (Endian::Little, magic::MH_MAGIC),
        magic::MH_MAGIC_64 => (Endian::Little, magic::MH_MAGIC_64),
        magic::MH_CIGAM => (Endian::Big, magic::MH_MAGIC),
        magic::MH_CIGAM_64 => (Endian::Big, magic::MH_MAGIC_64),
        _ => return Err(not_macho),
    };
    let wide = magic == magic::MH_MAGIC_64;
    let f = Fields { data, endian };
    let h = |at| f.u32(at).ok_or_else(|| bad("header"));
    let header = Header {
        magic,
        endian,
        cputype: CpuType(h(4)?),
        cpusubtype: CpuSubtype(h(8)?),
        filetype: FileType(h(12)?),
        flags: h(24)?,
        reserved: if wide { h(28)? } else { 0 },
    };
    if header.filetype != FileType::OBJECT {
        return Err(unsupported(12, "not an object (MH_OBJECT)"));
    }
    let ncmds = h(16)?;
    let sizeofcmds = h(20)?;
    let start = header.size();
    let end = start + u64::from(sizeofcmds);
    if end > data.len() as u64 {
        return Err(bad("load commands past the file"));
    }
    let seg_cmd = if wide {
        LoadCommandType::SEGMENT_64
    } else {
        LoadCommandType::SEGMENT
    };

    let reader = Commands {
        f,
        wide,
        scatters: header.cputype.scatters(),
    };
    let mut commands = Vec::new();
    let mut placed_commands = Vec::new();
    let mut placed = Vec::new();
    let mut symtab = None;
    let mut dysymtab_words = None;
    let mut at = start;
    for _ in 0..ncmds {
        let cmd = LoadCommandType(f.u32(at).ok_or_else(|| bad_at(at, "a load command"))?);
        let cmdsize = f.u32(at + 4).ok_or_else(|| bad_at(at, "a load command"))?;
        if cmdsize < 8 || at + u64::from(cmdsize) > end {
            return Err(bad_at(at, "a load command's size"));
        }
        let body = f
            .slice(at + 8, u64::from(cmdsize) - 8)
            .ok_or_else(|| bad_at(at, "a load command"))?;
        let (command, place) = match cmd {
            LoadCommandType::SEGMENT | LoadCommandType::SEGMENT_64 if cmd == seg_cmd => {
                reader.segment(at, cmdsize)?
            }
            LoadCommandType::SEGMENT | LoadCommandType::SEGMENT_64 => {
                return Err(unsupported(at, "a segment of the other width"));
            }
            LoadCommandType::SYMTAB => {
                if cmdsize != 24 {
                    return Err(bad_at(at, "LC_SYMTAB's size"));
                }
                if symtab.is_some() {
                    return Err(unsupported(at, "two LC_SYMTABs"));
                }
                let w = |k: u64| f.u32(at + 8 + 4 * k).ok_or_else(|| bad_at(at, "LC_SYMTAB"));
                let (symoff, nsyms, stroff, strsize) = (w(0)?, w(1)?, w(2)?, w(3)?);
                symtab = Some((symoff, nsyms, stroff, strsize));
                (
                    Command::Symtab,
                    Placed::Symtab {
                        symoff,
                        nsyms,
                        stroff,
                        strsize,
                    },
                )
            }
            LoadCommandType::DYSYMTAB => {
                if cmdsize != 80 {
                    return Err(bad_at(at, "LC_DYSYMTAB's size"));
                }
                if dysymtab_words.is_some() {
                    return Err(unsupported(at, "two LC_DYSYMTABs"));
                }
                let words = reader.dysymtab(at)?;
                dysymtab_words = Some(words);
                (
                    Command::Dysymtab(Dysymtab {
                        ilocalsym: words[0],
                        nlocalsym: words[1],
                        iextdefsym: words[2],
                        nextdefsym: words[3],
                        iundefsym: words[4],
                        nundefsym: words[5],
                    }),
                    Placed::Dysymtab(words),
                )
            }
            LoadCommandType::CODE_SIGNATURE
            | LoadCommandType::SEGMENT_SPLIT_INFO
            | LoadCommandType::FUNCTION_STARTS
            | LoadCommandType::DATA_IN_CODE
            | LoadCommandType::DYLIB_CODE_SIGN_DRS
            | LoadCommandType::LINKER_OPTIMIZATION_HINT
            | LoadCommandType::DYLD_EXPORTS_TRIE
            | LoadCommandType::DYLD_CHAINED_FIXUPS
            | LoadCommandType::ATOM_INFO
            | LoadCommandType::FUNCTION_VARIANTS
            | LoadCommandType::FUNCTION_VARIANT_FIXUPS
                if cmdsize == 16 =>
            {
                reader.linkedit(at, cmd)?
            }
            _ => (
                Command::Other {
                    cmd,
                    body: Cow::Borrowed(body),
                },
                Placed::Other,
            ),
        };
        commands.push(command);
        placed.push(place);
        placed_commands.push((at, cmdsize));
        at += u64::from(cmdsize);
    }

    let mut symbols = Vec::new();
    let mut strings = None;
    if let Some((symoff, nsyms, stroff, strsize)) = symtab {
        let table = f
            .slice(u64::from(stroff), u64::from(strsize))
            .ok_or_else(|| bad_at(at, "the string table past the file"))?;
        symbols = read_symbols(&f, wide, symoff, nsyms, table)?;
        strings = Some(Cow::Borrowed(table));
    }

    let indirect_symbols = match dysymtab_words {
        Some(words) => read_indirect_symbols(&f, &words)?,
        None => Vec::new(),
    };

    Ok(Object {
        header,
        commands,
        symbols,
        strings,
        indirect_symbols,
        original: Some(Original {
            file: data,
            commands: placed_commands,
            placed,
        }),
    })
}

/// What reading a load command takes.
struct Commands<'d> {
    f: Fields<'d>,
    /// Whether the object is 64-bit.
    wide: bool,
    /// Whether its CPU's relocations may be scattered.
    scatters: bool,
}

impl<'d> Commands<'d> {
    /// The segment command at `at`, with its sections.
    fn segment(&self, at: u64, cmdsize: u32) -> Result<(Command<'d>, Placed)> {
        let Self { f, wide, .. } = *self;
        let (seg_size, sect_size) = if wide { (72, 80) } else { (56, 68) };
        let nsects = f
            .u32(at + seg_size - 8)
            .ok_or_else(|| bad_at(at, "a segment"))?;
        if u64::from(cmdsize) != seg_size + u64::from(nsects) * sect_size {
            return Err(bad_at(at, "a segment's size"));
        }
        let w = if wide { 8 } else { 4 };
        let segname = f.name(at + 8).ok_or_else(|| bad_at(at, "a segment"))?;
        let vmaddr = f
            .word(at + 24, wide)
            .ok_or_else(|| bad_at(at, "a segment"))?;
        let vmsize = f
            .word(at + 24 + w, wide)
            .ok_or_else(|| bad_at(at, "a segment"))?;
        let fileoff = f
            .word(at + 24 + 2 * w, wide)
            .ok_or_else(|| bad_at(at, "a segment"))?;
        let filesize = f
            .word(at + 24 + 3 * w, wide)
            .ok_or_else(|| bad_at(at, "a segment"))?;
        let rest = at + 24 + 4 * w;
        let maxprot = f.u32(rest).ok_or_else(|| bad_at(at, "a segment"))?;
        let initprot = f.u32(rest + 4).ok_or_else(|| bad_at(at, "a segment"))?;
        let flags = f.u32(rest + 12).ok_or_else(|| bad_at(at, "a segment"))?;
        let mut sections = Vec::with_capacity(nsects as usize);
        let mut placed_sections = Vec::with_capacity(nsects as usize);
        for k in 0..u64::from(nsects) {
            let (section, place) = self.section(at, at + seg_size + k * sect_size)?;
            sections.push(section);
            placed_sections.push(place);
        }
        Ok((
            Command::Segment(Segment {
                segname,
                vmaddr,
                maxprot,
                initprot,
                flags,
                sections,
            }),
            Placed::Segment {
                vmsize,
                fileoff,
                filesize,
                sections: placed_sections,
            },
        ))
    }

    /// The section whose header is at `s`, in the segment command at `at`.
    fn section(&self, at: u64, s: u64) -> Result<(Section<'d>, PlacedSection)> {
        let Self { f, wide, .. } = *self;
        let w = if wide { 8 } else { 4 };
        let e = || bad_at(at, "a section");
        let sectname = f.name(s).ok_or_else(e)?;
        let segname = f.name(s + 16).ok_or_else(e)?;
        let addr = f.word(s + 32, wide).ok_or_else(e)?;
        let size = f.word(s + 32 + w, wide).ok_or_else(e)?;
        let r = s + 32 + 2 * w;
        let offset = f.u32(r).ok_or_else(e)?;
        let align = f.u32(r + 4).ok_or_else(e)?;
        let reloff = f.u32(r + 8).ok_or_else(e)?;
        let nreloc = f.u32(r + 12).ok_or_else(e)?;
        let sflags = f.u32(r + 16).ok_or_else(e)?;
        let reserved1 = f.u32(r + 20).ok_or_else(e)?;
        let reserved2 = f.u32(r + 24).ok_or_else(e)?;
        let reserved3 = if wide {
            f.u32(r + 28).ok_or_else(e)?
        } else {
            0
        };
        let zerofill = SectionType::from_flags(sflags).is_zerofill();
        let contents = if zerofill {
            Contents::Zerofill(size)
        } else {
            Contents::Bytes(Cow::Borrowed(
                f.slice(u64::from(offset), size)
                    .ok_or_else(|| bad_at(at, "a section past the file"))?,
            ))
        };
        let relocations = self.relocations(at, reloff, nreloc)?;
        let section = Section {
            sectname,
            segname,
            addr,
            align,
            flags: sflags,
            reserved1,
            reserved2,
            reserved3,
            contents,
            relocations,
        };
        let place = PlacedSection {
            offset,
            size: if zerofill { 0 } else { size },
            reloff,
            nreloc,
        };
        Ok((section, place))
    }

    /// A section's relocations, for the segment command at `at`.
    fn relocations(&self, at: u64, reloff: u32, nreloc: u32) -> Result<Vec<Relocation>> {
        let f = self.f;
        if u64::from(reloff) + u64::from(nreloc) * 8 > f.data.len() as u64 {
            return Err(bad_at(at, "relocations past the file"));
        }
        let mut relocations = Vec::with_capacity(nreloc as usize);
        for i in 0..u64::from(nreloc) {
            let p = u64::from(reloff) + i * 8;
            let w0 = f.u32(p).ok_or_else(|| bad_at(at, "relocations"))?;
            let w1 = f.u32(p + 4).ok_or_else(|| bad_at(at, "relocations"))?;
            relocations.push(decode_relocation(w0, w1, f.endian, self.scatters));
        }
        Ok(relocations)
    }

    /// The link-edit data command `cmd` at `at`, with its data.
    fn linkedit(&self, at: u64, cmd: LoadCommandType) -> Result<(Command<'d>, Placed)> {
        let f = self.f;
        let dataoff = f.u32(at + 8).ok_or_else(|| bad_at(at, "link-edit data"))?;
        let datasize = f.u32(at + 12).ok_or_else(|| bad_at(at, "link-edit data"))?;
        let blob = f
            .slice(u64::from(dataoff), u64::from(datasize))
            .ok_or_else(|| bad_at(at, "link-edit data past the file"))?;
        Ok((
            Command::LinkeditData {
                cmd,
                data: Cow::Borrowed(blob),
            },
            Placed::Linkedit { dataoff, datasize },
        ))
    }

    /// The words of the `LC_DYSYMTAB` at `at`.
    fn dysymtab(&self, at: u64) -> Result<[u32; 18]> {
        let f = self.f;
        let mut words = [0u32; 18];
        for (k, w) in words.iter_mut().enumerate() {
            *w = f
                .u32(at + 8 + 4 * k as u64)
                .ok_or_else(|| bad_at(at, "LC_DYSYMTAB"))?;
        }
        // ntoc, nmodtab, nextrefsyms, nextrel, nlocrel: images' tables.
        if [7, 9, 11, 15, 17].iter().any(|&k| words[k] != 0) {
            return Err(unsupported(
                at,
                "LC_DYSYMTAB tables other than the indirect symbols",
            ));
        }
        Ok(words)
    }
}

/// The symbol table's `nsyms` symbols, at `symoff`, whose names are in
/// `table`.
fn read_symbols<'d>(
    f: &Fields<'d>,
    wide: bool,
    symoff: u32,
    nsyms: u32,
    table: &'d [u8],
) -> Result<Vec<Symbol<'d>>> {
    let entry: u64 = if wide { 16 } else { 12 };
    if u64::from(symoff) + u64::from(nsyms) * entry > f.data.len() as u64 {
        return Err(bad("the symbol table past the file"));
    }
    let mut symbols = Vec::with_capacity(nsyms as usize);
    for k in 0..u64::from(nsyms) {
        let p = u64::from(symoff) + k * entry;
        let e = || bad("symbols");
        let name_offset = f.u32(p).ok_or_else(e)?;
        let n_type = f.data[p as usize + 4];
        let n_sect = f.data[p as usize + 5];
        let n_desc = f.u16(p + 6).ok_or_else(e)?;
        let n_value = f.word(p + 8, wide).ok_or_else(e)?;
        let name = string(table, name_offset).ok_or_else(|| bad("a symbol's name"))?;
        let indirect =
            if n_type & nlist::N_STAB == 0 && SymbolType::from_n_type(n_type) == SymbolType::INDR {
                let at = u32::try_from(n_value).map_err(|_| bad("an alias's target"))?;
                Some(Cow::Borrowed(
                    string(table, at).ok_or_else(|| bad("an alias's target"))?,
                ))
            } else {
                None
            };
        symbols.push(Symbol {
            name: Cow::Borrowed(name),
            name_offset,
            n_type,
            n_sect,
            n_desc,
            n_value,
            indirect,
        });
    }
    Ok(symbols)
}

/// The indirect symbols' indexes, where the `LC_DYSYMTAB` of `words` says
/// they are.
fn read_indirect_symbols(f: &Fields<'_>, words: &[u32; 18]) -> Result<Vec<u32>> {
    let (off, n) = (u64::from(words[12]), u64::from(words[13]));
    if off + n * 4 > f.data.len() as u64 {
        return Err(bad("the indirect symbol table past the file"));
    }
    let mut indirect_symbols = Vec::with_capacity(n as usize);
    for k in 0..n {
        indirect_symbols.push(f.u32(off + 4 * k).ok_or_else(|| bad("indirect symbols"))?);
    }
    Ok(indirect_symbols)
}
