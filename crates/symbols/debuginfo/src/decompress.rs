//! Compressed debug sections: ELF's `SHF_COMPRESSED` (zlib or zstd, after
//! an `Elf*_Chdr`), and the GNU `.zdebug_*` form (`ZLIB`, a big-endian
//! 64-bit size, then zlib) that ELF and Mach-O (`__zdebug_*`) use.
//!
//! Decompression stops at the size the header declares (at most
//! [`MAX_SIZE`]): a section that claims little and inflates to much is
//! rejected, not followed.
//!
//! Also xz ([`xz`]), for ELF's MiniDebugInfo (`.gnu_debugdata`): the
//! container is read here, its LZMA2 data by `lzma-rust2`.

use turbonop_coff_object::ObjectFile;
use turbonop_core::{leb128, u32_le_at};
use turbonop_elf::{CompressionType, Machine, SectionType, section_flags};
use turbonop_elf::{Elf, Section};

/// A debug section: its name without its prefix (`info` for
/// `.debug_info`), its contents (decompressed if they were compressed),
/// and, if the contents are the file's own bytes, where they start in
/// the input.
pub type DebugSection<'d> = (&'d [u8], std::borrow::Cow<'d, [u8]>, Option<u64>);

/// The largest section decompressed.
pub const MAX_SIZE: u64 = 1 << 32;

/// zlib data to `size` bytes, exactly.
pub fn zlib(data: &[u8], size: u64) -> Option<Vec<u8>> {
    if size > MAX_SIZE {
        return None;
    }
    let limit = usize::try_from(size).ok()?;
    let out = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(data, limit).ok()?;
    (out.len() == limit).then_some(out)
}

/// zstd data to `size` bytes, exactly.
pub fn zstd(data: &[u8], size: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    if size > MAX_SIZE {
        return None;
    }
    let limit = usize::try_from(size).ok()?;
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(data).ok()?;
    let mut out = Vec::with_capacity(limit.min(1 << 24));
    // One byte past the limit tells a lie from the truth.
    (&mut decoder).take(size + 1).read_to_end(&mut out).ok()?;
    (out.len() == limit).then_some(out)
}

/// The largest LZMA2 dictionary [`xz`] allocates (xz's presets use at
/// most 64 MiB; a header can ask for 4 GiB).
pub const MAX_DICT: u32 = 64 << 20;

/// An xz stream's contents (all its blocks, and any streams after it),
/// at most `limit` bytes; `None` if it is damaged, uses a filter other
/// than LZMA2 alone, asks for a dictionary past [`MAX_DICT`], or holds
/// more than `limit` bytes. Headers, the index, and CRC-32 and CRC-64
/// checks are verified (SHA-256 checks are not).
pub fn xz(data: &[u8], limit: u64) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = data;
    loop {
        rest = xz_stream(rest, limit, &mut out)?;
        // Stream padding (zero words), then perhaps another stream.
        let zeros = rest.iter().take_while(|&&b| b == 0).count();
        if zeros % 4 != 0 {
            return None;
        }
        rest = &rest[zeros..];
        if rest.is_empty() {
            return Some(out);
        }
    }
}

const XZ_MAGIC: &[u8; 6] = b"\xFD7zXZ\0";

/// One xz stream's blocks into `out`; what follows its footer.
fn xz_stream<'d>(data: &'d [u8], limit: u64, out: &mut Vec<u8>) -> Option<&'d [u8]> {
    use turbonop_core::crc32::checksum as crc32;
    let header = data.get(..12)?;
    if &header[..6] != XZ_MAGIC || header[6] != 0 || u32_le_at(header, 8)? != crc32(&header[6..8]) {
        return None;
    }
    let check = header[7] & 0x0F;
    if header[7] & 0xF0 != 0 {
        return None;
    }
    let check_size = match check {
        0 => 0,
        1..=3 => 4,
        4..=6 => 8,
        7..=9 => 16,
        _ => 32,
    };
    let mut at = 12usize;
    let mut blocks = 0u64;
    loop {
        let size_byte = *data.get(at)?;
        if size_byte == 0 {
            break;
        }
        let header_size = (usize::from(size_byte) + 1) * 4;
        let bh = data.get(at..at + header_size)?;
        let (body, crc) = bh.split_at(header_size - 4);
        if u32_le_at(crc, 0)? != crc32(body) {
            return None;
        }
        let flags = body[1];
        // Reserved bits, or more than one filter.
        if flags & 0x3F != 0 {
            return None;
        }
        let mut p = 2usize;
        let compressed = if flags & 0x40 != 0 {
            Some(varint(body, &mut p)?)
        } else {
            None
        };
        let uncompressed = if flags & 0x80 != 0 {
            Some(varint(body, &mut p)?)
        } else {
            None
        };
        // The one filter: LZMA2 (0x21), with its dictionary size.
        let (id, props) = (varint(body, &mut p)?, varint(body, &mut p)?);
        if id != 0x21 || props != 1 {
            return None;
        }
        let dict = lzma2_dict(*body.get(p)?)?;
        p += 1;
        if body.get(p..)?.iter().any(|&b| b != 0) {
            return None;
        }
        at += header_size;
        let start_len = out.len();
        let consumed = lzma2(data.get(at..)?, dict, limit, out)?;
        let produced = (out.len() - start_len) as u64;
        if compressed.is_some_and(|c| c != consumed as u64)
            || uncompressed.is_some_and(|u| u != produced)
        {
            return None;
        }
        at += consumed;
        // Block padding to a multiple of four, then the check.
        while !at.is_multiple_of(4) {
            if *data.get(at)? != 0 {
                return None;
            }
            at += 1;
        }
        let stored = data.get(at..at + check_size)?;
        let block = &out[start_len..];
        let ok = match check {
            1 => stored == crc32(block).to_le_bytes(),
            4 => stored == crc64(block).to_le_bytes(),
            _ => true,
        };
        if !ok {
            return None;
        }
        at += check_size;
        blocks += 1;
    }
    // The index: its records (one per block), then the footer.
    let index_start = at;
    let mut p = at + 1;
    let records = varint(data, &mut p)?;
    if records != blocks {
        return None;
    }
    for _ in 0..records {
        varint(data, &mut p)?;
        varint(data, &mut p)?;
    }
    while !p.is_multiple_of(4) {
        if *data.get(p)? != 0 {
            return None;
        }
        p += 1;
    }
    if u32_le_at(data, p)? != crc32(&data[index_start..p]) {
        return None;
    }
    p += 4;
    let footer = data.get(p..p + 12)?;
    if &footer[10..12] != b"YZ"
        || footer[8..10] != header[6..8]
        || u32_le_at(footer, 0)? != crc32(&footer[4..10])
    {
        return None;
    }
    let backward = (u64::from(u32_le_at(footer, 4)?) + 1) * 4;
    if backward != (p - index_start) as u64 {
        return None;
    }
    Some(&data[p + 12..])
}

/// An xz multibyte integer at `*p` (at most nine bytes, in its shortest
/// form).
fn varint(data: &[u8], p: &mut usize) -> Option<u64> {
    let start = *p;
    let v = leb128::read_unsigned_bounded(data, p, 9).ok()?;
    // (A last byte of 0 after others is a longer form than needed.)
    (*p - start == 1 || data[*p - 1] != 0).then_some(v)
}

/// LZMA2's dictionary size from its property byte (at most [`MAX_DICT`]).
fn lzma2_dict(b: u8) -> Option<u32> {
    if b >= 40 {
        return None;
    }
    let size = (2 | u32::from(b & 1)) << (b / 2 + 11);
    (size <= MAX_DICT).then_some(size)
}

/// Decompresses the LZMA2 data at the start of `data` into `out`
/// (failing past `limit` bytes in all); how many bytes of `data` it took.
fn lzma2(data: &[u8], dict: u32, limit: u64, out: &mut Vec<u8>) -> Option<usize> {
    use std::io::Read;
    /// The input, counting what the decoder takes.
    struct Counted<'d> {
        data: &'d [u8],
        at: usize,
    }
    impl Read for Counted<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.data.len() - self.at);
            buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
            self.at += n;
            Ok(n)
        }
    }
    let room = limit.checked_sub(out.len() as u64)?;
    let mut reader = lzma_rust2::Lzma2Reader::new(Counted { data, at: 0 }, dict, None);
    (&mut reader).take(room + 1).read_to_end(out).ok()?;
    if out.len() as u64 > limit {
        return None;
    }
    Some(reader.into_inner().at)
}

/// The CRC-64 xz checks with (ECMA-182, reflected).
fn crc64(data: &[u8]) -> u64 {
    static TABLE: std::sync::OnceLock<[u64; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [0u64; 256];
        for (i, e) in (0u64..).zip(t.iter_mut()) {
            let mut c = i;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xC96C_5795_D787_0F42 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *e = c;
        }
        t
    });
    !data.iter().fold(!0u64, |crc, &b| {
        table[((crc ^ u64::from(b)) & 0xFF) as usize] ^ (crc >> 8)
    })
}

/// A compressed section, not yet inflated.
#[derive(Clone, Copy, Debug)]
pub struct Compressed<'d> {
    kind: CompressionType,
    data: &'d [u8],
    /// Its size inflated, as its header has it.
    size: u64,
}

impl<'d> Compressed<'d> {
    /// The GNU `.zdebug_*` section with these contents.
    pub fn gnu(data: &'d [u8]) -> Option<Self> {
        let rest = data.strip_prefix(b"ZLIB")?;
        Some(Self {
            kind: CompressionType::ZLIB,
            size: u64::from_be_bytes(rest.get(..8)?.try_into().ok()?),
            data: &rest[8..],
        })
    }

    /// The `SHF_COMPRESSED` section `sec` of `elf`.
    fn elf(elf: &Elf<'d>, sec: &Section<'_>) -> Option<Self> {
        let c = elf.compression(sec)?;
        Some(Self {
            kind: c.kind,
            data: elf
                .section_data(sec)
                .get(usize::try_from(c.data_offset).ok()?..)?,
            size: c.size,
        })
    }

    /// How many bytes it is, compressed.
    pub fn data_len(&self) -> u64 {
        self.data.len() as u64
    }

    /// Its contents; `None` if they are damaged, or not of the size said.
    pub fn inflate(&self) -> Option<Vec<u8>> {
        match self.kind {
            CompressionType::ZLIB => zlib(self.data, self.size),
            CompressionType::ZSTD => zstd(self.data, self.size),
            _ => None,
        }
    }
}

/// A GNU `.zdebug_*` section's contents, decompressed.
pub fn gnu_zdebug(data: &[u8]) -> Option<Vec<u8>> {
    Compressed::gnu(data)?.inflate()
}

/// A debug section's name without its prefix, and whether it is in the
/// GNU compressed form: `.debug_info` is `info`, `.zdebug_info` is `info`
/// (compressed).
pub fn debug_name<'a>(name: &'a [u8], plain: &[u8], gnu: &[u8]) -> Option<(&'a [u8], bool)> {
    if let Some(n) = name.strip_prefix(plain) {
        return Some((n, false));
    }
    name.strip_prefix(gnu).map(|n| (n, true))
}

/// A debug section as an ELF file has it.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ElfSection<'d> {
    Plain(&'d [u8]),
    Compressed(Compressed<'d>),
}

/// An ELF file's DWARF sections as it has them, compressed or not: each
/// with its header, and its name (prefix stripped). (An object's aren't
/// relocated.)
pub(crate) fn elf_sections_as_they_are<'e, 'd>(
    elf: &'e Elf<'d>,
) -> impl Iterator<Item = (&'e Section<'d>, &'d [u8], ElfSection<'d>)> {
    elf.sections().iter().filter_map(|sec| {
        let (name, gnu) = debug_name(sec.name, b".debug_", b".zdebug_")?;
        let contents = if gnu {
            ElfSection::Compressed(Compressed::gnu(elf.section_data(sec))?)
        } else if sec.flags & section_flags::COMPRESSED != 0 {
            ElfSection::Compressed(Compressed::elf(elf, sec)?)
        } else {
            ElfSection::Plain(elf.section_data(sec))
        };
        Some((sec, name, contents))
    })
}

/// An ELF file's DWARF sections, compressed ones decompressed (at once):
/// each with its name (prefix stripped), contents, and, if the contents are
/// the file's own bytes, where they start in the input (`file_offset` plus
/// the section's offset).
pub fn elf_dwarf_sections<'d>(elf: &Elf<'d>, file_offset: Option<u64>) -> Vec<DebugSection<'d>> {
    // (An object's, to relocate its sections: made once.)
    let object = elf
        .is_object()
        .then(|| turbonop_elf_object::ObjectFile::new(elf.clone()).ok())
        .flatten();
    let sections: Vec<_> = elf_sections_as_they_are(elf).collect();
    let read = |i: usize| {
        let (sec, name, contents) = sections[i];
        let mut section: DebugSection<'d> = match contents {
            ElfSection::Compressed(c) => (name, c.inflate()?.into(), None),
            ElfSection::Plain(data) => (name, data.into(), file_offset.map(|o| o + sec.offset)),
        };
        // An object's: with its relocations applied, as a linker would
        // (its string offsets and addresses are their addends, in RELA
        // objects).
        if let Some(object) = &object
            && elf.sections().iter().any(|r| {
                matches!(
                    r.kind,
                    turbonop_elf::SectionType::REL | turbonop_elf::SectionType::RELA
                ) && r.info as usize == sec.index
            })
            && relocate(object, sec.index, section.1.to_mut())
        {
            section.2 = None;
        }
        Some(section)
    };
    let compressed = |s: &ElfSection<'_>| matches!(s, ElfSection::Compressed(_));
    let read: Vec<Option<DebugSection<'d>>> = if sections.iter().any(|s| compressed(&s.2)) {
        turbonop_par::map_costed(sections.len(), |i| sections[i].0.size, read)
    } else {
        (0..sections.len()).map(read).collect()
    };
    read.into_iter().flatten().collect()
}

/// Applies the relocations of an object's section `index` that write an
/// absolute value (an address, an offset into another section: its
/// symbol's value and the addend) to `data`, its contents. Whether any
/// were.
fn relocate(object: &turbonop_elf_object::ObjectFile<'_>, index: usize, data: &mut [u8]) -> bool {
    use turbonop_elf::relocation::{
        aarch64::*, arm::*, i386::*, loongarch::*, mips::*, ppc::*, ppc64::*, riscv::*, x86_64::*,
    };
    let elf = object.elf();
    let machine = elf.header().machine;
    // The width an absolute relocation writes, by machine and type.
    let width = |kind: u32| -> Option<usize> {
        Some(match (machine, kind) {
            (Machine::X86_64, R_X86_64_64 | R_X86_64_DTPOFF64) => 8,
            (Machine::X86_64, R_X86_64_32 | R_X86_64_32S | R_X86_64_DTPOFF32) => 4,
            (Machine::AARCH64, R_AARCH64_ABS64) => 8,
            (Machine::AARCH64, R_AARCH64_ABS32) => 4,
            (Machine::I386, R_386_32 | R_386_TLS_LDO_32)
            | (Machine::ARM, R_ARM_ABS32 | R_ARM_TLS_LDO32) => 4,
            (Machine::RISCV, R_RISCV_32) => 4,
            (Machine::RISCV, R_RISCV_64) => 8,
            (Machine::MIPS, R_MIPS_32) | (Machine::PPC, R_PPC_ADDR32) => 4,
            (Machine::MIPS, R_MIPS_64) => 8,
            (Machine::LOONGARCH, R_LARCH_32) => 4,
            (Machine::LOONGARCH, R_LARCH_64) => 8,
            (Machine::PPC64, R_PPC64_ADDR32) => 4,
            (Machine::PPC64, R_PPC64_ADDR64) => 8,
            _ => return None,
        })
    };
    let big = elf.endian() == turbonop_core::Endian::Big;
    let sections = elf.sections();
    // (Where a linker would lay the sections out: so the object's
    // addresses don't overlap, as its image's sections don't.)
    let addresses = object.section_addresses();
    let mut any = false;
    for rel in sections.iter().filter(|s| {
        matches!(s.kind, SectionType::REL | SectionType::RELA) && s.info as usize == index
    }) {
        let symbols = sections
            .get(rel.link as usize)
            .map(|t| elf.symbols_in(t))
            .unwrap_or_default();
        for r in elf.relocations_in(rel) {
            let Some(w) = width(r.kind) else { continue };
            let (Ok(at), Some(sym)) = (usize::try_from(r.offset), symbols.get(r.symbol as usize))
            else {
                continue;
            };
            let Some(place) = data.get_mut(at..at.saturating_add(w)) else {
                continue;
            };
            let read = |b: &[u8]| -> u64 {
                if big {
                    b.iter().fold(0, |v, &x| (v << 8) | u64::from(x))
                } else {
                    b.iter().rev().fold(0, |v, &x| (v << 8) | u64::from(x))
                }
            };
            // (REL: the addend is the bytes it patches.)
            let addend = r.addend.map_or_else(|| read(place), i64::cast_unsigned);
            let value = object.symbol_address(sym, &addresses).wrapping_add(addend);
            let bytes = if big {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            };
            // (The low `w` bytes, in the image's order.)
            let low = if big { &bytes[8 - w..] } else { &bytes[..w] };
            place.copy_from_slice(low);
            any = true;
        }
    }
    any
}

/// Applies the relocations of a COFF object's section `index` (0-based)
/// that write an absolute value to `data`, its contents: an address
/// (`ADDR64`, `ADDR32`, `ADDR32NB`: its symbol's, as the object's sections
/// are laid out, `addresses`: see [`ObjectFile::section_addresses`]), an
/// offset in a section (`SECREL`), or a section's number (`SECTION`); each
/// address and offset plus the bytes it patches (COFF's addend). Whether
/// any were.
pub fn coff_relocate(
    pe: &ObjectFile<'_>,
    addresses: &[u64],
    index: usize,
    data: &mut [u8],
) -> bool {
    use turbonop_coff::relocation::{Types, amd64, arm, arm64, i386};
    #[derive(Clone, Copy)]
    enum Write {
        Address(usize),
        SectionOffset,
        Section,
    }
    let Some(types) = Types::of(pe.machine()) else {
        return false;
    };
    let write = |kind: u16| -> Option<Write> {
        Some(match (types, kind) {
            (Types::Amd64, amd64::ADDR64) | (Types::Arm64, arm64::ADDR64) => Write::Address(8),
            (Types::Amd64, amd64::ADDR32 | amd64::ADDR32NB)
            | (Types::I386, i386::DIR32 | i386::DIR32NB)
            | (Types::Arm64, arm64::ADDR32 | arm64::ADDR32NB)
            | (Types::Arm, arm::ADDR32 | arm::ADDR32NB) => Write::Address(4),
            _ if kind == types.secrel() => Write::SectionOffset,
            _ if kind == types.section() => Write::Section,
            _ => return None,
        })
    };
    let (Some(header), Ok(Some(symbols))) = (pe.sections().get(index), pe.symbols()) else {
        return false;
    };
    let mut any = false;
    for r in pe.relocations(header) {
        let Some(w) = write(r.kind.get()) else {
            continue;
        };
        let (Ok(at), Some(sym)) = (
            usize::try_from(r.virtual_address.get()),
            symbols.get(r.symbol_table_index.get() as usize),
        ) else {
            continue;
        };
        let width = match w {
            Write::Address(n) => n,
            Write::SectionOffset => 4,
            Write::Section => 2,
        };
        let Some(place) = data.get_mut(at..at.saturating_add(width)) else {
            continue;
        };
        let mut addend = [0u8; 8];
        addend[..width].copy_from_slice(place);
        let addend = u64::from_le_bytes(addend);
        let section = usize::try_from(sym.section)
            .ok()
            .and_then(|n| n.checked_sub(1));
        let value = match w {
            Write::Address(_) => section
                .and_then(|n| addresses.get(n))
                .copied()
                .unwrap_or(0)
                .wrapping_add(u64::from(sym.value))
                .wrapping_add(addend),
            Write::SectionOffset => u64::from(sym.value).wrapping_add(addend),
            Write::Section => u64::try_from(sym.section).unwrap_or(0),
        };
        place.copy_from_slice(&value.to_le_bytes()[..width]);
        any = true;
    }
    any
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_limits() {
        let text: Vec<u8> = (0..10_000u32)
            .flat_map(|i| (i % 251).to_le_bytes())
            .collect();
        let z = miniz_oxide::deflate::compress_to_vec_zlib(&text, 6);
        assert_eq!(zlib(&z, text.len() as u64).as_deref(), Some(&text[..]));
        // A size that lies, either way, is rejected.
        assert_eq!(zlib(&z, text.len() as u64 - 1), None);
        assert_eq!(zlib(&z, text.len() as u64 + 1), None);
        assert_eq!(zlib(b"not zlib", 10), None);
        assert_eq!(zlib(&z, MAX_SIZE + 1), None);
        let mut gnu = b"ZLIB".to_vec();
        gnu.extend((text.len() as u64).to_be_bytes());
        gnu.extend(&z);
        assert_eq!(gnu_zdebug(&gnu).as_deref(), Some(&text[..]));
        assert_eq!(gnu_zdebug(b"ZLIB\0\0"), None);
        assert_eq!(gnu_zdebug(b"ZSTD"), None);
        // zstd: a frame from the fixture generator's library is in the
        // compressed fixture; here, malformed input fails cleanly.
        assert_eq!(zstd(b"garbage", 10), None);
        assert_eq!(zstd(&[], 0), None);
        for n in 0..z.len() {
            let _ = zlib(&z[..n], text.len() as u64);
        }
        assert_eq!(
            debug_name(b".debug_info", b".debug_", b".zdebug_"),
            Some((&b"info"[..], false))
        );
        assert_eq!(
            debug_name(b".zdebug_line", b".debug_", b".zdebug_"),
            Some((&b"line"[..], true))
        );
        assert_eq!(debug_name(b".text", b".debug_", b".zdebug_"), None);
    }
}
