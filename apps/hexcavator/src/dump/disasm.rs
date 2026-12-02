//! `/disasm`: linear disassembly of code sections, matching dumpbin.
//!
//! x86, x64, and ARM64 code is supported. Hybrid images (ARM64EC, ARM64X,
//! and x86 CHPE) say in their code range map which ranges hold which kind
//! of code; like dumpbin, only those ranges are disassembled.

use std::io::{self, Write};

use super::Dumped;
use turbonop_coff::raw::SectionHeader;
use turbonop_coff::{Machine, section_characteristics as scn};
use turbonop_core::Rva;
use turbonop_pe_image::CodeKind;
use turbonop_x86::{Mode, decode, format};

use crate::symbols::SymbolMap;

/// What to decode a range as.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Arch {
    X86(Mode),
    Arm64,
}

fn isa(file: Dumped<'_, '_>) -> Option<Arch> {
    match file.coff().machine() {
        Machine::AMD64 => Some(Arch::X86(Mode::Bits64)),
        Machine::I386 | Machine::CHPE_X86 => Some(Arch::X86(Mode::Bits32)),
        Machine::ARM64 | Machine::ARM64EC | Machine::ARM64X => Some(Arch::Arm64),
        _ => None,
    }
}

/// Notes (once) that the file's machine cannot be disassembled yet.
pub fn check_machine(out: &mut dyn Write, file: Dumped<'_, '_>) -> io::Result<()> {
    if isa(file).is_none() {
        writeln!(
            out,
            "\n  (disassembly of {} code is not supported yet)",
            file.coff().machine().name().unwrap_or("this machine's")
        )?;
    }
    Ok(())
}

/// The ranges of `section` to disassemble, and how: the whole section, or
/// for hybrid images the parts the code range map covers.
fn ranges(file: Dumped<'_, '_>, section: &SectionHeader) -> Vec<(Rva, u32, Arch)> {
    let start = section.virtual_address.get();
    let raw = section.size_of_raw_data.get();
    let size = match (file, section.virtual_size.get()) {
        (Dumped::Image(_), v) if v != 0 => v.min(raw),
        _ => raw,
    };
    let hybrid = file
        .image()
        .and_then(turbonop_pe_image::ImageFile::load_config)
        .and_then(|c| c.hybrid_metadata());
    let Some(hybrid) = hybrid else {
        return isa(file).map_or_else(Vec::new, |i| vec![(Rva(start), size, i)]);
    };
    let x86_mode = if hybrid.is_x86() {
        Mode::Bits32
    } else {
        Mode::Bits64
    };
    let end = start + size;
    hybrid
        .code_ranges()
        .filter_map(|r| {
            let lo = r.rva.get().max(start);
            let hi = r.rva.get().saturating_add(r.size).min(end);
            (lo < hi).then(|| {
                let isa = match r.kind {
                    CodeKind::X64 | CodeKind::X86 => Arch::X86(x86_mode),
                    CodeKind::Arm64 | CodeKind::Arm64ec => Arch::Arm64,
                };
                (Rva(lo), hi - lo, isa)
            })
        })
        .collect()
}

/// Disassembles `section`, if it holds code.
pub fn disassemble_section(
    out: &mut dyn Write,
    file: Dumped<'_, '_>,
    section: &SectionHeader,
    symbols: Option<&SymbolMap>,
) -> io::Result<()> {
    let flags = section.characteristics.get();
    if flags & (scn::CNT_CODE | scn::MEM_EXECUTE) == 0 {
        return Ok(());
    }
    let ranges = ranges(file, section);
    if ranges.is_empty() {
        return Ok(());
    }
    let base = file
        .image()
        .map_or(0, |i| i.optional_header().image_base().get());
    let section_start = section.virtual_address.get();
    let raw_start = section.pointer_to_raw_data.get() as usize;
    writeln!(out)?;
    for (rva, size, isa) in ranges {
        let offset = raw_start + (rva.get() - section_start) as usize;
        let Some(bytes) = file
            .coff()
            .data()
            .get(offset..)
            .and_then(|d| d.get(..size as usize))
        else {
            continue;
        };
        let address = base + u64::from(rva.get());
        match isa {
            Arch::X86(mode) => listing(out, mode, address, bytes, symbols)?,
            Arch::Arm64 => arm64_listing(out, address, bytes, symbols)?,
        }
    }
    Ok(())
}

/// Writes a dumpbin-style listing of `bytes`, which start at `address`.
pub fn listing(
    out: &mut dyn Write,
    mode: Mode,
    address: u64,
    bytes: &[u8],
    symbols: Option<&SymbolMap>,
) -> io::Result<()> {
    let width = if mode == Mode::Bits64 { 16 } else { 8 };
    in_parts(out, bytes.len(), |offset, out| {
        let here = address + offset as u64;
        if let Some(label) = symbols.and_then(|s| s.at(here)) {
            let _ = writeln!(out, "{label}:");
        }
        // Bytes no object contributed are shown as data.
        if let Some(end) = symbols.and_then(|s| s.gap_end(here)) {
            let room = usize::try_from(end - here).unwrap_or(usize::MAX);
            let n = room.min(16).min(bytes.len() - offset);
            let _ = data_line(out, width, here, &bytes[offset..offset + n]);
            return Some(offset + n);
        }
        let (len, inst) = match decode(&bytes[offset..], mode) {
            Ok(inst) => (inst.len(), Some(inst)),
            Err(_) => (1, None),
        };
        let line = &bytes[offset..offset + len];
        // (With symbols, as dumpbin writes with a PDB.)
        let text = match symbols {
            Some(names) => format::listing_with(mode, here, line, inst.as_ref(), names),
            None => format::listing(mode, here, line, inst.as_ref()),
        };
        out.extend_from_slice(text.as_bytes());
        Some(offset + len)
    })
}

/// Writes the listing of `len` bytes that `line` makes a line at a time
/// (each line's text, given its offset, to the buffer; the next line's
/// offset, or `None` at the end), on every core.
///
/// The bytes are listed in parts, each on its own core, then joined where
/// the sweep of the part before ended. What a line shows depends only on
/// its offset, and a linear sweep falls back into step within a few
/// instructions of any start: each part is taken from the line at that
/// offset, or listed again from it if it has none. The output is the one
/// sweep's, part for part.
fn in_parts(
    out: &mut dyn Write,
    len: usize,
    line: impl Fn(usize, &mut Vec<u8>) -> Option<usize> + Sync,
) -> io::Result<()> {
    const PART: usize = 256 * 1024;
    let threads = turbonop_par::threads();
    if threads < 2 || len < 2 * PART {
        let mut buf = Vec::new();
        sweep(&mut buf, 0, len, len, &line, None);
        return out.write_all(&buf);
    }
    let starts: Vec<usize> = (0..len).step_by(PART).collect();
    // (A window of parts at a time: their text, held until written, is
    // some 20 times the code.)
    let mut at = 0usize;
    for window in starts.chunks(threads * 2) {
        let parts = turbonop_par::map(window, 1, |&from| {
            let to = (from + PART).min(len);
            let mut buf = Vec::new();
            let mut lines = Vec::new();
            let end = sweep(&mut buf, from, to, len, &line, Some(&mut lines));
            (from, to, buf, lines, end)
        });
        for (from, to, buf, lines, end) in parts {
            if at >= to {
                continue;
            }
            if at == from {
                out.write_all(&buf)?;
                at = end;
                continue;
            }
            match lines.binary_search_by_key(&at, |l: &(usize, usize)| l.0) {
                Ok(k) => {
                    out.write_all(&buf[lines[k].1..])?;
                    at = end;
                }
                Err(_) => {
                    let mut again = Vec::new();
                    at = sweep(&mut again, at, to, len, &line, None);
                    out.write_all(&again)?;
                }
            }
        }
    }
    Ok(())
}

/// Lists from offset `from` until a line starts at or after `to` (or
/// there are no more, at `len`); returns where it stopped. `lines` gets
/// each line's offset and where its text starts in `out`.
fn sweep(
    out: &mut Vec<u8>,
    from: usize,
    to: usize,
    len: usize,
    line: &impl Fn(usize, &mut Vec<u8>) -> Option<usize>,
    mut lines: Option<&mut Vec<(usize, usize)>>,
) -> usize {
    let mut offset = from;
    while offset < to {
        let mark = out.len();
        match line(offset, out) {
            Some(next) => {
                if let Some(lines) = lines.as_deref_mut() {
                    lines.push((offset, mark));
                }
                offset = next;
            }
            None => return len,
        }
    }
    offset
}

impl turbonop_isa::Resolver for SymbolMap {
    fn resolve(&self, r: turbonop_isa::Reference, out: &mut dyn turbonop_isa::TokenSink) -> bool {
        let turbonop_isa::Reference::Address(a) = r else {
            return false;
        };
        let Some(name) = self.public_at(a) else {
            return false;
        };
        out.token(turbonop_isa::TokenKind::Name, name);
        true
    }
}

/// An ARM64 listing: one line per word, `address: word  instruction`.
fn arm64_listing(
    out: &mut dyn Write,
    address: u64,
    bytes: &[u8],
    symbols: Option<&SymbolMap>,
) -> io::Result<()> {
    in_parts(out, bytes.len(), |offset, out| {
        if offset + 4 > bytes.len() {
            return None;
        }
        let here = address + offset as u64;
        if let Some(label) = symbols.and_then(|s| s.at(here)) {
            let _ = writeln!(out, "{label}:");
        }
        if let Some(end) = symbols.and_then(|s| s.gap_end(here)) {
            let room = usize::try_from(end - here).unwrap_or(usize::MAX);
            let n = room.min(16).min(bytes.len() - offset);
            let _ = data_line(out, 16, here, &bytes[offset..offset + n]);
            return Some(offset + n);
        }
        let word = u32::from_le_bytes(bytes[offset..offset + 4].try_into().ok()?);
        let text = turbonop_arm64::decode(word).map_or_else(
            |_| String::new(),
            |inst| match symbols {
                Some(s) => turbonop_arm64::format_with(&inst, here, s),
                None => turbonop_arm64::format(&inst, here),
            },
        );
        let line = format!("  {here:016X}: {word:08X}  {text}");
        let _ = writeln!(out, "{}", line.trim_end());
        Some(offset + 4)
    })
}

/// A line of raw bytes: hex, then the bytes as text.
fn data_line(out: &mut dyn Write, width: usize, address: u64, bytes: &[u8]) -> io::Result<()> {
    let addr = if width == 16 {
        format!("{address:016X}")
    } else {
        format!("{:08X}", address & 0xFFFF_FFFF)
    };
    let hex: String = bytes.iter().map(|b| format!("{b:02X} ")).collect();
    let text: String = bytes.iter().map(|&b| shown_char(b)).collect();
    writeln!(out, "  {addr}: {hex:<48} {text}")
}

/// How dumpbin shows a byte as text. It reads the byte as Windows-1252 and
/// writes the console's code page (437): printable ASCII as itself;
/// characters code page 437 has as themselves (dumpbin writes their 437
/// bytes; hexcavator writes the characters); others as Windows' "best fit" ASCII
/// (`Ì` as `I`, `‘` as a backquote); anything else as a dot.
fn shown_char(b: u8) -> char {
    const IN_CP437: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥ƒáíóúñÑªº¿¬½¼¡«»ßµ±÷°·²§¶•¤";
    let c = match b {
        0x20..=0x7E | 0x09 => return char::from(b),
        0x80 => '€',
        0x82 => '‚',
        0x83 => 'ƒ',
        0x84 => '„',
        0x85 => '…',
        0x86 => '†',
        0x87 => '‡',
        0x88 => 'ˆ',
        0x89 => '‰',
        0x8A => 'Š',
        0x8B => '‹',
        0x8C => 'Œ',
        0x8E => 'Ž',
        0x91 => '‘',
        0x92 => '’',
        0x93 => '“',
        0x94 => '”',
        0x95 => '•',
        0x96 => '–',
        0x97 => '—',
        0x98 => '˜',
        0x99 => '™',
        0x9A => 'š',
        0x9B => '›',
        0x9C => 'œ',
        0x9E => 'ž',
        0x9F => 'Ÿ',
        0xA0..=0xFF => char::from(b),
        _ => return '.',
    };
    if IN_CP437.contains(c) {
        return c;
    }
    // Best fit.
    match c {
        'À'..='Ã' => 'A',
        'È' | 'Ê' | 'Ë' => 'E',
        'Ì'..='Ï' => 'I',
        'Ò'..='Õ' | 'Ø' => 'O',
        'Ù'..='Û' => 'U',
        'Ý' | 'Ÿ' => 'Y',
        'ã' => 'a',
        'õ' | 'ø' => 'o',
        'ý' => 'y',
        'Š' => 'S',
        'š' => 's',
        'Ž' => 'Z',
        'ž' => 'z',
        'Œ' => 'O',
        'œ' => 'o',
        '¯' => '_',
        '‘' => '`',
        '’' | '´' => '\'',
        '“' | '”' | '„' | '¨' => '"',
        '‚' | '¸' => ',',
        '‹' => '<',
        '‰' => '%',
        '†' | '‡' => '+',
        '›' => '>',
        '–' | '—' | '\u{AD}' => '-',
        'ˆ' => '^',
        '˜' => '~',
        '¦' => '|',
        '©' => 'c',
        '®' => 'r',
        '³' => '3',
        '¹' => '1',
        '×' => 'x',
        'Ð' => 'D',
        'ð' => 'd',
        _ => '.',
    }
}
