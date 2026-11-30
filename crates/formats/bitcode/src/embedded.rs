//! Bitcode where it's kept: a bitcode file itself (bare or wrapped),
//! objects' sections (ELF's `.llvmbc` and fat LTO objects' `.llvm.lto`,
//! Mach-O's `__LLVM,__bitcode`, COFF's `.llvmbc`, WebAssembly's `.llvmbc`
//! custom section), each with the command line beside it (`.llvmcmd`,
//! `__LLVM,__cmdline`), universal Mach-O files' slices, and archives'
//! members (LTO objects, or objects with bitcode in them).
//!
//! A linked image's section can hold several modules' bitcode back to
//! back: each is found.

use turbonop_coff::{FileKind, Machine};

use alloc::borrow::Cow;
use alloc::vec::Vec;

use turbonop_coff_object::{Object, SectionData};
use turbonop_core::{u16_le_at, u32_le_at};
use turbonop_elf::Elf;
use turbonop_macho::MachO;

use crate::bitstream::{Stream, WRAPPER_MAGIC, idx, is_bitcode};

/// What held the bitcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Container {
    /// The file (or member) is bitcode.
    File,
    /// An ELF object or image's section.
    Elf,
    /// A Mach-O file's section.
    MachO,
    /// A COFF object's section.
    Coff,
    /// A WebAssembly module's custom section.
    Wasm,
}

/// Bitcode found in a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Embedded<'d> {
    /// What held it.
    pub container: Container,
    /// The archive member it's in (its name), if any.
    pub member: Option<Cow<'d, [u8]>>,
    /// The universal Mach-O slice it's in (CPU type and subtype), if any.
    pub slice: Option<(turbonop_macho::CpuType, turbonop_macho::CpuSubtype)>,
    /// The section it's in, if any.
    pub section: Option<Cow<'d, [u8]>>,
    /// Where it starts in the file.
    pub offset: u64,
    /// The bitcode (from its magic, or its wrapper).
    pub data: &'d [u8],
    /// The compiler's command line, from the section beside it (NUL
    /// separated), if any.
    pub command_line: Option<&'d [u8]>,
}

/// Sections that hold bitcode (ELF, COFF, WebAssembly).
const BITCODE_SECTIONS: &[&[u8]] = &[b".llvmbc", b".llvm.lto"];
/// The section that holds the command line.
const COMMAND_SECTION: &[u8] = b".llvmcmd";

/// COFF machines: objects of others aren't taken for COFF.
const COFF_MACHINES: &[Machine] = &[
    Machine::I386,
    Machine::AMD64,
    Machine::ARM64,
    Machine::ARMNT,
    Machine::ARM64EC,
    Machine::ARM64X,
    Machine::ARM,
    Machine::IA64,
    Machine::RISCV32,
    Machine::RISCV64,
    Machine::RISCV128,
];

/// A regular archive's files (its tables left out): each one's name (GNU's
/// `name/`, `/<offset>` into `//`, or BSD's `#1/<length>`), where its data
/// starts, and its data. (A small reader of its own: `turbonop-archive`
/// reads bitcode with this crate.)
fn archive_files(data: &[u8]) -> Vec<(&[u8], u64, &[u8])> {
    fn decimal(b: &[u8]) -> Option<usize> {
        let t = &b[..b.iter().rposition(|&c| c != b' ').map_or(0, |p| p + 1)];
        if t.is_empty() || !t.iter().all(u8::is_ascii_digit) {
            return None;
        }
        core::str::from_utf8(t).ok()?.parse().ok()
    }
    let mut out = Vec::new();
    let mut at = 8usize;
    let mut long: &[u8] = &[];
    while let Some(h) = data.get(at..at.saturating_add(60)) {
        if &h[58..60] != b"`\n" {
            break;
        }
        let Some(size) = decimal(&h[48..58]) else {
            break;
        };
        let start = at + 60;
        let Some(body) = data.get(start..start.saturating_add(size)) else {
            break;
        };
        let field = &h[..16];
        let field = &field[..field.iter().rposition(|&c| c != b' ').map_or(0, |p| p + 1)];
        match field {
            b"/" | b"/SYM64/" | b"/<ECSYMBOLS>/" => {}
            b"//" => long = body,
            _ if field.starts_with(b"#1/") => {
                if let Some(n) = decimal(&field[3..]).filter(|&n| n <= body.len()) {
                    let name = &body[..n];
                    let name = &name[..name.iter().position(|&c| c == 0).unwrap_or(n)];
                    if !name.starts_with(b"__.SYMDEF") {
                        out.push((name, (start + n) as u64, &body[n..]));
                    }
                }
            }
            [b'/', digits @ ..] if decimal(digits).is_some() => {
                let o = decimal(digits).unwrap_or(0);
                let rest = long.get(o..).unwrap_or(&[]);
                let end = rest
                    .iter()
                    .position(|&c| c == b'\n' || c == 0)
                    .unwrap_or(rest.len());
                let name = &rest[..end];
                out.push((name.strip_suffix(b"/").unwrap_or(name), start as u64, body));
            }
            _ => out.push((
                field.strip_suffix(b"/").unwrap_or(field),
                start as u64,
                body,
            )),
        }
        at = start + size + (size & 1);
    }
    out
}

/// The bitcode files in `data` (a section's bytes): each from its magic
/// (or wrapper) to its last top-level block, then the next one after
/// that (at a 4-byte boundary, past any zero words of padding).
pub fn split(data: &[u8]) -> Vec<(usize, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < data.len() {
        // Alignment padding between files (zero words) is skipped.
        if at > 0 {
            while data.get(at..at + 4) == Some(&[0; 4]) {
                at += 4;
            }
        }
        let rest = &data[at.min(data.len())..];
        if !is_bitcode(rest) {
            break;
        }
        let len = if u32_le_at(rest, 0) == Some(WRAPPER_MAGIC) {
            // A wrapper says where its bitcode ends.
            match (u32_le_at(rest, 8), u32_le_at(rest, 12)) {
                (Some(o), Some(s)) => (o as usize).saturating_add(s as usize).min(rest.len()),
                _ => rest.len(),
            }
        } else {
            match Stream::new(rest) {
                Ok(s) => s
                    .top_blocks()
                    .last()
                    .map_or(rest.len(), |b| idx(b.end.div_ceil(8))),
                Err(_) => rest.len(),
            }
        };
        let len = len.clamp(4, rest.len());
        out.push((at, &rest[..len]));
        at += len.div_ceil(4) * 4;
    }
    out
}

struct Finder<'d> {
    out: Vec<Embedded<'d>>,
}

impl<'d> Finder<'d> {
    #[allow(clippy::too_many_arguments)]
    fn section(
        &mut self,
        container: Container,
        member: Option<&Cow<'d, [u8]>>,
        slice: Option<(turbonop_macho::CpuType, turbonop_macho::CpuSubtype)>,
        name: Cow<'d, [u8]>,
        offset: u64,
        data: &'d [u8],
        command_line: Option<&'d [u8]>,
    ) {
        for (at, bc) in split(data) {
            self.out.push(Embedded {
                container,
                member: member.cloned(),
                slice,
                section: Some(name.clone()),
                offset: offset + at as u64,
                data: bc,
                command_line,
            });
        }
    }

    fn file(
        &mut self,
        data: &'d [u8],
        base: u64,
        member: Option<Cow<'d, [u8]>>,
        slice: Option<(turbonop_macho::CpuType, turbonop_macho::CpuSubtype)>,
        depth: u32,
    ) {
        if is_bitcode(data) {
            self.out.push(Embedded {
                container: Container::File,
                member,
                slice,
                section: None,
                offset: base,
                data,
                command_line: None,
            });
            return;
        }
        if Elf::is_elf(data) {
            let Ok(elf) = Elf::parse(data) else {
                return;
            };
            let cmd = elf
                .section_by_name(COMMAND_SECTION)
                .map(|s| elf.section_data(s));
            for s in elf
                .sections()
                .iter()
                .filter(|s| BITCODE_SECTIONS.contains(&s.name))
            {
                let bytes = elf.section_data(s);
                self.section(
                    Container::Elf,
                    member.as_ref(),
                    slice,
                    Cow::Borrowed(s.name),
                    base + s.offset,
                    bytes,
                    cmd,
                );
            }
            return;
        }
        if turbonop_macho::is_fat(data) {
            if depth > 0 {
                return;
            }
            for a in turbonop_macho::fat_archs(data).unwrap_or_default() {
                let (Ok(start), Ok(size)) = (usize::try_from(a.offset), usize::try_from(a.size))
                else {
                    continue;
                };
                let Some(bytes) = data.get(start..start.saturating_add(size)) else {
                    continue;
                };
                self.file(
                    bytes,
                    base + a.offset,
                    member.clone(),
                    Some((a.cputype, a.cpusubtype)),
                    depth + 1,
                );
            }
            return;
        }
        if let Ok(m) = MachO::parse(data) {
            let sections = m.sections();
            let get = |s: &turbonop_macho::Section<'_>| {
                let start = s.offset as usize;
                data.get(start..start.saturating_add(idx(s.file_size())))
            };
            let cmd = sections
                .iter()
                .find(|s| s.segname == b"__LLVM" && s.sectname == b"__cmdline")
                .and_then(get);
            for s in sections
                .iter()
                .filter(|s| s.segname == b"__LLVM" && s.sectname == b"__bitcode")
            {
                let Some(bytes) = get(s) else { continue };
                self.section(
                    Container::MachO,
                    member.as_ref(),
                    slice,
                    Cow::Borrowed(b"__LLVM,__bitcode"),
                    base + u64::from(s.offset),
                    bytes,
                    cmd,
                );
            }
            return;
        }
        if turbonop_wasm::is_wasm(data) {
            let Ok(m) = turbonop_wasm::Module::parse(data) else {
                return;
            };
            let body = |s: &turbonop_wasm::Section<'_>| {
                let start = idx(s.data_offset);
                let end = idx(s.contents_offset + s.contents_size);
                data.get(start..end)
            };
            let cmd = m
                .sections()
                .iter()
                .find(|s| s.id == turbonop_wasm::SECTION_CUSTOM && s.name == COMMAND_SECTION)
                .and_then(body);
            for s in m.sections().iter().filter(|s| {
                s.id == turbonop_wasm::SECTION_CUSTOM && BITCODE_SECTIONS.contains(&s.name)
            }) {
                let Some(bytes) = body(s) else { continue };
                self.section(
                    Container::Wasm,
                    member.as_ref(),
                    slice,
                    Cow::Borrowed(s.name),
                    base + s.data_offset,
                    bytes,
                    cmd,
                );
            }
            return;
        }
        if data.starts_with(
            b"!<arch>
",
        ) {
            if depth > 0 {
                return;
            }
            for (name, offset, bytes) in archive_files(data) {
                self.file(
                    bytes,
                    base + offset,
                    Some(Cow::Borrowed(name)),
                    slice,
                    depth + 1,
                );
            }
            return;
        }
        let coff = match turbonop_coff::file_kind(data) {
            Some(FileKind::BigObj) => true,
            Some(FileKind::Object) => {
                u16_le_at(data, 0).is_some_and(|m| COFF_MACHINES.contains(&Machine(m)))
                    && u16_le_at(data, 16) == Some(0)
            }
            Some(FileKind::Image | FileKind::Import | FileKind::Ltcg | FileKind::Anonymous)
            | None => false,
        };
        if coff && let Ok(obj) = Object::parse(data) {
            // Section data borrowed from the file: where it is.
            let place = |d: &SectionData<'d>| -> Option<(u64, &'d [u8])> {
                let SectionData::Bytes(Cow::Borrowed(bytes)) = d else {
                    return None;
                };
                let at = (bytes.as_ptr() as usize).checked_sub(data.as_ptr() as usize)?;
                (data.get(at..at + bytes.len())?.as_ptr() == bytes.as_ptr())
                    .then_some((at as u64, *bytes))
            };
            let cmd = obj
                .sections
                .iter()
                .find(|s| s.name.as_bytes() == COMMAND_SECTION)
                .and_then(|s| place(&s.data))
                .map(|p| p.1);
            for s in obj
                .sections
                .iter()
                .filter(|s| BITCODE_SECTIONS.contains(&s.name.as_bytes()))
            {
                let Some((at, bytes)) = place(&s.data) else {
                    continue;
                };
                let name = Cow::Owned(s.name.as_bytes().to_vec());
                self.section(
                    Container::Coff,
                    member.as_ref(),
                    slice,
                    name,
                    base + at,
                    bytes,
                    cmd,
                );
            }
        }
    }
}

/// The bitcode in `data`: the file itself, its sections, its slices'
/// sections, or its members' (one level of archive or universal file).
pub fn find(data: &[u8]) -> Vec<Embedded<'_>> {
    let mut f = Finder { out: Vec::new() };
    f.file(data, 0, None, None, 0);
    f.out
}
