//! The modules that no object gives: the linker's own, its imports', and its
//! export object's.

use super::modules::ModuleStreamDone;
use crate::layout::Layout;
use crate::link_exe;
use crate::object::scn;
use crate::paths::full_path;
use crate::resolve::Resolved;
use crate::write::Image;
use std::borrow::Cow;
use std::path::Path;
use turbonop_codeview::lines::subsection;
use turbonop_codeview::symbols::{LANGUAGE_LINK, kind as symbol_kind};
use turbonop_pdb_write::StringTable;
use turbonop_pdb_write::dbi::{Contrib, ModuleId, ModuleInfo};
use turbonop_pdb_write::merge::MergedIndex;
use turbonop_pdb_write::module::ModuleStream;

/// The linker's `S_COMPILE3`, for the CodeView CPU `cpu` (CV_CFL_*).
pub fn compile3(link: &mut ModuleStream, cpu: u16) {
    let mut c = Vec::new();
    c.extend_from_slice(&LANGUAGE_LINK.to_le_bytes());
    c.extend_from_slice(&cpu.to_le_bytes());
    for v in [0, 0, 0, 0, link_exe::MAJOR, link_exe::MINOR, 0, 0] {
        c.extend_from_slice(&v.to_le_bytes());
    }
    c.extend_from_slice(b"turbonop-link\0");
    link.add_record(symbol_kind::S_COMPILE3, &c);
}

/// `S_OBJNAME`: an object's name, no signature.
pub fn objname(link: &mut ModuleStream, name: &[u8]) {
    let mut b = 0u32.to_le_bytes().to_vec();
    b.extend_from_slice(name);
    b.push(0);
    link.add_record(symbol_kind::S_OBJNAME, &b);
}

/// The module of the export object (the `.exp`), which link.exe links into
/// the image as an object: what the object's own debug information says.
/// (With `/NOEXP` too, where link.exe's is named for a temporary file.)
pub fn export_object_module(
    r: &Resolved,
    l: &Layout,
    names: &mut StringTable,
) -> (ModuleInfo, Option<ModuleStreamDone>) {
    let path = crate::output_paths::output_path(&r.config).unwrap_or_default();
    let name = full_path(
        crate::output_paths::export_object_path(&r.config, &path)
            .display()
            .to_string(),
    )
    .into_bytes();
    let mut info = ModuleInfo {
        name: name.clone(),
        obj: name,
        first: Contrib::NONE,
        ..ModuleInfo::default()
    };
    let mut stream = ModuleStream::default();
    if let Some(t) = &l.exports {
        let debug = crate::export_files::with_export_object(&r.config, t, &path, |x| {
            crate::exp::debug_information(&t.directory, x)
        });
        for (kind, body) in &debug.symbols {
            stream.add_record(*kind, body);
        }
        if let Some((def, hash)) = &debug.def {
            let at = names.insert(def.as_bytes());
            info.files.push(def.as_bytes());
            stream.add_subsection(
                subsection::DEBUG_S_FILECHKSMS,
                &turbonop_moduledef::exp::file_checksum(at, hash),
            );
        }
    }
    info.sym_bytes = stream.sym_bytes();
    info.c13_bytes = stream.c13_bytes();
    (info, Some(ModuleStreamDone::Bytes(stream.finish())))
}

/// An `S_ENVBLOCK`'s strings: each name and its value, then the options
/// the linker was given (`cmd`), unless they make the record too long.
pub fn environment_block(strings: &[(&str, &str)], options: &str) -> Vec<u8> {
    /// The longest record's contents.
    const MOST: usize = 0xFFFC;
    let mut block = vec![0u8];
    let add = |block: &mut Vec<u8>, name: &str, value: &str| {
        for text in [name, value] {
            block.extend_from_slice(text.as_bytes());
            block.push(0);
        }
    };
    for (name, value) in strings {
        add(&mut block, name, value);
    }
    let without = block.len();
    if !options.is_empty() {
        add(&mut block, "cmd", options);
        if block.len() + 1 > MOST {
            block.truncate(without);
        }
    }
    block.push(0);
    block
}

/// The options among the command line's `words`, as link.exe has them in
/// the PDB: each after a space, in quotes if it has a space; no inputs.
/// (`/TURBONOP:` ones, which say how to link and not what, left out.)
pub fn options_given(words: &[String]) -> String {
    let mut out = String::new();
    for word in words {
        match crate::args::Arg::parse(word) {
            crate::args::Arg::Option { name, .. }
                if name != crate::options::LinkOption::Turbonop => {}
            _ => continue,
        }
        let quote = if word.contains(' ') { "\"" } else { "" };
        out.extend([" ", quote, word.as_str(), quote]);
    }
    out
}

/// An imported function's name in its thunk's record, as link.exe gives it:
/// of `symbol`'s decorated name, the name alone (`N::f` for a C++ name, `f`
/// for x86's `_f@4`).
pub fn thunk_name(symbol: &[u8], x86: bool) -> Cow<'_, [u8]> {
    if symbol.starts_with(b"?")
        && let Ok(text) = std::str::from_utf8(symbol)
        && let Some(name) = turbonop_demangle::Demangler::new()
            .demangle(text, turbonop_demangle::msvc::flags::NAME_ONLY)
    {
        return Cow::Owned(name.into_bytes());
    }
    Cow::Borrowed(crate::resolve::undecorated(symbol, x86))
}

/// An import's records in its `Import:` module: the DLL's name as an
/// object's, and the compiler's; its thunk's follow, if it has one.
pub fn import_symbols(s: &mut ModuleStream, cpu: u16, dll: &[u8]) {
    objname(s, dll);
    compile3(s, cpu);
}

/// A thunk of an import's in its `Import:` module (`module`), after
/// [`import_symbols`]: `S_THUNK32` (at `(segment, offset)`, `size` bytes,
/// named `name`) and its end.
pub fn thunk_symbols(
    s: &mut ModuleStream,
    (segment, offset): (u16, u32),
    size: u16,
    name: &[u8],
    module: ModuleId,
) {
    let mut b = Vec::new();
    for _ in 0..3 {
        b.extend_from_slice(&0u32.to_le_bytes()); // parent, end, next
    }
    b.extend_from_slice(&offset.to_le_bytes());
    b.extend_from_slice(&segment.to_le_bytes());
    b.extend_from_slice(&size.to_le_bytes());
    b.push(0); // ordinal: none
    b.extend_from_slice(name);
    b.push(0);
    s.add_symbols(
        &record(symbol_kind::S_THUNK32, &b),
        &|t, _| MergedIndex::same(t),
        &|t| t,
        module,
    );
    s.add_symbols(
        &record(symbol_kind::S_END, &[]),
        &|t, _| MergedIndex::same(t),
        &|t| t,
        module,
    );
}

/// A whole symbol record of `kind` and `body` (as a subsection holds it),
/// its name cut if it's too long for one.
pub fn record(kind: u16, body: &[u8]) -> Vec<u8> {
    let body = turbonop_pdb_write::module::fitting(body);
    let mut v = Vec::with_capacity(4 + body.len());
    v.extend_from_slice(&crate::n16(2 + body.len()).to_le_bytes());
    v.extend_from_slice(&kind.to_le_bytes());
    v.extend_from_slice(&body);
    v
}

/// The `S_SECTION` record of `* Linker *` for output section `n`.
pub fn section_record(n: u16, sec: &crate::layout::OutputSection) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&n.to_le_bytes());
    b.push(12); // alignment: 4 KB, as a power of two
    b.push(0);
    b.extend_from_slice(&sec.rva.to_le_bytes());
    b.extend_from_slice(&sec.virtual_size.to_le_bytes());
    b.extend_from_slice(&sec.characteristics.to_le_bytes());
    b.extend_from_slice(&sec.name);
    b.push(0);
    b
}

/// `* Linker *`'s symbols: the linker's environment; and the sections, and
/// their COFF groups, as the image's own list has them, with `contribs` the
/// image's contributions.
pub fn linker_symbols(
    r: &Resolved,
    l: &Layout,
    image: &Image<'_>,
    pdb_path: &Path,
    contribs: &[Contrib],
) -> ModuleStream {
    let mut linker = ModuleStream::default();
    objname(&mut linker, b"* Linker *");
    compile3(
        &mut linker,
        link_exe::codeview_cpu(r.config.target_machine().coff()),
    );
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    linker.add_record(
        symbol_kind::S_ENVBLOCK,
        &environment_block(
            &[
                ("cwd", &cwd),
                ("exe", &exe),
                ("pdb", &pdb_path.to_string_lossy()),
            ],
            &options_given(&r.config.words),
        ),
    );
    let groups = image.coff_groups_and_empty();
    for (i, sec) in l.sections.iter().enumerate() {
        let seg = u16::try_from(i + 1).unwrap_or(u16::MAX);
        linker.add_record(symbol_kind::S_SECTION, &section_record(seg, sec));
        for &(start, size, name) in &groups {
            if start < sec.rva || start >= sec.rva + sec.virtual_size {
                continue;
            }
            let offset = start - sec.rva;
            // (Its characteristics: its first contribution's.)
            let first = contribs
                .get(contribs.partition_point(|c| (c.section, c.offset) < (seg, offset)))
                .filter(|c| c.section == seg && c.offset < offset + size);
            let characteristics =
                first.map_or(sec.characteristics, |c| c.characteristics) & scn::OUTPUT_MASK;
            let mut b = Vec::new();
            b.extend_from_slice(&size.to_le_bytes());
            b.extend_from_slice(&characteristics.to_le_bytes());
            b.extend_from_slice(&offset.to_le_bytes());
            b.extend_from_slice(&seg.to_le_bytes());
            b.extend_from_slice(name);
            b.push(0);
            linker.add_record(symbol_kind::S_COFFGROUP, &b);
        }
    }
    linker
}

/// The image's section headers, and each section's characteristics and size as
/// its header gives them (the section map's).
pub fn section_headers(l: &Layout) -> (Vec<u8>, Vec<(u32, u32)>) {
    let mut headers = Vec::with_capacity(40 * l.sections.len());
    let mut sections = Vec::with_capacity(l.sections.len());
    for (i, s) in l.sections.iter().enumerate() {
        let mut name = [0u8; 8];
        let k = s.name.len().min(8);
        name[..k].copy_from_slice(&s.name[..k]);
        headers.extend_from_slice(&name);
        let header_size = l.header_virtual_size(i);
        for v in [header_size, s.rva.raw(), s.raw_size, s.file_offset, 0, 0] {
            headers.extend_from_slice(&v.to_le_bytes());
        }
        headers.extend_from_slice(&[0; 4]);
        headers.extend_from_slice(&s.characteristics.to_le_bytes());
        sections.push((s.characteristics, header_size));
    }
    (headers, sections)
}

/// An import thunk's section's characteristics, in its contribution: a
/// COMDAT of code, on a byte.
pub const THUNK_CHARACTERISTICS: u32 = scn::CODE | scn::LNK_COMDAT | scn::aligned(1);

/// An import's hint/name entry's: a COMDAT of data, on 2 bytes.
pub const IMPORT_NAME_CHARACTERISTICS: u32 = scn::DATA | scn::LNK_COMDAT | scn::aligned(2);

/// A delay-loaded DLL's name's characteristics in its contribution.
pub const DELAY_NAME_CHARACTERISTICS: u32 = scn::READ_ONLY_DATA | scn::LNK_COMDAT;

/// `characteristics` with the alignment a piece was placed at: a guarded
/// function's is raised to 16.
pub fn aligned(characteristics: u32, align: u32) -> u32 {
    characteristics & !scn::ALIGN_MASK | scn::aligned(align.max(1))
}

/// `/PDBINJECT:MAPFILE`'s stream, as link.exe 14.52 writes it: a 32-byte
/// header (`SLPM`, version 1, algorithm 1 (zstd), its size, then the
/// compressed and the whole sizes, u64 each), then the map as a zstd frame.
pub fn compressed_map(text: &[u8]) -> Vec<u8> {
    let frame =
        ruzstd::encoding::compress_to_vec(text, ruzstd::encoding::CompressionLevel::Fastest);
    let mut out = Vec::with_capacity(32 + frame.len());
    out.extend_from_slice(b"SLPM");
    for v in [1u32, 1, 32] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&(frame.len() as u64).to_le_bytes());
    out.extend_from_slice(&(text.len() as u64).to_le_bytes());
    out.extend_from_slice(&frame);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_options_are_listed_without_the_inputs() {
        let words = [
            "/nologo",
            "a.obj",
            "/out:b c.dll",
            "-export:f",
            "/TURBONOP:threads:1",
        ];
        assert_eq!(
            options_given(&words.map(str::to_owned)),
            " /nologo \"/out:b c.dll\" -export:f"
        );
    }

    #[test]
    fn options_too_long_for_the_record_are_left_out() {
        let block = |n: usize| environment_block(&[("pdb", "p")], &"x".repeat(n));
        assert_eq!(block(2), b"\0pdb\0p\0cmd\0xx\0\0");
        // (What's around the options: 13 bytes.)
        assert_eq!(block(0xFFFC - 13).len(), 0xFFFC);
        assert_eq!(block(0xFFFC - 12), b"\0pdb\0p\0\0");
    }
}
