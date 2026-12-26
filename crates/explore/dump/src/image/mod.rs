//! Images, objects, and libraries, as the platforms' own tools show them.
//!
//! PE images, COFF objects, and libraries of them are dumped as `dumpbin` dumps them, closely
//! enough that the two can be compared line by line; what dumpbin does not
//! read (DOS, NE, LE/LX), in the same style; and ELF, Mach-O, and
//! WebAssembly files, and archives of them, as `llvm-readobj` does. Java's
//! class files are dumped as `javap` does, Android's DEX files as `dexdump`,
//! and its compiled resources as `aapt2`; and LLVM bitcode as `llvm-dis` and
//! `llvm-bcanalyzer` do.

mod arm64_unwind;
mod bitcode;
mod bytecode;
mod coff_symbols;
mod debug;
mod disasm;
mod dos;
mod imports;
mod library;
mod load_config;
mod pe;
mod readobj;
mod tls;
mod unwind;
mod x64_eh;

pub use readobj::Parts;

use std::collections::BTreeMap;
use std::io::{self, Write};

use turbonop_coff::Coff;
use turbonop_coff_object::ObjectFile;
use turbonop_mz::{MzFile, NewHeaderKind};
use turbonop_pe_image::ImageFile;

use crate::Error;

/// The most images of a universal file shown (a damaged one's can overlap).
const MAX_ARCHS: usize = 64;

/// `name` undecorated as dumpbin shows it (without `__ptr64`), if it is a
/// decorated C++ name (or the import thunk of one).
pub fn undecorate(name: &str) -> Option<String> {
    use std::cell::RefCell;
    thread_local! {
        static DEMANGLER: RefCell<turbonop_demangle::msvc::Demangler> = RefCell::default();
    }
    if let Some(imported) = name.strip_prefix("__imp_") {
        return undecorate(imported).map(|u| format!("__declspec(dllimport) {u}"));
    }
    if !name.starts_with('?') {
        return None;
    }
    DEMANGLER.with(|d| {
        d.borrow_mut()
            .demangle(name, turbonop_demangle::msvc::flags::NO_PTR64)
            .filter(|s| s != name)
    })
}

/// What to show.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// Of ELF, Mach-O, and WebAssembly files: llvm-readobj's parts.
    pub readobj: Parts,
    /// The file, optional, and section headers.
    pub headers: bool,
    /// Code sections' disassembly.
    pub disasm: bool,
    /// The load configuration directory.
    pub loadconfig: bool,
    /// The functions imported, delay-loaded ones too.
    pub imports: bool,
    /// The functions exported.
    pub exports: bool,
    /// Relocations: an image's base relocations, an object's own.
    pub relocations: bool,
    /// The exception directory (the function table).
    pub pdata: bool,
    /// The function table, with its unwind information.
    pub unwindinfo: bool,
    /// The thread-local storage directory.
    pub tls: bool,
    /// The POGO debug entry's COFF groups.
    pub coffgroups: bool,
    /// The COFF symbol table (and, of other formats, their symbols).
    pub symbols: bool,
    /// Do not look for the image's PDB.
    pub nopdb: bool,
    /// Every part of each file ([`Options::all`]): none is out of place.
    pub all: bool,
}

impl Options {
    /// Every part of each file.
    pub fn all() -> Self {
        Self {
            readobj: Parts::default(),
            headers: true,
            disasm: true,
            loadconfig: true,
            imports: true,
            exports: true,
            relocations: true,
            pdata: false,
            unwindinfo: true,
            tls: true,
            coffgroups: true,
            symbols: true,
            nopdb: false,
            all: true,
        }
    }

    /// The dumpbin options given that a file of another format (ELF,
    /// Mach-O, WebAssembly) has no part for, each with what shows it.
    fn pe_only(&self) -> Vec<&'static str> {
        if self.all {
            return Vec::new();
        }
        [
            (
                self.disasm,
                "/disasm (hexcavator disasm <image> <function> disassembles any format's)",
            ),
            (
                self.pdata,
                "/pdata (hexcavator dump dwarf --frames shows DWARF's call frames)",
            ),
            (
                self.unwindinfo,
                "/unwindinfo (hexcavator dump dwarf --frames shows DWARF's call frames)",
            ),
            (self.tls, "/tls"),
            (self.coffgroups, "/coffgroups"),
            (self.loadconfig, "/loadconfig"),
            (self.nopdb, "/nopdb"),
        ]
        .into_iter()
        .filter_map(|(given, what)| given.then_some(what))
        .collect()
    }
}

/// What the files dumped had, together.
#[derive(Default)]
struct Summary {
    /// Their sections' sizes, by name and characteristics: like dumpbin,
    /// same-named sections with different attributes are totalled
    /// separately.
    sizes: BTreeMap<(Vec<u8>, u32), u64>,
    /// What there is to say of the file being dumped.
    notes: Vec<String>,
}

/// Dumps each file of `paths` to `out`: whether all of them could be. What
/// there is to say beside the dump (a file that can't be read, an option
/// that isn't of its format) goes to `note`, each after `out` is flushed.
///
/// # Errors
///
/// `out`'s.
pub fn dump(
    out: &mut dyn Write,
    options: &Options,
    paths: &[&str],
    note: &mut dyn FnMut(&str),
) -> io::Result<bool> {
    let mut summary = Summary::default();
    let mut ok = true;
    // (Each option out of place said once.)
    let mut warned_pe_only = false;
    let mut warned_readobj = false;
    for (i, path) in paths.iter().enumerate() {
        // ELF, Mach-O, and WebAssembly files: as llvm-readobj shows them.
        if let Ok(map) = turbonop_member::open(path)
            && !turbonop_image::is_universal_bitcode(&map)
            && let Some(result) = readobj_file(options, path, &map)
        {
            let pe_only = options.pe_only();
            if !pe_only.is_empty() && !warned_pe_only {
                warned_pe_only = true;
                note(&format!(
                    "warning: {path}: not a PE or COFF file, which these are of: {}",
                    pe_only.join("; ")
                ));
            }
            match result {
                Ok(text) => out.write_all(text.as_bytes())?,
                Err(e) => {
                    out.flush()?;
                    note(&e.to_string());
                    ok = false;
                }
            }
            continue;
        }
        // Java's and Android's, and the archives they are in; and LLVM's.
        if let Ok(map) = turbonop_member::open(path)
            && let is_bitcode = bitcode::is_shown(&map)
            && (is_bitcode || bytecode::is_shown(&map))
        {
            let none = bytecode::out_of_place(options);
            if !none.is_empty() {
                note(&format!(
                    "warning: {path}: it has nothing that these show: {}",
                    none.join("; ")
                ));
            }
            let mut notes = Vec::new();
            let result = if is_bitcode {
                bitcode::dump(out, options, path, &map, &mut notes)?
            } else {
                bytecode::dump(out, options, path, &map, &mut notes)?
            };
            out.flush()?;
            notes.iter().for_each(|n| note(n));
            if let Err(e) = result {
                note(&e.to_string());
                ok = false;
            }
            continue;
        }
        // (llvm-readobj's parts are ELF's, Mach-O's, and WebAssembly's.)
        if options.readobj.any() && !options.all && !warned_readobj {
            warned_readobj = true;
            note(&format!(
                "warning: {path}: llvm-readobj's options are of ELF, Mach-O, and WebAssembly files; dumpbin's (/headers, /exports, /relocations, ...) are of this one"
            ));
        }
        // Like `dumpbin /nologo`: a blank line before the first file, and a
        // form feed between files.
        writeln!(out, "{}", if i == 0 { "" } else { "\x0c" })?;
        writeln!(out, "Dump of file {path}\n")?;
        let result = match turbonop_member::open(path) {
            Ok(map) => dump_file(out, options, path, &map, &mut summary),
            Err(e) => Ok(Err(Error::io(path)(e))),
        };
        for n in summary.notes.drain(..) {
            note(&n);
        }
        if let Err(e) = result? {
            out.flush()?;
            note(&e.to_string());
            ok = false;
        }
    }
    // (dumpbin's summary: of the PE and COFF files dumped, if any were.)
    if !summary.sizes.is_empty()
        || paths.iter().all(|p| {
            turbonop_member::open(p).is_ok_and(|m| {
                readobj_file(options, p, &m).is_none()
                    && !bytecode::is_shown(&m)
                    && !bitcode::is_shown(&m)
                    && !turbonop_coff_object::ltcg::LtcgObject::is_ltcg(&m)
            })
        })
    {
        pe::summary(out, &summary)?;
    }
    Ok(ok)
}

/// An ELF, Mach-O, or WebAssembly file's dump, as llvm-readobj shows it;
/// `None` for other files.
fn readobj_file(options: &Options, path: &str, data: &[u8]) -> Option<Result<String, Error>> {
    let mut parts = options.readobj;
    if options.headers {
        parts.file_headers = true;
        parts.sections = true;
        parts.program_headers = true;
        parts.macho_segment = true;
    }
    if options.relocations {
        parts.relocations = true;
    }
    if options.symbols {
        parts.symbols = true;
    }
    if options.imports || options.exports {
        parts.dyn_symbols = true;
        parts.needed_libs = true;
    }
    if options.headers && options.imports && options.loadconfig {
        // (-all.)
        parts = readobj::Parts::all();
    }
    if !parts.any() {
        parts.file_headers = true;
        parts.sections = true;
    }
    // (llvm-readobj names the file as it was given.)
    let mut out = String::new();
    readobj_bytes(&mut out, path, data, &parts, 0).map(|r| r.map(|()| out))
}

/// Dumps `data` (named `name`) as llvm-readobj does into `out`: an ELF or
/// Mach-O image or object, a WebAssembly module, each image of a universal
/// file, each object of an archive. `None` if it is none of these.
fn readobj_bytes(
    out: &mut String,
    name: &str,
    data: &[u8],
    parts: &readobj::Parts,
    depth: u32,
) -> Option<Result<(), Error>> {
    if turbonop_elf::Elf::is_elf(data) {
        return Some(match turbonop_elf::Elf::parse(data) {
            Ok(elf) => {
                // (A relocatable object has no program headers.)
                let parsed = turbonop_elf_image::ImageFile::from_elf(elf);
                let (elf, image) = match &parsed {
                    Ok(image) => (image.elf(), Some(image)),
                    Err(object) => (object, None),
                };
                readobj::elf::dump(out, name, elf, image, parts);
                Ok(())
            }
            Err(e) => Err(Error::damaged(name)(e)),
        });
    }
    if turbonop_macho::is_macho(data) {
        return Some(readobj::macho::dump(out, name, data, parts).map_err(Error::damaged(name)));
    }
    if turbonop_wasm::is_wasm(data) {
        return Some(readobj::wasm::dump(out, name, data, parts).map_err(Error::damaged(name)));
    }
    // (A universal file of archives holds archives; nothing nests deeper.)
    if depth > 1 {
        return None;
    }
    if let Some(archs) = turbonop_macho::fat_archs(data) {
        if archs.len() > MAX_ARCHS {
            out.push_str(&format!(
                "{name}: only the first {MAX_ARCHS} of its {} images are shown\n",
                archs.len()
            ));
        }
        for a in archs.iter().take(MAX_ARCHS) {
            let (Ok(s), Ok(n)) = (usize::try_from(a.offset), usize::try_from(a.size)) else {
                continue;
            };
            let Some(slice) = data.get(s..s.saturating_add(n)) else {
                continue;
            };
            if let Some(Err(e)) = readobj_bytes(out, name, slice, parts, depth + 1) {
                return Some(Err(e));
            }
        }
        return Some(Ok(()));
    }
    if turbonop_archive::Archive::is_archive(data) {
        let ar = match turbonop_archive::Archive::parse(data) {
            Ok(a) => a,
            Err(e) => return Some(Err(Error::damaged(name)(e))),
        };
        let mut any = false;
        for m in ar.members() {
            if m.kind != turbonop_archive::MemberKind::File {
                continue;
            }
            let member = format!("{name}({})", String::from_utf8_lossy(&m.name));
            if let Some(r) = readobj_bytes(out, &member, m.data, parts, depth + 1) {
                any = true;
                if let Err(e) = r {
                    return Some(Err(e));
                }
            }
        }
        // (An archive of COFF objects is dumpbin's.)
        return any.then_some(Ok(()));
    }
    None
}

/// A file `dump` shows as dumpbin does: a PE image or a COFF object.
#[derive(Clone, Copy)]
pub enum Dumped<'a, 'data> {
    /// A PE image.
    Image(&'a ImageFile<'data>),
    /// A COFF object.
    Object(&'a ObjectFile<'data>),
}

impl<'a, 'data> Dumped<'a, 'data> {
    /// What both have: the headers, sections, and symbols.
    pub fn coff(self) -> &'a Coff<'data> {
        match self {
            Dumped::Image(i) => i.coff(),
            Dumped::Object(o) => o.coff(),
        }
    }

    /// The image, if it is one.
    pub fn image(self) -> Option<&'a ImageFile<'data>> {
        match self {
            Dumped::Image(i) => Some(i),
            Dumped::Object(_) => None,
        }
    }
}

/// Dumps one file. The outer result is an output error; the inner one is a
/// problem with the file.
fn dump_file(
    out: &mut dyn Write,
    options: &Options,
    path: &str,
    data: &[u8],
    summary: &mut Summary,
) -> io::Result<Result<(), Error>> {
    if turbonop_archive::Archive::is_archive(data) {
        return library::dump(out, options, path, data, summary);
    }
    dump_contents(out, options, path, data, summary)
}

/// Dumps a file that isn't a library, or an object in one.
fn dump_contents(
    out: &mut dyn Write,
    options: &Options,
    path: &str,
    data: &[u8],
    summary: &mut Summary,
) -> io::Result<Result<(), Error>> {
    if let Ok(mz) = MzFile::parse(data) {
        return match mz.new_header().map(|h| h.kind) {
            Some(NewHeaderKind::Pe) => match ImageFile::parse(data) {
                Ok(file) => pe::dump(out, options, path, Dumped::Image(&file), summary).map(Ok),
                Err(e) => Ok(Err(Error::damaged(path)(e))),
            },
            _ => dos::dump(out, options, &mz).map(Ok),
        };
    }
    if turbonop_coff_object::ltcg::LtcgObject::is_ltcg(data) {
        return ltcg_header(out, options, data).map(Ok);
    }
    match ObjectFile::detect(data) {
        Some(file) => pe::dump(out, options, path, Dumped::Object(&file), summary).map(Ok),
        None => Ok(Err(Error::Unrecognized {
            file: path.to_string(),
        })),
    }
}

/// An LTCG (`/GL`) object, as dumpbin shows one: its anonymous object
/// header (with /headers), and nothing more (its contents are the
/// compiler's: [`crate::ltcg`] dumps them).
fn ltcg_header(out: &mut dyn Write, options: &Options, data: &[u8]) -> io::Result<()> {
    writeln!(out, "File Type: ANONYMOUS OBJECT")?;
    if !options.headers {
        return Ok(());
    }
    let u16_at = |o: usize| u16::from_le_bytes([data[o], data[o + 1]]);
    let u32_at = |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    let machine = u16_at(6);
    let stamp = u32_at(8);
    let date = if stamp == 0 || stamp > 0x7FFF_FFFF {
        String::new()
    } else {
        format!(" {} UTC", crate::time::asctime_utc(stamp.into()))
    };
    let c = &data[12..28];
    writeln!(
        out,
        "
ANON OBJECT HEADER VALUES"
    )?;
    writeln!(out, "{:16X} version", u16_at(4))?;
    writeln!(
        out,
        "{machine:16X} machine ({})",
        turbonop_coff::Machine(machine).name().unwrap_or("Unknown")
    )?;
    writeln!(out, "{stamp:16X} time date stamp{date}")?;
    writeln!(
        out,
        "                 ClassID: {{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        u32::from_le_bytes([c[0], c[1], c[2], c[3]]),
        u16::from_le_bytes([c[4], c[5]]),
        u16::from_le_bytes([c[6], c[7]]),
        c[8],
        c[9],
        c[10],
        c[11],
        c[12],
        c[13],
        c[14],
        c[15]
    )?;
    writeln!(out, "{:16X} size", u32_at(28))?;
    // (Version 1 has no flags; dumpbin shows 0.)
    writeln!(out, "{:16X} flags", 0)
}

/// The address of entry `index` of a table at `rva` whose entries are
/// `size` bytes. (One past the address space's end wraps, to where there is
/// no such entry: a damaged image's can be anywhere.)
fn entry_rva(rva: u32, index: u32, size: u32) -> u32 {
    rva.wrapping_add(index.wrapping_mul(size))
}

#[cfg(test)]
mod testutil {
    /// A PE32+ image whose one section, at 0x1000, holds `words`.
    pub(super) fn image(words: &[u32]) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
        put(0, b"MZ");
        put(0x3C, &0x80u32.to_le_bytes());
        put(0x80, b"PE\0\0");
        put(0x84, &0x8664u16.to_le_bytes());
        put(0x86, &1u16.to_le_bytes());
        put(0x94, &0xF0u16.to_le_bytes());
        put(0x98, &0x20Bu16.to_le_bytes());
        put(0x98 + 32, &0x1000u32.to_le_bytes());
        put(0x98 + 36, &0x200u32.to_le_bytes());
        put(0x98 + 56, &0x2000u32.to_le_bytes());
        put(0x98 + 60, &0x200u32.to_le_bytes());
        put(0x98 + 108, &16u32.to_le_bytes());
        put(0x188, b".rdata");
        for (at, v) in [(8, 0x200u32), (12, 0x1000), (16, 0x200), (20, 0x200)] {
            put(0x188 + at, &v.to_le_bytes());
        }
        for (i, w) in words.iter().enumerate() {
            put(0x200 + 4 * i, &w.to_le_bytes());
        }
        b
    }
}
