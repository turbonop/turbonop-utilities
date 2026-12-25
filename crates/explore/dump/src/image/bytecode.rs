//! Java's class files as `javap -v -p` writes them; Android's DEX files as
//! `dexdump` does, and its compiled XML and resource tables as `aapt2 dump`
//! does; and the archives they are shipped in: their entries, and with
//! them, if asked, each of these.

use std::io::{self, Write};

use turbonop_android::signing::{self, SigningBlock};
use turbonop_android::{Document, Table, xml};
use turbonop_core::text::thousands;
use turbonop_dex::{Dex, dexdump};
use turbonop_image::BytecodeKind;
use turbonop_java::runtime_image::{Resource, RuntimeImage};
use turbonop_java::{ClassFile, javap};
use turbonop_zip::{Archive, Entry};

use super::Options;
use crate::Error;

/// How deep archives in archives are shown.
const DEEPEST: u32 = 4;

/// How a resource table starts: its chunk's type, and its header's size.
const TABLE: &[u8] = &[2, 0, 12, 0];

/// Whether `data` is shown here: bytecode, an archive (of anything), or
/// one of Android's compiled resources.
pub(super) fn is_shown(data: &[u8]) -> bool {
    BytecodeKind::of(data).is_some()
        || data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || xml::is_compiled(data)
        || data.starts_with(TABLE)
}

/// The options given that none of these files has a part for.
pub(super) fn out_of_place(options: &Options) -> Vec<&'static str> {
    if options.all {
        return Vec::new();
    }
    let mut out = options.pe_only();
    // (These disassemble.)
    out.retain(|o| !o.starts_with("/disasm"));
    out.extend(
        [
            (options.imports, "/imports"),
            (options.exports, "/exports"),
            (options.relocations, "/relocations"),
            (options.readobj.any(), "llvm-readobj's"),
        ]
        .into_iter()
        .filter_map(|(given, what)| given.then_some(what)),
    );
    out
}

/// Dumps the file `data`, named `name`; what can't be shown is added to
/// `notes`. The outer result is an output error.
pub(super) fn dump(
    out: &mut dyn Write,
    options: &Options,
    name: &str,
    data: &[u8],
    notes: &mut Vec<String>,
) -> io::Result<Result<(), Error>> {
    let mut d = Dumper {
        out,
        options,
        notes,
    };
    let result = match BytecodeKind::of(data) {
        Some(BytecodeKind::Dex) => d.dex(name, data)?,
        Some(BytecodeKind::Class) => d.whole(class(name, data))?,
        Some(BytecodeKind::RuntimeImage) => d.runtime_image(name, data)?,
        None if xml::is_compiled(data) => d.whole(document(data))?,
        None if data.starts_with(TABLE) => d.whole(table(data))?,
        kind => d.archive(name, data, kind, 0)?,
    };
    Ok(result.map_err(Error::damaged(name)))
}

type Shown<T = ()> = turbonop_core::Result<T>;

/// (javap's own second line has when the file was last changed as well, which
/// isn't known here.)
fn class(name: &str, data: &[u8]) -> Shown<String> {
    let file = ClassFile::parse(data)?;
    let file_header = vec![
        format!("Classfile {name}"),
        format!("Size {} bytes", data.len()),
    ];
    Ok(javap::render(&file, &javap::Options { file_header }))
}

fn document(data: &[u8]) -> Shown<String> {
    Ok(Document::parse(data)?.render())
}

fn table(data: &[u8]) -> Shown<String> {
    Ok(Table::parse(data)?.render())
}

struct Dumper<'a> {
    out: &'a mut dyn Write,
    options: &'a Options,
    notes: &'a mut Vec<String>,
}

impl Dumper<'_> {
    fn whole(&mut self, text: Shown<String>) -> io::Result<Shown> {
        Ok(match text {
            Ok(text) => {
                self.out.write_all(text.as_bytes())?;
                Ok(())
            }
            Err(e) => Err(e),
        })
    }

    /// Whether classes are shown, and not only what lists them.
    fn has_classes(&self) -> bool {
        self.options.symbols || self.options.disasm
    }

    /// The DEX file `data`: its header and map; and its classes, if they
    /// are asked for.
    fn dex(&mut self, name: &str, data: &[u8]) -> io::Result<Shown> {
        /// How many classes' text is kept at a time.
        const TOGETHER: u32 = 2048;
        let all = match Dex::parse_all(data) {
            Ok(all) => all,
            Err(e) => return Ok(Err(e)),
        };
        let has_classes = self.has_classes();
        let how = dexdump::Options {
            annotations: self.options.all,
            disassembly: self.options.disasm,
            file_header: self.options.headers || !has_classes,
            class_headers: self.options.all,
        };
        writeln!(self.out, "Processing '{name}'...")?;
        for (i, dex) in all.iter().enumerate() {
            let start = dexdump::start(name, dex, i, all.len(), &how);
            self.out.write_all(&start)?;
            if how.file_header {
                self.map(dex)?;
            }
            if !has_classes {
                continue;
            }
            let count = dex.class_def_count();
            for first in (0..count).step_by(TOGETHER as usize) {
                let some = (count - first).min(TOGETHER);
                let text = turbonop_par::map_range(some as usize, 16, |k| {
                    let mut text = Vec::new();
                    let class = first + u32::try_from(k).unwrap_or(0);
                    dexdump::class(dex, class, &how, &mut text);
                    text
                });
                for t in text {
                    self.out.write_all(&t)?;
                }
            }
            self.out.write_all(&dexdump::end(dex))?;
        }
        Ok(Ok(()))
    }

    /// A DEX file's map (which dexdump doesn't show).
    fn map(&mut self, dex: &Dex<'_>) -> io::Result<()> {
        let map = match dex.map() {
            Ok(map) => map,
            Err(e) => return writeln!(self.out, "Map: unreadable: {e}\n"),
        };
        writeln!(self.out, "Map:")?;
        for item in map {
            writeln!(
                self.out,
                "  0x{:06x} {:>8}  {}",
                item.offset,
                item.size,
                item.kind.name()
            )?;
        }
        writeln!(self.out)
    }

    /// The archive `data`: its entries; and what is in them, if that is
    /// asked for.
    fn archive(
        &mut self,
        name: &str,
        data: &[u8],
        kind: Option<BytecodeKind>,
        depth: u32,
    ) -> io::Result<Shown> {
        let archive = match Archive::parse(data) {
            Ok(archive) => archive,
            Err(e) => return Ok(Err(e)),
        };
        if self.options.headers || !self.has_classes() {
            let kind = kind.map_or("ZIP archive", BytecodeKind::name);
            writeln!(self.out, "{name}: {kind}\n")?;
            self.entries(&archive)?;
            self.signing_block(data, &archive)?;
        }
        if self.has_classes() || self.options.all {
            self.contents(name, &archive, kind, depth)?;
        }
        Ok(Ok(()))
    }

    fn entries(&mut self, archive: &Archive<'_>) -> io::Result<()> {
        writeln!(
            self.out,
            "      Offset          Size        Packed  Method    CRC-32    Modified             Name"
        )?;
        for e in archive.entries() {
            writeln!(
                self.out,
                "{:>12} {:>13} {:>13}  {:<8}  {:08x}  {}  {}",
                format!("{:#x}", e.local_header_offset),
                thousands(e.uncompressed_size),
                thousands(e.compressed_size),
                e.method_name(),
                e.crc32,
                e.modified,
                e.name()
            )?;
        }
        let directory = archive.central_directory();
        writeln!(
            self.out,
            "\nEntries: {}\nCentral directory: {:#x} to {:#x}",
            thousands(archive.len()),
            directory.start,
            directory.end
        )?;
        if !archive.comment().is_empty() {
            let comment = String::from_utf8_lossy(archive.comment());
            writeln!(self.out, "Comment: {comment}")?;
        }
        writeln!(self.out)
    }

    /// The runtime image `data`: its files; and its classes, if they are
    /// asked for.
    fn runtime_image(&mut self, name: &str, data: &[u8]) -> io::Result<Shown> {
        const TOGETHER: usize = 512;
        let image = match RuntimeImage::parse(data) {
            Ok(image) => image,
            Err(e) => return Ok(Err(e)),
        };
        let files = image.resources.iter().filter(|r| !r.is_directory());
        let files: Vec<&Resource<'_>> = files.collect();
        if self.options.headers || !self.has_classes() {
            let (major, minor) = image.header.version;
            writeln!(
                self.out,
                "{name}: Java runtime image {major}.{minor}
"
            )?;
            writeln!(self.out, "      Offset          Size        Packed  Name")?;
            for r in &files {
                writeln!(
                    self.out,
                    "{:>12} {:>13} {:>13}  {}",
                    format!("{:#x}", r.offset),
                    thousands(r.size),
                    thousands(r.stored_size),
                    r.name()
                )?;
            }
            writeln!(
                self.out,
                "
Files: {}
",
                thousands(files.len())
            )?;
        }
        if !self.has_classes() {
            return Ok(Ok(()));
        }
        // (Those that say they are of the same data are each shown once the
        // file's size of them has been.)
        let mut packed = 0u64;
        let length = data.len() as u64;
        let classes = files.into_iter().filter(|r| r.extension == b"class");
        let classes: Vec<&Resource<'_>> = classes
            .take_while(|r| {
                packed = packed.saturating_add(r.stored_size);
                packed <= length
            })
            .collect();
        for some in classes.chunks(TOGETHER) {
            let texts = turbonop_par::map(some, 4, |r| {
                let path = format!("{name}!/{}", r.name());
                let text = image.read(r).and_then(|d| class(&path, &d));
                (path, text)
            });
            for (path, text) in texts {
                match text {
                    Ok(text) => writeln!(self.out, "{text}")?,
                    Err(why) => self.notes.push(format!("{path}: {why}")),
                }
            }
        }
        if packed > length {
            self.notes.push(format!(
                "{name}: the image's files say they hold more than it does: not all are shown"
            ));
        }
        Ok(Ok(()))
    }

    fn signing_block(&mut self, data: &[u8], archive: &Archive<'_>) -> io::Result<()> {
        let start = archive.central_directory().start;
        let block = match SigningBlock::find(data, start) {
            Ok(Some(block)) => block,
            Ok(None) => return Ok(()),
            Err(e) => return writeln!(self.out, "APK signing block: unreadable: {e}\n"),
        };
        writeln!(
            self.out,
            "APK signing block: {:#x} to {:#x}",
            block.range.start, block.range.end
        )?;
        for p in &block.parts {
            writeln!(
                self.out,
                "  {:#010x} at {:#x}, {} bytes: {}",
                p.id,
                p.offset,
                thousands(p.value.len()),
                signing::name(p.id).unwrap_or("not known")
            )?;
            for s in block.signers(p.id).unwrap_or_default() {
                let algorithms = s.signatures.iter().map(|&(id, _)| {
                    signing::algorithm_name(id)
                        .map_or_else(|| format!("algorithm {id:#x}"), str::to_string)
                });
                let algorithms: Vec<String> = algorithms.collect();
                writeln!(self.out, "    signer: {}", algorithms.join(", "))?;
                if let Some((from, to)) = s.sdks {
                    writeln!(self.out, "    API levels: {from} to {to}")?;
                }
                for (id, digest) in &s.digests {
                    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
                    writeln!(self.out, "    digest ({id:#x}): {hex}")?;
                }
            }
        }
        writeln!(self.out)
    }

    /// Each of the entries that is shown, in the archive's order.
    fn contents(
        &mut self,
        name: &str,
        archive: &Archive<'_>,
        kind: Option<BytecodeKind>,
        depth: u32,
    ) -> io::Result<()> {
        /// How many entries' text is kept at a time.
        const TOGETHER: usize = 512;
        // (No more is unpacked than entries that each have their own data
        // can hold.)
        let mut packed = 0u64;
        let length = archive.data().len() as u64;
        let within = archive.entries().iter().take_while(|e| {
            packed = packed.saturating_add(e.compressed_size);
            packed <= length
        });
        let entries: Vec<&Entry<'_>> = within.filter(|e| !e.is_dir()).collect();
        for some in entries.chunks(TOGETHER) {
            let is_all = self.options.all;
            // Small ones each on a core; the others, whose own parts are,
            // one after another.
            let texts = turbonop_par::map(some, 4, |e| {
                let path = format!("{name}!/{}", e.name());
                small(archive, e, &path, kind, is_all)
            });
            for (e, text) in some.iter().zip(texts) {
                let path = format!("{name}!/{}", e.name());
                match text {
                    Small::Text(Ok(text)) => writeln!(self.out, "{text}")?,
                    Small::Text(Err(why)) => self.notes.push(format!("{path}: {why}")),
                    Small::No => self.large(archive, e, &path, depth)?,
                }
            }
        }
        if packed > length {
            self.notes.push(format!(
                "{name}: the archive's entries say they hold more than it does: not all are shown"
            ));
        }
        Ok(())
    }

    /// A DEX file, an archive, or (with everything) a native library, if
    /// `e` is one.
    fn large(
        &mut self,
        archive: &Archive<'_>,
        e: &Entry<'_>,
        path: &str,
        depth: u32,
    ) -> io::Result<()> {
        let Ok(start) = archive.read_start(e, 64) else {
            return Ok(());
        };
        let is_archive = start.starts_with(b"PK\x03\x04") || start.starts_with(b"JM\x01\0");
        let is_dex = turbonop_dex::header::is_dex(&start);
        let is_native = self.options.all && turbonop_elf::Elf::is_elf(&start);
        if !(is_archive || is_dex || is_native) {
            return Ok(());
        }
        let shown = match archive.read(e) {
            Err(e) => Err(e),
            Ok(data) if is_dex => self.dex(path, &data)?,
            Ok(data) if is_native => {
                match super::readobj_file(self.options, path, &data) {
                    Some(Ok(text)) => self.out.write_all(text.as_bytes())?,
                    Some(Err(e)) => self.notes.push(e.to_string()),
                    None => {}
                }
                Ok(())
            }
            Ok(_) if depth >= DEEPEST => {
                self.notes.push(format!(
                    "{path}: too deep in other archives: `hexcavator dump` of its own path shows it"
                ));
                Ok(())
            }
            Ok(data) => self.archive(path, &data, BytecodeKind::of(&data), depth + 1)?,
        };
        if let Err(e) = shown {
            self.notes.push(format!("{path}: {e}"));
        }
        Ok(())
    }
}

/// What a small entry is as text.
enum Small {
    Text(Shown<String>),
    /// It isn't one that is shown so.
    No,
}

/// The text of a class, or (if `is_all`) of a compiled resource or
/// a manifest.
fn small(
    archive: &Archive<'_>,
    e: &Entry<'_>,
    path: &str,
    kind: Option<BytecodeKind>,
    is_all: bool,
) -> Small {
    let name = e.name();
    let read = || archive.read(e);
    if name.ends_with(".class") {
        return Small::Text(read().and_then(|d| class(path, &d)));
    }
    if !is_all {
        return Small::No;
    }
    if name.ends_with(".xml") {
        let text = read().and_then(|d| {
            if xml::is_compiled(&d) {
                document(&d)
            } else if kind == Some(BytecodeKind::AppBundle) {
                Ok(Document::parse_proto(&d)?.render())
            } else {
                Ok(String::from_utf8_lossy(&d).into_owned())
            }
        });
        return Small::Text(text.map(|t| format!("{path}:\n{t}")));
    }
    if name.ends_with(".arsc") {
        let text = read().and_then(|d| table(&d));
        return Small::Text(text.map(|t| format!("{path}:\n{t}")));
    }
    let is_text = [".MF", ".SF"].iter().any(|x| name.ends_with(x));
    if name.starts_with("META-INF/") && is_text {
        let text = read().map(|d| String::from_utf8_lossy(&d).into_owned());
        return Small::Text(text.map(|t| format!("{path}:\n{t}")));
    }
    Small::No
}
