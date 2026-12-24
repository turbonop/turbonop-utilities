//! What a file holds, in a few lines: what each kind of file has to say of
//! itself (its tools, certificates, libraries, build ID, symbols, debug
//! information).

use turbonop_core::text::{date_time, thousands as num};
use turbonop_elf::{DynamicTag, FileType, SegmentType};

use crate::Bytecode;

/// What `data`, a file's contents, holds, a line each (without a line for
/// what it is: see [`crate::describe`]).
#[must_use]
pub fn details(data: &[u8]) -> Vec<String> {
    details_and_bytecode(data).0
}

/// [`details`], and what the file says of itself if it is bytecode, which
/// some of them are written of.
#[must_use]
pub fn details_and_bytecode(data: &[u8]) -> (Vec<String>, Bytecode) {
    let mut bytecode = Bytecode::default();
    let bitstream = turbonop_llvm_bitcode::is_bitcode(data)
        || [b"DIAG", b"RMRK", b"CPCH"]
            .iter()
            .any(|m| data.starts_with(*m));
    if bitstream {
        return (bitcode_details(data), bytecode);
    }
    let mut out = of_its_format(data, &mut bytecode);
    out.extend(bytecode.lines(data));
    out.extend(embedded_bitcode(data));
    (out, bytecode)
}

/// [`details`], as the first format that reads `data` has them; or, if it
/// is bytecode, what `bytecode` is.
fn of_its_format(data: &[u8], bytecode: &mut Bytecode) -> Vec<String> {
    if turbonop_java::is_class(data) {
        *bytecode = Bytecode::of_class(data);
        Vec::new()
    } else if let Ok(pe) = turbonop_pe_image::ImageFile::parse(data) {
        pe_details(&pe)
    } else if let Ok(m) = turbonop_macho::MachO::parse(data) {
        // (An object has none of these.)
        turbonop_macho_image::ImageFile::new(m).map_or_else(|_| Vec::new(), |i| macho_details(&i))
    } else if let Ok(e) = turbonop_elf::Elf::parse(data) {
        // (An object has no program headers.)
        let parsed = turbonop_elf_image::ImageFile::from_elf(e);
        match &parsed {
            Ok(image) => elf_details(image.elf(), Some(image)),
            Err(object) => elf_details(object, None),
        }
    } else if let Ok(m) = turbonop_wasm::Module::parse(data) {
        wasm_details(&m)
    } else if turbonop_dex::header::is_dex(data) {
        *bytecode = Bytecode::of_dex(data);
        Vec::new()
    } else if let Ok(o) = turbonop_coff_object::ltcg::LtcgObject::parse(data) {
        ltcg_details(&o)
    } else if let Some(o) = turbonop_coff_object::ObjectFile::detect(data) {
        coff_details(&o)
    } else if let Ok(a) = turbonop_archive::Archive::parse(data) {
        library_details(&a)
    } else if let Ok(a) = turbonop_zip::Archive::parse(data) {
        *bytecode = Bytecode::of_archive(data, a);
        Vec::new()
    } else {
        legacy_details(data)
    }
}

/// A static library's: how many members it has, and how many of each kind,
/// most first.
fn library_details(library: &turbonop_archive::Archive<'_>) -> Vec<String> {
    let mut kinds: Vec<(String, usize)> = Vec::new();
    let mut members = 0;
    for member in library.files() {
        members += 1;
        // (A thin library's are elsewhere.)
        if library.is_thin() {
            continue;
        }
        let kind = crate::describe(member.data);
        match kinds.iter_mut().find(|k| k.0 == kind) {
            Some(known) => known.1 += 1,
            None => kinds.push((kind, 1)),
        }
    }
    let thin = if library.is_thin() {
        ", each a file outside it (a thin archive)"
    } else {
        ""
    };
    let mut out = vec![format!("{}{thin}", count(members, "member", "members"))];
    kinds.sort_by_key(|k| core::cmp::Reverse(k.1));
    out.extend(
        kinds
            .iter()
            .map(|(kind, n)| format!("{}: {kind}", num(*n as u64))),
    );
    out
}

/// A COFF object's: its sections and symbols, and whether it has DWARF
/// (clang's, or MinGW's) or CodeView.
fn coff_details(o: &turbonop_coff_object::ObjectFile<'_>) -> Vec<String> {
    let names: Vec<&[u8]> = o.sections().iter().map(|s| o.section_name(s)).collect();
    let symbols = o.symbols().ok().flatten().map_or(0, |t| t.len());
    let mut out = vec![format!(
        "{}, {}",
        count(names.len(), "section", "sections"),
        count(symbols, "symbol", "symbols")
    )];
    let debug: Vec<&str> = [
        (
            names.iter().any(|n| n.starts_with(b".debug$")),
            "CodeView (.debug$S, .debug$T)",
        ),
        (names.iter().any(|n| n.starts_with(b".debug_")), "DWARF"),
    ]
    .into_iter()
    .filter_map(|(has, what)| has.then_some(what))
    .collect();
    if !debug.is_empty() {
        out.push(format!("debug information: {}", debug.join(", ")));
    }
    out
}

/// A bitcode file's modules (triple, source, producer, data layout, what
/// they define, their instructions), or another bitstream's blocks.
fn bitcode_details(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(bc) = turbonop_llvm_ir::Bitcode::parse(data) else {
        if let Ok(s) = turbonop_llvm_bitcode::Stream::new(data) {
            out.push(format!("{} top-level blocks", s.top_blocks().len()));
        }
        return out;
    };
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let several = bc.modules.len() > 1;
    for (i, m) in bc.modules.iter().enumerate() {
        let indent = if several {
            out.push(format!("module {}:", i + 1));
            "  "
        } else {
            ""
        };
        let mut line = format!("{indent}target {}", text(&m.triple));
        if !m.source_filename.is_empty() {
            line += &format!(", from {}", text(&m.source_filename));
        }
        if let Some(id) = &m.identification {
            line += &format!(" ({})", text(&id.producer));
        }
        out.push(line);
        if !m.datalayout.is_empty() {
            out.push(format!("{indent}data layout: {}", text(&m.datalayout)));
        }
        let defined = m.functions.iter().filter(|f| !f.is_declaration).count();
        let aliases = m
            .aliases
            .iter()
            .filter(|a| a.kind == turbonop_llvm_ir::AliasKind::Alias)
            .count();
        out.push(format!(
            "{indent}{} functions defined, {} declared; {} globals, {} aliases, {} ifuncs, {} comdats",
            num(defined),
            num(m.functions.len() - defined),
            num(m.globals.len()),
            num(aliases),
            num(m.aliases.len() - aliases),
            num(m.comdats.len())
        ));
        let instructions: usize = m.bodies.iter().map(|b| b.instructions.len()).sum();
        let blocks: u64 = m.bodies.iter().map(|b| b.blocks).sum();
        let bits: u64 = m.bodies.iter().map(|b| b.bits).sum();
        out.push(format!(
            "{indent}{} instructions in {} basic blocks; function bodies {} bytes of the module's {}",
            num(instructions),
            num(blocks),
            num(bits / 8),
            num(m.bits / 8)
        ));
        let units = m.metadata.compile_units();
        if let Some(u) = units.first() {
            out.push(format!(
                "{indent}debug information: {} compile unit{} ({})",
                units.len(),
                if units.len() == 1 { "" } else { "s" },
                text(u.producer)
            ));
        }
        if let Some(id) = m.summary {
            out.push(format!(
                "{indent}{} summary",
                if id == turbonop_llvm_bitcode::tables::GLOBALVAL_SUMMARY_BLOCK_ID {
                    "ThinLTO"
                } else {
                    "full LTO"
                }
            ));
        }
    }
    if let Some(st) = bc.symtab {
        // (The symbols LTO links: llvm-nm's and llvm-lto2's.)
        use turbonop_llvm_bitcode::symtab::flags;
        let symbols = st
            .symbols()
            .iter()
            .filter(|s| s.has(flags::GLOBAL) && !s.has(flags::FORMAT_SPECIFIC))
            .count();
        out.push(format!(
            "symbol table: {}",
            count(symbols, "symbol", "symbols")
        ));
    }
    out
}

/// Bitcode an object embeds (`-fembed-bitcode`, fat LTO objects).
fn embedded_bitcode(data: &[u8]) -> Vec<String> {
    turbonop_llvm_bitcode_embedded::find(data)
        .iter()
        .filter(|e| e.container != turbonop_llvm_bitcode_embedded::Container::File)
        .map(|e| {
            let triple = turbonop_llvm_ir::Bitcode::parse(e.data)
                .ok()
                .and_then(|b| {
                    b.modules
                        .first()
                        .map(|m| String::from_utf8_lossy(&m.triple).into_owned())
                })
                .unwrap_or_else(|| "unreadable".to_string());
            format!(
                "embedded bitcode: {}, {} bytes ({triple})",
                String::from_utf8_lossy(e.section.as_deref().unwrap_or_default()),
                num(e.data.len())
            )
        })
        .collect()
}

/// What an LTCG object's IL holds.
fn ltcg_details(o: &turbonop_coff_object::ltcg::LtcgObject<'_>) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(g) = o.globals() {
        let defined = g
            .symbols
            .iter()
            .filter(|s| s.storage().is_public_definition())
            .count();
        out.push(format!(
            "{} symbols ({} public definitions), {} source files",
            num(g.symbols.len()),
            num(defined),
            num(g.source_files.len())
        ));
    }
    if let Some(c) = o.compiler() {
        out.push(format!("back end: {}", String::from_utf8_lossy(c)));
    }
    out.push("dump it with `hexcavator dump ltcg`".into());
    out
}

/// Of a PE image: whether it is managed, the tools
/// its Rich header names, its certificates, overlay, and bound imports.
fn pe_details(pe: &turbonop_pe_image::ImageFile<'_>) -> Vec<String> {
    use turbonop_pe_image::extras::{
        COMIMAGE_FLAGS_32BITREQUIRED, COMIMAGE_FLAGS_ILONLY, COMIMAGE_FLAGS_STRONGNAMESIGNED,
    };
    let mut out = image_details(pe);
    if let Some(clr) = pe.clr() {
        let version = clr
            .version
            .map_or_else(String::new, |v| format!(" {}", String::from_utf8_lossy(v)));
        let mut flags = Vec::new();
        for (bit, what) in [
            (COMIMAGE_FLAGS_ILONLY, "IL only"),
            (COMIMAGE_FLAGS_32BITREQUIRED, "32-bit required"),
            (COMIMAGE_FLAGS_STRONGNAMESIGNED, "strong-name signed"),
        ] {
            if clr.flags & bit != 0 {
                flags.push(what);
            }
        }
        out.push(format!(
            "managed: CLR {}.{}, metadata{version}{}",
            clr.major_runtime_version,
            clr.minor_runtime_version,
            if flags.is_empty() {
                String::new()
            } else {
                format!(" ({})", flags.join(", "))
            }
        ));
        out.extend(clr_details(pe));
    }
    if let Some(r) = pe.rich() {
        let objects: u64 = r.entries.iter().map(|e| u64::from(e.count)).sum();
        out.push(format!(
            "Rich header: {} tool builds, {objects} objects{}",
            r.entries.len(),
            if r.valid {
                ""
            } else {
                " (its checksum doesn't hold)"
            }
        ));
    }
    let certs = pe.certificates();
    if !certs.is_empty() {
        let bytes: usize = certs.iter().map(|c| c.data.len()).sum();
        out.push(format!(
            "{} ({} bytes)",
            count(certs.len(), "certificate", "certificates"),
            num(bytes)
        ));
    }
    if let Some((at, size)) = pe.overlay() {
        out.push(format!(
            "overlay: {} bytes at file offset {at:#x}",
            num(size)
        ));
    }
    let bound = pe.bound_imports();
    if !bound.is_empty() {
        out.push(format!("{} bound imports", bound.len()));
    }
    out
}

/// Of any PE image: what it is and runs under, what linked it and when, the
/// libraries it needs, what it exports, and the PDB it names.
fn image_details(pe: &turbonop_pe_image::ImageFile<'_>) -> Vec<String> {
    use turbonop_pe_image::CodeView;
    let header = pe.optional_header();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let mut out = vec![format!(
        "{}, {} subsystem {}.{}{}",
        if pe.is_dll() { "DLL" } else { "program" },
        turbonop_pe_image::subsystem::name(header.subsystem()),
        header.major_subsystem_version(),
        header.minor_subsystem_version(),
        match header.address_of_entry_point() {
            0 => String::new(),
            entry => format!(
                ", entry {:#x}",
                header.image_base().get().wrapping_add(u64::from(entry))
            ),
        }
    )];
    let stamp = pe.file_header().time_date_stamp.get();
    out.push(format!(
        "linker version {}.{}{}",
        header.major_linker_version(),
        header.minor_linker_version(),
        match stamp {
            _ if pe.is_reproducible() => ", a reproducible build".to_owned(),
            0 => String::new(),
            _ => format!(", linked {} UTC", date_time(stamp.into())),
        }
    ));
    for (what, names) in [
        (
            "needs",
            pe.imports().map(|d| text(d.name)).collect::<Vec<_>>(),
        ),
        (
            "loads when first called",
            pe.delay_imports().map(|d| text(d.name)).collect(),
        ),
    ] {
        if !names.is_empty() {
            out.push(format!("{what}: {}", names.join(", ")));
        }
    }
    let sections = count(pe.sections().len(), "section", "sections");
    let imports = pe
        .imports()
        .map(|d| d.thunks().count())
        .chain(pe.delay_imports().map(|d| d.thunks().count()))
        .sum();
    let exports = pe.exports().map_or(0, |e| e.len());
    out.push(format!(
        "{sections}, {}, {}",
        count(imports, "import", "imports"),
        count(exports, "export", "exports")
    ));
    match pe.codeview() {
        Some(CodeView::Rsds { guid, age, path }) => out.push(format!(
            "PDB: {} {}, age {age}",
            text(path),
            turbonop_pdb::info::format_guid(&guid)
        )),
        Some(CodeView::Nb10 {
            signature,
            age,
            path,
            ..
        }) => out.push(format!(
            "PDB: {} signature {signature:08x}, age {age}",
            text(path)
        )),
        _ => {}
    }
    out
}

/// How many of a thing, in words: `1 entry`, `2 entries`.
pub(crate) fn count(n: usize, one: &str, many: &str) -> String {
    format!("{} {}", num(n), if n == 1 { one } else { many })
}

/// Of a managed image: the assembly (or
/// module), its references, its metadata tables' row counts, and a
/// ReadyToRun header.
fn clr_details(pe: &turbonop_pe_image::ImageFile<'_>) -> Vec<String> {
    use turbonop_clr::TableId;
    let cli = match turbonop_clr::CliImage::parse(pe) {
        Ok(Some(c)) => c,
        Ok(None) => return Vec::new(),
        Err(e) => return vec![format!("metadata unreadable: {e}")],
    };
    let md = cli.metadata();
    let t = md.tables();
    let mut out = Vec::new();
    match (md.assembly_name(), md.assembly_version()) {
        (Some(name), Some(v)) => out.push(format!(
            "assembly {name} {v}, {} assembly references",
            t.rows(TableId::AssemblyRef)
        )),
        _ => out.push(format!(
            "module {} (no assembly manifest)",
            md.module_name().unwrap_or_default()
        )),
    }
    out.push(format!(
        "{} types, {} methods, {} fields; {} type references, {} member references",
        t.rows(TableId::TypeDef),
        t.rows(TableId::MethodDef),
        t.rows(TableId::Field),
        t.rows(TableId::TypeRef),
        t.rows(TableId::MemberRef)
    ));
    let rows: Vec<String> = md
        .row_counts()
        .iter()
        .map(|(table, n)| format!("{table} {n}"))
        .collect();
    out.push(format!("metadata tables: {}", rows.join(", ")));
    out.extend(native_details(&cli));
    out
}

/// Of an assembly compiled ahead of time: its native code.
fn native_details(cli: &turbonop_clr::CliImage<'_>) -> Vec<String> {
    use turbonop_clr::r2r::NativeKind;
    let image = match cli.native_image() {
        Ok(Some(image)) => image,
        Ok(None) => return Vec::new(),
        Err(e) => return vec![format!("ReadyToRun header unreadable: {e}")],
    };
    let header = image.header();
    let mut out = Vec::new();
    let compiler = cli
        .compiler_identifier()
        .map_or_else(String::new, |c| format!(", {c}"));
    let (machine, system) = image.target();
    out.push(format!(
        "ReadyToRun {}.{} for {}{}, {} sections{compiler}",
        header.major_version,
        header.minor_version,
        machine.short_name(),
        system.map_or_else(String::new, |s| format!(" {s}")),
        header.sections.len()
    ));
    if let Some(owner) = image.owner() {
        out.push(format!("its native code is in {owner}"));
    }
    let of = |kind| image.methods().iter().filter(|m| m.kind == kind).count();
    let code: u64 = image
        .functions()
        .iter()
        .filter_map(|f| f.end.map(|end| u64::from(end - f.start)))
        .sum();
    out.push(format!(
        "native code of {} and {} ({} bytes), {}",
        count(of(NativeKind::Method), "method", "methods"),
        count(
            of(NativeKind::Instance),
            "instance of generic ones",
            "instances of generic ones"
        ),
        num(code),
        count(image.cells().len(), "import cell", "import cells")
    ));
    for problem in image.problems() {
        out.push(format!("its native tables are damaged: {problem}"));
    }
    out
}

/// Of a Mach-O image: its Objective-C metadata,
/// function starts, compact unwind, and code signature.
fn macho_details(m: &turbonop_macho_image::ImageFile<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let objc = m.objc();
    if !objc.classes.is_empty() || !objc.categories.is_empty() || !objc.protocols.is_empty() {
        let methods: usize = objc
            .classes
            .iter()
            .map(|c| c.methods.len() + c.class_methods.len())
            .chain(
                objc.categories
                    .iter()
                    .map(|c| c.methods.len() + c.class_methods.len()),
            )
            .sum();
        let swift = objc.classes.iter().filter(|c| c.swift).count();
        out.push(format!(
            "Objective-C: {} classes{}, {} categories, {} protocols, {methods} methods{}",
            objc.classes.len(),
            if swift > 0 {
                format!(" ({swift} Swift)")
            } else {
                String::new()
            },
            objc.categories.len(),
            objc.protocols.len(),
            if objc.truncated {
                " (and more: too many to read)"
            } else {
                ""
            }
        ));
    }
    let starts = m.function_starts();
    if !starts.is_empty() {
        out.push(format!("{} function starts", starts.len()));
    }
    if let Some(u) = m.unwind_info() {
        out.push(format!(
            "compact unwind: {} entries, {}",
            u.entries().len(),
            count(u.personalities().count(), "personality", "personalities")
        ));
    }
    if let Some(sig) = m.code_signature() {
        match sig.directory {
            Some(d) => out.push(format!(
                "code signature: {} ({} pages){}",
                String::from_utf8_lossy(d.identifier),
                d.code_slots,
                d.team.map_or_else(String::new, |t| format!(
                    ", team {}",
                    String::from_utf8_lossy(t)
                ))
            )),
            None => out.push(format!(
                "code signature: {}",
                count(sig.blobs.len(), "blob", "blobs")
            )),
        }
    }
    out
}

/// Of an ELF file: its kind, interpreter, the
/// libraries it needs and its own name, search paths, and debug links.
/// (`image`: what it has as an image, unless it is an object: its segments
/// and dynamic section.)
fn elf_details(
    e: &turbonop_elf::Elf<'_>,
    image: Option<&turbonop_elf_image::ImageFile<'_>>,
) -> Vec<String> {
    let mut out = Vec::new();
    let segments: Vec<_> = image.iter().flat_map(|i| i.segments()).collect();
    let kind = match e.header().kind {
        FileType::Relocatable => "relocatable object",
        FileType::Executable => "executable",
        FileType::SharedObject if segments.iter().any(|s| s.kind == SegmentType::INTERP) => {
            "position-independent executable"
        }
        FileType::SharedObject => "shared object",
        FileType::Core => "core dump",
        FileType::Other(_) => "unknown kind",
    };
    match e.header().entry {
        0 => out.push(kind.to_string()),
        entry => out.push(format!("{kind}, entry {entry:#x}")),
    }
    if let Some(interp) = segments.iter().find(|s| s.kind == SegmentType::INTERP) {
        let data = e.data();
        let path = usize::try_from(interp.offset)
            .ok()
            .and_then(|o| data.get(o..o.checked_add(usize::try_from(interp.filesz).ok()?)?))
            .unwrap_or_default();
        let path = path.split(|&b| b == 0).next().unwrap_or_default();
        out.push(format!("interpreter: {}", String::from_utf8_lossy(path)));
    }
    let dynamic = image
        .map(turbonop_elf_image::ImageFile::dynamic)
        .unwrap_or_default();
    // Dynamic strings: offsets into the table at DT_STRTAB.
    let strtab = dynamic
        .iter()
        .find(|d| d.tag == DynamicTag::STRTAB)
        .and_then(|d| image?.address_to_offset(d.value))
        .and_then(|o| usize::try_from(o).ok());
    let string = |offset: u64| -> String {
        let bytes = strtab
            .and_then(|t| t.checked_add(usize::try_from(offset).ok()?))
            .and_then(|o| e.data().get(o..))
            .unwrap_or_default();
        String::from_utf8_lossy(bytes.split(|&b| b == 0).next().unwrap_or_default()).into_owned()
    };
    for (tag, label) in [
        (DynamicTag::SONAME, "soname"),
        (DynamicTag::RPATH, "rpath"),
        (DynamicTag::RUNPATH, "runpath"),
    ] {
        for d in dynamic.iter().filter(|d| d.tag == tag) {
            out.push(format!("{label}: {}", string(d.value)));
        }
    }
    let needed: Vec<String> = dynamic
        .iter()
        .filter(|d| d.tag == DynamicTag::NEEDED)
        .map(|d| string(d.value))
        .collect();
    if !needed.is_empty() {
        out.push(format!("needs: {}", needed.join(", ")));
    }
    if let Some(id) = e.build_id() {
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        out.push(format!("build ID: {hex}"));
    }
    if let Some(link) = e.debug_link() {
        out.push(format!(
            "debug link: {} (CRC {:08x})",
            String::from_utf8_lossy(link.path),
            link.crc
        ));
    }
    let sections = e.sections().iter().count();
    let symbols = e.symbols().len();
    out.push(format!(
        "{}, {}",
        count(sections, "section", "sections"),
        count(symbols, "symbol", "symbols")
    ));
    out
}

/// Of a WebAssembly module: its functions, data,
/// custom sections, and debug links.
fn wasm_details(m: &turbonop_wasm::Module<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let defined = m.functions().len();
    out.push(format!(
        "{} functions ({} imported), {} data segments",
        num(defined),
        num(m.imported_functions()),
        num(m.data_segments().len())
    ));
    let custom: Vec<String> = m
        .sections()
        .iter()
        .filter(|s| s.id == 0)
        .map(|s| String::from_utf8_lossy(s.name).into_owned())
        .collect();
    if !custom.is_empty() {
        out.push(format!("custom sections: {}", custom.join(", ")));
    }
    if let Some(url) = m.source_mapping_url() {
        out.push(format!("source map: {}", String::from_utf8_lossy(url)));
    }
    if let Some(id) = m.build_id() {
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        out.push(format!("build ID: {hex}"));
    }
    if let Some(path) = m.external_debug_info() {
        out.push(format!(
            "debug information: {}",
            String::from_utf8_lossy(path)
        ));
    }
    out
}

/// Of a 16-bit NE or a linear (LE/LX) executable:
/// its name, description, and tables' sizes.
fn legacy_details(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let quote = |s: Option<String>| s.map_or_else(String::new, |s| format!(" {s:?}"));
    if let Ok(ne) = turbonop_ne::NeFile::parse(data) {
        let h = ne.header();
        let os = match h.target_os {
            turbonop_ne::NE_OS_OS2 => "OS/2",
            turbonop_ne::NE_OS_WINDOWS => "Windows",
            turbonop_ne::NE_OS_DOS4 => "DOS 4",
            turbonop_ne::NE_OS_WIN386 => "Windows/386",
            _ => "an unknown system",
        };
        out.push(format!(
            "{}{}{} for {os} {}.{}",
            if ne.is_library() {
                "library"
            } else {
                "program"
            },
            quote(ne.module_name()),
            quote(ne.description()),
            h.windows_version.0,
            h.windows_version.1
        ));
        let segments = ne.segments();
        let relocations: usize = segments.iter().map(|s| ne.relocations(s).len()).sum();
        out.push(format!(
            "{} segments ({relocations} relocations), {} resources, {} entries, imports from {}",
            segments.len(),
            ne.resources().len(),
            ne.entries().len(),
            match ne.modules() {
                m if m.is_empty() => "nothing".to_string(),
                m => m.join(", "),
            }
        ));
    } else if let Ok(lx) = turbonop_lx::LxFile::parse(data) {
        let h = lx.header();
        let what = if lx.is_vxd() {
            format!("virtual device driver (ID {:#06x})", h.device_id)
        } else if h.flags & turbonop_lx::MOD_LIBRARY != 0 {
            "library".to_string()
        } else {
            "program".to_string()
        };
        out.push(format!(
            "{what}{}{}",
            quote(lx.module_name()),
            quote(lx.description())
        ));
        let pages = lx.pages();
        let fixups: usize = (0..h.pages.min(1 << 20)).map(|p| lx.fixups(p).len()).sum();
        out.push(format!(
            "{} objects, {} pages of {} bytes ({} fixups), {} entries, imports from {}",
            num(lx.objects().len()),
            num(pages.len()),
            num(h.page_size),
            num(fixups),
            num(lx.entries().len()),
            match lx.import_modules() {
                m if m.is_empty() => "nothing".to_string(),
                m => m.join(", "),
            }
        ));
    }
    out
}
