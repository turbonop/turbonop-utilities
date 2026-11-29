//! An ELF file, as llvm-readobj shows it (`--file-headers`, `--sections`,
//! `--program-headers`, `--dynamic-table`, `--relocations`, `--symbols`,
//! `--dyn-symbols`, `--notes`).

use turbonop_elf::spelling;
use turbonop_elf::{Class, Elf, Section};
use turbonop_elf::{
    DynamicTag, FileKind, Machine, OsAbi, SectionType, SymbolBinding, SymbolType, note_type,
    section_index,
};
use turbonop_elf_image::ImageFile;

use super::{Parts, Printer};

/// llvm-readobj's `Format:`, `Arch:`, and `AddressSize:` for a file.
fn identity(elf: &Elf<'_>) -> (String, &'static str, &'static str) {
    let h = elf.header();
    let big = elf.endian() == turbonop_core::Endian::Big;
    let wide = elf.class() == Class::Elf64;
    let (format, arch) = match h.machine {
        Machine::X86_64 => ("x86-64".to_string(), "x86_64"),
        Machine::I386 => ("i386".to_string(), "i386"),
        Machine::AARCH64 => (
            if big { "bigaarch64" } else { "littleaarch64" }.to_string(),
            if big { "aarch64_be" } else { "aarch64" },
        ),
        Machine::ARM => (
            if big { "bigarm" } else { "littlearm" }.to_string(),
            if big { "armeb" } else { "arm" },
        ),
        Machine::RISCV => (
            "littleriscv".to_string(),
            if wide { "riscv64" } else { "riscv32" },
        ),
        Machine::PPC64 => (
            if big { "powerpc" } else { "powerpcle" }.to_string(),
            if big { "powerpc64" } else { "powerpc64le" },
        ),
        Machine::PPC => ("powerpc".to_string(), "powerpc"),
        Machine::S390 => ("s390".to_string(), "systemz"),
        Machine::MIPS => (
            if big { "mips" } else { "mipsel" }.to_string(),
            if big {
                if wide { "mips64" } else { "mips" }
            } else if wide {
                "mips64el"
            } else {
                "mipsel"
            },
        ),
        Machine::LOONGARCH => (
            "loongarch".to_string(),
            if wide { "loongarch64" } else { "loongarch32" },
        ),
        _ => ("unknown".to_string(), "unknown"),
    };
    // (llvm-readobj names a big-endian ARM "arm": its triple's arch.)
    let arch = if h.machine == Machine::ARM {
        "arm"
    } else {
        arch
    };
    (
        format!("elf{}-{format}", if wide { 64 } else { 32 }),
        arch,
        if wide { "64bit" } else { "32bit" },
    )
}

pub fn dump(out: &mut String, file_name: &str, elf: &Elf<'_>, parts: &Parts) {
    // (What it has as an image: a relocatable object has no segments,
    // dynamic section, or versions.)
    let image = ImageFile::new(*elf).ok();
    let image = image.as_ref();
    let (format, arch, size) = identity(elf);
    let mut p = Printer::new(out);
    p.raw("");
    p.line("File", file_name);
    p.line("Format", format);
    p.line("Arch", arch);
    p.line("AddressSize", size);
    let soname = image.and_then(|i| dynamic_string(i, DynamicTag::SONAME));
    p.line("LoadName", soname.as_deref().unwrap_or("<Not found>"));
    if parts.file_headers {
        file_header(&mut p, elf);
    }
    if parts.sections {
        sections(&mut p, elf);
    }
    if parts.program_headers {
        program_headers(&mut p, elf, image);
    }
    if parts.dynamic_table {
        dynamic_table(&mut p, elf, image);
    }
    if parts.relocations {
        relocations(&mut p, elf, image);
    }
    if parts.symbols {
        symbols(&mut p, elf, image, SectionType::SYMTAB, "Symbols");
    }
    if parts.dyn_symbols {
        symbols(&mut p, elf, image, SectionType::DYNSYM, "DynamicSymbols");
    }
    if parts.notes {
        notes(&mut p, elf);
    }
}

fn file_header(p: &mut Printer<'_>, elf: &Elf<'_>) {
    let h = elf.header();
    let data = elf.data();
    p.open("ElfHeader {");
    p.open("Ident {");
    let magic: Vec<String> = data.iter().take(4).map(|b| format!("{b:02X}")).collect();
    p.line("Magic", format_args!("({})", magic.join(" ")));
    let class = data.get(4).copied().unwrap_or(0);
    p.enumerated(
        "Class",
        match class {
            1 => Some("32-bit"),
            2 => Some("64-bit"),
            _ => None,
        },
        u64::from(class),
    );
    let enc = data.get(5).copied().unwrap_or(0);
    p.enumerated(
        "DataEncoding",
        match enc {
            1 => Some("LittleEndian"),
            2 => Some("BigEndian"),
            _ => None,
        },
        u64::from(enc),
    );
    p.line("FileVersion", data.get(6).copied().unwrap_or(0));
    p.enumerated("OS/ABI", os_abi(h.os_abi), u64::from(h.os_abi.0));
    p.line("ABIVersion", h.abi_version);
    let unused: Vec<String> = data
        .iter()
        .skip(9)
        .take(7)
        .map(|b| format!("{b:02X}"))
        .collect();
    p.line("Unused", format_args!("({})", unused.join(" ")));
    p.close("}");
    p.enumerated("Type", file_type(h.kind), u64::from(h.kind.file_type()));
    p.enumerated("Machine", h.machine.name(), u64::from(h.machine.0));
    p.line("Version", h.version);
    p.line("Entry", format_args!("0x{:X}", h.entry));
    p.line("ProgramHeaderOffset", format_args!("0x{:X}", h.phoff));
    p.line("SectionHeaderOffset", format_args!("0x{:X}", h.shoff));
    p.flags("Flags", u64::from(h.flags), &header_flags(h.machine));
    p.line("HeaderSize", h.ehsize);
    p.line("ProgramHeaderEntrySize", h.phentsize);
    p.line("ProgramHeaderCount", h.phnum);
    p.line("SectionHeaderEntrySize", h.shentsize);
    p.line("SectionHeaderCount", h.shnum);
    p.line("StringTableSectionIndex", h.shstrndx);
    p.close("}");
}

/// The header flags llvm-readobj names (it names the RISC-V and AArch64
/// ones it knows; ARM's EABI flags it shows as numbers).
fn header_flags(machine: Machine) -> Vec<(&'static str, u64)> {
    match machine {
        Machine::RISCV => vec![
            ("EF_RISCV_RVC", 0x1),
            ("EF_RISCV_RVE", 0x8),
            ("EF_RISCV_TSO", 0x10),
        ],
        _ => Vec::new(),
    }
}

fn os_abi(v: OsAbi) -> Option<&'static str> {
    Some(match v {
        OsAbi::NONE => "SystemV",
        OsAbi::HPUX => "HPUX",
        OsAbi::NETBSD => "NetBSD",
        OsAbi::GNU => "GNU/Linux",
        OsAbi::SOLARIS => "Solaris",
        OsAbi::FREEBSD => "FreeBSD",
        OsAbi::OPENBSD => "OpenBSD",
        OsAbi::AMDGPU_HSA => "AMDGPU_HSA",
        OsAbi::ARM => "ARM",
        OsAbi::STANDALONE => "Standalone",
        _ => return None,
    })
}

fn file_type(v: FileKind) -> Option<&'static str> {
    Some(match v {
        FileKind::Other(FileKind::ET_NONE) => "None",
        FileKind::Relocatable => "Relocatable",
        FileKind::Executable => "Executable",
        FileKind::SharedObject => "SharedObject",
        FileKind::Core => "Core",
        FileKind::Other(_) => return None,
    })
}

fn sections(p: &mut Printer<'_>, elf: &Elf<'_>) {
    let machine = elf.header().machine;
    let flags = spelling::section_flags(machine.0);
    p.open("Sections [");
    for s in elf.sections() {
        p.open("Section {");
        p.line("Index", s.index);
        p.line(
            "Name",
            format_args!("{} ({})", String::from_utf8_lossy(s.name), s.name_offset),
        );
        p.enumerated("Type", s.kind.name(machine), u64::from(s.kind.0));
        p.flags("Flags", s.flags, &flags);
        p.line("Address", format_args!("0x{:X}", s.addr));
        p.line("Offset", format_args!("0x{:X}", s.offset));
        p.line("Size", s.size);
        p.line("Link", s.link);
        p.line("Info", s.info);
        p.line("AddressAlignment", s.addralign);
        p.line("EntrySize", s.entsize);
        p.close("}");
    }
    p.close("]");
}

fn program_headers(p: &mut Printer<'_>, elf: &Elf<'_>, image: Option<&ImageFile<'_>>) {
    let machine = elf.header().machine;
    p.open("ProgramHeaders [");
    for s in image.iter().flat_map(|i| i.segments()) {
        p.open("ProgramHeader {");
        p.enumerated("Type", s.kind.name(machine), u64::from(s.kind.0));
        p.line("Offset", format_args!("0x{:X}", s.offset));
        p.line("VirtualAddress", format_args!("0x{:X}", s.vaddr));
        p.line("PhysicalAddress", format_args!("0x{:X}", s.paddr));
        p.line("FileSize", s.filesz);
        p.line("MemSize", s.memsz);
        p.flags(
            "Flags",
            u64::from(s.flags),
            &[("PF_X", 1), ("PF_W", 2), ("PF_R", 4)],
        );
        p.line("Alignment", s.align);
        p.close("}");
    }
    p.close("]");
}

/// A dynamic string (`DT_NEEDED`'s, `DT_SONAME`'s) at `off` in
/// `DT_STRTAB`.
fn dynamic_str(image: &ImageFile<'_>, off: u64) -> Option<String> {
    let strtab = image
        .dynamic()
        .iter()
        .find(|d| d.tag == DynamicTag::STRTAB)?
        .value;
    let base = image.vaddr_to_offset(strtab)?;
    let start = usize::try_from(base.checked_add(off)?).ok()?;
    let rest = image.data().get(start..)?;
    let end = turbonop_core::find_nul(rest)?;
    Some(String::from_utf8_lossy(&rest[..end.min(4096)]).into_owned())
}

fn dynamic_string(image: &ImageFile<'_>, tag: DynamicTag) -> Option<String> {
    let v = image.dynamic().iter().find(|d| d.tag == tag)?.value;
    dynamic_str(image, v)
}

fn dynamic_table(p: &mut Printer<'_>, elf: &Elf<'_>, image: Option<&ImageFile<'_>>) {
    let machine = elf.header().machine;
    let Some(image) = image else {
        return;
    };
    let mut entries = image.dynamic();
    if entries.is_empty() {
        return;
    }
    // (llvm-readobj lists the terminating DT_NULL too.)
    entries.push(turbonop_elf_image::Dynamic {
        tag: DynamicTag::NULL,
        value: 0,
    });
    let names: Vec<String> = entries
        .iter()
        .map(|d| {
            d.tag
                .name(machine)
                .map_or_else(|| format!("<unknown:>0x{:x}", d.tag.0), str::to_string)
        })
        .collect();
    let width = names.iter().map(String::len).max().unwrap_or(4);
    p.open(&format!("DynamicSection [ ({} entries)", entries.len()));
    p.raw(format_args!("{:<18} {:<width$} Name/Value", "Tag", "Type"));
    for (d, name) in entries.iter().zip(&names) {
        let value = dynamic_value(image, d.tag, d.value);
        p.raw(format_args!("0x{:016X} {:<width$} {value}", d.tag.0, name));
    }
    p.close("]");
}

fn dynamic_value(image: &ImageFile<'_>, tag: DynamicTag, v: u64) -> String {
    let s = |what: &str| format!("{what}: [{}]", dynamic_str(image, v).unwrap_or_default());
    match tag {
        DynamicTag::NEEDED => s("Shared library"),
        DynamicTag::SONAME => s("Library soname"),
        DynamicTag::RPATH => s("Library rpath"),
        DynamicTag::RUNPATH => s("Library runpath"),
        DynamicTag::PLTRELSZ
        | DynamicTag::RELASZ
        | DynamicTag::RELAENT
        | DynamicTag::STRSZ
        | DynamicTag::SYMENT
        | DynamicTag::RELSZ
        | DynamicTag::RELENT
        | DynamicTag::INIT_ARRAYSZ
        | DynamicTag::FINI_ARRAYSZ
        | DynamicTag::RELRSZ
        | DynamicTag::RELRENT
        | DynamicTag(0x6FFF_FE00 | 0x6FFF_FE01) => {
            format!("{v} (bytes)")
        }
        DynamicTag::PLTREL => (if v == DynamicTag::RELA.0 {
            "RELA"
        } else if v == DynamicTag::REL.0 {
            "REL"
        } else {
            ""
        })
        .to_string(),
        DynamicTag::FLAGS => {
            let names = [
                (1, "ORIGIN"),
                (2, "SYMBOLIC"),
                (4, "TEXTREL"),
                (8, "BIND_NOW"),
                (16, "STATIC_TLS"),
            ];
            names
                .iter()
                .filter(|(b, _)| v & b != 0)
                .map(|(_, n)| *n)
                .collect::<Vec<_>>()
                .join(" ")
        }
        DynamicTag::FLAGS_1 => {
            let names = [
                (0x1, "NOW"),
                (0x2, "GLOBAL"),
                (0x4, "GROUP"),
                (0x8, "NODELETE"),
                (0x10, "LOADFLTR"),
                (0x20, "INITFIRST"),
                (0x40, "NOOPEN"),
                (0x80, "ORIGIN"),
                (0x100, "DIRECT"),
                (0x400, "INTERPOSE"),
                (0x800, "NODEFLIB"),
                (0x1000, "NODUMP"),
                (0x8000, "NODIRECT"),
                (0x8_0000, "NOHDR"),
                (0x10_0000, "EDITED"),
                (0x40_0000, "PIE"),
                (0x0800_0000, "PIE"),
            ];
            names
                .iter()
                .filter(|(b, _)| v & b != 0)
                .map(|(_, n)| *n)
                .collect::<Vec<_>>()
                .join(" ")
        }
        DynamicTag::RELACOUNT
        | DynamicTag::RELCOUNT
        | DynamicTag::VERNEEDNUM
        | DynamicTag::VERDEFNUM => format!("{v}"),
        _ => format!("0x{v:X}"),
    }
}

fn relocations(p: &mut Printer<'_>, elf: &Elf<'_>, image: Option<&ImageFile<'_>>) {
    let machine = elf.header().machine;
    let sections: Vec<Section<'_>> = elf.sections().collect();
    let wide = elf.class() == Class::Elf64;
    p.open("Relocations [");
    for s in &sections {
        let relr = s.kind == SectionType::RELR || s.kind == SectionType::ANDROID_RELR;
        if s.kind != SectionType::REL
            && s.kind != SectionType::RELA
            && !relr
            && s.kind != SectionType::ANDROID_REL
            && s.kind != SectionType::ANDROID_RELA
        {
            continue;
        }
        p.open(&format!(
            "Section ({}) {} {{",
            s.index,
            String::from_utf8_lossy(s.name)
        ));
        if relr {
            let kind = relative_type(machine);
            for addr in image.map(|i| i.relr(s)).unwrap_or_default() {
                p.raw(format_args!("0x{addr:X} {kind} -"));
            }
        } else {
            let symtab = sections.get(s.link as usize);
            let syms = symtab.map(|t| elf.symbols(t)).unwrap_or_default();
            let versions = if symtab.is_some_and(|t| t.kind == SectionType::DYNSYM) {
                image.map(ImageFile::symbol_versions).unwrap_or_default()
            } else {
                Vec::new()
            };
            for r in elf.relocations(s) {
                let kind = turbonop_elf::relocation_name(machine, r.kind)
                    .unwrap_or_else(|| format!("Unknown ({})", r.kind));
                let sym = syms.get(r.symbol as usize).map_or_else(
                    || "-".to_string(),
                    |sym| {
                        if r.symbol == 0 {
                            "-".to_string()
                        } else if sym.kind == SymbolType::SECTION {
                            sections
                                .get(sym.shndx as usize)
                                .map_or_else(String::new, |t| {
                                    String::from_utf8_lossy(t.name).into_owned()
                                })
                        } else {
                            format!(
                                "{}{}",
                                String::from_utf8_lossy(sym.name),
                                version_suffix(&versions, r.symbol as usize, sym.shndx)
                            )
                        }
                    },
                );
                match r.addend {
                    Some(a) if wide => p.raw(format_args!(
                        "0x{:X} {kind} {sym} 0x{:X}",
                        r.offset, a as u64
                    )),
                    // (A 32-bit file's addend, as its 32 bits.)
                    Some(a) => p.raw(format_args!(
                        "0x{:X} {kind} {sym} 0x{:X}",
                        r.offset,
                        a as u64 & 0xFFFF_FFFF
                    )),
                    None => p.raw(format_args!("0x{:X} {kind} {sym}", r.offset)),
                }
            }
        }
        p.close("}");
    }
    p.close("]");
}

/// The relative relocation type RELR stands for, by machine.
fn relative_type(machine: Machine) -> &'static str {
    match machine {
        Machine::X86_64 => "R_X86_64_RELATIVE",
        Machine::I386 => "R_386_RELATIVE",
        Machine::AARCH64 => "R_AARCH64_RELATIVE",
        Machine::ARM => "R_ARM_RELATIVE",
        Machine::RISCV => "R_RISCV_RELATIVE",
        Machine::PPC64 => "R_PPC64_RELATIVE",
        _ => "R_RELATIVE",
    }
}

fn symbols(
    p: &mut Printer<'_>,
    elf: &Elf<'_>,
    image: Option<&ImageFile<'_>>,
    kind: SectionType,
    head: &str,
) {
    let sections: Vec<Section<'_>> = elf.sections().collect();
    // Dynamic symbols' versions: `name@version` (needed, or hidden), or
    // `name@@version` (defined, the default).
    let versions = if kind == SectionType::DYNSYM {
        image.map(ImageFile::symbol_versions).unwrap_or_default()
    } else {
        Vec::new()
    };
    p.open(&format!("{head} ["));
    for table in sections.iter().filter(|s| s.kind == kind) {
        for (i, sym) in elf.symbols(table).into_iter().enumerate() {
            p.open("Symbol {");
            // (A section symbol without a name is named by its section.)
            let name = if sym.name.is_empty() && sym.kind == SymbolType::SECTION {
                sections
                    .get(sym.shndx as usize)
                    .map_or(sym.name, |s| s.name)
            } else {
                sym.name
            };
            let version = version_suffix(&versions, i, sym.shndx);
            p.line(
                "Name",
                format_args!(
                    "{}{version} ({})",
                    String::from_utf8_lossy(name),
                    sym.name_offset
                ),
            );
            p.line("Value", format_args!("0x{:X}", sym.value));
            p.line("Size", sym.size);
            p.enumerated("Binding", binding(sym.bind), u64::from(sym.bind.0));
            p.enumerated("Type", symbol_type(sym.kind), u64::from(sym.kind.0));
            let visibility = sym.visibility.0;
            if visibility == 0 {
                p.line("Other", 0);
            } else {
                p.flags(
                    "Other",
                    u64::from(visibility),
                    &[("STV_INTERNAL", 1), ("STV_HIDDEN", 2), ("STV_PROTECTED", 3)]
                        [usize::from(visibility) - 1..usize::from(visibility)],
                );
            }
            let section = match sym.shndx {
                section_index::UNDEF => "Undefined".to_string(),
                section_index::ABS => "Absolute".to_string(),
                section_index::COMMON => "Common".to_string(),
                n => sections.get(n as usize).map_or_else(
                    || format!("<section {n}>"),
                    |s| String::from_utf8_lossy(s.name).into_owned(),
                ),
            };
            p.line("Section", format_args!("{section} (0x{:X})", sym.shndx));
            p.close("}");
        }
    }
    p.close("]");
}

/// A dynamic symbol's version as llvm-readobj appends it: `@version` for
/// one needed (or hidden), `@@version` for one defined, the default.
fn version_suffix(
    versions: &[Option<turbonop_elf_image::versions::SymbolVersion<'_>>],
    i: usize,
    shndx: u32,
) -> String {
    match versions.get(i).copied().flatten() {
        Some(v) if v.file.is_none() && !v.hidden && shndx != 0 => {
            format!("@@{}", String::from_utf8_lossy(v.name))
        }
        Some(v) => format!("@{}", String::from_utf8_lossy(v.name)),
        None => String::new(),
    }
}

fn binding(v: SymbolBinding) -> Option<&'static str> {
    Some(match v {
        SymbolBinding::LOCAL => "Local",
        SymbolBinding::GLOBAL => "Global",
        SymbolBinding::WEAK => "Weak",
        SymbolBinding::GNU_UNIQUE => "Unique",
        _ => return None,
    })
}

fn symbol_type(v: SymbolType) -> Option<&'static str> {
    Some(match v {
        SymbolType::NOTYPE => "None",
        SymbolType::OBJECT => "Object",
        SymbolType::FUNC => "Function",
        SymbolType::SECTION => "Section",
        SymbolType::FILE => "File",
        SymbolType::COMMON => "Common",
        SymbolType::TLS => "TLS",
        SymbolType::GNU_IFUNC => "GNU_IFunc",
        _ => return None,
    })
}

fn notes(p: &mut Printer<'_>, elf: &Elf<'_>) {
    p.open("NoteSections [");
    let sections: Vec<Section<'_>> = elf
        .sections()
        .filter(|s| s.kind == SectionType::NOTE)
        .collect();
    for s in &sections {
        p.open("NoteSection {");
        p.line("Name", String::from_utf8_lossy(s.name));
        p.line("Offset", format_args!("0x{:X}", s.offset));
        p.line("Size", format_args!("0x{:X}", s.size));
        p.open("Notes [");
        for n in elf.notes(elf.section_data(s)) {
            p.open("{");
            let owner =
                String::from_utf8_lossy(n.name.strip_suffix(b"\0").unwrap_or(n.name)).into_owned();
            p.line("Owner", &owner);
            p.line("Data size", format_args!("0x{:X}", n.desc.len()));
            match (owner.as_str(), n.kind) {
                ("GNU", note_type::GNU_BUILD_ID) => {
                    p.line("Type", "NT_GNU_BUILD_ID (unique build ID bitstring)");
                    let id: String = n.desc.iter().map(|b| format!("{b:02x}")).collect();
                    p.line("Build ID", id);
                }
                ("GNU", note_type::GNU_ABI_TAG) => {
                    p.line("Type", "NT_GNU_ABI_TAG (ABI version tag)");
                }
                ("GNU", note_type::GNU_GOLD_VERSION) => {
                    p.line("Type", "NT_GNU_GOLD_VERSION (gold version)");
                    p.line(
                        "Version",
                        String::from_utf8_lossy(n.desc.split(|&b| b == 0).next().unwrap_or(&[])),
                    );
                }
                ("GNU", note_type::GNU_PROPERTY_TYPE_0) => {
                    p.line("Type", "NT_GNU_PROPERTY_TYPE_0 (property note)");
                }
                (_, k) => p.line("Type", format_args!("Unknown (0x{k:08x})")),
            }
            p.close("}");
        }
        p.close("]");
        p.close("}");
    }
    p.close("]");
}
