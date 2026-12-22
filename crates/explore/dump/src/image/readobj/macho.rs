//! A Mach-O file, as llvm-readobj shows it (`--file-headers`,
//! `--sections`, `--relocations`, `--symbols`, `--macho-segment`,
//! `--macho-version-min`, `--macho-dysymtab`, `--needed-libs`), following
//! LLVM's MachODumper; and its fixups as llvm-objdump lists them
//! (`--dyld-info`).

use turbonop_macho::MachO;
use turbonop_macho::{CpuType, LoadCommandType, header_flags, magic};
use turbonop_macho_image::ImageFile;

use super::{Parts, Printer};

pub fn dump(out: &mut String, file_name: &str, data: &[u8], parts: &Parts) -> Result<(), String> {
    let m = MachO::parse(data).map_err(|e| e.to_string())?;
    // (An object is no image: it has no fixups, and links no libraries.)
    let image = ImageFile::new(m.clone()).ok();
    one(out, file_name, &m, image.as_ref(), parts);
    Ok(())
}

fn identity(m: &MachO<'_>) -> (String, &'static str, &'static str) {
    let h = m.header();
    let (format, arch) = match h.cputype {
        CpuType::X86_64 => ("Mach-O 64-bit x86-64", "x86_64"),
        CpuType::X86 => ("Mach-O 32-bit i386", "i386"),
        CpuType::ARM64 => ("Mach-O arm64", "aarch64"),
        CpuType::ARM64_32 => ("Mach-O arm64 (ILP32)", "aarch64_32"),
        CpuType::ARM => ("Mach-O arm", "arm"),
        CpuType::POWERPC => ("Mach-O 32-bit ppc", "powerpc"),
        CpuType::POWERPC64 => ("Mach-O 64-bit ppc64", "powerpc64"),
        _ => (
            if h.is64 {
                "Mach-O 64-bit unknown"
            } else {
                "Mach-O 32-bit unknown"
            },
            "unknown",
        ),
    };
    (
        format.to_string(),
        arch,
        if h.is64 { "64bit" } else { "32bit" },
    )
}

fn one(
    out: &mut String,
    file_name: &str,
    m: &MachO<'_>,
    image: Option<&ImageFile<'_>>,
    parts: &Parts,
) {
    let (format, arch, size) = identity(m);
    let mut p = Printer::new(out);
    p.raw("");
    p.line("File", file_name);
    p.line("Format", format);
    p.line("Arch", arch);
    p.line("AddressSize", size);
    if parts.file_headers {
        header(&mut p, m);
    }
    if parts.sections {
        sections(&mut p, m);
    }
    // (llvm-readobj's order: the needed libraries before relocations.)
    if parts.needed_libs {
        needed(&mut p, m);
    }
    if parts.relocations {
        relocations(&mut p, m);
    }
    if parts.symbols {
        symbols(&mut p, m);
    }
    if parts.dyn_symbols {
        p.open("DynamicSymbols [");
        p.close("]");
    }
    if parts.macho_segment {
        segments(&mut p, m);
    }
    if parts.macho_version_min {
        version_min(&mut p, m);
    }
    if parts.macho_dysymtab {
        dysymtab(&mut p, m);
    }
    if parts.dyld_info {
        dyld_info(&mut p, m, image);
    }
}

/// The fixups (rebases and binds), as llvm-objdump's `--macho
/// --dyld-info` lists them, column for column: each pointer as the file
/// holds it, and what it becomes; on arm64e, how each authenticated
/// pointer is signed (its diversity, whether its address is blended in,
/// and its key). (llvm-objdump lists only chained fixups; the older
/// opcodes' are listed so too.)
fn dyld_info(p: &mut Printer<'_>, m: &MachO<'_>, image: Option<&ImageFile<'_>>) {
    use turbonop_macho_image::FixupKind;
    use turbonop_macho_image::fixups::{
        DYLD_CHAINED_PTR_ARM64E, DYLD_CHAINED_PTR_ARM64E_USERLAND24,
    };
    let fixups = image.map(ImageFile::fixups).unwrap_or_default();
    let segments = m.segments();
    let sections = m.sections();
    let dylibs = image.map(ImageFile::dylibs).unwrap_or_default();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    // (LLVM's HexLength: digits of the floor of the logarithm, rounded
    // up; 1 has none.)
    let hex_length = |n: u64| {
        if n == 0 {
            1
        } else {
            (63 - n.leading_zeros() as usize).div_ceil(4)
        }
    };
    let places = |addr: u64| {
        let segment = segments
            .iter()
            .find(|s| addr >= s.vmaddr && addr - s.vmaddr < s.vmsize)
            .map_or_else(String::new, |s| text(s.name));
        let section = sections
            .iter()
            .find(|s| addr >= s.addr && addr - s.addr < s.size)
            .map_or_else(String::new, |s| text(s.sectname));
        (segment, section)
    };
    let ordinal = |o: i32| -> String {
        match o {
            0 => "this-image".into(),
            -1 => "main-executable".into(),
            -2 => "flat-namespace".into(),
            -3 => "weak".into(),
            o if o > 0 => dylibs.get(o as usize - 1).map_or_else(
                || "<<bad library ordinal>>".into(),
                |d| text(d.short_name()),
            ),
            _ => "<<unknown special ordinal>>".into(),
        }
    };
    let rows: Vec<_> = fixups.iter().map(|f| (f, places(f.address))).collect();
    let (mut seg_w, mut sect_w, mut addr_w, mut addend_w, mut dylib_w) = (7, 7, 7, 6, 5);
    let mut auth_columns = false;
    for (f, (segment, section)) in &rows {
        seg_w = seg_w.max(segment.len());
        sect_w = sect_w.max(section.len());
        addr_w = addr_w.max(hex_length(f.address) + 2);
        if let FixupKind::Bind { symbol, addend, .. } = f.kind {
            addend_w = addend_w.max(hex_length(addend as u64) + 2);
            // (As llvm-objdump does: the symbol's length, not the
            // library's.)
            dylib_w = dylib_w.max(symbol.len());
        }
        auth_columns |= matches!(
            f.format,
            DYLD_CHAINED_PTR_ARM64E | DYLD_CHAINED_PTR_ARM64E_USERLAND24
        );
    }
    let pointer_w = if m.header().is64 { 18 } else { 10 };
    p.raw("dyld information:");
    p.raw(format!(
        "{:seg_w$} {:sect_w$} {:addr_w$} {:pointer_w$} type   {}{:addend_w$} {:dylib_w$} symbol/vm address",
        "segment",
        "section",
        "address",
        "pointer",
        if auth_columns { "div    addr  key " } else { "" },
        "addend",
        "dylib",
    ));
    for (f, (segment, section)) in &rows {
        let mut line = format!(
            "{segment:seg_w$} {section:sect_w$} 0x{:aw$} 0x{:0pw$X} ",
            format!("{:X}", f.address),
            f.value,
            aw = addr_w - 2,
            pw = pointer_w - 2,
        );
        let bind = matches!(f.kind, FixupKind::Bind { .. });
        line.push_str(if bind { "bind   " } else { "rebase " });
        match f.auth {
            Some(a) if auth_columns => line.push_str(&format!(
                "0x{:04X} {:5} {:3} ",
                a.diversity,
                if a.address { "true" } else { "false" },
                a.key.name()
            )),
            _ if auth_columns => line.push_str(&" ".repeat(17)),
            _ => {}
        }
        match f.kind {
            FixupKind::Bind {
                symbol,
                library,
                addend,
                weak,
            } => {
                line.push_str(&format!(
                    "0x{:ad$} {:dylib_w$} {}{}",
                    format!("{:X}", addend as u64),
                    ordinal(library),
                    text(symbol),
                    if weak { " (weak import)" } else { "" },
                    ad = addend_w - 2,
                ));
            }
            FixupKind::Rebase { target } => {
                line.push_str(&" ".repeat(addend_w + dylib_w + 1));
                line.push_str(&format!("0x{target:X}"));
            }
        }
        p.raw(line);
    }
}

fn header(p: &mut Printer<'_>, m: &MachO<'_>) {
    let h = m.header();
    let magic = m
        .data()
        .get(..4)
        .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let magic_name = match magic {
        magic::MH_MAGIC => Some("Magic"),
        magic::MH_CIGAM => Some("Cigam"),
        magic::MH_MAGIC_64 => Some("Magic64"),
        magic::MH_CIGAM_64 => Some("Cigam64"),
        _ => None,
    };
    p.open("MachHeader {");
    // (llvm-readobj shows the magic as the host reads it: little-endian.)
    let shown = if h.endian == turbonop_core::Endian::Big {
        magic.swap_bytes()
    } else {
        magic
    };
    p.enumerated(
        "Magic",
        magic_name.or(if h.is64 {
            Some("Magic64")
        } else {
            Some("Magic")
        }),
        u64::from(shown),
    );
    p.enumerated("CpuType", h.cputype.name(), u64::from(h.cputype.0));
    let sub = h.cpusubtype.without_capabilities().0;
    match h.cpusubtype.name(h.cputype) {
        Some(n) => p.enumerated("CpuSubType", Some(n), u64::from(sub)),
        None => p.line("CpuSubType", format_args!("0x{sub:X}")),
    }
    p.line(
        "CpuCapabilities",
        format_args!("0x{:X}", h.cpusubtype.capabilities()),
    );
    p.enumerated("FileType", h.filetype.name(), u64::from(h.filetype.0));
    p.line("NumOfLoadCommands", h.ncmds);
    p.line("SizeOfLoadCommands", h.sizeofcmds);
    p.flags("Flags", u64::from(h.flags), HEADER_FLAGS);
    if h.is64 {
        let reserved = m
            .data()
            .get(28..32)
            .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        p.line("Reserved", format_args!("0x{reserved:X}"));
    }
    p.close("}");
}

/// The header's flags as llvm-readobj names them.
const HEADER_FLAGS: &[(&str, u64)] = &{
    let mut out = [("", 0u64); header_flags::NAMES.len()];
    let mut i = 0;
    while i < out.len() {
        out[i] = (header_flags::NAMES[i].0, header_flags::NAMES[i].1 as u64);
        i += 1;
    }
    out
};

/// A name as llvm-readobj's printBinary shows it: the text, then its 16
/// bytes in hex.
fn binary(name: &[u8]) -> String {
    let mut raw = [0u8; 16];
    for (r, b) in raw.iter_mut().zip(name) {
        *r = *b;
    }
    let hex: Vec<String> = raw.iter().map(|b| format!("{b:02X}")).collect();
    format!("{} ({})", String::from_utf8_lossy(name), hex.join(" "))
}

const SECTION_ATTRIBUTES: &[(&str, u64)] = &[
    ("LocReloc", 1 << 0),
    ("ExtReloc", 1 << 1),
    ("SomeInstructions", 1 << 2),
    ("Debug", 1 << 17),
    ("SelfModifyingCode", 1 << 18),
    ("LiveSupport", 1 << 19),
    ("NoDeadStrip", 1 << 20),
    ("StripStaticSyms", 1 << 21),
    ("NoTOC", 1 << 22),
    ("PureInstructions", 1 << 23),
];

fn sections(p: &mut Printer<'_>, m: &MachO<'_>) {
    let is64 = m.header().is64;
    p.open("Sections [");
    for s in m.sections() {
        p.open("Section {");
        p.line("Index", s.index);
        p.line("Name", binary(s.sectname));
        p.line("Segment", binary(s.segname));
        p.line("Address", format_args!("0x{:X}", s.addr));
        p.line("Size", format_args!("0x{:X}", s.size));
        p.line("Offset", s.offset);
        p.line("Alignment", s.align);
        p.line("RelocationOffset", format_args!("0x{:X}", s.reloff));
        p.line("RelocationCount", s.nreloc);
        let kind = s.kind();
        p.enumerated("Type", kind.name(), u64::from(kind.0));
        p.flags("Attributes", u64::from(s.flags >> 8), SECTION_ATTRIBUTES);
        p.line("Reserved1", format_args!("0x{:X}", s.reserved1));
        p.line("Reserved2", format_args!("0x{:X}", s.reserved2));
        if is64 {
            p.line("Reserved3", format_args!("0x{:X}", s.reserved3));
        }
        p.close("}");
    }
    p.close("]");
}

fn relocations(p: &mut Printer<'_>, m: &MachO<'_>) {
    let syms = m.symbols();
    let sections = m.sections();
    p.open("Relocations [");
    for s in sections {
        if s.nreloc == 0 {
            continue;
        }
        p.open(&format!(
            "Section {} {{",
            String::from_utf8_lossy(s.sectname)
        ));
        for r in m.relocations(s) {
            let kind =
                turbonop_macho::relocation_name(m.header().cputype, r.kind).unwrap_or("Unknown");
            let (pcrel, len) = (u8::from(r.pcrel), r.length);
            if let Some(value) = r.value {
                p.raw(format_args!(
                    "0x{:X} {pcrel} {len} n/a {kind} 1 0x{value:X}",
                    r.address
                ));
                continue;
            }
            let target = if r.external {
                syms.get(r.symbolnum as usize).map_or_else(
                    || "-".to_string(),
                    |s| String::from_utf8_lossy(s.name).into_owned(),
                )
            } else {
                sections
                    .get((r.symbolnum as usize).wrapping_sub(1))
                    .map_or_else(
                        || "-".to_string(),
                        |s| String::from_utf8_lossy(s.sectname).into_owned(),
                    )
            };
            p.raw(format_args!(
                "0x{:X} {pcrel} {len} {} {kind} 0 {target}",
                r.address,
                u8::from(r.external)
            ));
        }
        p.close("}");
    }
    p.close("]");
}

const SYMBOL_FLAGS: &[(&str, u64)] = &[
    ("ThumbDef", 0x8),
    ("ReferencedDynamically", 0x10),
    ("NoDeadStrip", 0x20),
    ("WeakRef", 0x40),
    ("WeakDef", 0x80),
    ("SymbolResolver", 0x100),
    ("AltEntry", 0x200),
    ("ColdFunc", 0x400),
];

fn symbols(p: &mut Printer<'_>, m: &MachO<'_>) {
    let sections = m.sections();
    p.open("Symbols [");
    for s in m.symbols() {
        p.open("Symbol {");
        p.line(
            "Name",
            format_args!("{} ({})", String::from_utf8_lossy(s.name), s.strx),
        );
        let stab = s.n_type & 0xE0 != 0;
        if stab {
            p.line("Type", format_args!("SymDebugTable (0x{:X})", s.n_type));
        } else {
            if s.n_type & 0x10 != 0 {
                p.raw("PrivateExtern");
            }
            if s.n_type & 0x01 != 0 {
                p.raw("Extern");
            }
            let t = s.n_type & 0x0E;
            let name = match t {
                0x0 => Some("Undef"),
                0x2 => Some("Abs"),
                0xA => Some("Indirect"),
                0xC => Some("PreboundUndef"),
                0xE => Some("Section"),
                _ => None,
            };
            p.enumerated("Type", name, u64::from(t));
        }
        // (A section-defined symbol's section; stabs and others, none.)
        let section = if !stab && s.n_type & 0x0E == 0xE && s.n_sect != 0 {
            sections
                .get(usize::from(s.n_sect) - 1)
                .map_or("", |x| std::str::from_utf8(x.sectname).unwrap_or(""))
        } else {
            ""
        };
        p.line("Section", format_args!("{section} (0x{:X})", s.n_sect));
        let rt = s.n_desc & 0x7;
        let ref_types = [
            "UndefinedNonLazy",
            "ReferenceFlagUndefinedLazy",
            "ReferenceFlagDefined",
            "ReferenceFlagPrivateDefined",
            "ReferenceFlagPrivateUndefinedNonLazy",
            "ReferenceFlagPrivateUndefinedLazy",
        ];
        p.enumerated(
            "RefType",
            ref_types.get(usize::from(rt)).copied(),
            u64::from(rt),
        );
        p.flags("Flags", u64::from(s.n_desc & !0x7), SYMBOL_FLAGS);
        p.line("Value", format_args!("0x{:X}", s.n_value));
        p.close("}");
    }
    p.close("]");
}

fn needed(p: &mut Printer<'_>, m: &MachO<'_>) {
    let mut libs: Vec<String> = Vec::new();
    let big = m.header().endian == turbonop_core::Endian::Big;
    for lc in m.load_commands() {
        if !matches!(
            lc.cmd,
            LoadCommandType::LOAD_DYLIB
                | LoadCommandType::LOAD_WEAK_DYLIB
                | LoadCommandType::REEXPORT_DYLIB
                | LoadCommandType::LAZY_LOAD_DYLIB
                | LoadCommandType::LOAD_UPWARD_DYLIB
        ) {
            continue;
        }
        let Some(b) = lc.data.get(8..12) else {
            continue;
        };
        let b: [u8; 4] = b.try_into().unwrap_or([0; 4]);
        let off = if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        } as usize;
        if let Some(rest) = lc.data.get(off..) {
            let end = turbonop_core::find_nul(rest).unwrap_or(rest.len());
            libs.push(String::from_utf8_lossy(&rest[..end]).into_owned());
        }
    }
    libs.sort();
    p.open("NeededLibraries [");
    for l in libs {
        p.raw(l);
    }
    p.close("]");
}

fn prot(v: u32) -> String {
    format!(
        "{}{}{}",
        if v & 1 != 0 { 'r' } else { '-' },
        if v & 2 != 0 { 'w' } else { '-' },
        if v & 4 != 0 { 'x' } else { '-' }
    )
}

fn segments(p: &mut Printer<'_>, m: &MachO<'_>) {
    let lcs = m.load_commands();
    for s in m.segments() {
        let lc = lcs.get(s.command);
        p.open("Segment {");
        p.line(
            "Cmd",
            if lc.is_some_and(|l| l.cmd == LoadCommandType::SEGMENT_64) {
                "LC_SEGMENT_64"
            } else {
                "LC_SEGMENT"
            },
        );
        p.line("Name", String::from_utf8_lossy(s.name));
        p.line("Size", lc.map_or(0, |l| l.size));
        p.line("vmaddr", format_args!("0x{:X}", s.vmaddr));
        p.line("vmsize", format_args!("0x{:X}", s.vmsize));
        p.line("fileoff", s.fileoff);
        p.line("filesize", s.filesize);
        p.line("maxprot", prot(s.maxprot));
        p.line("initprot", prot(s.initprot));
        p.line("nsects", s.sections.len());
        p.line("flags", format_args!("0x{:X}", s.flags));
        p.close("}");
    }
}

/// A packed version (`xxxx.yy.zz`) as Mach-O tools print it.
fn version(v: u32) -> String {
    let (major, minor, update) = (v >> 16, (v >> 8) & 0xFF, v & 0xFF);
    if update == 0 {
        format!("{major}.{minor}")
    } else {
        format!("{major}.{minor}.{update}")
    }
}

fn platform(v: u32) -> String {
    turbonop_macho::Platform(v).to_string()
}

fn version_min(p: &mut Printer<'_>, m: &MachO<'_>) {
    let big = m.header().endian == turbonop_core::Endian::Big;
    let word = |d: &[u8], at: usize| -> u32 {
        let b: [u8; 4] = d
            .get(at..at + 4)
            .and_then(|x| x.try_into().ok())
            .unwrap_or([0; 4]);
        if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    for lc in m.load_commands() {
        let name = match lc.cmd {
            LoadCommandType::VERSION_MIN_MACOSX => "LC_VERSION_MIN_MACOSX",
            LoadCommandType::VERSION_MIN_IPHONEOS => "LC_VERSION_MIN_IPHONEOS",
            LoadCommandType::VERSION_MIN_TVOS => "LC_VERSION_MIN_TVOS",
            LoadCommandType::VERSION_MIN_WATCHOS => "LC_VERSION_MIN_WATCHOS",
            LoadCommandType::BUILD_VERSION => "LC_BUILD_VERSION",
            _ => continue,
        };
        p.open("MinVersion {");
        p.line("Cmd", name);
        p.line("Size", lc.size);
        if lc.cmd == LoadCommandType::BUILD_VERSION {
            p.line("Platform", platform(word(lc.data, 8)));
            p.line("Version", version(word(lc.data, 12)));
            let sdk = word(lc.data, 16);
            p.line(
                "SDK",
                if sdk == 0 {
                    "n/a".to_string()
                } else {
                    version(sdk)
                },
            );
        } else {
            p.line("Version", version(word(lc.data, 8)));
            let sdk = word(lc.data, 12);
            p.line(
                "SDK",
                if sdk == 0 {
                    "n/a".to_string()
                } else {
                    version(sdk)
                },
            );
        }
        p.close("}");
    }
}

fn dysymtab(p: &mut Printer<'_>, m: &MachO<'_>) {
    let Some(d) = m.dysymtab() else { return };
    p.open("Dysymtab {");
    for (n, v) in [
        ("ilocalsym", d.ilocalsym),
        ("nlocalsym", d.nlocalsym),
        ("iextdefsym", d.iextdefsym),
        ("nextdefsym", d.nextdefsym),
        ("iundefsym", d.iundefsym),
        ("nundefsym", d.nundefsym),
        ("tocoff", d.tocoff),
        ("ntoc", d.ntoc),
        ("modtaboff", d.modtaboff),
        ("nmodtab", d.nmodtab),
        ("extrefsymoff", d.extrefsymoff),
        ("nextrefsyms", d.nextrefsyms),
        ("indirectsymoff", d.indirectsymoff),
        ("nindirectsyms", d.nindirectsyms),
        ("extreloff", d.extreloff),
        ("nextrel", d.nextrel),
        ("locreloff", d.locreloff),
        ("nlocrel", d.nlocrel),
    ] {
        p.line(n, v);
    }
    p.close("}");
}
