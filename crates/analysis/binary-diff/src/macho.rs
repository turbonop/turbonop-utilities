//! What only Mach-O files have: their header's fields, load commands, and
//! code signature; and what every format has, as theirs has it.

use std::collections::BTreeMap;

use turbonop_image::ImageView;
use turbonop_macho::{LoadCommand, LoadCommandType, MachO, SectionType, version_string};
use turbonop_macho_image::fixups::FixupKind;
use turbonop_macho_image::info::CodeSignature;

use crate::linkage::{self, lists, text};
use crate::side::Side;
use crate::tables::{Compare, Relocation, Row, Tables, Tls, Unwind, Value};
use crate::{Options, Part};

pub(crate) struct MachOFile;

impl Tables for MachOFile {
    fn parts(&self) -> &'static [(&'static str, Compare)] {
        &[
            ("bytes", crate::layout::bytes),
            ("headers", crate::layout::headers),
            ("sections", crate::layout::sections),
            ("segments", crate::layout::segments),
            ("loadcommands", load_commands),
            ("libraries", linkage::libraries),
            ("imports", linkage::imports),
            ("exports", linkage::exports),
            ("relocations", linkage::relocations),
            ("exceptions", crate::runtime::exceptions),
            ("initializers", crate::runtime::initializers),
            ("tls", crate::runtime::tls),
            ("signature", signature),
            ("functions", crate::contents::functions),
            ("data", crate::contents::data),
        ]
    }

    fn headers(&self, s: &Side<'_, '_>) -> Vec<Row> {
        let Some(m) = s.image.macho() else {
            return Vec::new();
        };
        let h = m.header();
        let mut values = vec![Value::new(
            "magic",
            if h.is64 { "64-bit" } else { "32-bit" },
            0,
            4,
        )];
        for (i, (name, value)) in [
            ("CPU type", h.cputype.0),
            ("CPU subtype", h.cpusubtype.0),
            ("file type", h.filetype.0),
            ("load commands", h.ncmds),
            ("load commands' size", h.sizeofcmds),
            ("flags", h.flags),
        ]
        .into_iter()
        .enumerate()
        {
            values.push(Value::number(name, value.into(), 4 + 4 * i as u64, 4));
        }
        vec![Row {
            holds: None,
            name: "file header".into(),
            values,
        }]
    }

    fn sections(&self, s: &Side<'_, '_>) -> Vec<Row> {
        let Some(m) = s.image.macho() else {
            return Vec::new();
        };
        let is64 = m.header().is64;
        let wide = if is64 { 8 } else { 4 };
        // (Each is in its segment's load command, after the segment.)
        let (first, entry) = if is64 { (72, 80) } else { (56, 68) };
        let mut out = Vec::new();
        for g in m.segments() {
            let at = m.load_commands().get(g.command).map_or(0, |c| c.offset);
            for (i, x) in g.sections.iter().enumerate() {
                let at = at + first + entry * i as u64;
                let after = at + 32 + 2 * wide;
                out.push(Row {
                    holds: None,
                    name: String::new(),
                    values: vec![
                        Value::new("name", "", at, 32).aside(),
                        Value::number("address", x.addr, at + 32, wide).moves(),
                        Value::number("size", x.size, at + 32 + wide, wide),
                        Value::number("offset", x.offset.into(), after, 4).moves(),
                        Value::new("alignment", format!("2^{}", x.align), after + 4, 4),
                        Value::number("relocations' offset", x.reloff.into(), after + 8, 4).moves(),
                        Value::number("relocations", x.nreloc.into(), after + 12, 4),
                        Value::number("flags", x.flags.into(), after + 16, 4),
                        Value::number("reserved 1", x.reserved1.into(), after + 20, 4).moves(),
                        Value::number("reserved 2", x.reserved2.into(), after + 24, 4),
                    ],
                });
            }
        }
        for (row, x) in out.iter_mut().zip(&s.sections) {
            row.name.clone_from(&x.name);
        }
        out
    }

    fn segments(&self, s: &Side<'_, '_>) -> Vec<Row> {
        let Some(m) = s.image.macho() else {
            return Vec::new();
        };
        let wide = if m.header().is64 { 8 } else { 4 };
        m.segments()
            .iter()
            .map(|g| {
                let at = m.load_commands().get(g.command).map_or(0, |c| c.offset) + 8;
                let after = at + 16 + 4 * wide;
                Row {
                    holds: None,
                    name: text(g.name),
                    values: vec![
                        Value::new("name", "", at, 16).aside(),
                        Value::number("address", g.vmaddr, at + 16, wide).moves(),
                        Value::number("size in memory", g.vmsize, at + 16 + wide, wide),
                        Value::number("offset", g.fileoff, at + 16 + 2 * wide, wide).moves(),
                        Value::number("size in the file", g.filesize, at + 16 + 3 * wide, wide),
                        Value::number("maximum protection", g.maxprot.into(), after, 4),
                        Value::number("initial protection", g.initprot.into(), after + 4, 4),
                        Value::number("sections", g.sections.len() as u64, after + 8, 4),
                        Value::number("flags", g.flags.into(), after + 12, 4),
                    ],
                }
            })
            .collect()
    }

    fn elsewhere(&self, s: &Side<'_, '_>, offset: u64) -> String {
        let command = s.image.macho().and_then(|m| {
            m.load_commands()
                .iter()
                .find(|c| offset >= c.offset && offset - c.offset < c.size.into())
                .map(|c| format!("load command {} ({})", c.index + 1, command_name(c.cmd)))
        });
        command
            .or_else(|| Some(format!("{} data", linked_data(s, offset)?)))
            .unwrap_or_else(|| "between sections (headers, tables, padding)".into())
    }

    fn relocations(&self, s: &Side<'_, '_>) -> Vec<Relocation> {
        if let Some(image) = s.image.macho_image() {
            return image
                .fixups()
                .iter()
                .map(|f| {
                    let mut what = match f.kind {
                        FixupKind::Rebase { .. } => "rebase".to_owned(),
                        FixupKind::Bind { symbol, addend, .. } => {
                            let mut what = format!("bind {}", text(symbol));
                            if addend != 0 {
                                what.push_str(&format!("{addend:+#x}"));
                            }
                            what
                        }
                    };
                    if let Some(a) = f.auth {
                        what.push_str(&format!(
                            ", signed {} {:#x}{}",
                            a.key.name(),
                            a.diversity,
                            if a.address { " with its address" } else { "" }
                        ));
                    }
                    (f.address, what)
                })
                .collect();
        }
        // An object's: offsets in their sections.
        let Some(m) = s.image.macho() else {
            return Vec::new();
        };
        let symbols = m.symbols();
        m.sections()
            .iter()
            .flat_map(|x| m.relocations(x).into_iter().map(move |r| (x.addr, r)))
            .map(|(base, r)| {
                let symbol = r
                    .external
                    .then(|| symbols.get(r.symbolnum as usize).map(|n| text(n.name)))
                    .flatten();
                let of = symbol.map_or_else(String::new, |n| format!(" {n}"));
                (
                    base.saturating_add(r.address.into()),
                    format!("type {}{of}", r.kind),
                )
            })
            .collect()
    }

    /// The call frame information's, and the compact entries' of the
    /// functions that have those instead: by function, since one entry is
    /// for as many as are next to each other and alike.
    fn unwind(&self, s: &Side<'_, '_>) -> Vec<Unwind> {
        /// The bits of an encoding that say how the function is unwound:
        /// not which personality routine it is, by its place in a table.
        const RULES: u32 = !0x3000_0000;
        // The mode that says the call frame information has it.
        let dwarf = match s.arch() {
            turbonop_core::Arch::Arm64 => 0x0300_0000,
            _ => 0x0400_0000,
        };
        let mut out = crate::runtime::call_frames(s);
        let Some(info) = s
            .image
            .macho_image()
            .and_then(turbonop_macho_image::ImageFile::unwind_info)
        else {
            return out;
        };
        let base = s.image.image_base();
        let framed: turbonop_hash::Set<u64> = out.iter().map(|u| u.function).collect();
        let mut starts: Vec<u64> = s.all.list.iter().map(|n| n.address).collect();
        if starts.is_empty() {
            starts = info.functions(base).iter().map(|f| f.address).collect();
        }
        starts.dedup();
        for at in starts {
            if framed.contains(&at) || !s.in_code(at) {
                continue;
            }
            let Some(offset) = at.checked_sub(base).and_then(|o| u32::try_from(o).ok()) else {
                continue;
            };
            let Some(found) = info.lookup(offset) else {
                continue;
            };
            let encoding = found.entry.encoding & RULES;
            if encoding & 0x0F00_0000 == dwarf {
                continue;
            }
            // (The entry's, if it starts there: a function that has one is
            // never one of several.)
            let table = found.entry.function == offset && info.lsda(offset).is_some();
            let mut rules = encoding.to_le_bytes().to_vec();
            rules.push(u8::from(table));
            out.push(Unwind {
                function: at,
                length: 0,
                rules,
                text: format!(
                    "{encoding:#010x}{}",
                    if table {
                        " with an exception table"
                    } else {
                        ""
                    }
                ),
            });
        }
        out
    }

    fn tls(&self, s: &Side<'_, '_>) -> Option<Tls> {
        let m = s.image.macho()?;
        let size = |kind: SectionType| -> u64 {
            m.sections()
                .iter()
                .filter(|x| x.kind() == kind)
                .map(|x| x.size)
                .sum()
        };
        let variables = size(SectionType::THREAD_LOCAL_VARIABLES);
        let word = s.pointer;
        (variables > 0).then(|| Tls {
            fields: vec![
                ("variables", (variables / (3 * word)).to_string()),
                (
                    "initialized bytes",
                    size(SectionType::THREAD_LOCAL_REGULAR).to_string(),
                ),
                (
                    "zeroed bytes",
                    size(SectionType::THREAD_LOCAL_ZEROFILL).to_string(),
                ),
            ],
            callbacks: Vec::new(),
        })
    }
}

/// What a load command locates in `__LINKEDIT`, if it holds the byte at
/// `offset`.
fn linked_data(s: &Side<'_, '_>, offset: u64) -> Option<&'static str> {
    let m = s.image.macho()?;
    let within = |(at, size): (u32, u32)| {
        let at = u64::from(at);
        offset >= at && offset - at < size.into()
    };
    if let Some(t) = m.symtab() {
        let entries = u64::from(t.symoff);
        if offset >= entries && offset - entries < u64::from(t.nsyms) * m.nlist_size() {
            return Some("symbol table");
        }
        if within((t.stroff, t.strsize)) {
            return Some("symbol names");
        }
    }
    let command = m.load_commands().iter().find(|c| match c.cmd {
        LoadCommandType::DYLD_INFO | LoadCommandType::DYLD_INFO_ONLY => {
            turbonop_macho_image::DyldInfo::read(m, c).is_some_and(|d| {
                [d.rebase, d.bind, d.weak_bind, d.lazy_bind, d.export]
                    .into_iter()
                    .any(within)
            })
        }
        _ if holds_linked_data(c.cmd) => m.linkedit_data(c).is_some_and(within),
        _ => false,
    })?;
    Some(command_name(command.cmd))
}

/// Whether a load command of this type only locates data in `__LINKEDIT`.
fn holds_linked_data(cmd: LoadCommandType) -> bool {
    matches!(
        cmd,
        LoadCommandType::CODE_SIGNATURE
            | LoadCommandType::SEGMENT_SPLIT_INFO
            | LoadCommandType::FUNCTION_STARTS
            | LoadCommandType::DATA_IN_CODE
            | LoadCommandType::DYLIB_CODE_SIGN_DRS
            | LoadCommandType::LINKER_OPTIMIZATION_HINT
            | LoadCommandType::DYLD_EXPORTS_TRIE
            | LoadCommandType::DYLD_CHAINED_FIXUPS
    )
}

/// A load command's name (`LC_` and its constant's).
fn command_name(cmd: LoadCommandType) -> &'static str {
    cmd.name().unwrap_or("unknown")
}

/// The load commands: which there are, in order, and what each says (but
/// where a segment, a section, or a table is: other parts compare those).
fn load_commands(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("loadcommands", "Load commands", o.rows);
    let read = |s: &Side<'_, '_>| -> Vec<String> {
        let Some(m) = s.image.macho() else {
            return Vec::new();
        };
        m.load_commands().iter().map(|c| command(m, c)).collect()
    };
    let (x, y) = (read(a), read(b));
    // (The several commands of one text, by how many.)
    let count = |v: &[String]| -> BTreeMap<String, usize> {
        let mut m = BTreeMap::new();
        for c in v {
            *m.entry(c.clone()).or_default() += 1;
        }
        m
    };
    let (ca, cb) = (count(&x), count(&y));
    let several = |c: &BTreeMap<String, usize>, of: &str| c.get(of).copied().unwrap_or(0);
    for (c, &n) in &ca {
        let m = several(&cb, c);
        if n > 1 && m > 0 && n != m || m > 1 && n != m {
            p.add(format!("{c}: {n} | {m} of them"));
        }
    }
    lists(&mut p, &x, &y);
    p
}

/// What a load command says.
fn command(m: &MachO<'_>, c: &LoadCommand<'_>) -> String {
    let name = command_name(c.cmd);
    let version = |at: u64| {
        m.read_u32(c.offset + at)
            .map_or_else(|| "?".into(), version_string)
    };
    let string = |field: usize| m.command_string(c, field).map_or_else(|| "?".into(), text);
    match c.cmd {
        LoadCommandType::SEGMENT | LoadCommandType::SEGMENT_64 => {
            let segment = m.segments().iter().find(|g| g.command == c.index);
            format!(
                "{name} {}",
                segment.map_or_else(|| "?".into(), |g| text(g.name))
            )
        }
        LoadCommandType::LOAD_DYLIB
        | LoadCommandType::LOAD_WEAK_DYLIB
        | LoadCommandType::REEXPORT_DYLIB
        | LoadCommandType::LAZY_LOAD_DYLIB
        | LoadCommandType::LOAD_UPWARD_DYLIB
        | LoadCommandType::ID_DYLIB => format!(
            "{name} {} (version {}, compatible with {})",
            string(8),
            version(16),
            version(20)
        ),
        LoadCommandType::RPATH
        | LoadCommandType::LOAD_DYLINKER
        | LoadCommandType::ID_DYLINKER
        | LoadCommandType::DYLD_ENVIRONMENT => format!("{name} {}", string(8)),
        LoadCommandType::BUILD_VERSION => {
            let versions = m.build_versions();
            let nth = m
                .load_commands()
                .iter()
                .take(c.index)
                .filter(|d| d.cmd == c.cmd)
                .count();
            versions.get(nth).map_or_else(
                || name.into(),
                |v| {
                    let tools: Vec<String> = v
                        .tools
                        .iter()
                        .map(|t| {
                            let tool = t
                                .name()
                                .map_or_else(|| format!("tool {}", t.tool.0), str::to_owned);
                            format!("{tool} {}", version_string(t.version))
                        })
                        .collect();
                    format!(
                        "{name} {} {} (SDK {}; {})",
                        v.platform,
                        version_string(v.minos),
                        version_string(v.sdk),
                        tools.join(", ")
                    )
                },
            )
        }
        LoadCommandType::VERSION_MIN_MACOSX
        | LoadCommandType::VERSION_MIN_IPHONEOS
        | LoadCommandType::VERSION_MIN_TVOS
        | LoadCommandType::VERSION_MIN_WATCHOS => {
            format!("{name} {} (SDK {})", version(8), version(12))
        }
        LoadCommandType::SOURCE_VERSION => {
            let v = m.read(c.offset + 8, 8).unwrap_or(0);
            format!(
                "{name} {}.{}.{}.{}.{}",
                v >> 40,
                v >> 30 & 0x3FF,
                v >> 20 & 0x3FF,
                v >> 10 & 0x3FF,
                v & 0x3FF
            )
        }
        LoadCommandType::MAIN => {
            // (Where the entry point is, the headers say.)
            let stack = m.read(c.offset + 16, 8).unwrap_or(0);
            format!("{name} (stack size {stack:#x})")
        }
        LoadCommandType::ENCRYPTION_INFO | LoadCommandType::ENCRYPTION_INFO_64 => {
            let [_, size, id] = m.command_words(c).unwrap_or_default();
            format!("{name} (type {id}, {size:#x} bytes)")
        }
        // (An identifier differs because the builds do; and the rest say
        // where tables are.)
        _ => name.into(),
    }
}

/// The code signature: what it says of the image, not its hashes, which
/// differ because the bytes do.
fn signature(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("signature", "Code signature", o.rows);
    fn read<'d>(s: &Side<'_, 'd>) -> Option<CodeSignature<'d>> {
        s.image.macho_image()?.code_signature()
    }
    let (x, y) = match (read(a), read(b)) {
        (None, None) => return p,
        (Some(x), Some(y)) => (x, y),
        (x, y) => {
            p.add(format!("present: {} | {}", x.is_some(), y.is_some()));
            return p;
        }
    };
    let fields = |c: &CodeSignature<'_>| -> Vec<(&'static str, String)> {
        let blobs: Vec<String> = c
            .blobs
            .iter()
            .map(|b| format!("{:#x} (magic {:#x})", b.slot, b.magic))
            .collect();
        let mut out = vec![("slots", blobs.join(", "))];
        if let Some(d) = &c.directory {
            out.extend([
                ("version", format!("{:#x}", d.version)),
                ("flags", format!("{:#x}", d.flags)),
                ("identifier", text(d.identifier)),
                ("team", d.team.map_or_else(|| "none".into(), text)),
                ("hash type", d.hash_type.to_string()),
                ("page size", d.page_size.to_string()),
                ("special slots", d.special_slots.to_string()),
                (
                    "executable segment's flags",
                    d.exec_segment
                        .map_or_else(|| "none".into(), |e| format!("{:#x}", e.2)),
                ),
            ]);
        }
        out
    };
    let (u, v) = (fields(&x), fields(&y));
    if x.directory.is_some() != y.directory.is_some() {
        p.add(format!(
            "code directory: {} | {}",
            x.directory.is_some(),
            y.directory.is_some()
        ));
    }
    for ((name, u), (_, v)) in u.iter().zip(&v) {
        p.field(name, u, v);
    }
    if let (Some(d), Some(e)) = (&x.directory, &y.directory)
        && d.code_slots != e.code_slots
    {
        p.note(format!("pages hashed: {} | {}", d.code_slots, e.code_slots));
    }
    p
}
