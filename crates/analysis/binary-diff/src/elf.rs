//! What only ELF files have: their headers' fields, the dynamic table,
//! symbol versions, and notes (GNU properties among them); and what every
//! format has, as theirs has it.

use std::collections::BTreeSet;

use turbonop_elf::{Class, DynamicTag, Elf, Machine, SectionType, SegmentType, note_type};
use turbonop_image::{AnyImage, ImageView, PointerSlot};

use crate::layout::hex;
use crate::linkage::{self, sets, text};
use crate::side::{Side, Span};
use crate::tables::{Compare, Relocation, Row, Tables, Tls, Value};
use crate::{Options, Part};

/// The words of the tables of addresses the linker made (a global offset
/// table) that no relocation writes: each with the address it holds.
pub(crate) fn address_tables(image: &AnyImage<'_>, sections: &[Span]) -> Vec<PointerSlot> {
    let Some((start, end)) = image.extent().filter(|_| image.elf().is_some()) else {
        return Vec::new();
    };
    let width = image.arch().pointer_size().unwrap_or(8);
    let mut out = Vec::new();
    for s in sections.iter().filter(|s| s.addresses && s.mapped) {
        let Some(data) = image.bytes_at(s.address, s.file_size.min(s.size)) else {
            continue;
        };
        for (i, word) in data.chunks_exact(usize::from(width)).enumerate() {
            let add = |v: u64, &b: &u8| (v << 8) | u64::from(b);
            let value = match image.endian() {
                turbonop_core::Endian::Big => word.iter().fold(0, add),
                turbonop_core::Endian::Little => word.iter().rev().fold(0, add),
            };
            if value >= start && value < end && value != 0 {
                out.push(PointerSlot {
                    address: s.address + i as u64 * u64::from(width),
                    width,
                    target: Some(value),
                });
            }
        }
    }
    out
}

/// A file's fields, one after another: where the next is.
struct Fields {
    at: u64,
    /// How wide an address (or an offset, or a size) is.
    wide: u64,
    values: Vec<Value>,
}

impl Fields {
    fn number(&mut self, name: &'static str, value: u64, width: u64) -> &mut Value {
        let at = self.at;
        self.at += width;
        self.values.push(Value::number(name, value, at, width));
        self.last()
    }

    fn last(&mut self) -> &mut Value {
        let last = self.values.len() - 1;
        &mut self.values[last]
    }

    fn word(&mut self, name: &'static str, value: u64) -> &mut Value {
        self.number(name, value, self.wide)
    }

    fn place(&mut self, name: &'static str, value: u64) {
        self.word(name, value).layout = true;
    }
}

/// A named constant, and its number.
fn constant(name: Option<&str>, value: u64) -> String {
    name.map_or_else(|| format!("{value:#x}"), str::to_owned)
}

pub(crate) struct ElfFile;

impl Tables for ElfFile {
    fn parts(&self) -> &'static [(&'static str, Compare)] {
        &[
            ("bytes", crate::layout::bytes),
            ("headers", crate::layout::headers),
            ("sections", crate::layout::sections),
            ("segments", crate::layout::segments),
            ("libraries", linkage::libraries),
            ("dynamic", dynamic),
            ("versions", versions),
            ("imports", linkage::imports),
            ("exports", linkage::exports),
            ("relocations", linkage::relocations),
            ("exceptions", crate::runtime::exceptions),
            ("initializers", crate::runtime::initializers),
            ("tls", crate::runtime::tls),
            ("notes", notes),
            ("functions", crate::contents::functions),
            ("data", crate::contents::data),
        ]
    }

    fn headers(&self, s: &Side<'_, '_>) -> Vec<Row> {
        let Some(elf) = s.image.elf() else {
            return Vec::new();
        };
        let h = elf.header();
        let wide = if h.class == Class::Elf64 { 8 } else { 4 };
        let mut f = Fields {
            at: 4,
            wide,
            values: Vec::new(),
        };
        f.number("class", 0, 1).text = format!("{:?}", h.class);
        f.number("byte order", 0, 1).text = format!("{:?}", h.endian);
        f.at = 7;
        f.number("OS ABI", h.os_abi.0.into(), 1);
        f.number("ABI version", h.abi_version.into(), 1);
        f.at = 16;
        f.number("type", 0, 2).text = format!("{:?}", h.kind);
        f.number("machine", h.machine.0.into(), 2).text =
            constant(h.machine.name(), h.machine.0.into());
        f.number("version", h.version.into(), 4);
        // (Said with what every format's headers say.)
        f.word("entry point", h.entry).aside = true;
        f.place("program headers' offset", h.phoff);
        f.place("section headers' offset", h.shoff);
        f.number("flags", h.flags.into(), 4);
        f.number("header size", h.ehsize.into(), 2);
        f.number("program header size", h.phentsize.into(), 2);
        f.number("program headers", h.phnum.into(), 2);
        f.number("section header size", h.shentsize.into(), 2);
        // (The section table's own comparison says how many there are.)
        f.number("section headers", h.shnum.into(), 2).aside = true;
        f.number("section names' index", h.shstrndx.into(), 2)
            .layout = true;
        vec![Row {
            holds: None,
            name: "file header".into(),
            values: f.values,
        }]
    }

    fn sections(&self, s: &Side<'_, '_>) -> Vec<Row> {
        let Some(elf) = s.image.elf() else {
            return Vec::new();
        };
        let h = elf.header();
        let wide = if h.class == Class::Elf64 { 8 } else { 4 };
        s.image
            .sections()
            .iter()
            .zip(&s.sections)
            .map(|(x, span)| {
                let Some(e) = elf.section(x.index + 1) else {
                    return Row {
                        holds: None,
                        name: span.name.clone(),
                        values: Vec::new(),
                    };
                };
                let mut f = Fields {
                    at: h
                        .shoff
                        .saturating_add((x.index as u64 + 1).saturating_mul(h.shentsize.into())),
                    wide,
                    values: Vec::new(),
                };
                f.number("name", e.name_offset.into(), 4).aside = true;
                f.number("type", e.kind.0.into(), 4).text =
                    constant(e.kind.name(h.machine), e.kind.0.into());
                f.word("flags", e.flags).text = section_flags(e.flags);
                f.place("address", e.addr);
                f.place("offset", e.offset);
                f.word("size", e.size);
                // (Another section, by its name: most tables' link.)
                let link = elf.section(e.link as usize).filter(|_| e.link != 0);
                f.number("link", e.link.into(), 4).text =
                    link.map_or_else(|| e.link.to_string(), |l| text(l.name));
                f.number("info", e.info.into(), 4).layout = true;
                f.word("alignment", e.addralign);
                f.word("entry size", e.entsize);
                Row {
                    holds: None,
                    name: span.name.clone(),
                    values: f.values,
                }
            })
            .collect()
    }

    fn segments(&self, s: &Side<'_, '_>) -> Vec<Row> {
        let Some(image) = s.image.elf_image() else {
            return Vec::new();
        };
        let h = image.header();
        let is64 = h.class == Class::Elf64;
        image
            .segments()
            .iter()
            .map(|p| {
                let mut f = Fields {
                    at: h
                        .phoff
                        .saturating_add((p.index as u64).saturating_mul(h.phentsize.into())),
                    wide: if is64 { 8 } else { 4 },
                    values: Vec::new(),
                };
                let permissions = |f: &mut Fields| {
                    f.number("permissions", p.flags.into(), 4).text =
                        [(4, 'r'), (2, 'w'), (1, 'x')]
                            .iter()
                            .map(|&(bit, c)| if p.flags & bit != 0 { c } else { '-' })
                            .collect();
                };
                f.number("type", p.kind.0.into(), 4).aside = true;
                if is64 {
                    permissions(&mut f);
                }
                f.place("offset", p.offset);
                f.place("address", p.vaddr);
                f.place("physical address", p.paddr);
                f.word("size in the file", p.filesz);
                f.word("size in memory", p.memsz);
                if !is64 {
                    permissions(&mut f);
                }
                f.word("alignment", p.align);
                Row {
                    holds: None,
                    name: constant(p.kind.name(h.machine), p.kind.0.into()),
                    values: f.values,
                }
            })
            .collect()
    }

    fn relocations(&self, s: &Side<'_, '_>) -> Vec<Relocation> {
        let Some(elf) = s.image.elf() else {
            return Vec::new();
        };
        let machine = elf.header().machine;
        // (An object's are offsets in the section they patch, which its
        // view gives an address.)
        let object = s.image.elf_object().is_some();
        let addresses: Vec<u64> = if object {
            let mut v = vec![0; elf.sections().len()];
            for x in s.image.sections() {
                if let Some(at) = v.get_mut(x.index + 1) {
                    *at = x.address;
                }
            }
            v
        } else {
            Vec::new()
        };
        let mut out = Vec::new();
        for t in elf.sections() {
            if t.kind != SectionType::REL && t.kind != SectionType::RELA {
                continue;
            }
            // (Kept by a linker told to, for tools: the loader doesn't read
            // them.)
            if !object && !t.is_alloc() {
                continue;
            }
            let base = addresses.get(t.info as usize).copied().unwrap_or(0);
            let symbols = elf
                .section(t.link as usize)
                .map(|l| elf.symbols_in(l))
                .unwrap_or_default();
            for r in elf.relocations_in(t) {
                let mut what = turbonop_elf::relocation_name(machine, r.kind)
                    .unwrap_or_else(|| format!("type {}", r.kind));
                if r.symbol != 0
                    && let Some(n) = symbols
                        .get(r.symbol as usize)
                        .filter(|n| !n.name.is_empty())
                {
                    what.push(' ');
                    what.push_str(&text(n.name));
                }
                out.push((base.saturating_add(r.offset), what));
            }
        }
        if let Some(image) = s.image.elf_image() {
            for t in image
                .sections()
                .iter()
                .filter(|t| t.kind == SectionType::RELR)
            {
                out.extend(image.relr(t).into_iter().map(|at| (at, "relative".into())));
            }
        }
        out.sort_unstable();
        out
    }

    fn tls(&self, s: &Side<'_, '_>) -> Option<Tls> {
        let t = s
            .image
            .elf_image()?
            .segments()
            .iter()
            .find(|p| p.kind == SegmentType::TLS)?;
        Some(Tls {
            fields: vec![
                ("initialized bytes", t.filesz.to_string()),
                ("size", t.memsz.to_string()),
                ("alignment", t.align.to_string()),
            ],
            callbacks: Vec::new(),
        })
    }
}

/// `sh_flags`, as readelf's letters say them.
fn section_flags(flags: u64) -> String {
    const LETTERS: [(u64, char); 12] = [
        (0x1, 'W'),
        (0x2, 'A'),
        (0x4, 'X'),
        (0x10, 'M'),
        (0x20, 'S'),
        (0x40, 'I'),
        (0x80, 'L'),
        (0x100, 'O'),
        (0x200, 'G'),
        (0x400, 'T'),
        (0x800, 'C'),
        (0x20_0000, 'R'),
    ];
    let named: u64 = LETTERS.iter().map(|l| l.0).sum();
    let mut out: String = LETTERS
        .iter()
        .filter(|&&(bit, _)| flags & bit != 0)
        .map(|l| l.1)
        .collect();
    if flags & !named != 0 {
        out.push_str(&format!("+{:#x}", flags & !named));
    }
    if out.is_empty() { "none".into() } else { out }
}

/// Dynamic tags whose values are addresses (or, `DT_DEBUG`'s, the
/// loader's): where something is, which the other parts compare.
const PLACES: [DynamicTag; 21] = [
    DynamicTag::PLTGOT,
    DynamicTag::HASH,
    DynamicTag::STRTAB,
    DynamicTag::SYMTAB,
    DynamicTag::RELA,
    DynamicTag::INIT,
    DynamicTag::FINI,
    DynamicTag::REL,
    DynamicTag::DEBUG,
    DynamicTag::JMPREL,
    DynamicTag::INIT_ARRAY,
    DynamicTag::FINI_ARRAY,
    DynamicTag::PREINIT_ARRAY,
    DynamicTag::SYMTAB_SHNDX,
    DynamicTag::RELR,
    DynamicTag::GNU_HASH,
    DynamicTag::VERSYM,
    DynamicTag::VERDEF,
    DynamicTag::VERNEED,
    // `DT_ANDROID_REL` and `DT_ANDROID_RELA`.
    DynamicTag(0x6000_000F),
    DynamicTag(0x6000_0011),
];

/// The dynamic table: each entry by its tag, what it names or how large it
/// is.
fn dynamic(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("dynamic", "Dynamic table", o.rows);
    let read = |s: &Side<'_, '_>| -> Vec<(String, String)> {
        let Some(image) = s.image.elf_image() else {
            return Vec::new();
        };
        let table = image.dynamic();
        table
            .iter()
            .take_while(|d| d.tag != DynamicTag::NULL)
            .map(|d| {
                let name = d
                    .tag
                    .name(image.machine())
                    .map_or_else(|| format!("{:#x}", d.tag.0), str::to_owned);
                let string = matches!(
                    d.tag,
                    DynamicTag::NEEDED
                        | DynamicTag::SONAME
                        | DynamicTag::RPATH
                        | DynamicTag::RUNPATH
                );
                let value = if string {
                    image
                        .dynamic_string(&table, d.value)
                        .map_or_else(|| format!("{:#x}", d.value), text)
                } else if PLACES.contains(&d.tag) {
                    String::new()
                } else {
                    format!("{:#x}", d.value)
                };
                (name, value)
            })
            .collect()
    };
    let (x, y) = (read(a), read(b));
    // Each tag's values: one, for most.
    let names: BTreeSet<&String> = x.iter().chain(&y).map(|e| &e.0).collect();
    for name in names {
        let of = |v: &[(String, String)]| -> Vec<String> {
            v.iter()
                .filter(|e| e.0 == *name)
                .map(|e| e.1.clone())
                .collect()
        };
        let (u, v) = (of(&x), of(&y));
        if u == v {
            continue;
        }
        match (&u[..], &v[..]) {
            ([], v) => p.add(format!("{name}: only in b{}", said(v))),
            (u, []) => p.add(format!("{name}: only in a{}", said(u))),
            (u, v) => p.add(format!("{name}: {} | {}", u.join(", "), v.join(", "))),
        }
    }
    p
}

/// Values to follow a name, if there are any.
fn said(values: &[String]) -> String {
    let all = values.join(", ");
    if all.is_empty() {
        all
    } else {
        format!(" ({all})")
    }
}

/// Symbol versions: those defined, those needed of each library, and each
/// dynamic symbol's.
fn versions(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("versions", "Symbol versions", o.rows);
    let read = |s: &Side<'_, '_>| -> BTreeSet<String> {
        let Some(image) = s.image.elf_image() else {
            return BTreeSet::new();
        };
        let mut out = BTreeSet::new();
        for d in image.version_definitions() {
            let after: Vec<String> = d.predecessors.iter().map(|n| text(n)).collect();
            out.insert(format!("defines {}{}", text(d.name), said(&after)));
        }
        for n in image.version_needs() {
            for v in &n.versions {
                out.insert(format!("needs {} of {}", text(v.name), text(n.file)));
            }
        }
        let table = image
            .sections()
            .iter()
            .find(|t| t.kind == SectionType::DYNSYM);
        let symbols = table.map(|t| image.symbols_in(t)).unwrap_or_default();
        for (sym, version) in symbols.iter().zip(image.symbol_versions()) {
            if let Some(v) = version
                && !sym.name.is_empty()
            {
                let at = if v.hidden || v.file.is_some() {
                    "@"
                } else {
                    "@@"
                };
                out.insert(format!("{}{at}{}", text(sym.name), text(v.name)));
            }
        }
        out
    };
    sets(&mut p, &read(a), &read(b));
    p
}

/// The notes, by whose they are and what they say, the GNU properties one
/// by one; and what the compilers said of themselves (`.comment`).
fn notes(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("notes", "Notes", o.rows);
    let read = |s: &Side<'_, '_>| -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let Some(elf) = s.image.elf() else {
            return out;
        };
        for t in elf
            .sections()
            .iter()
            .filter(|t| t.kind == SectionType::NOTE)
        {
            for n in elf.notes_in(elf.section_data(t)) {
                let owner = text(n.name.strip_suffix(b"\0").unwrap_or(n.name));
                match (owner.as_str(), n.kind) {
                    // (Differing because the builds do: noted among the
                    // headers.)
                    ("GNU", note_type::GNU_BUILD_ID) => {}
                    ("GNU", note_type::GNU_PROPERTY_TYPE_0) => {
                        out.extend(properties(elf, n.desc));
                    }
                    (owner, kind) => {
                        out.insert(format!("{owner} note, type {kind:#x}: {}", hex(n.desc)));
                    }
                }
            }
        }
        if let Some(c) = elf.section_by_name(b".comment") {
            for line in elf.section_data(c).split(|&c| c == 0) {
                if !line.is_empty() {
                    out.insert(format!("made by {}", text(line)));
                }
            }
        }
        out
    };
    let (x, y) = (read(a), read(b));
    sets(&mut p, &x, &y);
    p
}

/// The properties of a GNU property note: each one's kind and value.
fn properties(elf: &Elf<'_>, desc: &[u8]) -> Vec<String> {
    let align = if elf.class() == Class::Elf64 { 8 } else { 4 };
    let big = elf.endian() == turbonop_core::Endian::Big;
    let word = |at: usize| -> Option<u32> {
        let b: [u8; 4] = desc.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    };
    let mut out = Vec::new();
    let mut at = 0usize;
    while let (Some(kind), Some(size)) = (word(at), word(at.saturating_add(4))) {
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        let start = at + 8;
        let end = start.saturating_add(size);
        let Some(value) = desc.get(start..end) else {
            break;
        };
        let bits = if size == 4 { word(start) } else { None };
        out.push(match bits {
            Some(v) => format!(
                "GNU property {}: {v:#x}{}",
                property(elf.header().machine, kind),
                features(kind, v)
            ),
            None => format!(
                "GNU property {}: {}",
                property(elf.header().machine, kind),
                hex(value)
            ),
        });
        at = match size.checked_next_multiple_of(align) {
            Some(n) => start.saturating_add(n),
            None => break,
        };
    }
    out
}

const X86_FEATURE_1: u32 = 0xC000_0002;
const AARCH64_FEATURE_1: u32 = 0xC000_0000;

/// A property's name, for those named.
fn property(machine: Machine, kind: u32) -> String {
    let x86 = matches!(machine, Machine::X86_64 | Machine::I386);
    match kind {
        1 => "stack size".into(),
        2 => "no copy on protected".into(),
        X86_FEATURE_1 if x86 => "x86 features (every input's)".into(),
        0xC000_8002 if x86 => "x86 instruction sets needed".into(),
        0xC001_0002 if x86 => "x86 instruction sets used".into(),
        0xC001_0001 if x86 => "x86 features used".into(),
        AARCH64_FEATURE_1 if machine == Machine::AARCH64 => {
            "AArch64 features (every input's)".into()
        }
        kind => format!("{kind:#x}"),
    }
}

/// The names of the bits of a property that says features.
fn features(kind: u32, value: u32) -> String {
    let names: &[(u32, &str)] = match kind {
        X86_FEATURE_1 => &[(1, "IBT"), (2, "SHSTK"), (4, "LAM_U48"), (8, "LAM_U57")],
        AARCH64_FEATURE_1 => &[(1, "BTI"), (2, "PAC"), (4, "GCS")],
        _ => &[],
    };
    said(
        &names
            .iter()
            .filter(|n| value & n.0 != 0)
            .map(|n| n.1.to_owned())
            .collect::<Vec<_>>(),
    )
}
