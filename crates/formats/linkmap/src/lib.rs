//! Linker map files: what the linker put where. The Unix linkers' (lld,
//! GNU ld, ld64) are in [`unix`]. MSVC's (`link
//! /MAP`), which lists the image's COFF groups and every public (and, with
//! static functions, static) symbol with its address and the object (and
//! library) it came from: enough to attribute an image's bytes without a
//! PDB.
//!
//! ```text
//!  main
//!
//!  Timestamp is 6af0e420 (Sun Nov  8 13:05:36 2026)
//!
//!  Preferred load address is 0000000140000000
//!
//!  Start         Length     Name                   Class
//!  0001:00000000 000140b0H .text$mn                CODE
//!
//!   Address         Publics by Value              Rva+Base               Lib:Object
//!
//!  0001:00000a60       mainCRTStartup             0000000140001a60 f   LIBCMT:exe_main.obj
//!
//!  entry point at        0001:00000a60
//!
//!  Static symbols
//!
//!  0001:00000580       ?f@@YAXXZ                  0000000140001580 f   LIBCMT:gshandler.obj
//! ```
//!
//! Lines it doesn't know are skipped; a damaged map gives fewer facts,
//! never a panic.
//!
//! # Evidence
//!
//! Covers `link /MAP`'s groups, publics, statics, and entry point, and the
//! Unix linkers' maps (lld's and wasm-ld's, GNU ld's, gold's, ld64's).
//! Leaves out: an MSVC map's exports, fixups, and line numbers (skipped).
//!
//! No oracle test: a map is the linker's own output, so the evidence is
//! maps the linkers wrote, read. The unit tests (CI): `a_real_map` (the
//! map `link.exe` wrote of testdata/linkerlog/main.exe), `lld` and
//! `ld64` (testdata/linkmap's, from tools/linkmap/build.cmd: ld.lld and
//! ld64.lld), and `gnu` and `gold_maps` (maps as GNU ld and gold write
//! them, inline), each read whole; `damaged_maps_give_what_they_can` and
//! `not_maps_and_damage`. hexcavator's `tests/it/linkmap.rs` (CI,
//! `size_by_object_and_library`) attributes testdata/linkmap's images'
//! bytes by their maps. Damage: the `text` fuzz target, its fixed
//! findings replayed by apps/fuzz's `regressions` test (CI).

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod unix;

/// A COFF group: `section:offset`, length, name, and class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapGroup {
    /// 1-based section number.
    pub section: u16,
    /// Its offset in the section.
    pub offset: u32,
    /// Its length in bytes.
    pub length: u32,
    /// Its name (`.text$mn`).
    pub name: String,
    /// `CODE` or `DATA`.
    pub class: String,
}

/// Where a symbol came from.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum MapSource {
    /// An object, perhaps from a library (the library without `.lib`, as
    /// the map gives it).
    Object {
        /// The library, if the object came from one.
        library: Option<String>,
        /// The object.
        object: String,
    },
    /// `<absolute>`, `<common>`, `<linker-defined>`, and the like.
    Special(String),
}

/// A symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapSymbol {
    /// 1-based section number (0 for absolute symbols).
    pub section: u16,
    /// Its offset in the section.
    pub offset: u32,
    /// As the map gives it: decorated.
    pub name: String,
    /// `Rva+Base`: the address the symbol has at the preferred base.
    pub va: u64,
    /// `f`: a function.
    pub function: bool,
    /// `i`: an inline (COMDAT) function.
    pub inline: bool,
    /// From the "Static symbols" list.
    pub is_static: bool,
    /// Where it came from.
    pub source: MapSource,
}

/// A map file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkMap {
    /// The module's name (the first line).
    pub module: String,
    /// The link's time stamp.
    pub timestamp: Option<u32>,
    /// The preferred load address.
    pub load_address: Option<u64>,
    /// The COFF groups, in the map's order.
    pub groups: Vec<MapGroup>,
    /// Publics, then statics, in the map's order (by address).
    pub symbols: Vec<MapSymbol>,
    /// `section:offset` of the entry point.
    pub entry_point: Option<(u16, u32)>,
}

/// The hex digits of an address's section number (`ssss` of
/// `ssss:oooooooo`).
const SECTION_DIGITS: usize = 4;

/// The hex digits of an address's offset (`oooooooo` of `ssss:oooooooo`).
const OFFSET_DIGITS: usize = 8;

/// The hex digits of a symbol's `Rva+Base` (a 64-bit address).
const VA_DIGITS: usize = 16;

/// `ssss:oooooooo`.
fn address(text: &str) -> Option<(u16, u32)> {
    let (section, offset) = text.split_once(':')?;
    if section.len() != SECTION_DIGITS || offset.len() != OFFSET_DIGITS {
        return None;
    }
    Some((
        u16::from_str_radix(section, 16).ok()?,
        u32::from_str_radix(offset, 16).ok()?,
    ))
}

/// A symbol line's `Lib:Object` field.
fn source(field: &str) -> MapSource {
    if field.starts_with('<') {
        return MapSource::Special(field.to_string());
    }
    match field.split_once(':') {
        // (`lib:object`; a path's drive letter is a one-letter "library".)
        Some((library, object)) if library.len() > 1 => MapSource::Object {
            library: Some(library.to_string()),
            object: object.to_string(),
        },
        _ => MapSource::Object {
            library: None,
            object: field.to_string(),
        },
    }
}

/// A symbol line: address, name, VA, flags, and source. The name can hold
/// spaces (rarely), so the VA is found as the first 16-digit hex token
/// after it.
fn symbol(line: &str, is_static: bool) -> Option<MapSymbol> {
    let mut fields = line.split_whitespace();
    let (section, offset) = address(fields.next()?)?;
    let rest: Vec<&str> = fields.collect();
    let va_at = rest.iter().position(|token| {
        token.len() == VA_DIGITS && token.bytes().all(|b| b.is_ascii_hexdigit())
    })?;
    if va_at == 0 {
        return None;
    }
    let name = rest[..va_at].join(" ");
    let va = u64::from_str_radix(rest[va_at], 16).ok()?;
    let mut function = false;
    let mut inline = false;
    let mut at = va_at + 1;
    while let Some(&flag) = rest.get(at) {
        match flag {
            "f" => function = true,
            "i" => inline = true,
            _ => break,
        }
        at += 1;
    }
    let source_field = rest.get(at..).map(|r| r.join(" ")).unwrap_or_default();
    if source_field.is_empty() {
        return None;
    }
    Some(MapSymbol {
        section,
        offset,
        name,
        va,
        function,
        inline,
        is_static,
        source: source(&source_field),
    })
}

/// Which part of the map the parser is in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Header,
    Groups,
    Publics,
    Statics,
    Other,
}

/// Parses an MSVC map.
pub fn parse(text: &str) -> LinkMap {
    let mut map = LinkMap::default();
    let mut state = State::Header;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if map.module.is_empty() && state == State::Header {
            map.module = line.to_string();
            continue;
        }
        if let Some(rest) = line.strip_prefix("Timestamp is ") {
            map.timestamp = rest
                .split_whitespace()
                .next()
                .and_then(|t| u32::from_str_radix(t, 16).ok());
            continue;
        }
        if let Some(rest) = line.strip_prefix("Preferred load address is ") {
            map.load_address = u64::from_str_radix(rest.trim(), 16).ok();
            continue;
        }
        if line.starts_with("Start ") && line.contains("Length") && line.contains("Class") {
            state = State::Groups;
            continue;
        }
        if line.starts_with("Address ") && line.contains("Publics by Value") {
            state = State::Publics;
            continue;
        }
        if line == "Static symbols" {
            state = State::Statics;
            continue;
        }
        if let Some(rest) = line.strip_prefix("entry point at") {
            map.entry_point = address(rest.trim());
            continue;
        }
        if line.starts_with("Exports")
            || line.starts_with("FIXUPS")
            || line.starts_with("Line numbers")
        {
            state = State::Other;
            continue;
        }
        match state {
            State::Groups => {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if let [address_field, length_field, name, class, ..] = fields.as_slice()
                    && let Some((section, offset)) = address(address_field)
                    && let Some(length_digits) = length_field.strip_suffix('H')
                    && let Ok(length) = u32::from_str_radix(length_digits, 16)
                {
                    map.groups.push(MapGroup {
                        section,
                        offset,
                        length,
                        name: name.to_string(),
                        class: class.to_string(),
                    });
                }
            }
            State::Publics | State::Statics => {
                if let Some(s) = symbol(line, state == State::Statics) {
                    map.symbols.push(s);
                }
            }
            State::Header | State::Other => {}
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = " main

 Timestamp is 6af0e420 (Sun Nov  8 13:05:36 2026)

 Preferred load address is 0000000140000000

 Start         Length     Name                   Class
 0001:00000000 000140b0H .text$mn                CODE
 0002:00000308 00000000H .gfids$y                DATA
 0002:00008800 0000037cH .rdata$r                DATA

  Address         Publics by Value              Rva+Base               Lib:Object

 0000:00000000       __AbsoluteZero             0000000000000000     <absolute>
 0001:00000010       main                       0000000140001010 f   main.obj
 0001:00000a60       mainCRTStartup             0000000140001a60 f   LIBCMT:exe_main.obj
 0001:00000b00       ?f@@YAXXZ                  0000000140001b00 f i libcpmt:xthrow.obj
 0003:00001690       __scrt_ucrt_dll_is_in_use  0000000140023690     <common>
 0001:00000c00       name with space            0000000140001c00 f   C:\\objs\\a.obj

 entry point at        0001:00000a60

 Static symbols

 0001:00000580       ?g@@YAXXZ                  0000000140001580 f   LIBCMT:gshandler.obj
";

    #[test]
    fn parses_an_msvc_map() {
        let m = parse(SAMPLE);
        assert_eq!(m.module, "main");
        assert_eq!(m.timestamp, Some(0x6af0_e420));
        assert_eq!(m.load_address, Some(0x1_4000_0000));
        assert_eq!(m.groups.len(), 3);
        assert_eq!(
            m.groups[0],
            MapGroup {
                section: 1,
                offset: 0,
                length: 0x140b0,
                name: ".text$mn".into(),
                class: "CODE".into()
            }
        );
        assert_eq!(m.symbols.len(), 7);
        let main = &m.symbols[1];
        assert_eq!(
            (main.section, main.offset, main.va),
            (1, 0x10, 0x1_4000_1010)
        );
        assert!(main.function && !main.inline && !main.is_static);
        assert_eq!(
            main.source,
            MapSource::Object {
                library: None,
                object: "main.obj".into()
            }
        );
        assert_eq!(
            m.symbols[2].source,
            MapSource::Object {
                library: Some("LIBCMT".into()),
                object: "exe_main.obj".into()
            }
        );
        assert!(m.symbols[3].inline && m.symbols[3].function);
        assert_eq!(m.symbols[4].source, MapSource::Special("<common>".into()));
        assert_eq!(m.symbols[5].name, "name with space");
        assert_eq!(
            m.symbols[5].source,
            MapSource::Object {
                library: None,
                object: "C:\\objs\\a.obj".into()
            }
        );
        assert!(m.symbols[6].is_static);
        assert_eq!(m.entry_point, Some((1, 0xa60)));
    }

    #[test]
    fn damaged_maps_give_what_they_can() {
        assert_eq!(parse(""), LinkMap::default());
        let m = parse(
            " x\n Start Length Name Class\n 0001:zz 10H .t CODE\n 01:00000000 10H .t CODE\n 0001:00000000 xxH .t CODE\n Address Publics by Value\n 0001:00000000 noaddress\n 0001:00000000 0000000140001000 f lib:obj\n",
        );
        assert!(m.groups.is_empty());
        assert!(m.symbols.is_empty());
        let mut text = String::from(" m\n Address Publics by Value\n");
        for i in 0..1000 {
            text.push_str(&format!(
                " 0001:{i:08x} \u{e9}{i} {:016x} {}\n",
                i * 7,
                if i % 2 == 0 { "f" } else { "" }
            ));
        }
        let m = parse(&text);
        // (No source field: skipped.)
        assert!(m.symbols.iter().all(|s| !s.name.is_empty()));
    }
}

#[cfg(test)]
mod real {
    #[test]
    fn a_real_map() {
        let text = std::fs::read_to_string(format!(
            "{}/../../../testdata/linkerlog/main.map",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let m = super::parse(&text);
        assert_eq!(m.module, "main");
        assert_eq!(m.load_address, Some(0x1_4000_0000));
        assert!(m.groups.len() > 30, "{}", m.groups.len());
        assert!(
            m.groups
                .iter()
                .any(|g| g.name == ".text$mn" && g.class == "CODE")
        );
        assert!(m.symbols.len() > 500, "{}", m.symbols.len());
        assert!(m.symbols.iter().any(|s| s.name == "main" && s.function));
        assert!(m.symbols.iter().any(|s| s.is_static));
        assert!(m.entry_point.is_some());
        // Every symbol's address agrees with its section's, at the load
        // address (absolute symbols aside).
        let base = m.load_address.unwrap();
        for s in m.symbols.iter().filter(|s| s.section != 0) {
            assert!(s.va >= base, "{s:?}");
        }
    }
}

#[cfg(test)]
mod unix_tests {
    use super::unix::*;

    fn fixture(name: &str) -> String {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../testdata/linkmap")
            .join(name);
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    }

    #[test]
    fn lld() {
        let m = parse(&fixture("elf.map")).unwrap();
        assert_eq!(m.linker, Linker::Lld);
        let text = m.sections.iter().find(|s| s.name == ".text").unwrap();
        assert_eq!((text.address, text.size), (0x201160, 0x3a));
        let p: Vec<(&str, &str, u64)> = m
            .pieces
            .iter()
            .map(|p| (m.files[p.file].as_str(), p.name.as_str(), p.size))
            .collect();
        assert!(p.contains(&("main.o", ".text._start", 0x22)), "{p:?}");
        assert!(
            p.contains(&("lib.a(used.o)", ".text.used_helper", 0xa)),
            "{p:?}"
        );
        let s = m.symbols.iter().find(|s| s.name == "used_helper").unwrap();
        assert_eq!(
            (s.address, s.file.map(|f| m.files[f].as_str())),
            (0x201190, Some("lib.a(used.o)"))
        );
        assert_eq!(split_member("lib.a(used.o)"), (Some("lib.a"), "used.o"));
        assert_eq!(split_member("main.o"), (None, "main.o"));
    }

    #[test]
    fn ld64() {
        let m = parse(&fixture("macho.map")).unwrap();
        assert_eq!(m.linker, Linker::Ld64);
        assert_eq!(m.files, ["linker synthesized", "main.o", "lib.a(used.o)"]);
        let s = m.symbols.iter().find(|s| s.name == "_used_helper").unwrap();
        assert_eq!(
            (s.address, s.size, s.file),
            (0x1_0000_0354, Some(0xc), Some(2))
        );
        assert_eq!(
            m.pieces
                .iter()
                .find(|p| p.name == "_shared_table")
                .unwrap()
                .section,
            "__DATA,__data"
        );
        let dead: Vec<&str> = m.dead.iter().map(|d| d.name.as_str()).collect();
        assert!(
            dead.contains(&"_unused_here") && dead.contains(&"_dead_in_used"),
            "{dead:?}"
        );
    }

    /// lld's other maps' columns: before the LMA was (`Address Size Align`,
    /// as lld/ELF/MapFile.cpp's comment shows it), and wasm-ld's (`Addr
    /// Off Size`; code, at no address, is `-`).
    #[test]
    fn lld_columns() {
        let old = "\
Address  Size     Align Out     In      Symbol
00201000 00000015     4 .text
00201000 0000000e     4         test.o:(.text)
0020100e 00000000     0                 local
00201005 00000000     0                 f(int)
";
        let m = parse(old).unwrap();
        assert_eq!(m.linker, Linker::Lld);
        assert_eq!(
            m.sections,
            [OutputSection {
                name: ".text".into(),
                address: 0x201000,
                size: 0x15
            }]
        );
        assert_eq!((m.pieces[0].address, m.pieces[0].size), (0x201000, 0xe));
        assert_eq!(m.files, ["test.o"]);
        assert_eq!(m.symbols.len(), 2);
        // (Not a continued literal: that would drop the lines' indents.)
        let wasm = [
            "    Addr      Off   Size    Out     In      Symbol",
            "       - 00000015     10    .text",
            "       - 0000000e     10            test.o:(.text)",
            "     400 00000040     20    .data",
            "     400 00000040     20            test.o:(.data.table)",
            "     400 00000000      8                    table",
        ]
        .join("\n");
        let wasm = wasm.as_str();
        let m = parse(wasm).unwrap();
        // (Code, at no address, isn't placed, but its pieces are where
        // they are in the file; data is placed by its address.)
        assert_eq!(
            m.sections,
            [OutputSection {
                name: ".data".into(),
                address: 0x400,
                size: 0x20
            }]
        );
        let piece = |i: usize| {
            let p: &crate::unix::Piece = &m.pieces[i];
            (p.name.as_str(), p.address, p.size, p.offset)
        };
        assert_eq!(piece(0), (".text", 0, 0x10, Some(0xe)));
        assert_eq!(piece(1), (".data.table", 0x400, 0x20, Some(0x40)));
        assert_eq!(m.symbols.len(), 1);
        assert_eq!(m.symbols[0].name, "table");
    }

    #[test]
    fn gnu() {
        let text = "\
Archive member included to satisfy reference by file (symbol)

libfoo.a(foo.o)               main.o (foo)

Memory Configuration

Name             Origin             Length             Attributes
*default*        0x0000000000000000 0xffffffffffffffff

Linker script and memory map

LOAD main.o
LOAD libfoo.a
                0x0000000000400000                PROVIDE (__executable_start = SEGMENT_START (\"text-segment\", 0x400000))

.text           0x0000000000401000       0x45
 *(.text.unlikely .text.*_unlikely .text.unlikely.*)
 .text          0x0000000000401000       0x25 main.o
                0x0000000000401000                main
 .text.a_rather_long_function_name_that_wraps
                0x0000000000401030       0x15 libfoo.a(foo.o)
                0x0000000000401030                foo
 *fill*         0x0000000000401045        0x3 

.data           0x0000000000402000       0x10
 .data          0x0000000000402000       0x10 main.o
                0x0000000000402000                table
OUTPUT(a.out elf64-x86-64)
";
        let m = parse(text).unwrap();
        assert_eq!(m.linker, Linker::Gnu);
        let p: Vec<(&str, &str, &str, u64, u64)> = m
            .pieces
            .iter()
            .map(|p| {
                (
                    p.section.as_str(),
                    p.name.as_str(),
                    m.files[p.file].as_str(),
                    p.address,
                    p.size,
                )
            })
            .collect();
        assert_eq!(
            p,
            [
                (".text", ".text", "main.o", 0x401000, 0x25),
                (
                    ".text",
                    ".text.a_rather_long_function_name_that_wraps",
                    "libfoo.a(foo.o)",
                    0x401030,
                    0x15
                ),
                (".data", ".data", "main.o", 0x402000, 0x10),
            ]
        );
        let s: Vec<(&str, Option<usize>)> = m
            .symbols
            .iter()
            .map(|s| (s.name.as_str(), s.file))
            .collect();
        assert_eq!(s, [("main", Some(0)), ("foo", Some(1)), ("table", Some(0))]);
        assert_eq!(m.sections.len(), 2);
    }

    #[test]
    fn gold_maps() {
        // gold's (-Map): laid out as GNU ld's, its own parts (fill, headers)
        // where input sections would be, their addresses on the line or the
        // next.
        let text = "
Discarded input sections

 .text.unused1  0x0000000000000000       0x76 funcs.o

Memory map

 ** file header
                0x0000000000400000       0x40
 ** segment headers
                0x0000000000400040      0x118

.text           0x00000000004001a0      0x17c
 .text.add_a    0x00000000004001a0       0x56 funcs.o
                0x00000000004001a0                add_a
 ** fill        0x00000000004001f6        0xa
 .text.add_b    0x0000000000400200       0x56 funcs.o
                0x0000000000400200                add_b
 ** fill        0x0000000000400256        0xa
 .text.a_long_name_that_wraps
                0x0000000000400260       0x56 lib.a(c.o)

.rodata         0x0000000000400320       0xc8
 .rodata.table1
                0x0000000000400320       0xc8 funcs.o
";
        let m = parse(text).unwrap();
        assert_eq!(m.linker, Linker::Gold);
        let p: Vec<(&str, &str, &str, u64, u64)> = m
            .pieces
            .iter()
            .map(|p| {
                (
                    p.section.as_str(),
                    p.name.as_str(),
                    m.files[p.file].as_str(),
                    p.address,
                    p.size,
                )
            })
            .collect();
        assert_eq!(
            p,
            [
                (".text", ".text.add_a", "funcs.o", 0x4001a0, 0x56),
                (".text", ".text.add_b", "funcs.o", 0x400200, 0x56),
                (
                    ".text",
                    ".text.a_long_name_that_wraps",
                    "lib.a(c.o)",
                    0x400260,
                    0x56
                ),
                (".rodata", ".rodata.table1", "funcs.o", 0x400320, 0xc8),
            ]
        );
        let s: Vec<&str> = m.symbols.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(s, ["add_a", "add_b"]);
        assert_eq!(m.sections.len(), 2);
    }

    #[test]
    fn not_maps_and_damage() {
        assert!(parse("").is_none());
        assert!(parse("hello\nworld").is_none());
        for name in ["elf.map", "macho.map"] {
            let t = fixture(name);
            for n in (0..t.len()).step_by(7) {
                if t.is_char_boundary(n) {
                    let _ = parse(&t[..n]);
                }
            }
        }
    }
}
