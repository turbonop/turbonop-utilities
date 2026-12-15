//! The Unix linkers' maps: what each input contributed, and where.
//!
//! - lld (ELF `-Map`, and wasm-ld's): columns of addresses and sizes in
//!   hex (`VMA LMA Size Align`; older lld's, `Address Size Align`;
//!   wasm-ld's, `Addr Off Size`), then the output section, input section
//!   (`file:(section)`), or symbol, each starting at its column (`Out`,
//!   `In`, `Symbol`).
//! - GNU ld (`-Map`): its "Linker script and memory map": output sections
//!   at the start of a line; input sections indented one space, with
//!   their address, size, and file (a long name alone, the rest on the
//!   next line); symbols indented, with their address alone.
//! - gold (`-Map`): its "Memory map", laid out as GNU ld's, with what the
//!   linker made (`** fill`, `** file header`, `** merge strings`) where
//!   an input section would be, and no symbols.
//! - ld64 and lld's Mach-O port (`-map`): the object files by number,
//!   the sections, the symbols with their sizes and files, and what was
//!   dead-stripped.
//!
//! Inputs are named as the linker names them: `main.o`, or
//! `lib.a(member.o)`. Lines not known are skipped; damaged maps give
//! fewer facts.

/// Which linker wrote a map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Linker {
    /// lld, for ELF (and wasm-ld).
    Lld,
    /// GNU ld.
    Gnu,
    /// gold.
    Gold,
    /// ld64, and lld's Mach-O port.
    Ld64,
}

/// An output section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputSection {
    /// Its name (`.text`; for ld64, `segment,section`).
    pub name: String,
    /// Its address.
    pub address: u64,
    /// Its size in bytes.
    pub size: u64,
}

/// What an input contributed: an input section (lld, GNU ld), or a
/// symbol with its size (ld64, whose map lists no input sections).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Piece {
    /// Its address (0 for wasm-ld's code, which has none: see `offset`).
    pub address: u64,
    /// Its size in bytes.
    pub size: u64,
    /// Where it is in the output file, where the map says (wasm-ld's
    /// `Off`; 0 for what isn't in the file, as `.bss`).
    pub offset: Option<u64>,
    /// The output section it is in.
    pub section: String,
    /// The input section (`.text.f`), or for ld64 the symbol.
    pub name: String,
    /// Its input, an index into [`UnixMap::files`].
    pub file: usize,
}

/// A symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapSymbol {
    /// Its address.
    pub address: u64,
    /// Its size, if the map says (ld64's do).
    pub size: Option<u64>,
    /// Its name.
    pub name: String,
    /// Its input, an index into [`UnixMap::files`], if the map says.
    pub file: Option<usize>,
}

/// What the linker removed (ld64's dead-stripped symbols).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dead {
    /// The symbol's name.
    pub name: String,
    /// Its size in bytes.
    pub size: u64,
    /// Its input, an index into [`UnixMap::files`], if the map says.
    pub file: Option<usize>,
}

/// A Unix linker's map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixMap {
    /// The linker that wrote it.
    pub linker: Linker,
    /// The output sections, in the map's order.
    pub sections: Vec<OutputSection>,
    /// What each input contributed, in the map's order.
    pub pieces: Vec<Piece>,
    /// The symbols, in the map's order.
    pub symbols: Vec<MapSymbol>,
    /// What the linker removed.
    pub dead: Vec<Dead>,
    /// The inputs, as the map names them.
    pub files: Vec<String>,
}

impl UnixMap {
    fn new(linker: Linker) -> Self {
        Self {
            linker,
            sections: Vec::new(),
            pieces: Vec::new(),
            symbols: Vec::new(),
            dead: Vec::new(),
            files: Vec::new(),
        }
    }

    /// The index of input `name`, added if new.
    fn file(&mut self, name: &str, index: &mut std::collections::HashMap<String, usize>) -> usize {
        if let Some(&i) = index.get(name) {
            return i;
        }
        let i = self.files.len();
        self.files.push(name.to_string());
        index.insert(name.to_string(), i);
        i
    }
}

/// An input's library (archive) and object: `lib.a(member.o)` is
/// (`lib.a`, `member.o`); `main.o` is (`None`, `main.o`).
pub fn split_member(input: &str) -> (Option<&str>, &str) {
    match input.strip_suffix(')').and_then(|s| s.split_once('(')) {
        Some((lib, member)) if !lib.is_empty() && !member.is_empty() => (Some(lib), member),
        _ => (None, input),
    }
}

/// The most lines read.
const MAX_LINES: usize = 1 << 24;

/// The most lines searched for GNU ld's or gold's heading of their memory
/// map, which tells their maps from other text.
const MAX_HEADING_LINES: usize = 100_000;

/// The most hex digits of a number (64 bits).
const MAX_HEX_DIGITS: usize = 16;

/// Where lld's size column is when its header doesn't name it (`VMA LMA
/// Size Align`).
const DEFAULT_SIZE_COLUMN: usize = 2;

/// Parses a Unix linker's map, if `text` is one.
pub fn parse(text: &str) -> Option<UnixMap> {
    let first = text.lines().find(|l| !l.trim().is_empty())?;
    if first.contains(" Out ") && first.contains(" In ") && first.trim_end().ends_with("Symbol") {
        return Some(parse_lld(text));
    }
    if first.starts_with("# Path: ") {
        return Some(parse_ld64(text));
    }
    for line in text.lines().take(MAX_HEADING_LINES) {
        if line.starts_with("Linker script and memory map") {
            return Some(parse_gnu(text, Linker::Gnu));
        }
        if line.trim_end() == "Memory map" {
            return Some(parse_gnu(text, Linker::Gold));
        }
    }
    None
}

/// A number in hex, with or without `0x`.
fn hex(text: &str) -> Option<u64> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if digits.is_empty() || digits.len() > MAX_HEX_DIGITS {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

fn parse_lld(text: &str) -> UnixMap {
    let mut map = UnixMap::new(Linker::Lld);
    let mut index = std::collections::HashMap::new();
    let mut lines = text
        .lines()
        .take(MAX_LINES)
        .map(|l| l.trim_end_matches('\r'));
    let header = lines.next().unwrap_or_default();
    let (Some(out_col), Some(in_col), Some(sym_col)) = (
        header.find("Out"),
        header.find(" In ").map(|i| i + 1),
        header.find("Symbol"),
    ) else {
        return map;
    };
    // Which number is the size, by the header's names for them: lld's now
    // (`VMA LMA Size Align`), its older (`Address Size Align`), wasm-ld's
    // (`Addr Off Size`).
    let columns: Vec<&str> = header
        .get(..out_col)
        .unwrap_or("")
        .split_whitespace()
        .collect();
    let size_at = columns
        .iter()
        .position(|&column| column == "Size")
        .unwrap_or(DEFAULT_SIZE_COLUMN);
    // (wasm-ld's file offsets; its code has no address, `-`.)
    let offset_at = columns.iter().position(|&column| column == "Off");
    let mut section = String::new();
    let mut piece_file: Option<usize> = None;
    for line in lines {
        // The text starts at one of the three columns.
        let text_at = line
            .char_indices()
            .skip(out_col.saturating_sub(1))
            .find(|&(_, c)| c != ' ')
            .map(|(i, _)| i);
        let Some(at) = text_at else { continue };
        let numbers: Vec<&str> = line.get(..at).unwrap_or("").split_whitespace().collect();
        // (The address first; the size where the header says.)
        let offset = offset_at
            .and_then(|i| numbers.get(i))
            .and_then(|number| hex(number));
        let address = match numbers.first() {
            Some(&"-") if offset.is_some() => Some(0),
            first => first.and_then(|number| hex(number)),
        };
        let size = numbers.get(size_at).and_then(|number| hex(number));
        let (Some(address), Some(size)) = (address, size) else {
            continue;
        };
        // (wasm-ld's code isn't at an address: only its pieces, by their
        // offsets, are kept.)
        let placed = !(numbers.first() == Some(&"-"));
        let what = line[at..].trim();
        if at < in_col {
            section = what.to_string();
            if placed {
                map.sections.push(OutputSection {
                    name: section.clone(),
                    address,
                    size,
                });
            }
            piece_file = None;
        } else if at < sym_col {
            // `file:(section)`; `<internal>:(.comment)`.
            let (file, name) = match what.rsplit_once(":(") {
                Some((file, input_section)) => (file, input_section.trim_end_matches(')')),
                None => (what, ""),
            };
            let file = map.file(file, &mut index);
            piece_file = Some(file);
            map.pieces.push(Piece {
                address,
                size,
                offset,
                section: section.clone(),
                name: name.to_string(),
                file,
            });
        } else if placed {
            map.symbols.push(MapSymbol {
                address,
                size: None,
                name: what.to_string(),
                file: piece_file,
            });
        }
    }
    map
}

fn parse_ld64(text: &str) -> UnixMap {
    #[derive(PartialEq)]
    enum Part {
        None,
        Files,
        Sections,
        Symbols,
        Dead,
    }
    let mut map = UnixMap::new(Linker::Ld64);
    let mut numbers: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    let mut part = Part::None;

    for line in text
        .lines()
        .take(MAX_LINES)
        .map(|l| l.trim_end_matches('\r'))
    {
        if let Some(heading) = line.strip_prefix("# ") {
            part = match heading {
                _ if heading.starts_with("Object files:") => Part::Files,
                _ if heading.starts_with("Sections:") => Part::Sections,
                _ if heading.starts_with("Symbols:") => Part::Symbols,
                _ if heading.starts_with("Dead Stripped Symbols:") => Part::Dead,
                _ => continue,
            };
            continue;
        }
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        match part {
            Part::Files => {
                if let Some((number, path)) = file_ref(line) {
                    numbers.insert(number, map.files.len());
                    map.files.push(path.to_string());
                }
            }
            Part::Sections => {
                let fields: Vec<&str> = line.split('\t').map(str::trim).collect();
                if let (Some(address), Some(size), Some(segment), Some(section)) = (
                    fields.first().and_then(|field| hex(field)),
                    fields.get(1).and_then(|field| hex(field)),
                    fields.get(2),
                    fields.get(3),
                ) {
                    map.sections.push(OutputSection {
                        name: format!("{segment},{section}"),
                        address,
                        size,
                    });
                }
            }
            Part::Symbols | Part::Dead => {
                let mut fields = line.splitn(3, '\t');
                let (Some(address_field), Some(size_field), Some(rest)) =
                    (fields.next(), fields.next(), fields.next())
                else {
                    continue;
                };
                let Some(size) = hex(size_field.trim()) else {
                    continue;
                };
                let Some((number, name)) = file_ref(rest) else {
                    continue;
                };
                let file = numbers.get(&number).copied();
                if part == Part::Dead {
                    map.dead.push(Dead {
                        name: name.to_string(),
                        size,
                        file,
                    });
                    continue;
                }
                let Some(address) = hex(address_field.trim()) else {
                    continue;
                };
                map.symbols.push(MapSymbol {
                    address,
                    size: Some(size),
                    name: name.to_string(),
                    file,
                });
                if let Some(file) = file {
                    let section = map
                        .sections
                        .iter()
                        .find(|s| address >= s.address && address - s.address < s.size)
                        .map(|s| s.name.clone())
                        .unwrap_or_default();
                    map.pieces.push(Piece {
                        address,
                        size,
                        offset: None,
                        section,
                        name: name.to_string(),
                        file,
                    });
                }
            }
            Part::None => {}
        }
    }
    map
}

/// ld64's `[  N] rest`: the file's number, and the rest.
fn file_ref(text: &str) -> Option<(u64, &str)> {
    let text = text.trim_start().strip_prefix('[')?;
    let (number, rest) = text.split_once(']')?;
    Some((number.trim().parse().ok()?, rest.trim()))
}

/// GNU ld's map, or gold's (`linker`), laid out alike.
fn parse_gnu(text: &str, linker: Linker) -> UnixMap {
    let mut map = UnixMap::new(linker);
    let mut index = std::collections::HashMap::new();
    let mut in_memory_map = false;
    let mut section = String::new();
    let mut piece_file: Option<usize> = None;
    // A long input section's name, alone on its line, waiting for its
    // address, size, and file on the next.
    let mut pending: Option<String> = None;
    for line in text
        .lines()
        .take(MAX_LINES)
        .map(|l| l.trim_end_matches('\r'))
    {
        if line.starts_with("Linker script and memory map") || line.trim_end() == "Memory map" {
            in_memory_map = true;
            continue;
        }
        if !in_memory_map || line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if line.starts_with(|c: char| c != ' ' && c != '\t') {
            // An output section (`.text  0x401000  0x1a5`), or a
            // directive (`LOAD x.o`, `OUTPUT(a.out elf64-x86-64)`).
            pending = None;
            piece_file = None;
            if fields.first().is_some_and(|f| f.starts_with('.')) {
                section = fields[0].to_string();
                if let (Some(address), Some(size)) = (
                    fields.get(1).and_then(|field| hex(field)),
                    fields.get(2).and_then(|field| hex(field)),
                ) {
                    map.sections.push(OutputSection {
                        name: section.clone(),
                        address,
                        size,
                    });
                }
            }
            continue;
        }
        // Linker script patterns (` *(.text .text.*)`), fill, assignments;
        // gold's own parts (` ** fill`, ` ** file header`: its address and
        // size, if not on this line, on the next).
        let first = fields.first().copied().unwrap_or("");
        if first == "**" {
            // (Its address on the next line, if not on this one.)
            if !fields.iter().any(|f| f.starts_with("0x")) {
                pending = Some(String::new());
            }
            continue;
        }
        if first.starts_with('*')
            || line.contains(" = ")
            || first == "PROVIDE"
            || first.starts_with("[!")
        {
            continue;
        }
        if line.starts_with(' ') && !line.starts_with("  ") && fields.len() == 1 {
            pending = Some(first.to_string());
            continue;
        }
        let (name, rest) = if let Some(pending_name) = pending.take() {
            if pending_name.is_empty() {
                // (The address and size of gold's own part: no input's.)
                continue;
            }
            (pending_name, &fields[..])
        } else if line.starts_with(' ') && !line.starts_with("  ") {
            (first.to_string(), &fields[1..])
        } else {
            // A symbol: `                0x401000                main`.
            if let (Some(address), Some(name)) =
                (fields.first().and_then(|field| hex(field)), fields.get(1))
                && fields.len() == 2
            {
                map.symbols.push(MapSymbol {
                    address,
                    size: None,
                    name: (*name).to_string(),
                    file: piece_file,
                });
            }
            continue;
        };
        let (Some(address), Some(size)) = (
            rest.first().and_then(|field| hex(field)),
            rest.get(1).and_then(|field| hex(field)),
        ) else {
            continue;
        };
        let Some(file) = rest
            .get(2..)
            .map(|fields| fields.join(" "))
            .filter(|file| !file.is_empty())
        else {
            continue;
        };
        let file = map.file(&file, &mut index);
        piece_file = Some(file);
        map.pieces.push(Piece {
            address,
            size,
            offset: None,
            section: section.clone(),
            name,
            file,
        });
    }
    map
}
