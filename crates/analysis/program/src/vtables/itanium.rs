//! The virtual function tables of the Itanium C++ ABI: ELF's, Mach-O's,
//! WebAssembly's, and MinGW's.
//!
//! A class has one symbol, `vtable for X`, for all of its tables: its own
//! (which it shares with its first base), then one for each other base
//! with virtual functions. Before each table's functions are the offsets
//! of virtual bases, if any, the offset from the base to the whole object
//! (0 for the first table, negative for the others), and the class's type
//! information (null without RTTI). An object points to a table's first
//! function (its "address point"), so that is the table's address here.
//!
//! A word is a function if the image says it holds the address of code or
//! an import's (`__cxa_pure_virtual`, from the C++ runtime): by its
//! relocations, or in an image that has none, by its value. A place left
//! null (a pure virtual function nothing defines, in a static program)
//! before the first function can't be told from an offset, and isn't
//! listed.
//!
//! A table no symbol names (a stripped image's) is found by its class's
//! type information, which holds the class's name: see [`unnamed`].

use turbonop_core::Endian;
use turbonop_demangle::itanium::Demangler;
use turbonop_hash::{Map, Set};
use turbonop_image::PointerSlot;
use turbonop_program_model::symbols::Symbol;

use super::{At, Slot, Span, TableAt, Vtable, in_code, section_of};

/// The class (and what it is built within, for a construction vtable) of
/// a table's symbol: `vtable for X`, `construction vtable for X-in-Y`.
pub(super) fn class_of(name: &str) -> Option<(String, Option<String>)> {
    if let Some(class) = name.strip_prefix("vtable for ") {
        return Some((class.to_string(), None));
    }
    let both = name.strip_prefix("construction vtable for ")?;
    let class = both.split_once("-in-").map_or(both, |(class, _)| class);
    Some((class.to_string(), None))
}

/// What the image holds, for reading tables' words.
pub(super) struct Words<'a> {
    /// The slots the loader fills, by address.
    pub slots: &'a [PointerSlot],
    /// Whether the words themselves are pointers too (see
    /// [`turbonop_image::AnyImage::holds_pointers_in_place`]).
    pub in_place: bool,
    /// The imports' names, by the address of the slot each fills.
    pub imports: &'a [(u64, String)],
    /// The bytes of an address.
    pub bytes: &'a dyn Fn(u64, u64) -> Option<Vec<u8>>,
    /// The function a WebAssembly module's function pointer calls (a place
    /// in its table), by place.
    pub functions: &'a [(u64, u64)],
    /// Whether it is a WebAssembly module, whose function pointers are
    /// places in its table.
    pub wasm: bool,
    /// A pointer's width.
    pub width: u8,
    /// Whether an address's low bit says how its code is encoded (ARM's
    /// Thumb).
    pub thumb: bool,
    /// The byte order of its data.
    pub endian: Endian,
}

/// A word of a table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Word {
    /// The address of code.
    Code(u64),
    /// An import's address, by its name.
    Import(String),
    /// Any other address.
    Address(u64),
    /// A number.
    Value(i64),
}

impl Words<'_> {
    /// The unsigned number of `width` bytes at `at`.
    pub(super) fn number(&self, at: u64, width: u64) -> Option<u64> {
        let mut bytes = (self.bytes)(at, width)?;
        if self.endian == Endian::Little {
            bytes.reverse();
        }
        Some(bytes.iter().fold(0, |v, &b| (v << 8) | u64::from(b)))
    }

    /// The name of the import whose address the word at `at` holds.
    pub(super) fn import_at(&self, at: u64) -> Option<&str> {
        let i = self.imports.binary_search_by_key(&at, |i| i.0).ok()?;
        Some(&self.imports[i].1)
    }

    pub(super) fn word(&self, at: u64, sections: &[(String, Span)]) -> Option<Word> {
        let width = u64::from(self.width);
        if let Some(name) = self.import_at(at) {
            return Some(Word::Import(name.to_string()));
        }
        let address = |a: u64| {
            let code = if self.thumb { a & !1 } else { a };
            if in_code(sections, code) {
                Word::Code(code)
            } else {
                Word::Address(a)
            }
        };
        if let Ok(i) = self.slots.binary_search_by_key(&at, |s| s.address) {
            // (An address that isn't known is nothing's here.)
            return Some(self.slots[i].target.map_or(Word::Address(0), address));
        }
        let raw = self.number(at, width)?;
        if self.wasm {
            if raw != 0
                && let Ok(i) = self.functions.binary_search_by_key(&raw, |f| f.0)
            {
                return Some(Word::Code(self.functions[i].1));
            }
        } else if self.in_place
            && let Word::Code(a) = address(raw)
        {
            // (Linked at a fixed address: every pointer is in place.)
            return Some(Word::Code(a));
        }
        Some(Word::Value(self.signed(raw)))
    }

    /// A word's number, of its width.
    fn signed(&self, raw: u64) -> i64 {
        let shift = 64 - 8 * u32::from(self.width.clamp(1, 8));
        (raw << shift).cast_signed() >> shift
    }

    /// The address of data the word at `at` holds: a WebAssembly module's,
    /// of its linear memory.
    fn data_address(&self, at: u64, sections: &[(String, Span)]) -> Option<u64> {
        match self.word(at, sections)? {
            Word::Address(a) if a != 0 => Some(a),
            // (A module's function pointers and addresses look alike.)
            Word::Code(_) | Word::Value(_) if self.wasm => {
                let raw = self.number(at, u64::from(self.width))?;
                turbonop_image::WASM_MEMORY
                    .checked_add(raw)
                    .filter(|_| raw != 0)
            }
            Word::Value(v) if self.in_place => {
                let a = self.number(at, u64::from(self.width))?;
                section_of(sections, a).filter(|_| v != 0).map(|_| a)
            }
            _ => None,
        }
    }

    /// The mangled name of the class whose type information is at `rtti`
    /// (`N4shop5ShapeE`), if one is: the address of its own class's table,
    /// then its name's.
    fn class_name(&self, rtti: u64, sections: &[(String, Span)]) -> Option<String> {
        let own = self.word(rtti, sections)?;
        if !matches!(own, Word::Import(_)) && self.data_address(rtti, sections).is_none() {
            return None;
        }
        // (Apple's sets the top bit of the address of one that isn't unique,
        // to be compared by its text.)
        let at = self.data_address(rtti.checked_add(u64::from(self.width))?, sections)?;
        let at = if self.width == 8 { at & !(1 << 63) } else { at };
        let mut name = String::new();
        for i in 0..MAX_NAME {
            let b = *(self.bytes)(at.checked_add(i)?, 1)?.first()?;
            match b {
                0 => break,
                // (One to compare by its address, not its text.)
                b'*' if i == 0 => {}
                b if b.is_ascii_graphic() => name.push(char::from(b)),
                _ => return None,
            }
        }
        // (By its length; or nested, in a function, or in `std`.)
        name.starts_with(|c: char| c.is_ascii_digit() || matches!(c, 'N' | 'S' | 'Z'))
            .then_some(name)
    }
}

/// The tables of the symbol `t` (of class `class`).
pub(super) fn tables(
    t: &TableAt<'_>,
    class: &str,
    at: &At<'_>,
    sections: &[(String, Span)],
    words: &Words<'_>,
) -> Vec<Vtable> {
    let width = u64::from(words.width);
    let count = t.size / width.max(1);
    let section = section_of(sections, t.addr).map_or_else(String::new, |(n, _)| n.clone());
    let mut out: Vec<Vtable> = Vec::new();
    // The two words before the table: to the whole object, and its RTTI.
    let mut before: [Option<Word>; 2] = [None, None];
    let mut current: Option<Vtable> = None;
    let mut rtti = None;
    for i in 0..count {
        let Some(here) = t.addr.checked_add(i * width) else {
            break;
        };
        // (A hostile image's symbol can claim any size: the bytes end it.)
        let Some(word) = words.word(here, sections) else {
            break;
        };
        let (target, names, own) = match &word {
            Word::Code(target) => {
                let (names, own) = at.names(*target, class);
                (*target, names, own)
            }
            Word::Import(name) if i >= 2 => (0, [name.clone()].into(), [].into()),
            _ => {
                out.extend(current.take());
                before = [before[1].take(), Some(word)];
                continue;
            }
        };
        let table = current.get_or_insert_with(|| {
            let offset = match before[0] {
                Some(Word::Value(v)) => v,
                _ => 0,
            };
            if rtti.is_none()
                && let Some(Word::Address(a)) = before[1]
            {
                rtti = Some(a);
            }
            Vtable {
                name: t.name.to_string(),
                aliases: Vec::new(),
                class: class.to_string(),
                for_base: (offset < 0).then(|| {
                    let offset = offset.unsigned_abs();
                    rtti.and_then(|r| base_at(r, offset, at, sections, words))
                        .unwrap_or_else(|| format!("the base at +{offset:#x}"))
                }),
                rva: here,
                section: section.clone(),
                sized: true,
                by_rtti: false,
                by_use: false,
                object: None,
                slots: Vec::new(),
            }
        });
        table.slots.push(Slot {
            offset: here - table.rva,
            target,
            names,
            own,
        });
    }
    out.extend(current);
    out
}

/// The longest name of a class read.
const MAX_NAME: u64 = 1 << 14;

/// The class whose type information is at `rtti`, demangled, if one is.
fn class_at(
    rtti: u64,
    sections: &[(String, Span)],
    words: &Words<'_>,
    demangler: &mut Demangler,
) -> Option<String> {
    let name = words.class_name(rtti, sections)?;
    let mut out = String::new();
    demangler
        .demangle_into(&format!("_ZTS{name}"), &mut out)
        .then_some(())?;
    out.strip_prefix("typeinfo name for ").map(str::to_string)
}

/// The tables none of `named` is: each of `pointers` (its data's: where
/// each is, and what it points to) to a class's type information, with the
/// offset to the whole object before it and a function after it, is the
/// start of one. (One of a class with no type information, `-fno-rtti`'s,
/// nothing tells from any other data.)
pub(super) fn unnamed(
    pointers: &[(u64, u64)],
    named: &[Vtable],
    at: &At<'_>,
    sections: &[(String, Span)],
    words: &Words<'_>,
) -> Vec<Vtable> {
    /// The farthest a base is from the start of its object, about.
    const FARTHEST: i64 = 1 << 24;
    let width = u64::from(words.width);
    let known: Set<u64> = named.iter().map(|t| t.rva).collect();
    let mut demangler = Demangler::new();
    let mut classes: Map<u64, Option<String>> = Map::default();
    let function = |at: u64| match words.word(at, sections)? {
        Word::Code(target) => Some((target, None)),
        // (Of data's, a type information's own table is one.)
        Word::Import(name) if !name.starts_with("vtable for ") => Some((0, Some(name))),
        _ => None,
    };
    let mut out = Vec::new();
    for &(slot, rtti) in pointers {
        let (Some(start), Some(top)) = (slot.checked_add(width), slot.checked_sub(width)) else {
            continue;
        };
        if known.contains(&start) || function(start).is_none() {
            continue;
        }
        let offset = match words.word(top, sections) {
            Some(Word::Value(v)) if v <= 0 && v > -FARTHEST && v % 4 == 0 => v.unsigned_abs(),
            _ => continue,
        };
        let class = classes
            .entry(rtti)
            .or_insert_with(|| class_at(rtti, sections, words, &mut demangler));
        let Some(class) = class.clone() else {
            continue;
        };
        let mut slots = Vec::new();
        let mut here = start;
        while let Some((target, import)) = function(here) {
            let (names, own) = match import {
                Some(name) => ([name].into(), [].into()),
                None => at.names(target, &class),
            };
            slots.push(Slot {
                offset: here - start,
                target,
                names,
                own,
            });
            let Some(next) = here.checked_add(width) else {
                break;
            };
            here = next;
        }
        out.push(Vtable {
            name: format!("vtable for {class}"),
            aliases: Vec::new(),
            for_base: (offset > 0).then(|| {
                base_at(rtti, offset, at, sections, words)
                    .unwrap_or_else(|| format!("the base at +{offset:#x}"))
            }),
            class,
            rva: start,
            section: section_of(sections, start).map_or_else(String::new, |(n, _)| n.clone()),
            sized: false,
            by_rtti: true,
            by_use: false,
            object: None,
            slots,
        });
    }
    out
}

/// The most bases read of one class.
const MAX_BASES: u64 = 4096;

/// The base at `offset` in the class whose type information is at `rtti`:
/// of its direct bases (`__vmi_class_type_info`'s), by its own type
/// information's symbol, or the name in it. (A base's own base isn't found:
/// a class's direct base is named only when it is exactly there.)
fn base_at(
    rtti: u64,
    offset: u64,
    at: &At<'_>,
    sections: &[(String, Span)],
    words: &Words<'_>,
) -> Option<String> {
    let width = u64::from(words.width);
    // Its own vtable's address, its name, then flags and a count (32 bits
    // each), and for each base its type information and a word of its
    // offset (from bit 8) and flags (bit 0: virtual).
    let count = words.number(rtti + 2 * width + 4, 4)?;
    let first = rtti + 2 * width + 8;
    (0..count.min(MAX_BASES)).find_map(|i| {
        let entry = first + 2 * width * i;
        let Word::Value(flags) = words.word(entry + width, sections)? else {
            return None;
        };
        if flags & 1 != 0 || u64::try_from(flags >> 8) != Ok(offset) {
            return None;
        }
        let base = words.data_address(entry, sections)?;
        at.symbols(base)
            .find_map(|s: &Symbol| s.name.strip_prefix("typeinfo for ").map(str::to_string))
            .or_else(|| class_at(base, sections, words, &mut Demangler::new()))
    })
}
