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
//! relocations, or in an image that has none, by its value. Null words
//! between the type information and a function, or two functions, are places
//! left null: an abstract class's destructors (GCC's), or a pure virtual
//! function nothing defines, in a static program. (Another table's header
//! has type information between; before the first function of a table without
//! any, they can't be told from offsets, and aren't listed.)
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

    /// How many null words are at `at`, before a function (0 if something
    /// else is after them).
    fn nulls(&self, at: u64, sections: &[(String, Span)]) -> u64 {
        /// The most places in a row left null.
        const MOST: u64 = 1 << 10;
        let mut count = 0;
        while count < MOST {
            let here = at.checked_add(count * u64::from(self.width));
            match here.and_then(|here| self.word(here, sections)) {
                Some(Word::Value(0)) => count += 1,
                Some(Word::Code(_)) => return count,
                Some(Word::Import(name)) if !is_abi_table(&name) => return count,
                _ => return 0,
            }
        }
        0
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

/// Whether the import `name` is the table of a type information's own class.
fn is_abi_table(name: &str) -> bool {
    name.starts_with("vtable for ")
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
    // How many of the next words are places left null.
    let mut nulls = 0;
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
            Word::Value(0)
                if nulls > 0
                    || matches!(before[1], Some(Word::Address(_))) && current.is_none()
                    || current.is_some() =>
            {
                if nulls == 0 {
                    nulls = words.nulls(here, sections).min(count - i);
                }
                if nulls == 0 {
                    out.extend(current.take());
                    before = [before[1].take(), Some(word)];
                    continue;
                }
                nulls -= 1;
                (0, [].into(), [].into())
            }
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
/// start of one, which ends before the next of `taken`, the addresses that
/// code or data has, if they are known. (One of a class with no type information, `-fno-rtti`'s,
/// nothing tells from any other data.)
pub(super) fn unnamed(
    pointers: &[(u64, u64)],
    taken: &[u64],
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
        Word::Import(name) if !is_abi_table(&name) => Some((0, Some(name))),
        _ => None,
    };
    let mut out = Vec::new();
    for &(slot, rtti) in pointers {
        let (Some(start), Some(top)) = (slot.checked_add(width), slot.checked_sub(width)) else {
            continue;
        };
        let end = taken.get(taken.partition_point(|&a| a <= start));
        let end = end.copied().unwrap_or(u64::MAX);
        // The places left null at `at`: before a function of this table.
        let nulls = |at: u64| {
            let nulls = words.nulls(at, sections);
            let function = at.saturating_add(nulls * width);
            if function < end { nulls } else { 0 }
        };
        let first = start.saturating_add(nulls(start) * width);
        if known.contains(&start) || known.contains(&first) || function(first).is_none() {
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
        let mut left = nulls(start);
        while here < end {
            // (Past its functions, only destructors' two: more may be
            // padding, before what nothing refers to.)
            if left == 0 && !slots.is_empty() && !taken.is_empty() {
                left = Some(nulls(here)).filter(|&n| n == 2).unwrap_or(0);
            }
            let (target, names, own) = if left > 0 {
                left -= 1;
                (0, [].into(), [].into())
            } else {
                match function(here) {
                    Some((_, Some(name))) => (0, [name].into(), [].into()),
                    Some((target, None)) => {
                        let (names, own) = at.names(target, &class);
                        (target, names, own)
                    }
                    None => break,
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use turbonop_program_model::Size;
    use turbonop_program_model::symbols::SymbolKind;

    const TABLES: u64 = 0x2000;

    /// The tables of data that holds `held`, a word each (0, or an address),
    /// from [`TABLES`] on: by `size` bytes of a symbol, and, with none, by
    /// type information, where `taken` has addresses. Each: where it is, and
    /// its functions (0 for a place left null).
    fn found(held: &[u64], taken: &[u64]) -> [Vec<(u64, Vec<u64>)>; 2] {
        let span = |addr, executable| Span {
            addr,
            size: 0x1000,
            executable,
        };
        let sections = [
            (".text".into(), span(0x1000, true)),
            (".data".into(), span(TABLES, false)),
        ];
        let slots: Vec<PointerSlot> = (0..)
            .map(|i| TABLES + 8 * i)
            .zip(held)
            .filter(|s| *s.1 != 0)
            .map(|(address, &to)| PointerSlot {
                address,
                width: 8,
                target: Some(to),
            })
            .collect();
        // (After them, a type information's name.)
        let bytes = |at: u64, n: u64| {
            let mut data = vec![0; 8 * held.len()];
            data.resize(0x800, 0);
            data.extend(b"1A\0");
            data.resize(0x1000, 0);
            let from = usize::try_from(at.checked_sub(TABLES)?).ok()?;
            let to = from.checked_add(usize::try_from(n).ok()?)?;
            data.get(from..to).map(<[u8]>::to_vec)
        };
        let words = Words {
            slots: &slots,
            in_place: false,
            imports: &[],
            bytes: &bytes,
            functions: &[],
            wasm: false,
            width: 8,
            thumb: false,
            endian: Endian::Little,
        };
        let size = 8 * held.len() as u64;
        let table = Symbol {
            addr: TABLES,
            size: Size {
                file: size,
                vm: size,
            },
            kind: SymbolKind::Data,
            folded: false,
            name: "vtable for A".into(),
            compiland: None,
            file_static: false,
        };
        let symbols = [table];
        let at = At::new(&symbols);
        let t = TableAt {
            addr: TABLES,
            folded: false,
            name: "vtable for A",
            size,
            by_rtti: false,
        };
        let pointers: Vec<(u64, u64)> = slots
            .iter()
            .filter_map(|s| Some((s.address, s.target?)))
            .collect();
        [
            tables(&t, "A", &at, &sections, &words),
            unnamed(&pointers, taken, &[], &at, &sections, &words),
        ]
        .map(|all| {
            all.iter()
                .map(|t| (t.rva, t.slots.iter().map(|s| s.target).collect()))
                .collect()
        })
    }

    /// Type information, and its class's name, where `found` has them.
    const INFO: u64 = TABLES + 8 * 10;
    const NAME: u64 = TABLES + 0x800;

    /// GCC leaves an abstract class's destructors null: they are places in
    /// its table all the same, before its functions, or among them.
    #[test]
    fn destructors_left_null() {
        let [f, g] = [0x1010, 0x1020];
        for (places, functions) in [
            ([0, 0, f, g], vec![0, 0, f, g]),
            ([f, 0, 0, g], vec![f, 0, 0, g]),
            ([f, g, 0, 0], vec![f, g]),
        ] {
            let [a, b, c, d] = places;
            let held = [0, INFO, a, b, c, d, 0, 0, 0, 0, INFO, NAME];
            let expected = vec![(TABLES + 16, functions)];
            // (What is after it in memory has an address of its own.)
            let taken = [TABLES + 16, INFO, NAME];
            assert_eq!(found(&held, &taken), [expected.clone(), expected]);
        }
    }

    /// A second table's header, between two tables' functions, is none of
    /// either's.
    #[test]
    fn two_tables_of_a_class() {
        let [f, g] = [0x1010, 0x1020];
        let held = [0, INFO, f, 0, INFO, 0, 0, g, 0, 0, INFO, NAME];
        let expected = vec![(TABLES + 16, vec![f]), (TABLES + 40, vec![0, 0, g])];
        assert_eq!(found(&held, &[]), [expected.clone(), expected]);
    }

    /// A stripped image's table ends where code has the address of what is
    /// after it, though that is of functions too.
    #[test]
    fn functions_after_a_table() {
        let [f, g] = [0x1010, 0x1020];
        let held = [0, INFO, f, g, f, f, 0, 0, 0, 0, INFO, NAME];
        let [_, unbounded] = found(&held, &[]);
        assert_eq!(unbounded, [(TABLES + 16, vec![f, g, f, f])]);
        let [_, bounded] = found(&held, &[TABLES + 32]);
        assert_eq!(bounded, [(TABLES + 16, vec![f, g])]);
    }
}
