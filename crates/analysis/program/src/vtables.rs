//! The virtual function tables of a program (MSVC's `` `vftable' ``s, and
//! the Itanium C++ ABI's `vtable for X`: see [`itanium`]; and Rust's trait
//! objects': see [`rust`]; and the method tables of what .NET compiled ahead
//! of time: see [`native_aot`]): each one's slots, in order, and the functions
//! they point to, by name.
//!
//! MSVC's: the slots are the pointer slots the image's base relocations name, so a
//! table is read without its type: from public symbols alone (a stripped
//! PDB's, as Microsoft's symbol server serves), where a table's symbol has
//! no size. Its length is then inferred: the slots that follow it, one
//! after another, each holding an address in code, up to the next table
//! (or another COM object's `QueryInterface`, which starts a table).
//!
//! With RTTI (MSVC's `/GR`), the slot before each table points to its
//! class's Complete Object Locator, whose type descriptor names the class
//! (and, for a table of a base other than the first, the class hierarchy
//! says which base): so a table with no symbol of its own (a lambda's
//! `std::function`'s, whose names a stripped PDB leaves out) is found and
//! named by its RTTI, and a table before it ends there. Without RTTI, a
//! table ends where something else has its address taken: a class's
//! constructors take its table's (and an object initialized in the image
//! holds it), and nothing takes that of a slot inside one. A table with no
//! symbol that nothing refers to, right after one, is read as more of it.
//! (With no symbols and no RTTI, what code stores in objects, or data
//! points to, is likely a table: see [`stored`].)
//!
//! Identical functions folded into one (`/OPT:ICF`) leave a slot with
//! several names. Names of the table's own class come first; when more than
//! one of them is left, the slot is one of them, and which one the image
//! doesn't say.

use std::cell::RefCell;
use std::sync::Arc;

use turbonop_hash::{Map, Set};
use turbonop_program_model::Size;
use turbonop_program_model::symbols::{Symbol, SymbolKind};

use turbonop_image::{AnyImage, Arch, ImageView, PointerSlot};

use crate::Program;

mod itanium;
mod native_aot;
mod rust;
mod spelling;
mod stored;

/// A virtual function table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vtable {
    /// Its symbol's name (``const CC2::XObjHandler10::`vftable' ``).
    pub name: String,
    /// Other names of the same table (tables folded into it).
    pub aliases: Vec<String>,
    /// The class whose table it is (`CC2::XObjHandler10`), and, for a
    /// class with more than one, the base it is for (`IObjFile2`).
    pub class: String,
    /// For a class with more than one table: the base this one is for. For
    /// a Rust type: the trait, if its name says.
    pub for_base: Option<String>,
    /// Its address, in the image's convention (an RVA for PE).
    pub rva: u64,
    /// The section it is in.
    pub section: String,
    /// Whether its length is the debug information's (else inferred).
    pub sized: bool,
    /// Whether it was found by its RTTI (no symbol names it), and named
    /// for its class's type descriptor.
    pub by_rtti: bool,
    /// Whether it was found only by its use, code storing its address (as a
    /// constructor stores its class's) or data holding it: likely a table, of a class nothing
    /// names ([`Vtable::class`] is empty).
    pub by_use: bool,
    /// What a Rust type's table says of its objects.
    pub object: Option<Object>,
    /// Its slots, in order.
    pub slots: Vec<Slot>,
}

/// What the table of a Rust trait object says of the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Object {
    /// Its size.
    pub size: u64,
    /// Its alignment.
    pub align: u64,
    /// Whether there is anything to drop (which the first slot then does).
    pub drops: bool,
}

/// One slot of a table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    /// From the start of the table.
    pub offset: u64,
    /// The address it holds (in the image's convention: an RVA for PE); 0
    /// for none (an import's, or with no names a place left null: a method
    /// that a Rust object can't have, or an abstract class's destructor).
    pub target: u64,
    /// Every name of what is there. (The slots that hold one address share
    /// them: a program can have thousands of functions with nothing in
    /// them, folded into one, in thousands of slots.)
    pub names: Arc<[String]>,
    /// Those of them of the table's class.
    pub own: Arc<[String]>,
}

impl Slot {
    /// The one name the slot certainly has, if the image says.
    pub fn name(&self) -> Option<&str> {
        match (&*self.own, &*self.names) {
            ([name], _) | ([], [name]) => Some(name),
            _ => None,
        }
    }
}

/// The class a table's name is of, and the base it is for: ``const
/// A::B::`vftable'{for `C'} `` is `A::B`'s, for `C`.
pub fn class_of(name: &str) -> Option<(String, Option<String>)> {
    if let Some(itanium) = itanium::class_of(name) {
        return Some(itanium);
    }
    if let Some(rust) = rust::class_of(name) {
        return Some(rust);
    }
    let name = name.strip_prefix("const ").unwrap_or(name);
    let at = name.find("::`vftable'")?;
    let class = name[..at].to_string();
    let rest = &name[at + "::`vftable'".len()..];
    let base = rest
        .strip_prefix("{for `")
        .and_then(|r| r.strip_suffix("'}"))
        .map(str::to_string);
    Some((class, base))
}

/// Whether `name` (a function's, demangled) is a member of the class whose
/// name, and `::`, `class` is.
fn is_member(name: &str, class: &str) -> bool {
    name.match_indices(class).any(|(i, _)| {
        // Preceded by a space, a backtick, or nothing: `A::B::f`, not
        // `XA::B::f`; and not a template argument's (`<A::B::f>`).
        let before = name[..i].chars().last();
        let qualified = matches!(before, None | Some(' ' | '`' | '*' | '&'));
        let head = &name[..i];
        let open = head.matches('<').count();
        qualified && open <= head.matches('>').count()
    })
}

/// Whether `name` is a COM `QueryInterface` (or an adjustor thunk to one).
fn is_query_interface(name: &str) -> bool {
    name.contains("::QueryInterface(") || name.contains("::QueryInterface`adjustor")
}

/// A section, for telling code from data.
#[derive(Clone, Copy, Debug)]
pub struct Span {
    /// Where it starts.
    pub addr: u64,
    /// Its size (in memory, or in the file if more).
    pub size: u64,
    /// Whether it holds code.
    pub executable: bool,
}

/// The section `addr` is in.
fn section_of(sections: &[(String, Span)], addr: u64) -> Option<&(String, Span)> {
    sections
        .iter()
        .find(|(_, s)| addr >= s.addr && addr - s.addr < s.size.max(1))
}

/// Whether `addr` is in a section of code.
fn in_code(sections: &[(String, Span)], addr: u64) -> bool {
    section_of(sections, addr).is_some_and(|(_, s)| s.executable)
}

/// Names, by the address of what has them.
type Names = Map<u64, Arc<[String]>>;

/// A class whose members are asked for: its name and `::`, and the same as a
/// PDB's functions have it, if that is another.
#[derive(Default)]
struct Class {
    name: String,
    recorded: Option<String>,
}

/// Every symbol (folded ones too), by address.
struct At<'a> {
    symbols: Vec<(u64, &'a Symbol)>,
    /// The names of the code at the addresses asked for so far.
    names: RefCell<Names>,
    /// The last class asked for, and its names among those.
    own: RefCell<(Class, Names)>,
}

impl<'a> At<'a> {
    fn new(symbols: &'a [Symbol]) -> Self {
        let mut at: Vec<(u64, &Symbol)> = symbols.iter().map(|s| (s.addr, s)).collect();
        at.sort_by_key(|(a, s)| (*a, s.folded));
        Self {
            symbols: at,
            names: RefCell::default(),
            own: RefCell::default(),
        }
    }

    /// Those at `addr`.
    fn symbols(&self, addr: u64) -> impl Iterator<Item = &'a Symbol> {
        let first = self.symbols.partition_point(|(a, _)| *a < addr);
        self.symbols[first..]
            .iter()
            .take_while(move |(a, _)| *a == addr)
            .map(|(_, s)| *s)
    }

    /// The names of the code at `target`, and those of them of `class`.
    fn names(&self, target: u64, class: &str) -> (Arc<[String]>, Arc<[String]>) {
        let mut known = self.names.borrow_mut();
        let names = known.entry(target).or_insert_with(|| self.code(target));
        let mut own = self.own.borrow_mut();
        if own.0.name.strip_suffix("::") != Some(class) {
            let recorded = format!("{}::", spelling::recorded(class));
            let name = format!("{class}::");
            let recorded = (recorded != name).then_some(recorded);
            *own = (Class { name, recorded }, Map::default());
        }
        let (class, known) = &mut *own;
        let own = known.entry(target).or_insert_with(|| {
            let of = |class: &str| -> Arc<[String]> {
                let own = names.iter().filter(|n| is_member(n, class));
                own.cloned().collect()
            };
            match &class.recorded {
                Some(recorded) if of(&class.name).is_empty() => of(recorded),
                _ => of(&class.name),
            }
        });
        (names.clone(), own.clone())
    }

    /// The names of the code at `target`, each once.
    fn code(&self, target: u64) -> Arc<[String]> {
        let mut seen = Set::default();
        self.symbols(target)
            .filter(|s| {
                matches!(
                    s.kind,
                    SymbolKind::Function
                        | SymbolKind::PrimaryBlock
                        | SymbolKind::Thunk
                        | SymbolKind::Public
                        | SymbolKind::Inferred
                )
            })
            .filter(|s| seen.insert(s.name.as_str()))
            .map(|s| s.name.clone())
            .collect()
    }
}

/// Whether a symbol's kind can be a table's.
fn is_table_kind(kind: SymbolKind) -> bool {
    matches!(kind, SymbolKind::Data | SymbolKind::Public)
}

/// A table its RTTI names: where it starts, and its name (as a public
/// symbol's, ``const X::`vftable'{for `B'}``).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RttiTable {
    /// Where it starts (the slot after its locator's).
    pub addr: u64,
    /// Its name, as its public symbol's would be.
    pub name: String,
}

/// `image`'s code, function by function (as `symbols` say where each
/// starts): where each piece is, and its bytes.
fn code_pieces<'a>(
    image: &'a AnyImage<'_>,
    symbols: &[Symbol],
    sections: &[(String, Span)],
) -> Vec<(u64, &'a [u8])> {
    let mut starts: Vec<u64> = sections
        .iter()
        .filter(|(_, s)| s.executable)
        .flat_map(|(_, s)| [s.addr, s.addr.saturating_add(s.size)])
        .chain(
            symbols
                .iter()
                .map(|s| s.addr)
                .filter(|&a| in_code(sections, a)),
        )
        .collect();
    starts.sort_unstable();
    starts.dedup();
    let held = image.sections();
    // (What the file holds of it: a section's code ends before its last
    // page does.)
    let code = |at: u64, size: u64| {
        let of = held
            .iter()
            .find(|s| at >= s.address && at - s.address < s.vm_size)?;
        let from = usize::try_from(at - of.address).ok()?;
        let held = image.section_data(of)?.get(from..)?;
        Some(&held[..held.len().min(usize::try_from(size).ok()?)])
    };
    starts
        .windows(2)
        .filter(|w| in_code(sections, w[0]))
        .filter_map(|w| Some((w[0], code(w[0], w[1] - w[0])?)))
        .collect()
}

/// Those of `slots` whose addresses a PE image's code has (`addresses`:
/// [`stored::addresses`]), or its data holds: where a table, or whatever
/// else has pointers, starts.
fn taken(addresses: &[(u64, bool)], slots: &[PointerSlot]) -> Vec<u64> {
    let is_slot = |at: &u64| slots.binary_search_by_key(at, |s| s.address).is_ok();
    // (Among them 32-bit x86 code's, whose instructions hold addresses.)
    let mut out: Vec<u64> = slots
        .iter()
        .filter_map(|s| s.target)
        // (What code only stores may be computed.)
        .chain(addresses.iter().filter(|a| !a.1).map(|a| a.0))
        .filter(is_slot)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The tables among `symbols`, their slots read from `slots` (sorted by
/// address), code told by `sections`; and those of `rtti` that no symbol
/// names. One of no known size ends before the next of `taken`, where
/// something else starts ([`taken`]). Without `words`, MSVC's tables only.
fn find(
    symbols: &[Symbol],
    slots: &[PointerSlot],
    sections: &[(String, Span)],
    rtti: &[RttiTable],
    taken: &[u64],
    words: Option<&itanium::Words<'_>>,
) -> Vec<Vtable> {
    // Every name at each address (folded ones too), for naming targets.
    let at = At::new(symbols);
    // Where symbols start (any of them), for bounding unsized tables.
    // (A table its RTTI names starts where it does.)
    let mut starts: Vec<u64> = symbols
        .iter()
        .filter(|s| !s.folded)
        .map(|s| s.addr)
        .chain(rtti.iter().map(|t| t.addr))
        .chain(taken.iter().copied())
        .collect();
    starts.sort_unstable();
    starts.dedup();

    // The tables, one per address: the unfolded name, the rest aliases;
    // and those only their RTTI names (with no size).
    let mut tables: Vec<TableAt<'_>> = symbols
        .iter()
        .filter(|s| is_table_kind(s.kind) && class_of(&s.name).is_some())
        .map(|s| TableAt {
            addr: s.addr,
            folded: s.folded,
            name: &s.name,
            size: s.size.vm.max(s.size.file),
            by_rtti: false,
        })
        .collect();
    tables.sort_by(|a, b| (a.addr, a.folded, a.name).cmp(&(b.addr, b.folded, b.name)));
    let unnamed: Vec<TableAt<'_>> = rtti
        .iter()
        .filter(|t| tables.binary_search_by_key(&t.addr, |n| n.addr).is_err())
        .map(|t| TableAt {
            addr: t.addr,
            folded: false,
            name: &t.name,
            size: 0,
            by_rtti: true,
        })
        .collect();
    tables.extend(unnamed);
    tables.sort_by(|a, b| (a.addr, a.folded, a.name).cmp(&(b.addr, b.folded, b.name)));
    let mut out: Vec<Vtable> = Vec::new();
    // Where the last symbol's tables start in `out`, and its address.
    let mut last: Option<(u64, usize)> = None;
    for t in tables {
        if let Some((addr, first)) = last
            && addr == t.addr
        {
            for v in &mut out[first..] {
                v.aliases.push(t.name.to_string());
            }
            continue;
        }
        last = Some((t.addr, out.len()));
        let Some((class, for_base)) = class_of(t.name) else {
            continue;
        };
        if itanium::class_of(t.name).is_some() {
            if let Some(words) = words {
                out.extend(itanium::tables(&t, &class, &at, sections, words));
            }
            continue;
        }
        if rust::class_of(t.name).is_some() {
            if let Some(words) = words {
                out.push(rust::table(&t, class, for_base, &at, sections, words));
            }
            continue;
        }
        let size = t.size;
        let sized = size > 0;
        let section = section_of(sections, t.addr);
        let end = if sized {
            t.addr.saturating_add(size)
        } else {
            // The next symbol, else the section's end.
            let next = starts.partition_point(|&a| a <= t.addr);
            let section_end = section.map_or(u64::MAX, |(_, s)| s.addr.saturating_add(s.size));
            starts
                .get(next)
                .copied()
                .unwrap_or(u64::MAX)
                .min(section_end)
        };
        let mut found = Vec::new();
        let mut expect = t.addr;
        for slot in &slots[slots.partition_point(|p| p.address < t.addr)..] {
            let w = u64::from(slot.width);
            if slot.address != expect || slot.address.saturating_add(w) > end {
                break;
            }
            let import = words.and_then(|w| w.import_at(slot.address));
            if let Some(name) = import {
                // (An object's, of what it doesn't define: `_purecall`.)
                expect += w;
                found.push(Slot {
                    offset: slot.address - t.addr,
                    target: 0,
                    names: Arc::new([name.to_string()]),
                    own: Arc::new([]),
                });
                continue;
            }
            let Some(target) = slot.target else { break };
            if !in_code(sections, target) {
                break;
            }
            expect += w;
            let (names, own) = at.names(target, &class);
            // An inferred table ends where another begins: a COM object's
            // `QueryInterface` is always its table's first slot.
            if !sized && !found.is_empty() && names.iter().any(|n| is_query_interface(n)) {
                break;
            }
            found.push(Slot {
                offset: slot.address - t.addr,
                target,
                names,
                own,
            });
        }
        out.push(Vtable {
            name: t.name.to_string(),
            aliases: Vec::new(),
            class,
            for_base,
            rva: t.addr,
            section: section.map(|(n, _)| n.clone()).unwrap_or_default(),
            sized,
            by_rtti: t.by_rtti,
            by_use: false,
            object: None,
            slots: found,
        });
    }
    out
}

/// A table's symbol (or RTTI's name for it), as [`find`] reads it.
struct TableAt<'a> {
    addr: u64,
    folded: bool,
    name: &'a str,
    size: u64,
    by_rtti: bool,
}

/// The tables `image`'s RTTI names (MSVC's, a PE image's): each slot of
/// `slots` that points to a Complete Object Locator starts one, right
/// after it, named for the locator's class (and, for a table of a base
/// other than the first, that base: the first in the class's hierarchy at
/// the locator's offset).
pub fn rtti_tables(image: &AnyImage<'_>, slots: &[PointerSlot]) -> Vec<RttiTable> {
    let Some(pe) = image.pe() else {
        return Vec::new();
    };
    let wide = pe.optional_header().is_64();
    let base = image.image_base();
    let mut demangler = turbonop_demangle::Demangler::new();
    let mut out = Vec::new();
    for slot in slots {
        let Some(at) = slot.target else { continue };
        if u64::from(slot.width) != if wide { 8 } else { 4 } {
            continue;
        }
        let Some(col) = locator(image, at, wide, base) else {
            continue;
        };
        let Some(class) = type_name(image, col.type_descriptor, wide) else {
            continue;
        };
        let mut decorated = format!("??_7{}6B", &class[4..]);
        if col.offset != 0
            && let Some(b) = base_at(image, col.hierarchy, col.offset, wide, base)
                .and_then(|td| type_name(image, td, wide))
        {
            decorated.push_str(&b[4..]);
        }
        decorated.push('@');
        let Some(name) = demangler.demangle(&decorated, turbonop_demangle::msvc::flags::NO_PTR64)
        else {
            continue;
        };
        out.push(RttiTable {
            addr: slot.address.saturating_add(u64::from(slot.width)),
            name,
        });
    }
    out.sort_by_key(|t| t.addr);
    out
}

/// A Complete Object Locator's offset (of the table's subobject in the
/// complete object), type descriptor, and class hierarchy (RVAs).
struct Locator {
    offset: u32,
    type_descriptor: u64,
    hierarchy: u64,
}

/// `N` little-endian `u32`s of `image` at `at`.
fn words<const N: usize>(image: &AnyImage<'_>, at: u64) -> Option<[u32; N]> {
    let b = image.bytes_at(at, 4 * N as u64)?;
    let mut w = [0u32; N];
    for (w, c) in w.iter_mut().zip(b.as_chunks::<4>().0) {
        *w = u32::from_le_bytes(*c);
    }
    Some(w)
}

/// An address an RTTI structure holds, as an RVA: a 64-bit image's are
/// RVAs already; a 32-bit image's are addresses, less the image base.
fn rva_of(v: u32, wide: bool, base: u64) -> Option<u64> {
    if wide {
        Some(u64::from(v))
    } else {
        u64::from(v).checked_sub(base)
    }
}

/// The Complete Object Locator at `at`, if one is: signature 1 (64-bit,
/// its own RVA last) or 0 (32-bit).
fn locator(image: &AnyImage<'_>, at: u64, wide: bool, base: u64) -> Option<Locator> {
    let [signature, offset, _cd_offset, td, chd, own] = if wide {
        words::<6>(image, at)?
    } else {
        let [a, b, c, d, e] = words::<5>(image, at)?;
        [a, b, c, d, e, 0]
    };
    if signature != u32::from(wide) || (wide && u64::from(own) != at) {
        return None;
    }
    Some(Locator {
        offset,
        type_descriptor: rva_of(td, wide, base)?,
        hierarchy: rva_of(chd, wide, base)?,
    })
}

/// A type descriptor's decorated name (`.?AVSquare@@`), if it has one.
fn type_name(image: &AnyImage<'_>, td: u64, wide: bool) -> Option<String> {
    let at = td + if wide { 16 } else { 8 };
    // (Up to its NUL: names are short.)
    let mut name = Vec::new();
    for i in 0..4096 {
        let &b = image.bytes_at(at + i, 1)?.first()?;
        if b == 0 {
            break;
        }
        name.push(b);
    }
    let name = String::from_utf8(name).ok()?;
    (name.starts_with(".?A") && name.len() > 4).then_some(name)
}

/// The type descriptor of the first base in the class hierarchy at `chd`
/// at `offset` in the complete object (not a virtual base: the hierarchy
/// doesn't place those).
fn base_at(image: &AnyImage<'_>, chd: u64, offset: u32, wide: bool, base: u64) -> Option<u64> {
    let [_signature, _attributes, count, array] = words::<4>(image, chd)?;
    let array = rva_of(array, wide, base)?;
    // (The first entry is the class itself.)
    for i in 1..count.min(4096) {
        let [bcd] = words::<1>(image, array + 4 * u64::from(i))?;
        let bcd = rva_of(bcd, wide, base)?;
        let [td, _contained, mdisp, pdisp, _vdisp] = words::<5>(image, bcd)?;
        if mdisp == offset && pdisp == u32::MAX {
            return rva_of(td, wide, base);
        }
    }
    None
}

impl Program<'_> {
    /// Its virtual function tables, by address.
    ///
    /// # Errors
    ///
    /// If the debug information is damaged.
    pub fn vtables(&self) -> Result<Vec<Vtable>, crate::Error> {
        let symbols = self.symbols()?;
        let model = self.model()?;
        let sections: Vec<(String, Span)> = model
            .sections
            .iter()
            .map(|s| {
                (
                    s.name.clone(),
                    Span {
                        addr: s.addr,
                        size: s.size.vm.max(s.size.file),
                        executable: s.executable(),
                    },
                )
            })
            .collect();
        let mut slots = self.image.pointer_slots();
        slots.sort_by_key(|p| p.address);
        let rtti = rtti_tables(&self.image, &slots);
        let arch = self.image.arch();
        let words = itanium::Words {
            slots: &slots,
            in_place: self.image.holds_pointers_in_place(&slots),
            imports: &self.import_names(),
            bytes: &|at, n| self.image.bytes_at(at, n).map(<[u8]>::to_vec),
            functions: &self.image.function_table(),
            wasm: self.image.wasm().is_some(),
            width: arch.pointer_size().unwrap_or(8),
            thumb: arch == Arch::Arm,
            endian: self.image.endian(),
        };
        let unsized_table = |s: &Symbol| {
            is_table_kind(s.kind) && s.size == Size::default() && class_of(&s.name).is_some()
        };
        // What code has the address of: where what no symbol names starts, a
        // stripped image's tables among it.
        let by_use = self.debug.is_none() && self.debug.native_aot().is_none() && !words.wasm;
        let bounds =
            self.image.pe().is_some() && (!rtti.is_empty() || symbols.iter().any(unsized_table));
        let addresses = if by_use || bounds {
            let pieces = code_pieces(&self.image, symbols, &sections);
            let mode = turbonop_listing::disasm::code_mode(&self.image);
            stored::addresses(&self.image, mode, &pieces, &slots)
        } else {
            Vec::new()
        };
        let taken = if bounds {
            taken(&addresses, &slots)
        } else {
            Vec::new()
        };
        let mut out = find(symbols, &slots, &sections, &rtti, &taken, Some(&words));
        // Those of the Itanium ABI, and Rust's, that no symbol names. (Where its data's
        // pointers are: as its relocations say, or, in one linked in place,
        // as its words do.)
        let words_at = |to: &dyn Fn(u64) -> Option<u64>| {
            let sections = &model.sections;
            turbonop_program_model::data::data_words(
                &self.image,
                sections,
                u64::from(words.width),
                to,
            )
        };
        let pointers = if words.wasm {
            words_at(&|v| {
                (v != 0)
                    .then(|| turbonop_image::WASM_MEMORY.checked_add(v))
                    .flatten()
            })
        } else if words.in_place && self.image.elf().is_some() {
            words_at(&Some)
        } else {
            slots
                .iter()
                .filter_map(|s| Some((s.address, s.target?)))
                .collect()
        };
        let at = At::new(symbols);
        // (Of a stripped image, those say where a table ends, if nothing names
        // what is after it.)
        let held = if by_use {
            stored::taken(&addresses, &pointers)
        } else {
            Vec::new()
        };
        let mut unnamed = itanium::unnamed(&pointers, &held, &out, &at, &sections, &words);
        // (A module's function pointers are places in its table, and so
        // are its data's words that hold them.)
        let functions: Vec<(u64, u64)>;
        let functions = if words.wasm {
            functions = turbonop_program_model::data::data_words(
                &self.image,
                &model.sections,
                u64::from(words.width),
                |v| {
                    let i = words.functions.binary_search_by_key(&v, |f| f.0).ok()?;
                    (v != 0).then(|| words.functions[i].1)
                },
            );
            &functions
        } else {
            &pointers
        };
        unnamed.extend(rust::unnamed(functions, &out, &at, &sections, &words));
        if let Some(info) = self.debug.native_aot() {
            unnamed.extend(native_aot::tables(info, &at, &sections));
        }
        if by_use {
            out.append(&mut unnamed);
            let pe = self.image.pe().is_some();
            let constant = |a: u64| {
                let of = model
                    .sections
                    .iter()
                    .find(|s| a >= s.addr && a - s.addr < s.size.vm.max(s.size.file));
                of.is_some_and(|s| !s.code() && !(pe && s.writable()))
            };
            out.extend(stored::tables(
                &addresses,
                &held,
                &out,
                &pointers,
                &at,
                &sections,
                &constant,
                &words,
                &|a| self.image.shown_address(a),
                pe,
            ));
            out.sort_by_key(|t| t.rva);
        }
        if !unnamed.is_empty() {
            out.extend(unnamed);
            out.sort_by_key(|t| t.rva);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sym(addr: u64, size: u64, kind: SymbolKind, name: &str, folded: bool) -> Symbol {
        Symbol {
            addr,
            size: Size {
                file: size,
                vm: size,
            },
            kind,
            folded,
            name: name.into(),
            compiland: None,
            file_static: false,
        }
    }

    fn slot(addr: u64, target: u64) -> PointerSlot {
        PointerSlot {
            address: addr,
            width: 8,
            target: Some(target),
        }
    }

    fn sections() -> Vec<(String, Span)> {
        vec![
            (
                ".text".into(),
                Span {
                    addr: 0x1000,
                    size: 0x1000,
                    executable: true,
                },
            ),
            (
                ".rdata".into(),
                Span {
                    addr: 0x2000,
                    size: 0x1000,
                    executable: false,
                },
            ),
        ]
    }

    #[test]
    fn classes_of_table_names() {
        assert_eq!(
            class_of("const CC2::XObjHandler10::`vftable'"),
            Some(("CC2::XObjHandler10".into(), None))
        );
        assert_eq!(
            class_of("const CObjFileT<IMAGE_FILE>::`vftable'{for `IObjFile2'}"),
            Some(("CObjFileT<IMAGE_FILE>".into(), Some("IObjFile2".into())))
        );
        assert_eq!(class_of("Square::area"), None);
    }

    #[test]
    fn members_by_their_qualified_names() {
        let f = "public: virtual long __cdecl CC2::XObjHandler10::Init(struct IUnknown *)";
        assert!(is_member(f, "CC2::XObjHandler10::"));
        assert!(!is_member(f, "XObjHandler10::"));
        assert!(!is_member(f, "CC2::XObjHandler1::"));
        assert!(!is_member("void f<A::B>(void)", "A::"));
    }

    /// A stripped PDB's table: no size, so its slots are those that follow
    /// it holding addresses in code, up to the next symbol (or the first
    /// that doesn't).
    #[test]
    fn an_unsized_table_runs_to_the_first_slot_not_in_code() {
        let symbols = [
            sym(0x2000, 0, SymbolKind::Public, "const C::`vftable'", false),
            sym(
                0x1000,
                0,
                SymbolKind::Public,
                "public: virtual long C::QueryInterface(void)",
                false,
            ),
            sym(
                0x1010,
                0,
                SymbolKind::Public,
                "public: virtual long C::Init(int)",
                false,
            ),
            // Folded: two of C's, one of another class.
            sym(
                0x1020,
                0,
                SymbolKind::Public,
                "public: virtual long C::Stub1(void)",
                false,
            ),
            sym(
                0x1020,
                0,
                SymbolKind::Public,
                "public: virtual long C::Stub2(void)",
                true,
            ),
            sym(
                0x1020,
                0,
                SymbolKind::Public,
                "public: virtual long D::Other(void)",
                true,
            ),
            sym(0x1030, 0, SymbolKind::Public, "long helper(void)", false),
            sym(0x2040, 0, SymbolKind::Public, "const D::`vftable'", false),
        ];
        let slots = [
            slot(0x2000, 0x1000),
            slot(0x2008, 0x1010),
            slot(0x2010, 0x1020),
            slot(0x2018, 0x1030),
            // The next table's locator: data, so C's table ends before it.
            slot(0x2020, 0x2800),
            slot(0x2040, 0x1020),
        ];
        let t = find(&symbols, &slots, &sections(), &[], &[], None);
        assert_eq!(t.len(), 2);
        let c = &t[0];
        assert!(!c.sized);
        assert_eq!(c.class, "C");
        assert_eq!(c.section, ".rdata");
        let names: Vec<Option<&str>> = c.slots.iter().map(Slot::name).collect();
        assert_eq!(
            names,
            [
                Some("public: virtual long C::QueryInterface(void)"),
                Some("public: virtual long C::Init(int)"),
                None,
                Some("long helper(void)"),
            ]
        );
        // The folded slot: C's two names, and D's.
        assert_eq!(c.slots[2].own.len(), 2);
        assert_eq!(c.slots[2].names.len(), 3);
        assert_eq!(c.slots[2].offset, 0x10);
        // (Shared, not copied: a program can have thousands of names for
        // one function, in thousands of slots.)
        assert!(Arc::ptr_eq(&c.slots[2].names, &t[1].slots[0].names));
        // D's table: the folded slot is D's, by its class.
        assert_eq!(t[1].slots.len(), 1);
        assert_eq!(
            t[1].slots[0].name(),
            Some("public: virtual long D::Other(void)")
        );
    }

    /// A table with no symbol right after an unsized one: it reads as
    /// more of the first, unless its first slot is a `QueryInterface`.
    #[test]
    fn an_unsized_table_ends_at_another_objects_query_interface() {
        let symbols = [
            sym(0x2000, 0, SymbolKind::Public, "const C::`vftable'", false),
            sym(
                0x1000,
                0,
                SymbolKind::Public,
                "public: virtual long C::QueryInterface(struct _GUID const &,void * *)",
                false,
            ),
            sym(
                0x1010,
                0,
                SymbolKind::Public,
                "public: virtual unsigned long C::AddRef(void)",
                false,
            ),
            sym(
                0x1020,
                0,
                SymbolKind::Public,
                "public: virtual long E::QueryInterface(struct _GUID const &,void * *)",
                false,
            ),
        ];
        let slots = [
            slot(0x2000, 0x1000),
            slot(0x2008, 0x1010),
            slot(0x2010, 0x1020),
        ];
        let t = find(&symbols, &slots, &sections(), &[], &[], None);
        assert_eq!(t[0].slots.len(), 2);
    }

    /// Without RTTI: a table ends where something else, no symbol says
    /// what, has its address taken.
    #[test]
    fn an_unsized_table_ends_where_an_address_is_taken() {
        let symbols = [
            sym(0x2000, 0, SymbolKind::Public, "const C::`vftable'", false),
            sym(0x1000, 0, SymbolKind::Public, "C::f", false),
        ];
        let slots = [0x2000, 0x2008, 0x2010, 0x2018].map(|at| slot(at, 0x1000));
        let of = |taken: &[u64]| find(&symbols, &slots, &sections(), &[], taken, None);
        assert_eq!(of(&[])[0].slots.len(), 4);
        assert_eq!(of(&[0x2000, 0x2010])[0].slots.len(), 2);
    }

    /// Where a program's tables start, by the code that takes their
    /// addresses alone: no RTTI, and no symbols, on each instruction set.
    #[test]
    fn where_tables_start_without_rtti() {
        for (arch, tables) in [
            ("x64", [0x3228, 0x3248, 0x3260, 0x3280, 0x32B0, 0x32E0]),
            ("arm64", [0x3240, 0x3260, 0x3278, 0x3298, 0x32C8, 0x32F8]),
            ("x86", [0x3100, 0x3114, 0x3120, 0x3134, 0x314C, 0x3164]),
        ] {
            let file = format!(
                "{}/../../../testdata/vtables/vtables-nortti-{arch}.exe",
                env!("CARGO_MANIFEST_DIR")
            );
            let data = std::fs::read(file).unwrap();
            let image = AnyImage::parse(&data).unwrap();
            let mut slots = image.pointer_slots();
            slots.sort_by_key(|p| p.address);
            assert!(rtti_tables(&image, &slots).is_empty());
            let sections = vec![
                (
                    ".text".into(),
                    Span {
                        addr: 0x1000,
                        size: 0x2000,
                        executable: true,
                    },
                ),
                (
                    ".rdata".into(),
                    Span {
                        addr: 0x3000,
                        size: 0x1000,
                        executable: false,
                    },
                ),
            ];
            let pieces = code_pieces(&image, &[], &sections);
            let mode = turbonop_isa_code::Mode::default();
            let taken = taken(&stored::addresses(&image, mode, &pieces, &slots), &slots);
            let (first, last) = (tables[0], tables[5] + 48);
            let among: Vec<u64> = taken
                .into_iter()
                .filter(|a| (first..last).contains(a))
                .collect();
            assert_eq!(among, tables, "{arch}");
        }
    }

    #[test]
    fn a_sized_table_and_its_aliases() {
        let symbols = [
            sym(0x2000, 16, SymbolKind::Data, "A::`vftable'", false),
            sym(0x2000, 0, SymbolKind::Data, "B::`vftable'", true),
            sym(0x1000, 8, SymbolKind::Function, "A::f", false),
            sym(0x1008, 8, SymbolKind::Function, "A::g", false),
        ];
        // A third slot past the table's size isn't its.
        let slots = [
            slot(0x2000, 0x1000),
            slot(0x2008, 0x1008),
            slot(0x2010, 0x1000),
        ];
        let t = find(&symbols, &slots, &sections(), &[], &[], None);
        assert_eq!(t.len(), 1);
        assert!(t[0].sized);
        assert_eq!(t[0].aliases, ["B::`vftable'"]);
        assert_eq!(t[0].slots.len(), 2);
        assert_eq!(t[0].slots[1].name(), Some("A::g"));
    }
}
