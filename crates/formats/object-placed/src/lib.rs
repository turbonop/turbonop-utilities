//! A relocatable object's sections as a linker would leave them at given
//! addresses: each relocation applied, so that what reads linked code reads
//! an object's too; and what each relocation refers to.
//!
//! An object's code calls nothing and its data points nowhere until it is
//! linked: the bytes there are zeros or addends, and its relocations say
//! what goes in them. [`place`] puts it there, for sections laid out as the
//! caller says ([`turbonop_object::ObjectView`]'s; where, its reader's
//! `section_addresses`), without a linker's choices: every section is kept,
//! none is merged, no instruction is relaxed but a call between A32 and
//! T32 code.
//!
//! What a linker would add is laid out after the sections
//! ([`Placement`]):
//!
//! - each symbol the object doesn't define, 64 bytes for each, and each
//!   common one, of its size ([`PlacedSymbol`]);
//! - the global offset table, an entry for each symbol reached through one,
//!   and what each holds ([`Placement::table`]): nothing holds its bytes;
//! - the global pointer ([`Placement::global_pointer`]): MIPS's `$gp`,
//!   64-bit PowerPC's table of contents' pointer.
//!
//! A COFF weak external the object doesn't define is its default, if the
//! object defines that: what it is unless another object says otherwise.
//!
//! Each relocation's [`Reference`] says which symbol it is of whether or not
//! its value is put in place: a thread-local variable's offset isn't (it
//! depends on the program), nor a type not read here, nor a value that
//! doesn't fit its field.
//!
//! # Evidence
//!
//! Covers the relocations compilers and assemblers write for x86, x64,
//! ARM64, 32-bit ARM (A32 and T32), RISC-V, LoongArch, PowerPC (32- and
//! 64-bit), and MIPS (and microMIPS) in ELF; for x86, x64, ARM64, and ARM in
//! COFF; and x86-64's and ARM64's in Mach-O, with the plain ones of
//! 32-bit x86 and ARM. Leaves out: relocations by stack operations (old
//! LoongArch compilers'), ARM's groups (`R_ARM_ALU_PC_G0`), RISC-V vendors',
//! 32-bit Mach-O halves of external symbols, MIPS16's, and every other
//! machine's: their references are given, their bytes left as they are.
//!
//! `turbonop-image`'s `placed` test (CI) compares, byte for byte, one
//! program's object for 24 ELF targets (`testdata/alike/objects`) with what
//! ld.lld makes of it, linked with every section where it is laid out here:
//! all the same but the global offset table's entries, whose order is a
//! linker's own. `turbonop-program`'s `alike` test finds the same references
//! in those, four COFF objects, and two Mach-O ones. The bytes of COFF's and
//! Mach-O's were not compared with a linker's.

#![warn(missing_docs)]
// (Relocations are fields of so many bits: the rest is dropped on purpose.)
#![allow(clippy::cast_possible_truncation)]

mod apply;
mod field;
mod macho;
mod rules;
#[cfg(test)]
mod tests;

use rustc_hash::FxHashMap;
use turbonop_core::{Arch, Endian};
use turbonop_object::{
    Binding, Definition, Machine, ObjectSymbol, ObjectView, SectionNumber, SymbolKind, WeakSearch,
};

/// An object, placed (see the crate's).
#[derive(Clone, Debug, Default)]
pub struct Placement<'data> {
    /// The contents of each section that has any and is relocated, relocated.
    pub sections: Vec<(SectionNumber, Vec<u8>)>,
    /// The symbols laid out after the sections, by address.
    pub symbols: Vec<PlacedSymbol<'data>>,
    /// The global offset table's entries, by address: each one's, and the
    /// address it holds.
    pub table: Vec<(u64, u64)>,
    /// What the register data is reached from holds, on a machine with one.
    pub global_pointer: Option<u64>,
    /// What each relocation refers to, by address.
    pub references: Vec<Reference>,
}

impl<'data> Placement<'data> {
    /// The symbol laid out after the sections that `address` is in: what a
    /// [`Reference`] there is of, by name, if the object doesn't define it.
    pub fn symbol_at(&self, address: u64) -> Option<&PlacedSymbol<'data>> {
        let after = self.symbols.partition_point(|s| s.address <= address);
        let last = self.symbols.get(after.checked_sub(1)?)?;
        (address - last.address < last.size.max(1)).then_some(last)
    }
}

/// A symbol an object refers to and has no section of: one it doesn't
/// define, or a common one, whose definition the linker allocates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlacedSymbol<'data> {
    /// Its name.
    pub name: &'data [u8],
    /// Where it is laid out.
    pub address: u64,
    /// The bytes laid out for it (a common one's size).
    pub size: u64,
    /// Whether it is common: the object has it, if no other defines it.
    pub common: bool,
}

/// What a relocation's place holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReferenceKind {
    /// A whole address, in so many bytes.
    Address(u8),
    /// A distance, in so many bytes: from its place, from a table's start (a
    /// jump table's entry), or from another symbol; or, in x86 code, an
    /// instruction's operand.
    Distance(u8),
    /// (Part of) an instruction.
    Instruction,
    /// Where thread-local data is in each thread's block (or how to find
    /// out): which no address says.
    ThreadLocal,
    /// Something else of its symbol: a type not read here. Its bytes are as
    /// they were.
    Other,
}

/// What a relocation refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reference {
    /// Its place.
    pub address: u64,
    /// What is there.
    pub kind: ReferenceKind,
    /// The address of the symbol it names (`None`: it names a section, or an
    /// address, as compilers name what has no name of its own).
    pub symbol: Option<u64>,
    /// The address it refers to, its addend taken into account; `None` if
    /// the relocation alone doesn't say it (the distance to a jump table's
    /// target counts from the table; an x86 operand's, from the end of its
    /// instruction).
    pub target: Option<u64>,
}

/// How far apart undefined symbols are laid out: farther than what code
/// adds to one's address, mostly.
const APART: u64 = 64;

/// The bytes a page of the global offset table is laid out on.
const TABLE_ALIGNMENT: u64 = 0x1_0000;

/// `object`, placed: each of its loaded sections at the address `address`
/// gives (`None`: not loaded; its relocations aren't read).
pub fn place<'data, O: ObjectView<'data>>(
    object: &O,
    address: &dyn Fn(SectionNumber) -> Option<u64>,
) -> Placement<'data> {
    place_together(&[Part {
        object,
        address,
        moved: 0,
        sections_before: 0,
    }])
}

/// One of several objects to place in one program (see [`place_together`]).
pub struct Part<'o, O> {
    /// It.
    pub object: &'o O,
    /// The address each of its loaded sections is laid out at.
    pub address: &'o dyn Fn(SectionNumber) -> Option<u64>,
    /// What those are more than the addresses it says itself (Mach-O's).
    pub moved: u64,
    /// How many sections the objects before it have: what is added to its
    /// sections' numbers in the [`Placement`].
    pub sections_before: u32,
}

/// `parts`, objects of one machine, placed as one program, as those of a
/// static library are if all of them are linked: what one doesn't define is
/// the first's that does, and what none does is laid out once for all of
/// them, with one global offset table.
pub fn place_together<'data, O: ObjectView<'data>>(parts: &[Part<'_, O>]) -> Placement<'data> {
    let Some(first) = parts.first() else {
        return Placement::default();
    };
    let (mut layout, symbols) = Layout::new(first.object, parts);
    let mut out = Placement::default();
    for (part, symbols) in parts.iter().zip(symbols) {
        layout.symbols = symbols;
        layout.moved = part.moved;
        let sections = out.sections.len();
        if let Machine::MachO { cputype, .. } = part.object.machine() {
            let cpu = turbonop_macho::CpuType(cputype);
            macho::place(part.object, part.address, &mut layout, cpu, &mut out);
        } else {
            apply::place(part.object, part.address, &mut layout, &mut out);
        }
        for (number, _) in &mut out.sections[sections..] {
            number.0 = number.0.saturating_add(part.sections_before);
        }
    }
    layout.finish(&mut out);
    out.references.sort_by_key(|r| r.address);
    out
}

/// Where everything a relocation can name is.
struct Layout<'data> {
    /// Each symbol's address, by its index in the table of the object being
    /// placed; and whether it is a section's, or one that means no address of
    /// its own (`None`).
    symbols: FxHashMap<usize, Named>,
    /// The object's [`Part::moved`].
    moved: u64,
    placed: Vec<PlacedSymbol<'data>>,
    /// Where the global offset table begins.
    table: u64,
    /// The global pointer, if the machine has one.
    pointer: Option<u64>,
    /// Its entries, by what each holds.
    entries: FxHashMap<u64, u64>,
    /// An address's size.
    width: u64,
    endian: Endian,
}

/// A symbol, as a relocation names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Named {
    address: u64,
    what: What,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum What {
    /// A symbol of the program's.
    Symbol,
    /// A section, whose addend says where in it.
    Section,
    /// The linker's: the global offset table, the global pointer, the
    /// image's base. No reference to the program's.
    Linker,
    /// MIPS's `_gp_disp`: the global pointer, from the instruction.
    PointerDistance,
}

impl<'data> Layout<'data> {
    /// The layout of `parts`, the first of which is `first`, and each one's
    /// symbols.
    fn new<O: ObjectView<'data>>(
        first: &O,
        parts: &[Part<'_, O>],
    ) -> (Self, Vec<FxHashMap<usize, Named>>) {
        let mut end = 0u64;
        let mut contents = None;
        for part in parts {
            for s in part.object.sections() {
                if let Some(at) = (part.address)(s.number) {
                    end = end.max(at.saturating_add(s.size));
                    if s.name == b".toc" {
                        contents.get_or_insert(at);
                    }
                }
            }
        }
        let mut outside = Outside {
            next: round_up(end, TABLE_ALIGNMENT),
            placed: Vec::new(),
            names: FxHashMap::default(),
        };
        if parts.len() > 1 {
            for part in parts {
                outside.define(part);
            }
        }
        let mut symbols: Vec<FxHashMap<usize, Named>> = Vec::with_capacity(parts.len());
        let mut linkers: Vec<Vec<(usize, &'data [u8])>> = Vec::with_capacity(parts.len());
        for part in parts {
            let (named, theirs) = outside.name(part);
            symbols.push(named);
            linkers.push(theirs);
        }
        let table = round_up(outside.next, TABLE_ALIGNMENT);
        let pointer = match first.arch() {
            Arch::Mips | Arch::Mips64 => Some(table.saturating_add(0x7FF0)),
            Arch::PowerPc64 => Some(contents.unwrap_or(table).saturating_add(0x8000)),
            _ => None,
        };
        for (named, theirs) in symbols.iter_mut().zip(linkers) {
            for (i, name) in theirs {
                let (address, what) = match name {
                    b"_GLOBAL_OFFSET_TABLE_" => (table, What::Linker),
                    b"_gp_disp" => (pointer.unwrap_or(table), What::PointerDistance),
                    b"__ImageBase" | b"___ImageBase" => (0, What::Linker),
                    _ => (pointer.unwrap_or(table), What::Linker),
                };
                named.insert(i, Named { address, what });
            }
        }
        let layout = Layout {
            symbols: FxHashMap::default(),
            moved: 0,
            placed: outside.placed,
            table,
            pointer,
            entries: FxHashMap::default(),
            width: u64::from(first.arch().pointer_size().unwrap_or(8)),
            endian: first.endian(),
        };
        (layout, symbols)
    }

    /// The global offset table's entry holding `address`.
    fn entry(&mut self, address: u64) -> u64 {
        let next = self.entries.len() as u64;
        let index = *self.entries.entry(address).or_insert(next);
        self.table.saturating_add(index.saturating_mul(self.width))
    }

    /// What was laid out, into `out`.
    fn finish(self, out: &mut Placement<'data>) {
        let mut table: Vec<(u64, u64)> = self
            .entries
            .iter()
            .map(|(&holds, &i)| {
                (
                    self.table.saturating_add(i.saturating_mul(self.width)),
                    holds,
                )
            })
            .collect();
        table.sort_unstable();
        out.table = table;
        out.symbols = self.placed;
        out.global_pointer = self.pointer;
    }
}

/// Where `s`, defined in a section of `part`, is.
fn defined<'data, O: ObjectView<'data>>(
    part: &Part<'_, O>,
    s: &ObjectSymbol<'data>,
) -> Option<u64> {
    let Definition::Section(n) = s.definition else {
        return None;
    };
    let base = (part.address)(n)?;
    // (A Mach-O symbol's value is its address.)
    Some(match part.object.machine() {
        Machine::MachO { .. } => part.moved.wrapping_add(s.value),
        _ => base.wrapping_add(s.value),
    })
}

/// What objects refer to of others, being laid out after their sections.
struct Outside<'data> {
    /// Where the next is.
    next: u64,
    placed: Vec<PlacedSymbol<'data>>,
    /// Where each name is: a definition of one of several objects', or what
    /// is laid out here.
    names: FxHashMap<&'data [u8], u64>,
}

impl<'data> Outside<'data> {
    /// Notes the definitions of `part`'s that other objects see.
    fn define<O: ObjectView<'data>>(&mut self, part: &Part<'_, O>) {
        for s in part.object.symbols() {
            if s.binding != Binding::Local
                && !s.name.is_empty()
                && let Some(at) = defined(part, &s)
            {
                self.names.entry(s.name).or_insert(at);
            }
        }
    }

    /// Where `name` is, laid out here (in `size` bytes) if nowhere else.
    fn place(&mut self, name: &'data [u8], size: u64, alignment: u64, common: bool) -> u64 {
        if let Some(&at) = self.names.get(name) {
            return at;
        }
        let at = round_up(self.next, alignment.clamp(1, 1 << 16));
        self.placed.push(PlacedSymbol {
            name,
            address: at,
            size,
            common,
        });
        self.next = round_up(at.saturating_add(size.max(1)), APART);
        self.names.insert(name, at);
        at
    }

    /// The address of each of `part`'s symbols, by its index; and those that
    /// are the linker's to define.
    #[allow(clippy::type_complexity)] // (Two lists, each what it says.)
    fn name<O: ObjectView<'data>>(
        &mut self,
        part: &Part<'_, O>,
    ) -> (FxHashMap<usize, Named>, Vec<(usize, &'data [u8])>) {
        let object = part.object;
        let symbols: Vec<ObjectSymbol<'data>> = object.symbols().collect();
        let positions: FxHashMap<usize, usize> = symbols
            .iter()
            .enumerate()
            .map(|(i, s)| (s.index, i))
            .collect();
        let by_index = |i: usize| symbols.get(*positions.get(&i)?);
        let mut named = FxHashMap::default();
        let mut linkers = Vec::new();
        for s in &symbols {
            if is_linkers(s.name) && !matches!(s.definition, Definition::Section(_)) {
                linkers.push((s.index, s.name));
                continue;
            }
            let what = if s.kind == SymbolKind::Section {
                What::Section
            } else {
                What::Symbol
            };
            let at = match s.definition {
                Definition::Section(_) => defined(part, s),
                Definition::Absolute => Some(s.value),
                Definition::Common { size, alignment } => {
                    Some(self.place(s.name, size, alignment, true))
                }
                Definition::Undefined | Definition::Indirect => {
                    let known = self.names.get(s.name).copied();
                    let default = s
                        .weak_external
                        .filter(|w| w.search != WeakSearch::AntiDependency || !s.name.is_empty())
                        .and_then(|w| by_index(w.default))
                        .and_then(|s| defined(part, s));
                    known.or(default).or_else(|| {
                        (!s.name.is_empty()).then(|| self.place(s.name, APART, 1, false))
                    })
                }
                Definition::Debug | Definition::Intermediate => None,
            };
            if let Some(address) = at {
                named.insert(s.index, Named { address, what });
            }
        }
        (named, linkers)
    }
}

/// `at`, rounded up to a multiple of `alignment` (as it is, if that is past
/// the last address).
fn round_up(at: u64, alignment: u64) -> u64 {
    at.checked_next_multiple_of(alignment).unwrap_or(at)
}

/// Whether `name` is a symbol linkers define for themselves.
fn is_linkers(name: &[u8]) -> bool {
    matches!(
        name,
        b"_GLOBAL_OFFSET_TABLE_"
            | b"_gp_disp"
            | b"_gp"
            | b"__gnu_local_gp"
            | b".TOC."
            | b"__ImageBase"
            | b"___ImageBase"
    )
}
