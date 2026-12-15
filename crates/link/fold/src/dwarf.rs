//! Moving folded units' DWARF into the synthesized member that holds them.
//!
//! Every unit of a synthesized member comes from one member (the first
//! that held a copy), whose compile unit describes them. The synthesized
//! member gets a compile unit of its own, built from that one:
//!
//! - **DIEs.** The roots are the DIEs whose addresses (`DW_AT_low_pc`, a
//!   range list, `DW_OP_addr`, through `.debug_addr` or not) are in the
//!   moved sections, each taken up to the subprogram that holds it (or to
//!   the last DIE below the unit or a namespace). Each root's subtree is
//!   kept, then everything a kept DIE refers to (types, specifications,
//!   abstract origins, the DIEs location expressions name), to a fixpoint:
//!   a named class, structure, or union in named scopes as a declaration
//!   (its name, `DW_AT_declaration`, and only its kept members, such as the
//!   declaration a moved member function's `DW_AT_specification` names:
//!   what clang's `-fno-standalone-debug` writes), since its definition is
//!   in the givers' units, which every link that loads the synthesized
//!   member loads too, and debuggers find it by name; anything else whole
//!   (base and derived types, enumerations, anonymous and local classes,
//!   abstract instances). Kept whole, LLVM's classes' members pull in most
//!   of a unit's types: 3.35 GB of DWARF for `libLLVMCodeGen.a`'s 1,343
//!   synthesized members, against 4.1 MB this way. A namespace or unit
//!   referred to, and every kept DIE's ancestors, are kept as skeletons
//!   (the DIE and only its kept children; a class ancestor as a
//!   declaration). They are written in the original order,
//!   `DW_AT_sibling` left out.
//! - **The unit's DIE** is the original's attributes but its addresses,
//!   line table, bases, and macros: `DW_AT_low_pc` 0, `DW_AT_ranges` the
//!   moved code sections, `DW_AT_stmt_list` the new line table.
//! - **The line table** is the original's header with only the files (and
//!   their directories) the kept DIEs (`DW_AT_decl_file`,
//!   `DW_AT_call_file`) and the moved sequences name, renumbered, and the
//!   unit's primary file; then the sequences whose `DW_LNE_set_address`
//!   names a moved section (assemblers write one per section), their
//!   `DW_LNS_set_file`s renumbered.
//! - **Range and location lists** are rewritten into the new unit's
//!   `.debug_rnglists` and `.debug_loclists` (`.debug_ranges` and
//!   `.debug_loc` before DWARF 5) as start-and-length entries; GCC's
//!   location views (`DW_AT_GNU_locviews`) go with them.
//! - **Forms.** Addresses are written `DW_FORM_addr` (an index into
//!   `.debug_addr` is resolved, so no `.debug_addr` is written; in
//!   expressions `DW_OP_addrx` becomes `DW_OP_addr` and `DW_OP_constx` a
//!   `DW_OP_const<n>u`), strings `DW_FORM_strp` or `DW_FORM_line_strp`
//!   into the member's own string sections, references `DW_FORM_ref4` (in
//!   expressions, unit-relative ULEB128 references are written padded to 4
//!   bytes). The rest is copied as it was.
//! - **Relocations** go to the copied sections' symbols, to the new debug
//!   sections, or, for a global name, to it (a weak reference where the
//!   member doesn't define it, so that it loads nothing). An address in
//!   something outside the moved sections (a `static` variable a moved
//!   function's type or a skeleton names) is written 0, as a linker
//!   tombstones discarded code, and counted.
//!
//! The givers' DIEs stay, their addresses tombstoned (see the parent
//! module). What isn't handled (64-bit DWARF, REL machines, compressed
//! sections, split units, a unit referring outside itself) gives the
//! synthesized member no debug information, with the reason.

use crate::Result;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use turbonop_elf::{Machine, SymbolBinding, SymbolType, relocation, section_flags};

// (Hash maps here are looked up, not walked in their order; the fast
// hasher, as the engine's elsewhere.)
type HashMap<K, V> = turbonop_hash::Map<K, V>;
type HashSet<K> = turbonop_hash::Set<K>;

use crate::elf::Dwo;

use turbonop_core::leb128;
use turbonop_dwarf::consts::*;
use turbonop_dwarf::ops::{self, Operand};
use turbonop_dwarf::{Abbrev, Abbrevs, Attr, Reader, Sections, Unit, Value};
use turbonop_elf_object::{Data, Endian, Object};

/// A debug section's role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Kind {
    Info,
    Abbrev,
    Str,
    LineStr,
    Line,
    Rnglists,
    Loclists,
    Ranges,
    Loc,
    Addr,
    StrOffsets,
    Aranges,
}

const KINDS: usize = 12;

mod build;
mod keep;
pub(crate) mod key;
pub(crate) mod line;
mod read;

pub(crate) use build::{DebugOutput, Target, build};
pub(crate) use read::read_die;

impl Kind {
    fn of(name: &[u8]) -> Option<Kind> {
        Some(match name {
            b".debug_info" => Kind::Info,
            b".debug_abbrev" => Kind::Abbrev,
            b".debug_str" => Kind::Str,
            b".debug_line_str" => Kind::LineStr,
            b".debug_line" => Kind::Line,
            b".debug_rnglists" => Kind::Rnglists,
            b".debug_loclists" => Kind::Loclists,
            b".debug_ranges" => Kind::Ranges,
            b".debug_loc" => Kind::Loc,
            b".debug_addr" => Kind::Addr,
            b".debug_str_offsets" => Kind::StrOffsets,
            b".debug_aranges" => Kind::Aranges,
            _ => return None,
        })
    }

    /// A Mach-O section's kind (its name, at most 16 bytes).
    fn of_macho(name: &[u8]) -> Option<Kind> {
        Some(match name {
            b"__debug_info" => Kind::Info,
            b"__debug_abbrev" => Kind::Abbrev,
            b"__debug_str" => Kind::Str,
            b"__debug_line_str" => Kind::LineStr,
            b"__debug_line" => Kind::Line,
            b"__debug_rnglists" => Kind::Rnglists,
            b"__debug_loclists" => Kind::Loclists,
            b"__debug_ranges" => Kind::Ranges,
            b"__debug_loc" => Kind::Loc,
            b"__debug_addr" => Kind::Addr,
            b"__debug_str_offs" => Kind::StrOffsets,
            b"__debug_aranges" => Kind::Aranges,
            _ => return None,
        })
    }

    /// Whether its relocations to other debug sections are applied in the
    /// copy that's read.
    fn relocated(self) -> bool {
        !matches!(self, Kind::Abbrev | Kind::Str | Kind::LineStr)
    }
}

/// An address as a relocatable object has it: a symbol and an addend, or
/// a constant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Addr {
    SourceSymbol { sym: u32, addend: i64, rtype: u32 },
    Const(u64),
}

impl Addr {
    fn add(self, other: Addr) -> Option<Addr> {
        match (self, other) {
            (Addr::Const(a), Addr::Const(b)) => Some(Addr::Const(a.wrapping_add(b))),
            (Addr::SourceSymbol { sym, addend, rtype }, Addr::Const(c))
            | (Addr::Const(c), Addr::SourceSymbol { sym, addend, rtype }) => {
                Some(Addr::SourceSymbol {
                    sym,
                    addend: addend.wrapping_add(c as i64),
                    rtype,
                })
            }
            _ => None,
        }
    }

    fn plus(self, c: u64) -> Addr {
        match self {
            Addr::Const(a) => Addr::Const(a.wrapping_add(c)),
            Addr::SourceSymbol { sym, addend, rtype } => Addr::SourceSymbol {
                sym,
                addend: addend.wrapping_add(c as i64),
                rtype,
            },
        }
    }

    /// `end - self`, if both are of one symbol (or constants).
    fn distance(self, end: Addr) -> Option<u64> {
        match (self, end) {
            (Addr::Const(a), Addr::Const(b)) => Some(b.wrapping_sub(a)),
            (
                Addr::SourceSymbol {
                    sym: s, addend: a, ..
                },
                Addr::SourceSymbol {
                    sym: t, addend: b, ..
                },
            ) if s == t => Some(b.wrapping_sub(a) as u64),
            _ => None,
        }
    }
}

/// A relocation of a debug section.
#[derive(Clone, Copy, Debug)]
struct SourceRelocation {
    offset: u64,
    rtype: u32,
    sym: u32,
    addend: i64,
}

/// A debug section of the source member: its bytes (with relocations to
/// debug sections applied: the member's own, unless one applies) and its
/// relocations, by offset.
struct SourceDebugSection<'p> {
    bytes: Cow<'p, [u8]>,
    rels: Vec<SourceRelocation>,
}

/// One DIE of a source unit.
#[derive(Clone, Copy, Debug)]
struct Die {
    offset: u64,
    /// Its parent's index (`u32::MAX` for the unit's DIE).
    parent: u32,
    tag: u16,
    /// Where its subtree ends (its next sibling, or its parent's end).
    end: u64,
    /// Whether it has a `DW_AT_name`.
    named: bool,
    /// Whether it may have addresses that make it a root (see
    /// [`DieShape::roots`]).
    roots: bool,
}

/// A line-table sequence of a source unit.
#[derive(Clone, Copy, Debug)]
struct LineSequence {
    start: u64,
    end: u64,
    /// The section its first `DW_LNE_set_address` names, if one of the
    /// member's.
    section: Option<usize>,
}

/// A line table's header, as read: where its parts lie.
#[derive(Clone, Debug, Default)]
struct LineHeader {
    version: u16,
    /// From `minimum_instruction_length` through `standard_opcode_lengths`.
    fixed: (u64, u64),
    lengths: Vec<u8>,
    /// DWARF 5: each table's entry formats (their count and pairs).
    dir_formats: (u64, u64),
    file_formats: (u64, u64),
    /// Each directory's and file's entry.
    dirs: Vec<(u64, u64)>,
    files: Vec<FileEnt>,
}

/// A file entry of a line table's header.
#[derive(Clone, Copy, Debug)]
struct FileEnt {
    start: u64,
    end: u64,
    dir: u64,
    /// Where its directory index lies, and its form.
    field: Option<(u64, u64, u16)>,
}

/// A source compile unit.
struct CompileUnit {
    offset: u64,
    version: u16,
    address_size: u8,
    abbrevs: Abbrevs,
    dies: Vec<Die>,
    /// Its base address (`DW_AT_low_pc`), for lists relative to it.
    low_pc: Addr,
    addr_base: u64,
    str_offsets_base: u64,
    rnglists_base: u64,
    loclists_base: u64,
    /// GNU's split DWARF 4: its range lists' base in the member's
    /// `.debug_ranges` (`DW_AT_GNU_ranges_base`); its location lists are in
    /// the `.dwo`'s `.debug_loc.dwo`, with GNU's entry kinds.
    gnu_split: Option<u64>,
    /// Each DIE's [`keep::declarable`].
    declarable: Vec<bool>,
    /// Its line table: where it starts, its program starts, and it ends.
    line: Option<(u64, u64, u64)>,
    header: LineHeader,
    seqs: Vec<LineSequence>,
    /// Each section's sequences (indexes into `seqs`, in order): a
    /// synthesized member's are found without reading every sequence.
    by_section: BTreeMap<usize, Vec<usize>>,
    /// Mach-O: the line table's rows by real section (each row's address
    /// an offset in it), and what its program depends on: a moved atom's
    /// rows make a sequence of their own.
    rows: Vec<(usize, Vec<line::Row>)>,
    params: Option<line::Params>,
    /// Mach-O: each file of its line table's [`key::files`] (empty if it
    /// has none, or one not read).
    file_keys: Vec<u128>,
}

impl CompileUnit {
    /// The sequences of the sections `moved`, in order.
    fn moved_seqs(&self, moved: &BTreeSet<usize>) -> Vec<&LineSequence> {
        let mut ks: Vec<usize> = moved
            .iter()
            .filter_map(|x| self.by_section.get(x))
            .flatten()
            .copied()
            .collect();
        ks.sort_unstable();
        ks.dedup();
        ks.into_iter().map(|k| &self.seqs[k]).collect()
    }

    /// Whether a sequence is of one of the sections `moved`.
    fn has_moved_seqs(&self, moved: &BTreeSet<usize>) -> bool {
        moved.iter().any(|x| self.by_section.contains_key(x))
    }
}

/// A symbol, as the DWARF's relocations name it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SourceSymbol {
    /// A global (a name of the member's, or an undefined one).
    pub global: bool,
    /// The section it is in, if any (for Mach-O, a real section, which
    /// [`Source::atoms`] divides).
    pub section: Option<usize>,
    pub value: u64,
    /// A section's symbol: its value isn't added.
    pub section_symbol: bool,
}

/// A section of the source member, as the DWARF's addresses see it (for
/// Mach-O, an atom).
#[derive(Clone, Copy, Debug)]
pub(crate) struct SourceSection {
    pub code: bool,
    pub size: u64,
}

/// A Mach-O debug section, for [`Source::macho`]: its name, bytes, and
/// addresses (offset, size, symbol, addend).
pub(crate) type MachoSection<'a> = (&'a [u8], Vec<u8>, Vec<(u64, u8, u32, i64)>);

/// One member's DWARF, read once for every synthesized member it gives
/// units to.
pub(crate) struct Source<'p> {
    symbols: Vec<SourceSymbol>,
    sections: Vec<SourceSection>,
    /// Mach-O: each real section's atoms (start, end, and the atom's index
    /// among [`Source::sections`]), in order: what an address of a real
    /// section is in. `None` for ELF, whose sections are the units'.
    atoms: Option<Vec<Vec<(u64, u64, usize)>>>,
    /// Mach-O: each atom's real section, start, and end.
    extents: Vec<Option<(usize, u64, u64)>>,
    /// Mach-O: classes the moved code names (from its own DIEs: its
    /// variables', parameters', and specifications' types) and the classes
    /// it is a member of are kept whole, not as declarations: dsymutil
    /// keeps only what the linked code's DIEs reach, so a definition only
    /// the moved code named would be in no unit of the dSYM. (What those
    /// definitions name are declarations again: keeping every class whole
    /// would make the corpus's synthesized members' DWARF 6.07 GB, not
    /// 14.9 MB.)
    complete: bool,
    _p: core::marker::PhantomData<&'p ()>,
    endian: Endian,
    abs32: u32,
    abs64: u32,
    debug_sections: Vec<Option<SourceDebugSection<'p>>>,
    /// Each symbol's debug section, if it is one's (a section symbol).
    sym_kind: Vec<Option<Kind>>,
    /// A split unit's: the member's own `.debug_str` (which its relocations
    /// name), and its skeleton.
    obj_str: Option<Vec<u8>>,
    skeleton: Option<Skeleton>,
    compile_units: Vec<CompileUnit>,
    /// The root DIEs of each section: (unit, DIE).
    roots: BTreeMap<usize, Vec<(usize, usize)>>,
}

/// A split unit's skeleton, in the member: what its split unit (in the
/// `.dwo`) takes from it.
#[derive(Clone, Debug)]
struct Skeleton {
    dwo_id: u64,
    /// GNU's split DWARF 4 (`DW_AT_GNU_dwo_id`): `DW_AT_GNU_ranges_base`.
    gnu: Option<u64>,
    addr_base: u64,
    low_pc: Addr,
    /// Its line table (`DW_AT_stmt_list`).
    stmt: Option<u64>,
    /// Its name, directory, and producer, which the split unit may not
    /// repeat.
    strings: Vec<(u16, Vec<u8>)>,
}

/// A DIE's attribute as read: where its value lies in `.debug_info`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AttributeAt<'d> {
    pub(crate) name: u16,
    pub(crate) form: u16,
    pub(crate) implicit: i64,
    pub(crate) pos: u64,
    pub(crate) end: u64,
    pub(crate) value: Value<'d>,
}

/// The relocation types Mach-O's debug addresses are given here (x86-64
/// ELF's, whatever the machine): a 4-byte address.
pub(crate) const MACHO_ABS32: u32 = relocation::x86_64::R_X86_64_32;
/// And an 8-byte one.
pub(crate) const MACHO_ABS64: u32 = relocation::x86_64::R_X86_64_64;

#[cfg(test)]
#[path = "dwarf_tests.rs"]
mod tests;
