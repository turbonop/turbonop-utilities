//! Folding a Mach-O static library's duplicate weak definitions
//! (`--fold=identical`).
//!
//! Mach-O has no COMDAT groups. What the linker coalesces are **weak
//! definitions** (`N_WEAK_DEF`; inline functions, template instantiations,
//! vtables, typeinfo, and static data of inline functions), each the atom
//! it starts in a section of an object marked
//! `MH_SUBSECTIONS_VIA_SYMBOLS`: an atom runs from its symbol to the next
//! symbol of the section that isn't an `N_ALT_ENTRY` (or the section's
//! end), as ld64 and ld64.lld split sections.
//!
//! **Units.** A unit is such an atom whose external symbols are all weak
//! definitions, in a section that isn't a literal, pointer, unwind, debug,
//! or initializer section: its bytes (or zero-fill size), the relocations
//! whose place is in it (whole pairs), the symbols in it (locals too), and
//! its `__LD,__compact_unwind` entries (those whose function address is
//! in it), its `__eh_frame` FDEs (those whose function is in it: clang
//! writes one for every x86-64 function, its pointers PC-relative with no
//! relocation), and its LSDAs (the atoms of `__gcc_except_tab` its unwind
//! entries and FDEs name, when nothing else reaches them: they move with
//! it as atoms of its own). Its identity hash covers, for each atom, the
//! section's names, flags, and alignment, the bytes, each relocation as
//! (offset in the atom, type, length, PC-relativeness, target: an external
//! name, or the offset of a local symbol of the atom), the symbols (names,
//! types, descriptions, offsets); the unwind entries (offset of the
//! function, length, encoding, personality by name, LSDA by atom and
//! offset); the FDEs (their bytes with their pointers and CIE pointer out,
//! the pointers' targets by atom and offset, the CIE's bytes and
//! relocations by name); and the member's environment. A function's
//! alignment padding (the bytes after its end by its one unwind entry, up
//! to the next atom, with no relocation or symbol in them) isn't part of
//! it: x86-64's code is aligned to 16 bytes, so a copy that ends its
//! section and one that doesn't differ only there.
//!
//! **The environment** is what a synthesized member must carry for its
//! units: the CPU type and subtype, the header's flags, and the
//! `LC_BUILD_VERSION` (or `LC_VERSION_MIN_*`) command's bytes. Only units
//! of one environment fold together, and each synthesized member copies
//! its environment's.
//!
//! **What stops a unit folding**: a relocation in it reaching a local
//! symbol outside it (a string literal's `l_.str`, a `static` function) or
//! naming a section (a local relocation: x86-64's references to `L`
//! labels); something outside it reaching in, but for its unwind entries
//! and the debug sections (a local relocation into it, an external one to
//! a local symbol of it); an LSDA something else reaches (or two units
//! share), or one outside `__gcc_except_tab`; an FDE with relocations (not
//! what LLVM writes for x86-64), or one reaching outside it; a data-in-code
//! entry or an optimization hint in it; a relocation into its section
//! whose address isn't decoded.
//!
//! **What folds** follows the ELF engine ([`crate::elf`]): the copies of
//! a unit fold when every definition of each of their names in the
//! library is such a copy, and, under `--pull=preserve`, the member the
//! archive index sends each name to (its first definer) has no side
//! effects: initializer or terminator sections (`S_MOD_INIT_FUNC_POINTERS`,
//! `S_MOD_TERM_FUNC_POINTERS`, `S_INIT_FUNC_OFFSETS`,
//! `S_THREAD_LOCAL_INIT_FUNCTION_POINTERS`), Objective-C class, category,
//! and protocol lists, `LC_LINKER_OPTION` commands (auto-linked
//! libraries), or a section of a name the linkers give no meaning to
//! (which `section$start$` symbols could collect). A unit naming a name
//! its member defines and keeps must stay too, to a fixpoint (a
//! synthesized member's reference to such a name could be resolved from
//! another library's member). Initializers themselves never move: their
//! entries are atoms of `__mod_init_func` with no symbol, which stay in
//! their member, so a member's initializers keep their order.
//!
//! **Rewriting.** The first copy survives into a synthesized member (one
//! per set of members that held the copies, and environment), with its
//! symbols, unwind entries (their LSDA fields local relocations to its
//! LSDAs), and FDEs (after copies of their CIEs, their pointers set to
//! where the atoms are; alignment gaps in code are NOPs, as LLVM pads).
//! Each member that held a copy loses the atoms (cut out of their
//! sections, everything after them moved back:
//! [`turbonop_macho_object::Object::cut`]), their unwind entries, and
//! their FDEs; its
//! definitions become weak undefined references, and it gains a strong
//! undefined reference to the synthesized member's anchor (a private
//! external absolute symbol named for the synthesized member's contents
//! and the library, so that two libraries' never collide).
//!
//! **The order of the undefined names** decides what ld64.lld loads, and
//! when: it resolves an object's undefined names in symbol-table order as
//! it loads the object, loading an archive member the moment a name meets
//! one of the archive's symbols (recursively), and a weak reference loads
//! a member as a strong one does. So a giver's undefined names are its
//! original ones first, in LLVM's order (sorted), which load what they
//! loaded, in the same order; then the anchors (`~` sorts after the names
//! compilers make), which load the synthesized members, whose own
//! undefined names were all the givers' too and are resolved by then; and
//! last the moved names (out of LLVM's order), defined by then, so they
//! aren't taken from another library's copy. A synthesized member's own
//! undefined names are in the same three runs: names moved into another
//! synthesized member come after the anchors that load it. Synthesized
//! members come
//! first in the archive, so their names are in the linker's table before a
//! member of the same archive loaded while the archive is read looks for
//! them. A synthesized member refers to names moved into another the same
//! way.
//!
//! **Debug information.** A member that gave a copy up loses each debug
//! section's local relocation to it (its place set to all ones, the
//! tombstone: 0 is an address of the object), so `dsymutil`, which reads
//! the DWARF from the member through the executable's debug map, finds no
//! address for the copy's DIEs and drops them, as it does for every copy
//! but the linked one; and what in its DWARF holds addresses no relocation
//! does (its line program, its list entries, its unit's length) moves with
//! its code (see [`adjust`]). Then the DIEs that described what it lost, and what
//! only they reached, are removed from it (see [`prune`]: where that can't
//! be done, they stay, tombstoned, counted in
//! [`Report::debug_unpruned_why`]). Each synthesized member gets a compile unit
//! of its own from the survivors' member's (see the `debug` module, and
//! [`crate::dwarf`]): the moved functions' DIEs and line rows, the types
//! they name (classes as declarations), their lists. Where that can't be
//! done, the units' DWARF is dropped, and counted
//! ([`Report::debug_dropped_why`]).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

use turbonop_macho::{
    CpuType, FileType, LoadCommandType, SectionType, SymbolType, header_flags, nlist,
};
use turbonop_macho_object::{
    Command, Contents, Header, Object, Relocation, Section, SectionId, Segment, Symbol, SymbolId,
    eh_frame, name_field, relocation,
};

use crate::hash::H128;
use crate::sections::{SectionKind, Sections};
use crate::{Input, Options, Pull};

use turbonop_macho::nlist::{N_ALT_ENTRY, N_WEAK_DEF, N_WEAK_REF};
/// The prefix of anchors' names: `~` sorts after the names compilers make
/// (`_`, letters, `l`, `L`), so a member's anchors come after its other
/// undefined names in LLVM's order.
pub const ANCHOR_PREFIX: &[u8] = b"~turbonop-lib.anchor.";

/// The local label of an alignment gap between a synthesized member's
/// units (an atom of its own).
pub const PAD: &[u8] = b"l_turbonop_lib.pad";

/// `--debug-types`: how a synthesized member describes the classes its
/// moved code names (and those it is a member of).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebugTypes {
    /// Whole (dsymutil keeps only what the linked DIEs reach, so a class only
    /// the moved code named would otherwise be in no unit of the dSYM): the
    /// dSYM has the classes, and the versions of them, that 7.5's did.
    Complete,
    /// As declarations when every giver defines them in every link that
    /// loads it (see `reach`): the corpus's synthesized members' DWARF less
    /// than half, but dsymutil may then keep another unit's version of a
    /// class (see the plan's 7.6).
    Shared,
}

/// A member of the library written.
#[derive(Clone, Debug)]
pub struct Output {
    pub name: Vec<u8>,
    /// Its bytes: `None` for an input unchanged (`input`'s).
    pub data: Option<Vec<u8>>,
    /// The input it is, if not synthesized.
    pub input: Option<usize>,
}

/// What folding did.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub members: usize,
    /// Members passed through, by why.
    pub passed: BTreeMap<String, usize>,
    pub units: usize,
    /// Copies that stayed, by why.
    pub kept: BTreeMap<&'static str, usize>,
    /// Distinct units with copies in two or more members.
    pub duplicated: usize,
    /// Distinct units folded, and the copies they had.
    pub folded: usize,
    pub copies: usize,
    pub synthesized: usize,
    /// Bytes of the units removed from members, and written in synthesized
    /// members' sections.
    pub removed_bytes: u64,
    pub synthesized_bytes: u64,
    /// Debug relocations of givers removed (their places set to all ones).
    pub tombstoned: usize,
    /// Distinct folded units with debug information: those whose
    /// synthesized member describes them, and those whose doesn't (by
    /// why).
    pub debug_moved: usize,
    pub debug_dropped: usize,
    pub debug_dropped_why: BTreeMap<&'static str, usize>,
    /// In the synthesized members' DWARF: the root DIEs copied, the
    /// addresses written as tombstones (they named nothing moved), and the
    /// bytes of debug sections.
    pub debug_roots: usize,
    pub debug_tombstoned: usize,
    pub debug_bytes: u64,
    /// Givers whose DWARF lost what described their lost code (see the
    /// `prune` module): the givers, the dead subprograms and variables
    /// removed, those kept because a kept DIE names them, the other
    /// entities removed (what only the dead reached, namespaces
    /// emptied), and the debug bytes removed; and the givers whose DWARF
    /// stayed as it was, by why.
    pub debug_pruned: usize,
    pub debug_dead_removed: usize,
    pub debug_dead_kept: usize,
    pub debug_reached_removed: usize,
    pub debug_pruned_bytes: u64,
    pub debug_unpruned_why: BTreeMap<&'static str, usize>,
    /// How long each phase took, in order (for `--stats`).
    pub phases: Vec<(&'static str, std::time::Duration)>,
    /// Members whose rewriting failed, kept whole (their copies are still
    /// held by synthesized members too, which is allowed: the copies are
    /// identical weak definitions).
    pub kept_whole: BTreeMap<String, usize>,
}

/// Sections no unit is taken from.
fn unit_section(s: &Section<'_>) -> bool {
    use turbonop_macho::{SectionType, section_flags};
    if s.is_debug() || s.flags & section_flags::S_ATTR_DEBUG != 0 {
        return false;
    }
    let name = s.name();
    if matches!(
        name,
        b"__compact_unwind" | b"__eh_frame" | b"__gcc_except_tab" | b"__llvm_addrsig"
    ) {
        return false;
    }
    matches!(s.kind(), SectionType::REGULAR | SectionType::ZEROFILL)
}

/// Sections the linkers give a meaning (others could be collected by
/// `section$start$` symbols).
fn known_section(seg: &[u8], name: &[u8]) -> bool {
    if seg == b"__DWARF" {
        return true;
    }
    matches!(
        name,
        b"__text"
            | b"__data"
            | b"__const"
            | b"__cstring"
            | b"__bss"
            | b"__common"
            | b"__literal4"
            | b"__literal8"
            | b"__literal16"
            | b"__gcc_except_tab"
            | b"__eh_frame"
            | b"__compact_unwind"
            | b"__thread_vars"
            | b"__thread_data"
            | b"__thread_bss"
            | b"__thread_ptrs"
            | b"__StaticInit"
            | b"__cfstring"
            | b"__ustring"
            | b"__llvm_addrsig"
            | b"__mod_init_func"
            | b"__mod_term_func"
            | b"__init_offsets"
            | b"__la_symbol_ptr"
            | b"__nl_symbol_ptr"
            | b"__got"
            | b"__stubs"
            | b"__textcoal_nt"
            | b"__datacoal_nt"
            | b"__const_coal"
            | b"__text_cold"
            | b"__objc_imageinfo"
    )
}

/// A member's side effects of loading (`--pull=preserve`), if any. A
/// section the linkers give no meaning is one (others could collect it by
/// `section$start$` symbols), unless the user declared it data
/// (`--sections`, by its section name); declared initializers, it is one.
fn side_effects(o: &Object<'_>, sections: Sections<'_>) -> Option<&'static str> {
    for c in &o.commands {
        if c.cmd() == LoadCommandType::LINKER_OPTION {
            return Some("LC_LINKER_OPTION");
        }
    }
    for s in o.sections() {
        if matches!(
            s.kind(),
            SectionType::MOD_INIT_FUNC_POINTERS
                | SectionType::MOD_TERM_FUNC_POINTERS
                | SectionType::INIT_FUNC_OFFSETS
                | SectionType::THREAD_LOCAL_INIT_FUNCTION_POINTERS
        ) {
            return Some("initializers");
        }
        if s.name().starts_with(b"__objc_") && s.name() != b"__objc_imageinfo" {
            return Some("Objective-C metadata");
        }
        if !known_section(s.segment_name(), s.name()) {
            match sections.kind(s.name()) {
                Some(SectionKind::Data) => {}
                Some(SectionKind::Initializers) => return Some("initializers (declared)"),
                None => return Some("a section of its own"),
            }
        }
    }
    None
}

/// An atom that moves with a unit: the unit's own (the first), or an LSDA
/// of it (an atom of `__gcc_except_tab` only its unwind information names).
#[derive(Clone, Debug)]
struct Atom {
    section: usize,
    /// Offsets in the section.
    range: Range<u64>,
    /// Its symbols (indexes), external and local.
    symbols: Vec<u32>,
    /// Its relocations (indexes into the section's).
    relocations: Vec<usize>,
}

/// A pointer field of an FDE: its offset in the record, its size and
/// encoding (`DW_EH_PE_pcrel`, no relocation), and what it points to: an
/// atom of the unit (its index) and the offset in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EhPointer {
    at: u64,
    size: u8,
    encoding: u8,
    atom: usize,
    offset: u64,
}

/// An `__eh_frame` FDE of a unit's function.
#[derive(Clone, Debug)]
struct Fde {
    /// Its record (offsets in `__eh_frame`), and its CIE's.
    record: Range<u64>,
    cie: Range<u64>,
    /// The offset of its CIE pointer in the record.
    id_at: u64,
    pc: EhPointer,
    lsda: Option<EhPointer>,
}

/// A unit: an atom and what goes with it.
#[derive(Clone, Debug)]
struct Unit {
    /// Its atoms: its own first, then its LSDAs.
    atoms: Vec<Atom>,
    /// Its external names.
    names: Vec<Vec<u8>>,
    /// Its unwind entries: offsets in `__compact_unwind`, and the LSDA each
    /// names (an atom of the unit, and the offset in it).
    unwind: Vec<(u64, Option<(usize, u64)>)>,
    /// Its FDEs.
    fdes: Vec<Fde>,
    /// External names its relocations (and unwind information) name.
    refs: BTreeSet<Vec<u8>>,
    hash: u128,
    /// Why it can't fold, if it can't.
    blocked: Option<&'static str>,
    /// Whether debug sections refer to it.
    debug: bool,
}

impl Unit {
    fn main(&self) -> &Atom {
        &self.atoms[0]
    }
}

/// A member read.
struct Parsed<'a> {
    obj: Option<Object<'a>>,
    why_not: Option<String>,
    env: u128,
    side_effects: Option<&'static str>,
    units: Vec<Unit>,
    /// Each external definition: its name and unit (`None`: not a unit's).
    defs: Vec<(Vec<u8>, Option<usize>)>,
    /// `__compact_unwind`'s index, `__eh_frame`'s, and
    /// `__gcc_except_tab`'s, if any.
    unwind_section: Option<usize>,
    eh_section: Option<usize>,
    lsda_section: Option<usize>,
}

/// The size of a compact unwind entry (64-bit).
const UNWIND_ENTRY: u64 = 32;

/// The environment of `o`.
fn environment(o: &Object<'_>) -> (u128, Vec<Command<'static>>) {
    let mut h = H128::new();
    h.u64(u64::from(o.header.cputype.0));
    h.u64(u64::from(o.header.cpusubtype.0));
    h.u64(u64::from(o.header.flags));
    let mut keep = Vec::new();
    for c in &o.commands {
        if let Command::Other { cmd, body } = c
            && matches!(
                *cmd,
                LoadCommandType::BUILD_VERSION
                    | LoadCommandType::VERSION_MIN_MACOSX
                    | LoadCommandType::VERSION_MIN_IPHONEOS
                    | LoadCommandType::VERSION_MIN_TVOS
                    | LoadCommandType::VERSION_MIN_WATCHOS
            )
        {
            h.u64(u64::from(cmd.0));
            h.bytes(body);
            keep.push(Command::Other {
                cmd: *cmd,
                body: Cow::Owned(body.to_vec()),
            });
        }
    }
    (h.finish(), keep)
}

/// Whether `y` is one of LLVM's section-start labels (`ltmp0` and on,
/// arm64's local symbols at each section's start): not an atom's, it stays
/// at its section's start when atoms are cut.
fn section_label(y: &Symbol<'_>) -> bool {
    !y.is_external() && y.name.starts_with(b"ltmp") && y.name[4..].iter().all(u8::is_ascii_digit)
}

/// The atoms of section `si` (ordinal `si + 1`): each range of offsets
/// and the symbols in it, in order.
fn atoms(o: &Object<'_>, si: usize, s: &Section<'_>) -> Vec<(Range<u64>, Vec<u32>)> {
    let ordinal = si + 1;
    let mut syms: Vec<(u64, u32)> = o
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, y)| y.in_section() && usize::from(y.n_sect) == ordinal && !section_label(y))
        .map(|(i, y)| (y.n_value.wrapping_sub(s.addr), i as u32))
        .collect();
    syms.sort_unstable();
    let size = s.size();
    let mut out: Vec<(Range<u64>, Vec<u32>)> = Vec::new();
    let mut starts: Vec<u64> = syms
        .iter()
        .filter(|&&(_, i)| o.symbols[i as usize].n_desc & N_ALT_ENTRY == 0)
        .map(|&(a, _)| a)
        .collect();
    starts.dedup();
    if starts.first() != Some(&0) {
        starts.insert(0, 0);
    }
    for (k, &a) in starts.iter().enumerate() {
        let end = starts.get(k + 1).copied().unwrap_or(size).min(size);
        if a >= end && !(a == end && a == size && k + 1 == starts.len()) {
            continue;
        }
        out.push((a..end, Vec::new()));
    }
    for &(a, i) in &syms {
        // The atom holding `a` (a symbol at the end goes to the last).
        let k = out.partition_point(|(r, _)| r.start <= a).saturating_sub(1);
        if let Some(atom) = out.get_mut(k) {
            atom.1.push(i);
        }
    }
    out
}

/// The index of the atom of `atoms` (in order) holding offset `off`.
fn atom_at(atoms: &[(Range<u64>, Vec<u32>)], off: u64) -> Option<usize> {
    let k = atoms
        .partition_point(|(r, _)| r.start <= off)
        .checked_sub(1)?;
    (off < atoms[k].0.end).then_some(k)
}

/// The little-endian value of `n` bytes (at most 8) at `b[at..]`.
fn read_le(b: &[u8], at: usize, n: usize) -> Option<u64> {
    let s = b.get(at..at.checked_add(n)?)?;
    let mut v = [0u8; 8];
    v[..n].copy_from_slice(s);
    Some(u64::from_le_bytes(v))
}

/// Writes `v`'s low `n` bytes (at most 8) at `b[at..]`, little-endian.
fn write_le(b: &mut [u8], at: usize, n: usize, v: u64) {
    b[at..at + n].copy_from_slice(&v.to_le_bytes()[..n]);
}

/// [`read_le`] at a file offset.
fn le(bytes: &[u8], at: u64, n: u8) -> Option<u64> {
    read_le(bytes, usize::try_from(at).ok()?, usize::from(n))
}

/// A pointer's value as its encoding's format reads it (sign-extended for
/// the signed formats).
fn eh_value(bytes: &[u8], at: u64, size: u8, encoding: u8) -> Option<i64> {
    let v = le(bytes, at, size)?;
    let bits = 8 * u32::from(size);
    Some(if encoding & eh_frame::DW_EH_PE_SIGNED != 0 && bits < 64 {
        ((v << (64 - bits)) as i64) >> (64 - bits)
    } else {
        v as i64
    })
}

/// The length of atom `a` that is what it is: a function's padding (the
/// bytes after its end, by its one unwind entry, up to the next atom: the
/// next function's alignment, which x86-64's code has and copies at a
/// section's end don't) isn't, when nothing (a relocation, a symbol) is
/// in it. Its whole length otherwise.
fn function_length(
    o: &Object<'_>,
    s: &Section<'_>,
    a: &Atom,
    unwind: &[(u64, Option<(usize, u64)>)],
    unwind_bytes: &[u8],
) -> u64 {
    use turbonop_macho::section_flags;
    let full = a.range.end - a.range.start;
    if s.flags & (section_flags::S_ATTR_PURE_INSTRUCTIONS | section_flags::S_ATTR_SOME_INSTRUCTIONS)
        == 0
    {
        return full;
    }
    let [(e, _)] = unwind else { return full };
    let (Some(start), Some(len)) = (le(unwind_bytes, *e, 8), le(unwind_bytes, *e + 8, 4)) else {
        return full;
    };
    if start.wrapping_sub(s.addr) != a.range.start || len == 0 || len >= full {
        return full;
    }
    let end = a.range.start + len;
    let in_tail = a
        .relocations
        .iter()
        .any(|&i| u64::from(s.relocations[i].address) >= end)
        || a.symbols
            .iter()
            .any(|&i| o.symbols[i as usize].n_value.wrapping_sub(s.addr) >= end);
    if in_tail { full } else { len }
}

/// Reads a member.
fn parse<'a>(input: &Input<'a>, sections_declared: Sections<'_>) -> Parsed<'a> {
    let mut p = Parsed {
        obj: None,
        why_not: None,
        env: 0,
        side_effects: None,
        units: Vec::new(),
        defs: Vec::new(),
        unwind_section: None,
        eh_section: None,
        lsda_section: None,
    };
    let Ok(o) = Object::parse(input.data) else {
        p.why_not = Some("not a Mach-O object turbonop-lib reads".into());
        return p;
    };
    if o.header.filetype != FileType::OBJECT {
        p.why_not = Some("not an object (MH_OBJECT)".into());
        return p;
    }
    let cputype = o.header.cputype;
    let arm64 = cputype == turbonop_macho::CpuType::ARM64;
    let x86_64 = cputype == turbonop_macho::CpuType::X86_64;
    let subsections = o.header.flags & header_flags::MH_SUBSECTIONS_VIA_SYMBOLS != 0;
    // Definitions (every member's: they decide what folds).
    let defs_of = |o: &Object<'_>| -> Vec<(Vec<u8>, Option<usize>)> {
        o.symbols
            .iter()
            .filter(|y| y.is_external() && !y.is_undefined() && y.symbol_type() != SymbolType::INDR)
            .map(|y| (y.name.to_vec(), None))
            .chain(
                o.symbols
                    .iter()
                    .filter(|y| {
                        y.is_external()
                            && SymbolType::from_n_type(y.n_type) == SymbolType::UNDF
                            && y.n_value != 0
                    })
                    .map(|y| (y.name.to_vec(), None)),
            )
            .collect()
    };
    if !(arm64 || x86_64) || !o.is_64() || !subsections {
        p.defs = defs_of(&o);
        p.why_not = Some(if subsections {
            "not arm64 or x86-64".into()
        } else {
            "not split into atoms (no MH_SUBSECTIONS_VIA_SYMBOLS)".into()
        });
        return p;
    }
    let (env, _) = environment(&o);
    p.env = env;
    p.side_effects = side_effects(&o, sections_declared);
    let endian = o.endian();
    let sections: Vec<&Section<'_>> = o.sections().collect();
    let find = |seg: &[u8], name: &[u8]| {
        sections
            .iter()
            .position(|s| s.segment_name() == seg && s.name() == name)
    };
    p.unwind_section = find(b"__LD", b"__compact_unwind");
    p.eh_section = find(b"__TEXT", b"__eh_frame");
    p.lsda_section = find(b"__TEXT", b"__gcc_except_tab");
    let ls = p.lsda_section;

    // Atoms of the unit sections and of `__gcc_except_tab`; units.
    let mut atom_list: Vec<Vec<(Range<u64>, Vec<u32>)>> = vec![Vec::new(); sections.len()];
    let mut atom_unit: Vec<Vec<Option<usize>>> = vec![Vec::new(); sections.len()];
    let mut units: Vec<Unit> = Vec::new();
    for (si, s) in sections.iter().enumerate() {
        let lsda = Some(si) == ls;
        if !unit_section(s) && !lsda {
            continue;
        }
        let list = atoms(&o, si, s);
        let mut owners = vec![None; list.len()];
        if !lsda {
            for (k, (range, syms)) in list.iter().enumerate() {
                let ext: Vec<u32> = syms
                    .iter()
                    .copied()
                    .filter(|&i| o.symbols[i as usize].is_external())
                    .collect();
                if ext.is_empty()
                    || !ext
                        .iter()
                        .all(|&i| o.symbols[i as usize].n_desc & N_WEAK_DEF != 0)
                {
                    continue;
                }
                owners[k] = Some(units.len());
                units.push(Unit {
                    atoms: vec![Atom {
                        section: si,
                        range: range.clone(),
                        symbols: syms.clone(),
                        relocations: Vec::new(),
                    }],
                    names: ext
                        .iter()
                        .map(|&i| o.symbols[i as usize].name.to_vec())
                        .collect(),
                    unwind: Vec::new(),
                    fdes: Vec::new(),
                    refs: BTreeSet::new(),
                    hash: 0,
                    blocked: None,
                    debug: false,
                });
            }
        }
        atom_list[si] = list;
        atom_unit[si] = owners;
    }
    let unit_at = |si: usize, off: u64| -> Option<usize> {
        atom_unit
            .get(si)?
            .get(atom_at(atom_list.get(si)?, off)?)
            .copied()
            .flatten()
    };
    // The LSDA atom an offset of `__gcc_except_tab` is in.
    let lsda_at = |off: u64| -> Option<usize> { atom_at(&atom_list[ls?], off) };
    let n_lsda = ls.map_or(0, |l| atom_list[l].len());
    // Each LSDA atom's relocations, the names they name, and whether
    // anything but a unit's unwind information reaches it (or it reaches
    // a local symbol): then it can't move.
    let mut lsda_relocs: Vec<Vec<usize>> = vec![Vec::new(); n_lsda];
    let mut lsda_refs: Vec<BTreeSet<Vec<u8>>> = vec![BTreeSet::new(); n_lsda];
    let mut lsda_bad = vec![false; n_lsda];
    let mut lsda_users: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n_lsda];
    // The unit (or LSDA atom) each symbol is in.
    let mut sym_unit: Vec<Option<usize>> = vec![None; o.symbols.len()];
    for (k, u) in units.iter().enumerate() {
        for &i in &u.main().symbols {
            sym_unit[i as usize] = Some(k);
        }
    }
    let mut sym_lsda: Vec<Option<usize>> = vec![None; o.symbols.len()];
    if let Some(l) = ls {
        for (k, (_, syms)) in atom_list[l].iter().enumerate() {
            for &i in syms {
                sym_lsda[i as usize] = Some(k);
            }
        }
    }
    let section_of_addr = |a: u64| -> Option<(usize, u64)> {
        sections
            .iter()
            .position(|s| a >= s.addr && a - s.addr < s.size().max(1))
            .map(|i| (i, a - sections[i].addr))
    };
    let block = |units: &mut Vec<Unit>, k: usize, why: &'static str| {
        if units[k].blocked.is_none() {
            units[k].blocked = Some(why);
        }
    };
    // Sections a relocation reaches without a decoded address.
    let mut opaque: BTreeSet<usize> = BTreeSet::new();

    // Every relocation: which unit (or LSDA) its place is in, and what it
    // reaches. (An unwind entry's personality and LSDA fields are read
    // below, with the entry.)
    for (si, s) in sections.iter().enumerate() {
        let is_unwind = Some(si) == p.unwind_section;
        let is_lsda = Some(si) == ls;
        let debug = s.segment_name() == b"__DWARF";
        let units_here = unit_section(s);
        for fx in relocation::fixups(cputype, &s.relocations) {
            let first = s.relocations[fx.start];
            let place = u64::from(first.address);
            if is_unwind && place % UNWIND_ENTRY >= 16 {
                continue;
            }
            let owner = if units_here { unit_at(si, place) } else { None };
            let lsda_owner = if is_lsda { lsda_at(place) } else { None };
            if let Some(k) = owner {
                units[k].atoms[0].relocations.extend(fx.clone());
            }
            if let Some(l) = lsda_owner {
                lsda_relocs[l].extend(fx.clone());
            }
            for ri in fx.clone() {
                let r = s.relocations[ri];
                if r.value.is_some() {
                    // Scattered: 32-bit targets only; not read here.
                    if let Some(k) = owner {
                        block(&mut units, k, "a scattered relocation");
                    }
                    if let Some(l) = lsda_owner {
                        lsda_bad[l] = true;
                    }
                    continue;
                }
                if arm64 && r.kind == turbonop_macho::relocation::arm64::ARM64_RELOC_ADDEND {
                    continue;
                }
                if r.external {
                    let Some(y) = o.symbols.get(r.symbolnum as usize) else {
                        if let Some(k) = owner {
                            block(&mut units, k, "a relocation naming no symbol");
                        }
                        if let Some(l) = lsda_owner {
                            lsda_bad[l] = true;
                        }
                        continue;
                    };
                    if y.is_external() {
                        if let Some(k) = owner {
                            units[k].refs.insert(y.name.to_vec());
                        }
                        if let Some(l) = lsda_owner {
                            lsda_refs[l].insert(y.name.to_vec());
                        }
                        continue;
                    }
                    // A local symbol.
                    if let Some(l) = sym_lsda[r.symbolnum as usize] {
                        if !debug && lsda_owner != Some(l) {
                            lsda_bad[l] = true;
                        }
                    } else if lsda_owner.is_some() {
                        lsda_bad[lsda_owner.unwrap_or(0)] = true;
                    }
                    let target = sym_unit[r.symbolnum as usize];
                    match (owner, target) {
                        (Some(k), Some(t)) if k == t => {}
                        (Some(k), _) => block(&mut units, k, "reaches a local symbol outside it"),
                        (None, Some(t)) if debug => units[t].debug = true,
                        (None, Some(t)) => {
                            block(&mut units, t, "a local symbol of it named from outside");
                        }
                        (None, None) => {}
                    }
                    continue;
                }
                // A local relocation.
                if let Some(k) = owner {
                    block(&mut units, k, "a section-relative relocation");
                }
                if let Some(l) = lsda_owner {
                    lsda_bad[l] = true;
                }
                if !relocation::names_section(cputype, &r) {
                    continue;
                }
                let Some(addr) =
                    turbonop_macho_object::relocation::local_address(cputype, endian, s, ri)
                else {
                    opaque.insert(r.symbolnum as usize - 1);
                    continue;
                };
                // (In the section it names: an address at a section's end is
                // that section's, not the next one's.)
                let ts = r.symbolnum as usize - 1;
                let Some(toff) = sections.get(ts).and_then(|x| addr.checked_sub(x.addr)) else {
                    continue;
                };
                if Some(ts) == ls {
                    if let Some(l) = lsda_at(toff)
                        && !debug
                    {
                        lsda_bad[l] = true;
                    }
                    continue;
                }
                let Some(t) = unit_at(ts, toff) else {
                    continue;
                };
                if is_unwind && place % UNWIND_ENTRY == 0 && fx.len() == 1 {
                    // An unwind entry's function: the unit's own.
                    units[t].unwind.push((place, None));
                } else if debug {
                    units[t].debug = true;
                } else if owner != Some(t) {
                    block(&mut units, t, "reached from outside by a local relocation");
                }
            }
        }
    }
    for u in &mut units {
        if opaque.contains(&u.main().section) && u.blocked.is_none() {
            u.blocked = Some("a relocation into its section isn't decoded");
        }
        // An entry of a table the user declared initializers keeps its
        // place in its object's order.
        let s = sections[u.main().section];
        if !known_section(s.segment_name(), s.name())
            && sections_declared.kind(s.name()) == Some(SectionKind::Initializers)
            && u.blocked.is_none()
        {
            u.blocked = Some("an entry of a section declared initializers");
        }
    }
    if ls.is_some_and(|x| opaque.contains(&x)) {
        lsda_bad.fill(true);
    }
    // Unwind entries: the personality by name, the LSDA in an atom of
    // `__gcc_except_tab`; the entry's function must start in the unit and
    // its length stay in it.
    if let Some(ui) = p.unwind_section {
        let s = sections[ui];
        let at: BTreeMap<u64, usize> = s
            .relocations
            .iter()
            .enumerate()
            .map(|(i, r)| (u64::from(r.address), i))
            .collect();
        let bytes = s.bytes().unwrap_or(&[]);
        for k in 0..units.len() {
            let mut entries = std::mem::take(&mut units[k].unwind);
            for (e, lsda) in &mut entries {
                if let Some(&ri) = at.get(&(*e + 16)) {
                    let r = s.relocations[ri];
                    match o.symbols.get(r.symbolnum as usize) {
                        Some(y) if r.external && y.is_external() => {
                            units[k].refs.insert(y.name.to_vec());
                        }
                        _ => block(&mut units, k, "a personality that isn't named"),
                    }
                }
                if let Some(&ri) = at.get(&(*e + 24)) {
                    let r = s.relocations[ri];
                    let target = if r.external {
                        o.symbols.get(r.symbolnum as usize).and_then(|y| {
                            let l = sym_lsda.get(r.symbolnum as usize).copied().flatten()?;
                            let base = sections[ls?].addr + atom_list[ls?][l].0.start;
                            let addend = le(bytes, *e + 24, 8)?;
                            Some((l, y.n_value.wrapping_sub(base).wrapping_add(addend)))
                        })
                    } else {
                        turbonop_macho_object::relocation::local_address(cputype, endian, s, ri)
                            .and_then(|a| {
                                let lsec = ls?;
                                if r.symbolnum as usize != lsec + 1 {
                                    return None;
                                }
                                let off = a.checked_sub(sections[lsec].addr)?;
                                let l = lsda_at(off)?;
                                Some((l, off - atom_list[lsec][l].0.start))
                            })
                    };
                    match target {
                        Some((l, off)) => {
                            lsda_users[l].insert(k);
                            *lsda = Some((l, off));
                        }
                        None => block(&mut units, k, "an LSDA outside __gcc_except_tab"),
                    }
                }
                let len = le(bytes, *e + 8, 4).unwrap_or(0);
                let start = le(bytes, *e, 8).unwrap_or(0);
                let u = units[k].main();
                let off = start.wrapping_sub(sections[u.section].addr);
                if off < u.range.start || off + len > u.range.end {
                    block(&mut units, k, "an unwind entry reaching outside it");
                }
            }
            units[k].unwind = entries;
        }
    }
    // FDEs: each unit's, with its LSDA; the CIE's personality by name.
    if let Some(ei) = p.eh_section {
        let s = sections[ei];
        let bytes = s.bytes().unwrap_or(&[]);
        let records = crate::elf::eh_frame::records(bytes, false);
        let ptrs = eh_frame::pointers(bytes, true, endian);
        match (records, ptrs) {
            (Some(records), Some(ptrs)) => {
                // Relocations by record.
                let mut rels_of: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
                for (ri, r) in s.relocations.iter().enumerate() {
                    let a = u64::from(r.address) as usize;
                    let k = records.partition_point(|x| x.start <= a).saturating_sub(1);
                    rels_of.entry(k).or_default().push(ri);
                }
                let mut by_record: BTreeMap<usize, Vec<&eh_frame::Pointer>> = BTreeMap::new();
                for ptr in &ptrs {
                    by_record.entry(ptr.record.0).or_default().push(ptr);
                }
                for (k, rec) in records.iter().enumerate() {
                    let Some(cie_start) = rec.cie else { continue };
                    let fields = by_record.get(&rec.start).cloned().unwrap_or_default();
                    let Some(pc) = fields
                        .iter()
                        .find(|f| f.kind == eh_frame::PointerKind::PcBegin)
                    else {
                        continue;
                    };
                    if rels_of.contains_key(&k) {
                        // A relocated FDE (not what LLVM writes for x86-64):
                        // its function's unit, if a relocation names it,
                        // stays; any other unit might be its, so all do.
                        for &ri in &rels_of[&k] {
                            let r = s.relocations[ri];
                            match sym_unit.get(r.symbolnum as usize) {
                                Some(Some(t)) if r.external => {
                                    block(&mut units, *t, "an FDE with relocations");
                                }
                                _ => {
                                    for t in 0..units.len() {
                                        block(&mut units, t, "an FDE with relocations");
                                    }
                                }
                            }
                        }
                        continue;
                    }
                    let at = pc.offset as u64;
                    let Some(v) = eh_value(bytes, at, pc.size, pc.encoding) else {
                        continue;
                    };
                    let target = match pc.encoding & eh_frame::DW_EH_PE_APPLICATION_MASK {
                        eh_frame::DW_EH_PE_PCREL => s.addr.wrapping_add(at).wrapping_add(v as u64),
                        eh_frame::DW_EH_PE_ABSPTR => v as u64,
                        _ => {
                            for t in 0..units.len() {
                                block(&mut units, t, "an FDE pointer of an encoding not known");
                            }
                            continue;
                        }
                    };
                    let Some((ts, toff)) = section_of_addr(target) else {
                        continue;
                    };
                    let Some(t) = unit_at(ts, toff) else { continue };
                    let len = le(bytes, at + u64::from(pc.size), pc.size).unwrap_or(u64::MAX);
                    let u = units[t].main();
                    if pc.encoding & eh_frame::DW_EH_PE_APPLICATION_MASK != eh_frame::DW_EH_PE_PCREL
                        || pc.encoding & eh_frame::DW_EH_PE_INDIRECT != 0
                        || toff.checked_add(len).is_none_or(|e| e > u.range.end)
                    {
                        block(&mut units, t, "an FDE reaching outside it");
                        continue;
                    }
                    let pcp = EhPointer {
                        at: at - rec.start as u64,
                        size: pc.size,
                        encoding: pc.encoding,
                        atom: 0,
                        offset: toff - u.range.start,
                    };
                    // Its LSDA.
                    let mut lsda = None;
                    if let Some(lp) = fields
                        .iter()
                        .find(|f| f.kind == eh_frame::PointerKind::Lsda)
                    {
                        let at = lp.offset as u64;
                        let v = eh_value(bytes, at, lp.size, lp.encoding).unwrap_or(0);
                        let target = s.addr.wrapping_add(at).wrapping_add(v as u64);
                        let found = ls.and_then(|l| {
                            let off = target.checked_sub(sections[l].addr)?;
                            let a = lsda_at(off)?;
                            Some((a, off - atom_list[l][a].0.start))
                        });
                        match found {
                            Some((a, off))
                                if lp.encoding & eh_frame::DW_EH_PE_APPLICATION_MASK
                                    == eh_frame::DW_EH_PE_PCREL
                                    && lp.encoding & eh_frame::DW_EH_PE_INDIRECT == 0 =>
                            {
                                lsda_users[a].insert(t);
                                lsda = Some(EhPointer {
                                    at: at - rec.start as u64,
                                    size: lp.size,
                                    encoding: lp.encoding,
                                    atom: a,
                                    offset: off,
                                });
                            }
                            _ if v == 0 => {}
                            _ => block(&mut units, t, "an FDE's LSDA outside __gcc_except_tab"),
                        }
                    }
                    // Its CIE: its relocations (the personality) by name.
                    let Some(ci) = crate::elf::eh_frame::index_of(&records, cie_start) else {
                        block(&mut units, t, "an FDE whose CIE doesn't read");
                        continue;
                    };
                    for &ri in rels_of.get(&ci).map_or(&[][..], Vec::as_slice) {
                        let r = s.relocations[ri];
                        match o.symbols.get(r.symbolnum as usize) {
                            Some(y) if r.external && y.is_external() => {
                                units[t].refs.insert(y.name.to_vec());
                            }
                            _ => block(&mut units, t, "a CIE's relocation that isn't named"),
                        }
                    }
                    let c = &records[ci];
                    units[t].fdes.push(Fde {
                        record: rec.start as u64..rec.end() as u64,
                        cie: c.start as u64..c.end() as u64,
                        id_at: rec.id_at as u64,
                        pc: pcp,
                        lsda,
                    });
                }
            }
            _ if !bytes.is_empty() => {
                for k in 0..units.len() {
                    block(&mut units, k, "an __eh_frame that doesn't decode");
                }
            }
            _ => {}
        }
    }
    // Each unit's LSDAs become atoms of it, when nothing else reaches them.
    let mut lsda_atom: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    if let Some(l) = ls {
        let mut wanted: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        for (a, users) in lsda_users.iter().enumerate() {
            for &k in users {
                wanted.entry(k).or_default().insert(a);
            }
        }
        for (k, set) in wanted {
            for a in set {
                if lsda_bad[a] || lsda_users[a].len() > 1 {
                    block(&mut units, k, "an LSDA reached from outside its unit");
                    continue;
                }
                let (range, syms) = atom_list[l][a].clone();
                let idx = units[k].atoms.len();
                units[k].atoms.push(Atom {
                    section: l,
                    range,
                    symbols: syms,
                    relocations: lsda_relocs[a].clone(),
                });
                let refs = lsda_refs[a].clone();
                units[k].refs.extend(refs);
                lsda_atom.insert((k, a), idx);
            }
        }
    }
    for k in 0..units.len() {
        let mut ok = true;
        for (_, lsda) in &mut units[k].unwind {
            if let Some((a, off)) = *lsda {
                match lsda_atom.get(&(k, a)) {
                    Some(&i) => *lsda = Some((i, off)),
                    None => ok = false,
                }
            }
        }
        for f in &mut units[k].fdes {
            if let Some(lp) = &mut f.lsda {
                match lsda_atom.get(&(k, lp.atom)) {
                    Some(&i) => lp.atom = i,
                    None => ok = false,
                }
            }
        }
        if !ok {
            block(&mut units, k, "an LSDA reached from outside its unit");
        }
    }
    // Data in code and optimization hints in a unit.
    for c in &o.commands {
        if let Command::LinkeditData { cmd, data } = c {
            let addrs: Vec<u64> = match *cmd {
                turbonop_macho::LoadCommandType::DATA_IN_CODE => {
                    turbonop_macho_object::linkedit::decode_data_in_code(data, endian)
                        .map(|v| v.iter().map(|e| u64::from(e.offset)).collect())
                        .unwrap_or_default()
                }
                turbonop_macho::LoadCommandType::LINKER_OPTIMIZATION_HINT => {
                    turbonop_macho_object::linkedit::decode_hints(data)
                        .map(|v| v.iter().flat_map(|h| h.args.clone()).collect())
                        .unwrap_or_default()
                }
                _ => continue,
            };
            for a in addrs {
                if let Some((ts, toff)) = section_of_addr(a)
                    && let Some(t) = unit_at(ts, toff)
                {
                    block(&mut units, t, "data in code or an optimization hint");
                }
            }
        }
    }

    // Identity hashes.
    let unwind_rel: BTreeMap<u64, usize> = p
        .unwind_section
        .map(|ui| {
            sections[ui]
                .relocations
                .iter()
                .enumerate()
                .map(|(i, r)| (u64::from(r.address), i))
                .collect()
        })
        .unwrap_or_default();
    let unwind_bytes = p
        .unwind_section
        .and_then(|ui| sections[ui].bytes())
        .unwrap_or(&[]);
    for u in &mut units {
        let mut h = H128::new();
        h.u128(env);
        for (ai, a) in u.atoms.iter().enumerate() {
            let s = sections[a.section];
            h.u64(ai as u64);
            h.bytes(s.segment_name());
            h.bytes(s.name());
            h.u64(u64::from(s.flags));
            h.u64(u64::from(s.align));
            let len = if ai == 0 {
                function_length(&o, s, a, &u.unwind, unwind_bytes)
            } else {
                a.range.end - a.range.start
            };
            h.u64(len);
            if let Some(b) = s.bytes() {
                h.bytes(&b[a.range.start as usize..(a.range.start + len) as usize]);
            }
            let mut rels: Vec<usize> = a.relocations.clone();
            rels.sort_by_key(|&i| (s.relocations[i].address, i));
            for &i in &rels {
                let r = s.relocations[i];
                h.u64(u64::from(r.address) - a.range.start);
                h.u64(
                    u64::from(r.kind)
                        | u64::from(r.length) << 8
                        | u64::from(r.pcrel) << 16
                        | u64::from(r.external) << 17,
                );
                if r.external {
                    match o.symbols.get(r.symbolnum as usize) {
                        Some(y) if y.is_external() => h.bytes(&y.name),
                        Some(y) => {
                            h.u64(1);
                            h.u64(y.n_value.wrapping_sub(s.addr) - a.range.start);
                        }
                        None => h.u64(2),
                    }
                } else {
                    h.u64(u64::from(r.symbolnum));
                }
            }
            for &i in &a.symbols {
                let y = &o.symbols[i as usize];
                // (An LSDA's local label, `GCC_except_tableN`, is numbered
                // by its object: not part of what it is.)
                if ai == 0 || y.is_external() {
                    h.bytes(&y.name);
                }
                h.u64(u64::from(y.n_type) | u64::from(y.n_desc) << 8);
                h.u64(y.n_value.wrapping_sub(s.addr) - a.range.start);
            }
        }
        let main = u.main();
        let s = sections[main.section];
        if let Some(ui) = p.unwind_section {
            let us = sections[ui];
            let b = us.bytes().unwrap_or(&[]);
            for &(e, lsda) in &u.unwind {
                let e = e as usize;
                if let Some(entry) = b.get(e..e + 32) {
                    let start = u64::from_le_bytes(entry[..8].try_into().unwrap_or([0; 8]));
                    h.u64(start.wrapping_sub(s.addr).wrapping_sub(main.range.start));
                    h.bytes(&entry[8..16]);
                }
                if let Some(&ri) = unwind_rel.get(&(e as u64 + 16))
                    && let Some(y) = o.symbols.get(us.relocations[ri].symbolnum as usize)
                {
                    h.bytes(&y.name);
                }
                if let Some((a, off)) = lsda {
                    h.u64(3);
                    h.u64(a as u64);
                    h.u64(off);
                }
            }
        }
        if let Some(ei) = p.eh_section {
            let es = sections[ei];
            let b = es.bytes().unwrap_or(&[]);
            for f in &u.fdes {
                let mut rec = b[f.record.start as usize..f.record.end as usize].to_vec();
                rec[f.id_at as usize..f.id_at as usize + 4].fill(0);
                for q in std::iter::once(&f.pc).chain(&f.lsda) {
                    rec[q.at as usize..q.at as usize + usize::from(q.size)].fill(0);
                    h.u64(q.atom as u64);
                    h.u64(q.offset);
                }
                h.bytes(&rec);
                h.bytes(&b[f.cie.start as usize..f.cie.end as usize]);
                for r in &es.relocations {
                    let a = u64::from(r.address);
                    if f.cie.contains(&a) {
                        h.u64(a - f.cie.start);
                        h.u64(u64::from(r.kind) | u64::from(r.length) << 8);
                        if let Some(y) = o.symbols.get(r.symbolnum as usize) {
                            h.bytes(&y.name);
                        }
                    }
                }
            }
        }
        u.hash = h.finish();
    }
    let unit_of_name: BTreeMap<&[u8], usize> = units
        .iter()
        .enumerate()
        .flat_map(|(k, u)| u.names.iter().map(move |n| (n.as_slice(), k)))
        .collect();
    let mut defs = defs_of(&o);
    for (name, unit) in &mut defs {
        *unit = unit_of_name.get(name.as_slice()).copied();
    }
    drop(unit_of_name);
    p.defs = defs;
    p.units = units;
    p.obj = Some(o);
    p
}

/// A synthesized member being built.
struct Synth {
    /// Its givers (members), in order.
    givers: Vec<usize>,
    env: u128,
    /// Its units: (member, unit), the survivors.
    units: Vec<(usize, usize)>,
    anchor: Vec<u8>,
    name: Vec<u8>,
}

/// Folds the library `inputs`.
pub fn fold(inputs: &[Input<'_>], options: &Options<'_>) -> (Vec<Output>, Report) {
    let mut report = Report {
        members: inputs.len(),
        ..Report::default()
    };
    let mut clock = std::time::Instant::now();
    let mut lap = |report: &mut Report, what: &'static str| {
        let now = std::time::Instant::now();
        report.phases.push((what, now - clock));
        clock = now;
    };
    // (Members' costs differ widely: threads take them as they finish.)
    let parsed: Vec<Parsed<'_>> =
        turbonop_par::map_balanced(inputs, 1, |i| parse(i, options.sections));
    lap(&mut report, "reading");
    for p in &parsed {
        if let Some(w) = &p.why_not {
            *report.passed.entry(w.clone()).or_default() += 1;
        }
        report.units += p.units.len();
    }
    let unchanged = |inputs: &[Input<'_>]| -> Vec<Output> {
        inputs
            .iter()
            .enumerate()
            .map(|(i, m)| Output {
                name: m.name.to_vec(),
                data: None,
                input: Some(i),
            })
            .collect()
    };
    // Every definition of each name, in member order.
    let mut definers: HashMap<&[u8], Vec<(usize, Option<usize>)>> = HashMap::new();
    for (m, p) in parsed.iter().enumerate() {
        for (name, u) in &p.defs {
            definers.entry(name.as_slice()).or_default().push((m, *u));
        }
    }
    // The copies of each unit, by hash, in member order.
    let mut by_hash: BTreeMap<u128, Vec<(usize, usize)>> = BTreeMap::new();
    for (m, p) in parsed.iter().enumerate() {
        for (k, u) in p.units.iter().enumerate() {
            by_hash.entry(u.hash).or_default().push((m, k));
        }
    }
    // Whether each copy folds (per member, per unit), and why not.
    let mut folds: Vec<Vec<bool>> = parsed.iter().map(|p| vec![false; p.units.len()]).collect();
    let mut why: Vec<Vec<Option<&'static str>>> =
        parsed.iter().map(|p| vec![None; p.units.len()]).collect();
    for copies in by_hash.values() {
        let members: BTreeSet<usize> = copies.iter().map(|c| c.0).collect();
        if members.len() < 2 {
            for &(m, k) in copies {
                why[m][k] = Some("no copy in another member");
            }
            continue;
        }
        report.duplicated += 1;
        let (m0, k0) = copies[0];
        let names = &parsed[m0].units[k0].names;
        // Every definition of its names is a copy of this unit.
        let others = names.iter().any(|n| {
            definers.get(n.as_slice()).is_none_or(|ds| {
                ds.iter().any(|&(m, u)| {
                    u.is_none_or(|u| parsed[m].units[u].hash != parsed[m0].units[k0].hash)
                })
            })
        });
        // The first definer of each name.
        let first_has_side_effects = options.pull == Pull::Preserve
            && names.iter().any(|n| {
                definers
                    .get(n.as_slice())
                    .and_then(|ds| ds.first())
                    .is_some_and(|&(m, _)| parsed[m].side_effects.is_some())
            });
        for &(m, k) in copies {
            let u = &parsed[m].units[k];
            why[m][k] = if let Some(b) = u.blocked {
                Some(b)
            } else if others {
                Some("its names have other definitions")
            } else if first_has_side_effects {
                Some("its first definer has side effects (--pull=preserve)")
            } else {
                None
            };
            folds[m][k] = why[m][k].is_none();
        }
    }
    // A unit naming a name its member keeps must stay; a unit with fewer
    // than two folding copies stays. To a fixpoint.
    // (Each member's definitions by name: the unit, if a unit's.)
    // (Lookups only: hash maps.)
    let defs_by_name: Vec<HashMap<&[u8], Vec<Option<usize>>>> = parsed
        .iter()
        .map(|p| {
            let mut m: HashMap<&[u8], Vec<Option<usize>>> = HashMap::new();
            for (n, u) in &p.defs {
                m.entry(n.as_slice()).or_default().push(*u);
            }
            m
        })
        .collect();
    // (A worklist: a unit that stays makes stay the units of its member
    // that name its names, and its copies stay when one member is left.)
    let users: Vec<HashMap<&[u8], Vec<usize>>> = parsed
        .iter()
        .map(|p| {
            let mut m: HashMap<&[u8], Vec<usize>> = HashMap::new();
            for (k, u) in p.units.iter().enumerate() {
                for r in &u.refs {
                    m.entry(r.as_slice()).or_default().push(k);
                }
            }
            m
        })
        .collect();
    let groups: Vec<&Vec<(usize, usize)>> = by_hash.values().collect();
    let mut group_of: Vec<Vec<usize>> = parsed.iter().map(|p| vec![0; p.units.len()]).collect();
    for (g, copies) in groups.iter().enumerate() {
        for &(m, k) in *copies {
            group_of[m][k] = g;
        }
    }
    let mut work: Vec<(usize, usize)> = Vec::new();
    for (m, p) in parsed.iter().enumerate() {
        for (k, u) in p.units.iter().enumerate() {
            if !folds[m][k] {
                work.push((m, k));
                continue;
            }
            // Names a definition that isn't a unit's.
            let stays = u.refs.iter().any(|r| {
                defs_by_name[m]
                    .get(r.as_slice())
                    .is_some_and(|ds| ds.iter().any(Option::is_none))
            });
            if stays {
                folds[m][k] = false;
                why[m][k] = Some("calls a name of its member that stays");
                work.push((m, k));
            }
        }
    }
    while let Some((m, k)) = work.pop() {
        for n in &parsed[m].units[k].names {
            for &k2 in users[m].get(n.as_slice()).map_or(&[][..], Vec::as_slice) {
                if folds[m][k2] {
                    folds[m][k2] = false;
                    why[m][k2] = Some("calls a name of its member that stays");
                    work.push((m, k2));
                }
            }
        }
        let copies = groups[group_of[m][k]];
        let mut live = copies.iter().filter(|&&(m, k)| folds[m][k]).map(|c| c.0);
        if let Some(first) = live.next()
            && live.all(|x| x == first)
        {
            for &(m2, k2) in copies {
                if folds[m2][k2] {
                    folds[m2][k2] = false;
                    why[m2][k2] = Some("its other copies stayed");
                    work.push((m2, k2));
                }
            }
        }
    }
    for w in why.iter().flatten().flatten() {
        *report.kept.entry(w).or_default() += 1;
    }

    // Synthesized members: by givers and environment.
    let mut synth: Vec<Synth> = Vec::new();
    let mut synth_of: BTreeMap<(Vec<usize>, u128), usize> = BTreeMap::new();
    // Where each folded copy's unit went: (member, unit) -> synthesized.
    let mut moved_to: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    // Where each moved name went.
    let mut name_to: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    for copies in by_hash.values() {
        let live: Vec<(usize, usize)> = copies
            .iter()
            .copied()
            .filter(|&(m, k)| folds[m][k])
            .collect();
        if live.len() < 2 {
            continue;
        }
        let givers: Vec<usize> = live
            .iter()
            .map(|c| c.0)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let env = parsed[live[0].0].env;
        let s = *synth_of.entry((givers.clone(), env)).or_insert_with(|| {
            synth.push(Synth {
                givers: givers.clone(),
                env,
                units: Vec::new(),
                anchor: Vec::new(),
                name: Vec::new(),
            });
            synth.len() - 1
        });
        synth[s].units.push(live[0]);
        for &c in &live {
            moved_to.insert(c, s);
        }
        for n in &parsed[live[0].0].units[live[0].1].names {
            name_to.insert(n.clone(), s);
        }
        report.folded += 1;
        report.copies += live.len();
    }
    if synth.is_empty() {
        return (unchanged(inputs), report);
    }
    // Synthesized members in the order of their first giver, then their
    // first unit (deterministic, whatever the threads).
    let mut order: Vec<usize> = (0..synth.len()).collect();
    order.sort_by(|&a, &b| {
        (&synth[a].givers, synth[a].units[0]).cmp(&(&synth[b].givers, synth[b].units[0]))
    });
    let mut renum = vec![0usize; synth.len()];
    for (new, &old) in order.iter().enumerate() {
        renum[old] = new;
    }
    let mut synth: Vec<Synth> = {
        let mut slots: Vec<Option<Synth>> = synth.into_iter().map(Some).collect();
        order
            .iter()
            .map(|&o| slots[o].take().expect("each once"))
            .collect()
    };
    for v in moved_to.values_mut() {
        *v = renum[*v];
    }
    for v in name_to.values_mut() {
        *v = renum[*v];
    }
    for (i, s) in synth.iter_mut().enumerate() {
        let mut h = H128::new();
        h.u128(s.env);
        h.bytes(options.salt);
        for &(m, k) in &s.units {
            h.u128(parsed[m].units[k].hash);
        }
        let v = h.finish();
        s.anchor = [ANCHOR_PREFIX, format!("{v:032x}").as_bytes()].concat();
        s.name = format!("__turbonop.{i}.o").into_bytes();
    }

    lap(&mut report, "choosing");
    // The survivors' members' DWARF, read once each, on every core.
    let debug_members: Vec<usize> = synth
        .iter()
        .filter(|s| s.units.iter().any(|&(m, k)| parsed[m].units[k].debug))
        .map(|s| s.units[0].0)
        .collect::<BTreeSet<usize>>()
        .into_iter()
        .collect();
    // Then the givers rewritten and that DWARF read, together, on every
    // core (threads take jobs as they finish: their costs differ widely).
    enum Job {
        Source(usize),
        Giver(usize),
    }
    enum Done<'p> {
        Source(Box<Result<debug::MemberDwarf<'p>, &'static str>>),
        Giver(Option<Rewritten>),
    }
    let jobs: Vec<Job> = debug_members
        .iter()
        .map(|&m| Job::Source(m))
        .chain((0..parsed.len()).map(Job::Giver))
        .collect();
    let done: Vec<Done<'_>> = turbonop_par::map_balanced(&jobs, 1, |j| match *j {
        Job::Source(m) => Done::Source(Box::new(debug::read(&parsed[m]))),
        Job::Giver(m) => {
            let gone: Vec<usize> = (0..parsed[m].units.len())
                .filter(|&k| folds[m][k])
                .collect();
            if gone.is_empty() {
                return Done::Giver(None);
            }
            let anchors: BTreeSet<usize> = gone.iter().map(|&k| moved_to[&(m, k)]).collect();
            Done::Giver(Some(rewrite_giver(
                &parsed[m],
                &gone,
                &anchors,
                &synth,
                options.debug_types == DebugTypes::Shared,
            )))
        }
    });
    let mut sources = Vec::with_capacity(debug_members.len());
    let mut rewritten: Vec<Option<Rewritten>> = Vec::with_capacity(parsed.len());
    for d in done {
        match d {
            Done::Source(s) => sources.push(*s),
            Done::Giver(g) => rewritten.push(g),
        }
    }
    lap(&mut report, "rewriting and reading DWARF");
    let source_of: BTreeMap<usize, &Result<debug::MemberDwarf<'_>, &'static str>> =
        debug_members.iter().copied().zip(sources.iter()).collect();
    // The synthesized members, on every core.
    let built: Vec<Result<(Vec<u8>, SynthDebug), String>> =
        turbonop_par::map_balanced(&(0..synth.len()).collect::<Vec<usize>>(), 1, |&i| {
            let src = synth[i]
                .units
                .first()
                .and_then(|&(m, _)| source_of.get(&m).copied());
            // The classes all its givers define in every link that loads
            // them (see `reach`): a link that loads it through a giver
            // has their definitions.
            let mut sets: Vec<&Supplies> = Vec::with_capacity(synth[i].givers.len());
            for &g in &synth[i].givers {
                match rewritten.get(g) {
                    Some(Some(Ok((.., Some(s))))) => sets.push(s),
                    _ => {
                        sets.clear();
                        break;
                    }
                }
            }
            sets.sort_by_key(|s| s.len());
            let supplied: Option<Supplies> = sets.split_first().map(|(first, rest)| {
                first
                    .iter()
                    .filter(|k| rest.iter().all(|s| s.contains(*k)))
                    .copied()
                    .collect()
            });
            build_synth(&parsed, &synth, i, &name_to, src, supplied.as_ref())
        });
    lap(&mut report, "synthesizing");
    let mut out = Vec::with_capacity(inputs.len() + synth.len());
    let mut failed_synth = false;
    for (i, b) in built.into_iter().enumerate() {
        match b {
            Ok((data, d)) => {
                report.synthesized_bytes += data.len() as u64;
                if d.described > 0 || d.dropped.is_some() {
                    match d.dropped {
                        None => report.debug_moved += d.described,
                        Some(why) => {
                            report.debug_dropped += d.described;
                            *report.debug_dropped_why.entry(why).or_default() += d.described;
                        }
                    }
                }
                report.debug_roots += d.roots;
                report.debug_tombstoned += d.tombstoned;
                report.debug_bytes += d.bytes;
                out.push(Output {
                    name: synth[i].name.clone(),
                    data: Some(data),
                    input: None,
                });
            }
            Err(e) => {
                *report
                    .kept_whole
                    .entry(format!("a synthesized member: {e}"))
                    .or_default() += 1;
                failed_synth = true;
            }
        }
    }
    if failed_synth {
        // (Givers would refer to anchors no member defines.)
        report.synthesized = 0;
        return (unchanged(inputs), report);
    }
    report.synthesized = synth.len();
    for (m, r) in rewritten.into_iter().enumerate() {
        match r {
            None => out.push(Output {
                name: inputs[m].name.to_vec(),
                data: None,
                input: Some(m),
            }),
            Some(Ok((data, tomb, removed, pruned, _))) => {
                report.tombstoned += tomb;
                match pruned {
                    Some(Ok(p)) => {
                        report.debug_pruned += 1;
                        report.debug_dead_removed += p.dead;
                        report.debug_dead_kept += p.dead_kept;
                        report.debug_reached_removed += p.reached;
                        report.debug_pruned_bytes += p.bytes;
                    }
                    Some(Err(why)) => *report.debug_unpruned_why.entry(why).or_default() += 1,
                    None => {}
                }
                report.removed_bytes += removed;
                out.push(Output {
                    name: inputs[m].name.to_vec(),
                    data: Some(data),
                    input: Some(m),
                });
            }
            Some(Err(e)) => {
                *report.kept_whole.entry(e).or_default() += 1;
                out.push(Output {
                    name: inputs[m].name.to_vec(),
                    data: None,
                    input: Some(m),
                });
            }
        }
    }
    (out, report)
}

/// A rewritten giver: its bytes, the debug relocations removed, and the
/// bytes of units removed; or why it couldn't be rewritten.
type Rewritten = Result<(Vec<u8>, usize, u64, Option<Pruning>, Option<Supplies>), String>;

/// The keys of the classes a giver's DWARF defines in every link that loads
/// it (see `reach`).
type Supplies = turbonop_hash::Set<u128>;

/// What pruning a giver's DWARF did, or why it didn't.
type Pruning = Result<prune::Pruned, &'static str>;

#[doc(hidden)]
pub mod adjust;
mod debug;
mod giver;
#[doc(hidden)]
pub mod prune;
mod reach;
mod synthesize;

use giver::*;
use synthesize::*;
