//! A format-independent view of debug information.
//!
//! [`DebugInfo`] wraps a format-specific reader (PDB, or DWARF in an ELF,
//! Mach-O, or WebAssembly file) and presents what analyses that are not
//! format-specific need:
//!
//! - [`Compiland`]s: the translation units (objects) linked into the image,
//!   and the libraries they came from;
//! - [`Contribution`]s: which address ranges of the image each compiland
//!   contributed;
//! - [`Group`]s: named subdivisions of sections, such as COFF groups
//!   (`.text$mn`, `.CRT$XCU`, ...), which the linker sorts input sections by.
//!
//! Addresses follow `turbonop-image`'s convention: RVAs for PE images,
//! virtual addresses for ELF and Mach-O, code section offsets for
//! WebAssembly.

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod bitcode_backend;
pub mod bytecode_backend;
pub mod clr_backend;
pub mod clr_native;
pub mod coff_object;
pub mod decompress;
pub mod dwarf_backend;
pub mod layout;
mod locate;
pub mod native_aot_backend;
pub mod options;
pub mod rust_statics;
pub use options::CompileOptions;
mod pdb_backend;
mod pdb_locate;
pub mod static_library_backend;
pub mod value;

use turbonop_core::Result;
use turbonop_image::DebugId;

pub use locate::{Frame, Locator};
pub use pdb_backend::{LINKER_MODULE, LinkerInfo, build_info, codeview_language};

/// A translation unit linked into an image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compiland {
    /// Its name: normally the path of its object file (`* Linker *` for
    /// what the linker itself produced).
    pub name: String,
    /// The library (archive) it came from; for objects given to the linker
    /// directly, normally the object path again; empty if unknown.
    pub library: String,
}

/// A range of an image contributed by a compiland.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Contribution {
    /// Its address.
    pub addr: u64,
    /// Its size in bytes.
    pub size: u64,
    /// The index of the contributing compiland in [`DebugInfo::compilands`].
    pub compiland: u32,
    /// The characteristics of the input section (PE section flags).
    pub characteristics: u32,
}

/// An inlined copy of a function: what was inlined, where, and the code
/// it occupies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InlineSite {
    /// The inlined function: an index into [`InlineSites::inlinees`].
    pub inlinee: u32,
    /// The start of the function it was inlined into (its outermost
    /// enclosing procedure).
    pub function: u64,
    /// Its code: (address, size), in order. Nested sites' code may be in
    /// these too (see [`exclusive_sizes`]).
    pub ranges: Vec<(u64, u64)>,
    /// The compiland it is in.
    pub compiland: u32,
    /// How many inline sites enclose it (0: inlined into a function).
    pub depth: u32,
}

/// Every inline site, and the inlined functions' names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InlineSites {
    /// The inlined functions' qualified names.
    pub inlinees: Vec<String>,
    /// How many parameters each inlined function takes (`this` among
    /// them), by index as `inlinees`, where the debug information says.
    pub params: Vec<Option<u32>>,
    /// Which of them have nothing recorded but the last part of their names
    /// (`push`), by index as `inlinees`: `false`, for those after its end.
    pub only_named: Vec<bool>,
    /// The sites.
    pub sites: Vec<InlineSite>,
    /// If all that is recorded is which functions were inlined into which:
    /// each site then stands for at least one copy, somewhere in its
    /// function, and has no ranges.
    pub unplaced: Option<Unplaced>,
}

/// What is known of inlined functions that are recorded without their places.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unplaced {
    /// The functions that are one of several instances of a generic one, by
    /// address: the first of those, which its sites are said to be in, and
    /// how many there are. Which of them has a copy isn't recorded.
    pub instances: std::collections::HashMap<u64, (u64, u32)>,
}

impl InlineSite {
    /// The bytes its ranges cover. (Saturating: a damaged file's sizes can
    /// add up to more than there is.)
    pub fn size(&self) -> u64 {
        self.ranges.iter().fold(0, |n, r| n.saturating_add(r.1))
    }
}

/// The inline sites with copies of one function's sites (identical code
/// folding leaves one record per module at the same address) removed, and
/// each one's own bytes: every byte goes to the deepest site covering it
/// (a nested site's code is its own, not its caller's), once.
pub fn exclusive_sizes(sites: Vec<InlineSite>) -> Vec<(InlineSite, u64)> {
    let (kept, own) = exclusive_order(&sites);
    let mut sites: Vec<Option<InlineSite>> = sites.into_iter().map(Some).collect();
    kept.iter()
        .zip(own)
        .filter_map(|(&i, own)| Some((sites[i as usize].take()?, own)))
        .collect()
}

/// [`exclusive_sizes`] by index: each site's own bytes, or `None` for a
/// copy of another.
pub fn exclusive_sizes_by_index(sites: &[InlineSite]) -> Vec<Option<u64>> {
    let (kept, own) = exclusive_order(sites);
    let mut out = vec![None; sites.len()];
    for (&i, own) in kept.iter().zip(own) {
        out[i as usize] = Some(own);
    }
    out
}

/// The sites [`exclusive_sizes`] keeps (indexes into `sites`), in its
/// order (by the function they are in), and their own bytes.
pub fn exclusive_order(all: &[InlineSite]) -> (Vec<u32>, Vec<u64>) {
    let first = |s: &InlineSite| s.ranges.first().map_or(0, |r| r.0);
    // The sites in a total order (what is left of copies, and the order
    // sites claim their bytes in, depend on nothing else): by function and
    // first address, sorted on every core as compact keys; then the rest.
    let key = |s: &InlineSite| (s.inlinee, s.ranges.len(), s.depth);
    let mut order: Vec<(u64, u64, u32)> = turbonop_par::map_range(all.len(), 64 * 1024, |i| {
        let s = &all[i];
        (s.function, first(s), u32::try_from(i).unwrap_or(u32::MAX))
    });
    turbonop_par::sort_by(&mut order, |a, b| {
        (a.0, a.1).cmp(&(b.0, b.1)).then_with(|| {
            let (x, y) = (&all[a.2 as usize], &all[b.2 as usize]);
            // (Copies, alike but for their compilands, side by side.)
            key(x)
                .cmp(&key(y))
                .then_with(|| x.ranges.cmp(&y.ranges))
                .then(x.compiland.cmp(&y.compiland))
                .then(a.2.cmp(&b.2))
        })
    });
    let mut kept: Vec<u32> = order.into_iter().map(|o| o.2).collect();
    kept.dedup_by(|a, b| {
        let (a, b) = (&all[*a as usize], &all[*b as usize]);
        a.function == b.function && a.ranges == b.ranges && a.inlinee == b.inlinee
    });
    let sites: Vec<&InlineSite> = kept.iter().map(|&i| &all[i as usize]).collect();
    let own = claimed_in_order(&sites);
    (kept, own)
}

/// Each of `sites`' own bytes (sorted, without copies: see
/// [`exclusive_order`]).
fn claimed_in_order(sites: &[&InlineSite]) -> Vec<u64> {
    let first = |s: &InlineSite| s.ranges.first().map_or(0, |r| r.0);
    // One function at a time, deepest first, then by address (a nested
    // site claims its bytes before the site it is in); every byte once,
    // across functions too (two procedure records can cover one piece of
    // code). Each function's sites are claimed on their own (on every
    // core), keeping what each claimed; then, in order, a function whose
    // code an earlier one's overlaps loses what that one claimed first.
    let mut groups: Vec<(usize, usize)> = Vec::new();
    let mut start = 0;
    while start < sites.len() {
        let mut end = start + 1;
        while end < sites.len() && sites[end].function == sites[start].function {
            end += 1;
        }
        groups.push((start, end));
        start = end;
    }
    struct Local {
        /// Each site's index, and its pieces: `pieces[from..to]`.
        sites: Vec<(usize, usize, usize)>,
        /// The pieces the sites claimed.
        pieces: Vec<(u64, u64)>,
        /// What the function's sites cover, as disjoint intervals.
        union: Vec<(u64, u64)>,
    }
    let local: Vec<Local> = turbonop_par::map(&groups, 64, |&(start, end)| {
        let mut order: Vec<usize> = (start..end).collect();
        order.sort_unstable_by_key(|&i| (std::cmp::Reverse(sites[i].depth), first(sites[i]), i));
        let mut claimed = std::collections::BTreeMap::new();
        let mut touched = Vec::new();
        let mut pieces = Vec::new();
        let mut mine = Vec::with_capacity(order.len());
        for i in order {
            let from = pieces.len();
            for &(at, size) in &sites[i].ranges {
                claim_pieces(
                    &mut claimed,
                    &mut touched,
                    at,
                    at.saturating_add(size),
                    &mut pieces,
                );
            }
            mine.push((i, from, pieces.len()));
        }
        Local {
            sites: mine,
            pieces,
            union: claimed.into_iter().collect(),
        }
    });
    let mut own = vec![0u64; sites.len()];
    // What earlier functions claimed: while each function's code lies past
    // all of theirs (as a linker lays functions out), in order in a list;
    // else in a map.
    let mut list: Vec<(u64, u64)> = Vec::new();
    let mut map: Option<std::collections::BTreeMap<u64, u64>> = None;
    let mut touched: Vec<(u64, u64)> = Vec::new();
    for l in &local {
        let past = map.is_none()
            && l.union
                .first()
                .is_none_or(|f| list.last().is_none_or(|last| f.0 >= last.1));
        if past {
            for &(i, from, to) in &l.sites {
                own[i] = l.pieces[from..to].iter().map(|&(s, e)| e - s).sum();
            }
            list.extend_from_slice(&l.union);
            continue;
        }
        let earlier = map.get_or_insert_with(|| std::mem::take(&mut list).into_iter().collect());
        let overlaps = l.union.iter().any(|&(s, e)| covered(earlier, s, e) > 0);
        for &(i, from, to) in &l.sites {
            own[i] = l.pieces[from..to]
                .iter()
                .map(|&(s, e)| (e - s) - if overlaps { covered(earlier, s, e) } else { 0 })
                .sum();
        }
        for &(s, e) in &l.union {
            claim(earlier, &mut touched, s, e);
        }
    }
    own
}

/// How many of `[start, end)`'s bytes `claimed` (disjoint intervals)
/// covers.
fn covered(claimed: &std::collections::BTreeMap<u64, u64>, start: u64, end: u64) -> u64 {
    if end <= start {
        return 0;
    }
    let from = match claimed.range(..=start).next_back() {
        Some((&s, &e)) if e > start => s,
        _ => start,
    };
    claimed
        .range(from..end)
        .map(|(&s, &e)| e.min(end).saturating_sub(s.max(start)))
        .sum()
}

/// [`claim`], adding the pieces of `[start, end)` it newly claims to
/// `pieces`.
fn claim_pieces(
    claimed: &mut std::collections::BTreeMap<u64, u64>,
    touched: &mut Vec<(u64, u64)>,
    start: u64,
    end: u64,
    pieces: &mut Vec<(u64, u64)>,
) {
    if end <= start {
        return;
    }
    let from = match claimed.range(..=start).next_back() {
        Some((&s, &e)) if e >= start => s,
        _ => start,
    };
    touched.clear();
    touched.extend(claimed.range(from..=end).map(|(&s, &e)| (s, e)));
    // The gaps between the intervals already claimed are new.
    let mut at = start;
    for &(s, e) in touched.iter() {
        if s > at {
            pieces.push((at, s.min(end)));
        }
        at = at.max(e);
        if at >= end {
            break;
        }
    }
    if at < end {
        pieces.push((at, end));
    }
    claim(claimed, touched, start, end);
}

/// Claims `[start, end)` in `claimed` (disjoint intervals, start to end),
/// and returns how many of its bytes weren't claimed before. (`touched` is
/// scratch space.)
fn claim(
    claimed: &mut std::collections::BTreeMap<u64, u64>,
    touched: &mut Vec<(u64, u64)>,
    start: u64,
    end: u64,
) -> u64 {
    if end <= start {
        return 0;
    }
    // The intervals touching [start, end): from the last starting at or
    // before it.
    let from = match claimed.range(..=start).next_back() {
        Some((&s, &e)) if e >= start => s,
        _ => start,
    };
    touched.clear();
    touched.extend(claimed.range(from..=end).map(|(&s, &e)| (s, e)));
    let mut covered = 0;
    let (mut lo, mut hi) = (start, end);
    for &(s, e) in touched.iter() {
        covered += e.min(end).saturating_sub(s.max(start));
        lo = lo.min(s);
        hi = hi.max(e);
        claimed.remove(&s);
    }
    claimed.insert(lo, hi);
    (end - start) - covered
}

/// The source line some code came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineSpan {
    /// Its code's address.
    pub addr: u64,
    /// Its code's size in bytes.
    pub size: u64,
    /// An index into [`SourceLines::files`].
    pub file: u32,
    /// The line number.
    pub line: u32,
    /// The compiland whose line table it is in.
    pub compiland: u32,
}

/// Where a variable lives over a range of code.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Place {
    /// In a register, by the format's number for it (PDB: CodeView's
    /// `CV_REG_*`; DWARF: the ABI's DWARF number). See
    /// [`DebugInfo::register_name`].
    Register(u16),
    /// In memory, at an offset from a register.
    Relative {
        /// The register (by number).
        register: u16,
        /// The offset from it.
        offset: i32,
    },
    /// In memory, at an offset from the function's frame pointer (which
    /// register that is: [`FunctionVariables::frame`]).
    Frame {
        /// The offset from the frame pointer.
        offset: i32,
        /// Whether it is a parameter's (whose frame pointer may differ).
        param: bool,
    },
    /// A field of the variable (at `field` bytes into it) in a register.
    Field {
        /// The register (by number).
        register: u16,
        /// The field's offset in the variable.
        field: u32,
    },
    /// In memory, at an offset from the canonical frame address (the
    /// stack pointer's value at the call; DWARF's `DW_OP_call_frame_cfa`).
    Cfa {
        /// The offset from the CFA.
        offset: i32,
    },
    /// Where the pointer in memory at an offset from a register points.
    Pointed {
        /// The register (by number).
        register: u16,
        /// The pointer's offset from it.
        offset: i32,
    },
    /// In a slot of a .NET method's frame: a parameter's (IL's `ldarg`) or
    /// a local's (`ldloc`), by its number. Where that is, the runtime's
    /// compiler decides.
    Slot {
        /// Its number.
        slot: u32,
        /// Whether it is a parameter's.
        param: bool,
    },
    /// A value of a function of LLVM IR, by its name there (`%x`): the
    /// variable's own, or a field's.
    Value {
        /// The value's name.
        value: String,
        /// The field's offset in the variable, if it is only a field.
        field: Option<u32>,
    },
    /// In memory, at an offset from what a value of a function of LLVM IR is.
    AtValue {
        /// The value's name.
        value: String,
        /// The offset from it.
        offset: i32,
    },
    /// A DWARF location expression that names no simple place: it computes
    /// an address (`DW_OP_deref`, arithmetic), or the value itself
    /// (`DW_OP_stack_value`, `DW_OP_implicit_value`), or is made of pieces
    /// of those, or needs the caller (`DW_OP_entry_value`). A debugger
    /// evaluates it with the frame's registers and memory.
    Expression {
        /// The expression's bytes.
        expr: Vec<u8>,
        /// The function's frame base expression (`DW_AT_frame_base`), for
        /// `DW_OP_fbreg`.
        frame_base: Option<Vec<u8>>,
    },
}

/// A value a call passed in a register (DWARF's
/// `DW_TAG_call_site_parameter`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallSiteValue {
    /// The register (by DWARF number).
    pub register: u16,
    /// Its value at the call, as a DWARF expression in the caller's frame
    /// (`DW_AT_call_value`).
    pub value: Vec<u8>,
}

/// A variable's place over the code from `start` to `end` (addresses),
/// but for its gaps (start, length).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarRange {
    /// The first address of the code it holds over.
    pub start: u64,
    /// The address past it.
    pub end: u64,
    /// Where in that it doesn't hold: (address, length).
    pub gaps: Vec<(u64, u64)>,
    /// Where the variable is.
    pub place: Place,
}

/// A parameter or local of a function (or of a function inlined into it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variable {
    /// Its name.
    pub name: String,
    /// The format's type reference (PDB: the type index).
    pub type_index: u64,
    /// Its type's name, where the format has no reference to it (.NET's).
    pub type_name: Option<String>,
    /// Whether it is a parameter.
    pub param: bool,
    /// Declared in a function inlined into this one.
    pub inlined: bool,
    /// Where it lives, over its function's code.
    pub ranges: Vec<VarRange>,
}

/// A function's variables, and how its frame is reached.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FunctionVariables {
    /// The function's first address.
    pub start: u64,
    /// The address past its code.
    pub end: u64,
    /// The frame pointers (S_FRAMEPROC's encoding: 0 none, 1 the stack
    /// pointer, 2 the frame pointer, 3 the base pointer), for locals and
    /// for parameters.
    pub frame: (u8, u8),
    /// Its parameters and locals.
    pub variables: Vec<Variable>,
    /// S_FRAMEPROC's flags, all of them (PDB; 0 otherwise): see
    /// [`FunctionVariables::pgo_optimized`] and
    /// [`FunctionVariables::optimized_for_speed`].
    pub frame_flags: u32,
    /// What PGO's training counted of it (PDB: S_POGODATA), if it did.
    pub pgo: Option<PgoCounts>,
}

impl FunctionVariables {
    /// Whether PGO optimized it (S_FRAMEPROC's `fPogoOn`).
    pub fn pgo_optimized(&self) -> bool {
        self.frame_flags & (1 << 18) != 0
    }

    /// Whether PGO's counts for it were valid (`fValidCounts`).
    pub fn pgo_counts_valid(&self) -> bool {
        self.frame_flags & (1 << 19) != 0
    }

    /// Whether it was optimized for speed rather than size (`fOptSpeed`:
    /// with PGO, where training found it hot).
    pub fn optimized_for_speed(&self) -> bool {
        self.frame_flags & (1 << 20) != 0
    }
}

/// What PGO's training counted of a function.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PgoCounts {
    /// How many times it was called.
    pub invocations: u32,
    /// How many of its instructions ran, in all.
    pub dynamic_instructions: u64,
    /// How many instructions it has.
    pub instructions: u32,
    /// How many of them ran at all.
    pub live_instructions: u32,
}

/// An annotation: strings the code attached to an address (MSVC's
/// `__annotation` intrinsic). It takes no space in the image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Annotation {
    /// Its address.
    pub addr: u64,
    /// Its strings.
    pub strings: Vec<String>,
    /// The compiland whose code it annotates.
    pub compiland: u32,
    /// Whether its address is in an inlined copy of a function's code (it
    /// is in that copy, or annotates a call to it: the records don't tell
    /// the two apart).
    pub inlined: bool,
}

/// The line tables: which source line each piece of code came from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceLines {
    /// The source files' paths.
    pub files: Vec<String>,
    /// Sorted by address.
    pub spans: Vec<LineSpan>,
    /// Where functions of one unit (an address, and the compiland) are folded
    /// together, each with lines of its own: `spans` has only one's, and
    /// nothing says whose. Sorted.
    pub shared: Vec<(u64, u32)>,
    /// The lines functions open at, of those with no code of that line (one
    /// that starts by calling another opens where it calls it): `spans` has
    /// only lines with code. Of size 0, sorted by address and compiland.
    pub openings: Vec<LineSpan>,
}

/// What a [`Symbol`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum SymbolKind {
    /// A function (its main block of code).
    Function,
    /// A block of a function's code separated from its body (by PGO, say);
    /// see [`Symbol::parent`]. Its name and type are its function's.
    SeparatedBlock,
    /// A lexical block within a function.
    Block,
    /// A thunk: a stub that jumps elsewhere (import thunks, adjustor
    /// thunks, incremental-linking thunks, ...).
    Thunk,
    /// A variable.
    Data,
    /// A label within code.
    Label,
    /// A public (linker-visible) symbol; its name is the decorated name.
    Public,
}

/// A symbol: a named address with, usually, a size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    /// What it is.
    pub kind: SymbolKind,
    /// Its address (for thread-local data, its offset in the TLS template).
    pub addr: u64,
    /// The size, if the debug information gives one. For data, this is the
    /// size of its type (see [`DebugInfo::symbols`]).
    pub size: Option<u64>,
    /// As recorded: qualified but undecorated for functions and data in
    /// PDBs, decorated for publics.
    pub name: String,
    /// The compiland whose debug information holds the symbol, if any
    /// (global data and publics live in shared streams).
    pub compiland: Option<u32>,
    /// External linkage (a global function or variable).
    pub global: bool,
    /// Thread-local storage (data only; `addr` is then an offset in the
    /// TLS template, as for other data).
    pub thread_local: bool,
    /// For a separated block: its function's address. For data declared
    /// in a function (a function's `static`), the function's address.
    pub parent: Option<u64>,
    /// For data declared in a function: the function.
    pub function: Option<Box<EnclosingFunction>>,
    /// The format's type reference (PDB: the type index), or 0.
    pub type_index: u64,
    /// Format-specific flags (PDB publics: `CV_PUBSYMFLAGS`; procedures:
    /// `CV_PROCFLAGS`).
    pub flags: u32,
}

/// A variable as its symbol would have it, were there a symbol table (see
/// [`DebugInfo::data_symbols`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataSymbol {
    /// Its address.
    pub addr: u64,
    /// Its type's size.
    pub size: u64,
    /// Its symbol's name (mangled; a C variable's own); empty for what has
    /// none, a string literal.
    pub name: String,
}

/// Which kinds of thing a file's debug information records
/// ([`DebugInfo::recorded`]): where one is `false`, an empty answer says
/// nothing of the program.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Recorded {
    /// Functions, and what was inlined into them.
    pub functions: bool,
    /// The source lines code came from.
    pub lines: bool,
    /// Types.
    pub types: bool,
    /// Whether a virtual function overrides a base's, by its kind (a PDB
    /// says; DWARF, only that it is virtual).
    pub overriding: bool,
}

/// What a linker did to functions, as a linked file's DWARF shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscardedFunctions {
    /// The symbol names of functions whose code the linker discarded (the
    /// DWARF's address of it is 0, or the tombstone) and that no function
    /// kept has the qualified name of (a COMDAT's discarded copies have
    /// the kept one's): collected (`--gc-sections`), or folded into
    /// another (ICF; their symbols are then the other's).
    pub dropped: Vec<String>,
    /// Of `dropped`, those that kept code calls (its call sites say):
    /// folded into another, not collected, whatever their symbols (mold
    /// keeps none of either).
    pub called: Vec<String>,
    /// Whether functions of different names have code at one address:
    /// folded (ICF; gold points a folded function's DWARF at the kept
    /// one's code, of one compiland or not).
    pub shared: bool,
}

/// A variable's definition, as the debug information records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VariableDefinition {
    /// Where it is declared: a path and a line.
    pub declared: Option<(String, u32)>,
    /// Whether its type is `const` (an array's, its elements').
    pub constant: bool,
}

/// The function a variable is declared in: the innermost function whose
/// code holds the declaration, an inlined function if it is in an inlined
/// copy of one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnclosingFunction {
    /// Qualified and undecorated.
    pub name: String,
    /// Its type.
    pub ty: TypeRef,
    /// Its parameters, in order, with their types (`this` is not one).
    pub params: Vec<(String, TypeRef)>,
}

/// How a method is declared (CodeView's method properties).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MethodKind {
    /// Not virtual.
    Plain,
    /// Overrides a virtual function of a base.
    Virtual,
    /// A static member function.
    Static,
    /// A friend function.
    Friend,
    /// Introduces a virtual function.
    IntroVirtual,
    /// Pure, overriding a base's.
    PureVirtual,
    /// Introduces a pure virtual function.
    PureIntroVirtual,
}

impl MethodKind {
    /// Whether it is virtual (introducing, overriding, or pure).
    pub fn is_virtual(self) -> bool {
        matches!(
            self,
            MethodKind::Virtual
                | MethodKind::IntroVirtual
                | MethodKind::PureVirtual
                | MethodKind::PureIntroVirtual
        )
    }

    /// Whether it is pure virtual.
    pub fn is_pure(self) -> bool {
        matches!(self, MethodKind::PureVirtual | MethodKind::PureIntroVirtual)
    }
}

/// A method a class declares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Method {
    /// Unqualified.
    pub name: String,
    /// Its function type.
    pub ty: TypeRef,
    /// How it is declared.
    pub kind: MethodKind,
}

/// A class (or struct, or interface) definition: its direct bases and
/// its methods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Class {
    /// Its qualified name.
    pub name: String,
    /// Its name as the debug information spells it, if that isn't `name`
    /// (see [`layout::Layout::recorded`]).
    pub recorded: Option<String>,
    /// Its type.
    pub ty: TypeRef,
    /// Direct base classes (virtual ones included), as definitions.
    pub bases: Vec<TypeRef>,
    /// Its methods, in declaration order.
    pub methods: Vec<Method>,
}

impl Class {
    /// Its name as the debug information (and so its methods' symbols)
    /// spells it.
    pub fn recorded_name(&self) -> &str {
        self.recorded.as_deref().unwrap_or(&self.name)
    }
}

/// A reference to a type in the debug information (PDB: a type index;
/// DWARF: a DIE's offset, and which file and section it is in: see
/// [`dwarf_backend`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TypeRef(pub u64);

impl TypeRef {
    /// As a PDB type index (one too wide for any is no type, 0).
    pub fn pdb_index(self) -> turbonop_codeview::TypeIndex {
        turbonop_codeview::TypeIndex(u32::try_from(self.0).unwrap_or(0))
    }
}

/// A built-in type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BasicType {
    /// No type: the `...` of a variadic function, or an unknown type.
    None,
    /// `void`.
    Void,
    /// `char`, which is distinct from `signed char` and `unsigned char`.
    Char,
    /// `wchar_t`.
    WideChar,
    /// `char8_t`.
    Char8,
    /// `char16_t`.
    Char16,
    /// `char32_t`.
    Char32,
    /// A signed integer of the type's size (`signed char` for 1 byte).
    Int,
    /// An unsigned integer of the type's size.
    UInt,
    /// `long`, of the type's size: Windows's 4 bytes, others' 8 on 64-bit
    /// machines.
    Long,
    /// `unsigned long`, as [`BasicType::Long`].
    ULong,
    /// `bool`.
    Bool,
    /// A floating-point number of the type's size.
    Float,
    /// `HRESULT` (which PDBs keep distinct).
    HResult,
}

/// Whether a pointer is a pointer or a reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PointerKind {
    /// `T*`.
    Pointer,
    /// `T&`.
    LValueReference,
    /// `T&&`.
    RValueReference,
    /// A pointer to a data or function member.
    Member,
}

/// cv-qualifiers and the other modifiers a type can have.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Qualifiers {
    /// `const`.
    pub is_const: bool,
    /// `volatile`.
    pub is_volatile: bool,
    /// `__unaligned`.
    pub is_unaligned: bool,
    /// `restrict`.
    pub is_restrict: bool,
}

impl Qualifiers {
    /// These, and `other`'s.
    #[must_use]
    pub fn or(self, other: Self) -> Self {
        Self {
            is_const: self.is_const || other.is_const,
            is_volatile: self.is_volatile || other.is_volatile,
            is_unaligned: self.is_unaligned || other.is_unaligned,
            is_restrict: self.is_restrict || other.is_restrict,
        }
    }
}

/// The structure of a type: enough to name it in any style.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TypeShape {
    /// A built-in type.
    Basic {
        /// Which.
        kind: BasicType,
        /// The size in bytes (0 for `void` and none).
        size: u64,
    },
    /// A pointer or reference.
    Pointer {
        /// What it points to.
        target: TypeRef,
        /// Which kind.
        kind: PointerKind,
        /// For a pointer to a member: the class whose member it is.
        class: Option<TypeRef>,
        /// Qualifiers of the pointer itself (`T* const`).
        qualifiers: Qualifiers,
        /// Its size in bytes.
        size: u64,
    },
    /// A qualified type (`const T`).
    Modified {
        /// The type qualified.
        base: TypeRef,
        /// Its qualifiers.
        qualifiers: Qualifiers,
    },
    /// A class, struct, union, or interface, by name.
    Udt {
        /// Its qualified name.
        name: String,
    },
    /// An enumeration, by name.
    Enum {
        /// Its qualified name.
        name: String,
    },
    /// An array.
    Array {
        /// Its elements' type.
        element: TypeRef,
        /// The array's size in bytes.
        size: u64,
    },
    /// A function type.
    Function {
        /// Its return type.
        ret: TypeRef,
        /// Its parameters' types.
        args: Vec<TypeRef>,
        /// For member functions: the class.
        class: Option<TypeRef>,
        /// For member functions: the qualifiers of `this`'s pointee
        /// (`const` for a `const` member function).
        this_qualifiers: Option<Qualifiers>,
    },
    /// Something not described yet, or a reference that leads nowhere.
    Unknown,
}

/// Whose spelling a type's name is in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TypeSpelling {
    /// C++'s: `unsigned int`, `const T *`.
    #[default]
    Cpp,
    /// Rust's: `u32`, `&T`.
    Rust,
}

/// An enumeration's values: whether its underlying type is signed, and
/// each enumerator's name and value (as its underlying type's bits).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Enumerators {
    /// Whether its underlying type is signed (values are then two's complement).
    pub signed: bool,
    /// Its enumerators: names and values, in order.
    pub values: Vec<(String, u64)>,
}

/// A named subdivision of a section, such as a COFF group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// Its name (`.text$mn`).
    pub name: String,
    /// Its address.
    pub addr: u64,
    /// Its size in bytes.
    pub size: u64,
    /// PE section flags.
    pub characteristics: u32,
}

/// Where to look for the debug information that `id` names, for an image
/// at `image_path`, in order. (Callers check each with
/// [`DebugInfo::matches`].)
///
/// - A PDB, or dwz's supplementary file: the path the linker recorded,
///   then a file of that name next to the image.
/// - A `.gnu_debuglink` name (or WebAssembly's `external_debug_info`):
///   next to the image, in `.debug` there, and under `/usr/lib/debug` by
///   the image's directory, as GDB looks.
/// - A build ID: `.build-id/xx/yyyy.debug`, next to the image and under
///   `/usr/lib/debug`.
/// - A build ID: also the image's name with `.debug` or `.dbg` added, as
///   `objcopy --only-keep-debug` users and .NET name them.
/// - A Mach-O UUID: the image's dSYM bundle
///   (`app.dSYM/Contents/Resources/DWARF/app`), then a lone DWARF file
///   beside it (`app.dwarf`, as symbol servers name them).
///
/// [`candidate_paths_in`] adds the symbol directories (see
/// [`symbol_dirs`]).
pub fn candidate_paths(image_path: &std::path::Path, id: &DebugId<'_>) -> Vec<std::path::PathBuf> {
    let mut out = beside(image_path, id);
    let with = |ext: &str| {
        let mut p = image_path.as_os_str().to_owned();
        p.push(ext);
        std::path::PathBuf::from(p)
    };
    let more: &[&str] = match id {
        DebugId::BuildId(b) if b.len() >= 2 => &[".debug", ".dbg"],
        DebugId::Uuid(_) if image_path.file_name().is_some() => &[".dwarf"],
        _ => &[],
    };
    for ext in more {
        let p = with(ext);
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// [`candidate_paths`], then where each of `dirs` would hold the file:
///
/// - a symbol server's layout (as its local caches and `symstore` keep
///   files: `app.pdb/<GUID><age>/app.pdb`,
///   `_.debug/elf-buildid-sym-<id>/_.debug`,
///   `_.dwarf/mach-uuid-sym-<uuid>/_.dwarf`);
/// - debuginfod's cache (`<id>/debuginfo`);
/// - a `.build-id` tree (`.build-id/xx/yyyy.debug`, or `xx/yyyy.debug`);
/// - a dSYM bundle (`app.dSYM/Contents/Resources/DWARF/app`);
/// - the file's name alone (a PDB's, or a debug link's).
pub fn candidate_paths_in(
    image_path: &std::path::Path,
    id: &DebugId<'_>,
    dirs: &[std::path::PathBuf],
) -> Vec<std::path::PathBuf> {
    use std::path::PathBuf;
    let mut out = candidate_paths(image_path, id);
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    for dir in dirs {
        match *id {
            DebugId::Pdb { guid, age, path } => {
                let Some(name) = file_name_of(path) else {
                    continue;
                };
                let key = symbol_store_key(&guid, age);
                push(dir.join(&name).join(&key).join(&name));
                let lower = name.to_ascii_lowercase();
                push(dir.join(&lower).join(&key).join(&lower));
                push(dir.join(&name));
            }
            DebugId::Pdb20 {
                signature,
                age,
                path,
            } => {
                let Some(name) = file_name_of(path) else {
                    continue;
                };
                let key = format!("{signature:08X}{age:X}");
                push(dir.join(&name).join(&key).join(&name));
                push(dir.join(&name));
            }
            DebugId::BuildId(b) | DebugId::AltLink { build_id: b, .. } if b.len() >= 2 => {
                let h = hex(b);
                push(
                    dir.join("_.debug")
                        .join(format!("elf-buildid-sym-{h}"))
                        .join("_.debug"),
                );
                push(dir.join(&h).join("debuginfo"));
                let file = format!("{}.debug", &h[2..]);
                push(dir.join(".build-id").join(&h[..2]).join(&file));
                push(dir.join(&h[..2]).join(&file));
            }
            DebugId::Uuid(u) => {
                push(
                    dir.join("_.dwarf")
                        .join(format!("mach-uuid-sym-{}", hex(&u)))
                        .join("_.dwarf"),
                );
                if let Some(name) = image_path.file_name() {
                    // Its dSYM, or (an image in a bundle) its bundle's.
                    let bundle_name = image_path
                        .ancestors()
                        .skip(1)
                        .find(|a| {
                            a.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                                [
                                    "app",
                                    "framework",
                                    "bundle",
                                    "appex",
                                    "kext",
                                    "xpc",
                                    "plugin",
                                ]
                                .iter()
                                .any(|b| e.eq_ignore_ascii_case(b))
                            })
                        })
                        .and_then(std::path::Path::file_name);
                    for of in std::iter::once(name).chain(bundle_name) {
                        let mut bundle = of.to_owned();
                        bundle.push(".dSYM");
                        push(
                            dir.join(bundle)
                                .join("Contents")
                                .join("Resources")
                                .join("DWARF")
                                .join(name),
                        );
                    }
                }
            }
            DebugId::DebugLink { path, .. } => {
                let name = String::from_utf8_lossy(path);
                if !name.is_empty() && !name.contains(['/', '\\']) {
                    push(dir.join(&*name));
                }
            }
            _ => {}
        }
    }
    out
}

/// The last part of a recorded path (either separator), if it names a
/// file: `..` and the like aren't followed.
fn file_name_of(path: &[u8]) -> Option<String> {
    let path = String::from_utf8_lossy(path);
    let name = path.rsplit(['/', '\\']).next()?;
    (!name.is_empty() && name != "." && name != "..").then(|| name.to_owned())
}

/// The directories to look for debug information in, besides the image's
/// own, from the environment:
///
/// - `TURBONOP_SYMBOL_PATH`: directories, separated as `PATH`'s are;
/// - `_NT_SYMBOL_PATH`: its local directories and symbol-server caches
///   (`srv*C:\symbols*https://...` gives `C:\symbols`; servers on the
///   network aren't asked);
/// - debuginfod's cache: `DEBUGINFOD_CACHE_PATH`, else
///   `$XDG_CACHE_HOME/debuginfod_client`, else (on Unix)
///   `~/.cache/debuginfod_client`.
pub fn symbol_dirs() -> Vec<std::path::PathBuf> {
    let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
    symbol_dirs_from(
        var("TURBONOP_SYMBOL_PATH").as_deref(),
        var("_NT_SYMBOL_PATH")
            .and_then(|v| v.into_string().ok())
            .as_deref(),
        var("DEBUGINFOD_CACHE_PATH")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                var("XDG_CACHE_HOME").map(|c| std::path::Path::new(&c).join("debuginfod_client"))
            })
            .or_else(|| {
                // (debuginfod's default is a Unix one.)
                var("HOME").filter(|_| cfg!(unix)).map(|h| {
                    std::path::Path::new(&h)
                        .join(".cache")
                        .join("debuginfod_client")
                })
            }),
    )
}

/// [`symbol_dirs`] from the values given (for testing).
pub fn symbol_dirs_from(
    turbonop: Option<&std::ffi::OsStr>,
    nt: Option<&str>,
    debuginfod: Option<std::path::PathBuf>,
) -> Vec<std::path::PathBuf> {
    use std::path::PathBuf;
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if !p.as_os_str().is_empty() && !out.contains(&p) {
            out.push(p);
        }
    };
    if let Some(h) = turbonop {
        std::env::split_paths(h).for_each(&mut push);
    }
    nt_symbol_dirs(nt.unwrap_or(""))
        .into_iter()
        .for_each(&mut push);
    if let Some(d) = debuginfod {
        push(d);
    }
    out
}

/// The local directories of a Windows symbol path (`_NT_SYMBOL_PATH`'s
/// form): plain directories, and the caches of `srv*`, `symsrv*`, and
/// `cache*` entries. Servers (URLs) are left out.
pub fn nt_symbol_dirs(path: &str) -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    for entry in path.split(';').map(str::trim).filter(|e| !e.is_empty()) {
        let lower = entry.to_ascii_lowercase();
        if lower.starts_with("srv*") || lower.starts_with("cache*") || lower.starts_with("symsrv*")
        {
            for part in entry.split('*').skip(1) {
                let p = part.to_ascii_lowercase();
                if !part.is_empty() && !p.contains("://") && !p.ends_with(".dll") {
                    dirs.push(std::path::PathBuf::from(part));
                }
            }
        } else if !entry.contains('*') {
            dirs.push(std::path::PathBuf::from(entry));
        }
    }
    dirs
}

/// The directory a symbol store keeps a PDB in: the GUID in hex as its
/// registry form reads (without dashes), then the age.
pub fn symbol_store_key(guid: &[u8; 16], age: u32) -> String {
    use std::fmt::Write as _;
    let d1 = u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]);
    let d2 = u16::from_le_bytes([guid[4], guid[5]]);
    let d3 = u16::from_le_bytes([guid[6], guid[7]]);
    let mut s = format!("{d1:08X}{d2:04X}{d3:04X}");
    for b in &guid[8..] {
        let _ = write!(s, "{b:02X}");
    }
    let _ = write!(s, "{age:X}");
    s
}

fn beside(image_path: &std::path::Path, id: &DebugId<'_>) -> Vec<std::path::PathBuf> {
    use std::path::{Path, PathBuf};
    let dir = image_path.parent().unwrap_or(Path::new(""));
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    match *id {
        DebugId::DebugLink { path, crc } => {
            let name = String::from_utf8_lossy(path).into_owned();
            // A WebAssembly module's external_debug_info (no CRC) is a URL,
            // often relative: one beside the module or below it (no `..`,
            // nothing absolute, no scheme) is followed.
            if crc.is_none() && name.contains('/') && !name.contains("://") {
                let rel = Path::new(name.trim_start_matches("./"));
                if rel
                    .components()
                    .all(|c| matches!(c, std::path::Component::Normal(_)))
                {
                    push(dir.join(rel));
                }
                return out;
            }
            if name.is_empty() || name.contains(['/', '\\']) {
                // (A name, not a path: anything else isn't followed.)
                return out;
            }
            push(dir.join(&name));
            push(dir.join(".debug").join(&name));
            if dir.has_root() {
                let rel: PathBuf = dir
                    .components()
                    .filter(|c| matches!(c, std::path::Component::Normal(_)))
                    .collect();
                push(Path::new("/usr/lib/debug").join(rel).join(&name));
            }
            return out;
        }
        DebugId::BuildId(build_id) => {
            if build_id.len() < 2 {
                return out;
            }
            let hex: String = build_id.iter().map(|b| format!("{b:02x}")).collect();
            let rel = Path::new(".build-id")
                .join(&hex[..2])
                .join(format!("{}.debug", &hex[2..]));
            push(dir.join(&rel));
            push(Path::new("/usr/lib/debug").join(&rel));
            return out;
        }
        DebugId::Uuid(_) => {
            if let Some(name) = image_path.file_name() {
                let in_dsym = |at: &Path| {
                    let mut bundle = at.as_os_str().to_owned();
                    bundle.push(".dSYM");
                    PathBuf::from(bundle)
                        .join("Contents")
                        .join("Resources")
                        .join("DWARF")
                        .join(name)
                };
                push(in_dsym(image_path));
                // An image in a bundle (`Foo.app/Contents/MacOS/Foo`,
                // `Foo.framework/Versions/A/Foo`): the bundle's dSYM beside
                // it, as Xcode puts it (`Foo.app.dSYM`).
                if let Some(bundle) = image_path.ancestors().skip(1).find(|a| {
                    a.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                        [
                            "app",
                            "framework",
                            "bundle",
                            "appex",
                            "kext",
                            "xpc",
                            "plugin",
                        ]
                        .iter()
                        .any(|b| e.eq_ignore_ascii_case(b))
                    })
                }) {
                    push(in_dsym(bundle));
                }
            }
            return out;
        }
        _ => {}
    }
    let recorded = match id {
        DebugId::Pdb { path, .. } | DebugId::Pdb20 { path, .. } | DebugId::AltLink { path, .. } => {
            std::path::PathBuf::from(String::from_utf8_lossy(path).into_owned())
        }
        _ => std::path::PathBuf::new(),
    };
    let mut out = Vec::new();
    if !recorded.as_os_str().is_empty() {
        out.push(recorded.clone());
    }
    // The recorded path is often from another machine, and may use either
    // separator whatever the host's.
    let recorded = recorded.to_string_lossy().replace('\\', "/");
    if let Some(name) = recorded.rsplit('/').next().filter(|n| !n.is_empty()) {
        let beside = match image_path.parent() {
            Some(dir) => dir.join(name),
            None => std::path::PathBuf::from(name),
        };
        if !out.contains(&beside) {
            out.push(beside);
        }
    }
    out
}

/// Debug information for an image, of any supported format.
#[non_exhaustive]
pub enum DebugInfo<'data> {
    /// A PDB.
    Pdb(Box<pdb_backend::PdbInfo<'data>>),
    /// DWARF (in the image, or a separate debug file).
    Dwarf(Box<dwarf_backend::DwarfInfo<'data>>),
    /// A .NET assembly's metadata, with its PDB (or a portable PDB alone).
    Clr(Box<clr_backend::ClrInfo<'data>>),
    /// A file of Java's or Android's bytecode, which says itself what is in
    /// it.
    Bytecode(Box<bytecode_backend::BytecodeInfo<'data>>),
    /// A file of LLVM bitcode, with its debug metadata if it has any.
    Bitcode(Box<bitcode_backend::BitcodeInfo<'data>>),
    /// A program that .NET compiled ahead of time, with its image's own
    /// debug information.
    NativeAot(Box<native_aot_backend::NativeAotInfo<'data>>),
    /// A static library's objects', each its own.
    StaticLibrary(Box<static_library_backend::StaticLibraryInfo<'data>>),
}

impl<'data> DebugInfo<'data> {
    /// Parses `data`, detecting its format (a universal dSYM's image: the
    /// host's architecture's, else the first).
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        Self::parse_with(data, turbonop_macho::SliceChoice::Host)
    }

    /// Parses `data`, detecting its format; of a universal dSYM, the image
    /// `slice` chooses.
    pub fn parse_with(data: &'data [u8], slice: turbonop_macho::SliceChoice) -> Result<Self> {
        if turbonop_pdb::check(data).is_ok() {
            return pdb_backend::PdbInfo::parse(data).map(|p| DebugInfo::Pdb(Box::new(p)));
        }
        if turbonop_image::BytecodeKind::of(data).is_some() {
            let read = bytecode_backend::BytecodeInfo::parse(data);
            return read.map(|b| DebugInfo::Bytecode(Box::new(b)));
        }
        if turbonop_image::is_bitcode(data) {
            let read = bitcode_backend::BitcodeInfo::parse(data);
            return read.map(|b| DebugInfo::Bitcode(Box::new(b)));
        }
        match dwarf_backend::DwarfInfo::parse_with(data, slice) {
            Ok(d) => Ok(DebugInfo::Dwarf(Box::new(d))),
            // Neither: say what a PDB would have said (an old PDB, say).
            Err(_) if data.starts_with(b"BSJB") => {
                clr_backend::ClrInfo::parse(data).map(|c| DebugInfo::Clr(Box::new(c)))
            }
            Err(_) => match clr_backend::ClrInfo::parse(data) {
                Ok(c) => Ok(DebugInfo::Clr(Box::new(c))),
                Err(_) => pdb_backend::PdbInfo::parse(data).map(|p| DebugInfo::Pdb(Box::new(p))),
            },
        }
    }

    /// The debug information a source reads (by range: a file not mapped):
    /// a PDB, whose streams are read as they are asked for. (DWARF is read
    /// from a file's bytes: see [`DebugInfo::parse`].)
    pub fn parse_source(source: &'data dyn turbonop_core::Source) -> Result<Self> {
        pdb_backend::PdbInfo::parse_source(source).map(|p| DebugInfo::Pdb(Box::new(p)))
    }

    /// The debug information of an image that has none: every question of
    /// it has an empty answer, so that what the image itself shows can be
    /// analyzed as other images are.
    pub fn none(image: &turbonop_image::AnyImage<'data>) -> Self {
        DebugInfo::Dwarf(Box::new(dwarf_backend::DwarfInfo::none(image)))
    }

    /// Whether there is no debug information ([`DebugInfo::none`]).
    pub fn is_none(&self) -> bool {
        match self {
            DebugInfo::NativeAot(n) => n.debug().is_none(),
            DebugInfo::Dwarf(d) => d.is_none(),
            DebugInfo::StaticLibrary(l) => l.is_none(),
            _ => false,
        }
    }

    /// The name of register `n` (by the format's numbering: see
    /// [`Place::Register`]) of `arch`.
    pub fn register_name(&self, arch: turbonop_core::Arch, n: u16) -> Option<String> {
        match self {
            DebugInfo::NativeAot(a) => a.debug().register_name(arch, n),
            DebugInfo::Pdb(_) => turbonop_codeview::registers::name(arch, n),
            DebugInfo::StaticLibrary(l) => l.register_name(arch, n),
            DebugInfo::Dwarf(_) => turbonop_dwarf::registers::name(arch, n),
            DebugInfo::Clr(_) => clr_native::register_name(arch, n),
            DebugInfo::Bytecode(_) | DebugInfo::Bitcode(_) => None,
        }
    }

    /// The underlying DWARF reader, if this is DWARF.
    pub fn dwarf(&self) -> Option<&dwarf_backend::DwarfInfo<'data>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().dwarf(),
            DebugInfo::Dwarf(d) => Some(d),
            DebugInfo::Pdb(_) => None,
            DebugInfo::Clr(_)
            | DebugInfo::Bytecode(_)
            | DebugInfo::Bitcode(_)
            | DebugInfo::StaticLibrary(_) => None,
        }
    }

    /// The underlying DWARF reader, to add split files to.
    pub fn dwarf_mut(&mut self) -> Option<&mut dwarf_backend::DwarfInfo<'data>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug_mut().dwarf_mut(),
            DebugInfo::Dwarf(d) => Some(d),
            DebugInfo::Pdb(_) => None,
            DebugInfo::Clr(_)
            | DebugInfo::Bytecode(_)
            | DebugInfo::Bitcode(_)
            | DebugInfo::StaticLibrary(_) => None,
        }
    }

    /// Whether this debug information is the one an image's `id` refers to.
    pub fn matches(&self, id: &DebugId<'_>) -> bool {
        match self {
            DebugInfo::NativeAot(n) => n.debug().matches(id),
            DebugInfo::Pdb(p) => p.matches(id),
            DebugInfo::StaticLibrary(_) => false,
            DebugInfo::Dwarf(d) => d.matches(id),
            DebugInfo::Clr(c) => c.matches(id),
            DebugInfo::Bytecode(_) | DebugInfo::Bitcode(_) => false,
        }
    }

    /// What this debug information records at all. A file may hold less than
    /// its format can: a PDB made with `/PDBSTRIPPED`, or DWARF of line
    /// tables alone.
    pub fn recorded(&self) -> Recorded {
        match self {
            DebugInfo::NativeAot(n) => Recorded {
                functions: true,
                ..n.debug().recorded()
            },
            DebugInfo::Pdb(p) => p.recorded(),
            DebugInfo::StaticLibrary(l) => l.recorded(),
            DebugInfo::Dwarf(d) => d.recorded(),
            DebugInfo::Clr(c) => c.recorded(),
            DebugInfo::Bytecode(c) => c.recorded(),
            DebugInfo::Bitcode(c) => c.recorded(),
        }
    }

    /// The compilands, in the order the debug information lists them.
    pub fn compilands(&self) -> Result<Vec<Compiland>> {
        match self {
            DebugInfo::NativeAot(n) => n.compilands(),
            DebugInfo::Pdb(p) => p.compilands(),
            DebugInfo::StaticLibrary(l) => Ok(l.compilands()),
            DebugInfo::Dwarf(d) => d.compilands(),
            DebugInfo::Clr(c) => Ok(c.compilands()),
            DebugInfo::Bytecode(c) => Ok(c.compilands()),
            DebugInfo::Bitcode(c) => Ok(c.compilands()),
        }
    }

    /// A PDB's public symbols whose raw names `keep` keeps: their
    /// addresses and names (none for DWARF, whose linkage names are its
    /// functions' own).
    pub fn publics_matching(&self, keep: impl Fn(&[u8]) -> bool + Sync) -> Vec<(u64, &[u8])> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().publics_matching(keep),
            DebugInfo::Pdb(p) => p.publics_matching(keep),
            DebugInfo::StaticLibrary(l) => l.publics_matching(&keep),
            DebugInfo::Dwarf(_) => Vec::new(),
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) | DebugInfo::Bitcode(_) => Vec::new(),
        }
    }

    /// The contributions, sorted by address. Contributions whose address
    /// cannot be determined (an unknown section) are left out.
    pub fn contributions(&self) -> Result<Vec<Contribution>> {
        match self {
            DebugInfo::NativeAot(n) => n.contributions(),
            DebugInfo::Pdb(p) => p.contributions(),
            DebugInfo::StaticLibrary(l) => Ok(l.contributions()),
            DebugInfo::Dwarf(d) => d.contributions(),
            DebugInfo::Clr(c) => Ok(c.contributions()),
            DebugInfo::Bytecode(c) => Ok(c.contributions()),
            DebugInfo::Bitcode(c) => Ok(c.contributions()),
        }
    }

    /// Makes what most questions need first (an index of its types or
    /// entries), for work about to ask several at once: each would make it
    /// for itself.
    pub fn prepare(&self) {
        match self {
            DebugInfo::NativeAot(n) => n.debug().prepare(),
            DebugInfo::Pdb(p) => p.prepare(),
            DebugInfo::StaticLibrary(l) => l.prepare(),
            DebugInfo::Dwarf(d) => d.prepare(),
            DebugInfo::Clr(c) => {
                c.names();
            }
            DebugInfo::Bytecode(b) => {
                b.contents();
            }
            DebugInfo::Bitcode(b) => {
                b.contents();
            }
        }
    }

    /// Every inline site, with its code.
    pub fn inline_sites(&self) -> Result<InlineSites> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().inline_sites(),
            DebugInfo::Pdb(p) => p.inline_sites_in(None),
            DebugInfo::StaticLibrary(l) => l.inline_sites(),
            DebugInfo::Dwarf(d) => d.inline_sites_in(None, None),
            DebugInfo::Clr(c) => c.inline_sites(),
            DebugInfo::Bytecode(_) => Ok(InlineSites::default()),
            DebugInfo::Bitcode(b) => Ok(b.inline_sites(None)),
        }
    }

    /// The inline sites of the function at `function` alone (as
    /// [`DebugInfo::inline_sites`] has them): only `compiland`, whose it is,
    /// is read, if it is given.
    pub fn inline_sites_of(&self, compiland: Option<u32>, function: u64) -> Result<InlineSites> {
        let mut found = match self {
            DebugInfo::NativeAot(n) => n.debug().inline_sites_of(n.own(compiland), function),
            DebugInfo::Pdb(p) => p.inline_sites_in(compiland),
            DebugInfo::StaticLibrary(l) => l.inline_sites_of(function),
            DebugInfo::Dwarf(d) => d.inline_sites_in(compiland, Some(function)),
            DebugInfo::Clr(c) => c.inline_sites(),
            DebugInfo::Bytecode(_) => Ok(InlineSites::default()),
            DebugInfo::Bitcode(b) => Ok(b.inline_sites(Some(function))),
        }?;
        // (Of an instance: the first one's, where they are told.)
        let of = found
            .unplaced
            .as_ref()
            .and_then(|u| u.instances.get(&function));
        let function = of.map_or(function, |(first, _)| *first);
        found.sites.retain(|s| s.function == function);
        Ok(found)
    }

    /// A finder of the frames at addresses: the function, and the
    /// functions inlined there, with their source lines (see [`Locator`]).
    pub fn locator(&self) -> Locator<'_, 'data> {
        Locator::new(self)
    }

    /// The line tables: each piece of code's source file and line. An inlined
    /// function's code has its own in DWARF, and in a PDB the call's.
    pub fn source_lines(&self) -> Result<SourceLines> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().source_lines(),
            DebugInfo::Pdb(p) => p.source_lines(),
            DebugInfo::StaticLibrary(l) => l.source_lines(false),
            DebugInfo::Dwarf(d) => d.source_lines(),
            DebugInfo::Clr(c) => Ok(c.source_lines()),
            DebugInfo::Bytecode(c) => Ok(c.source_lines()),
            DebugInfo::Bitcode(c) => Ok(c.source_lines()),
        }
    }

    /// [`Self::source_lines`], with inlined code's own lines in every format:
    /// where each piece of code was written.
    pub fn innermost_source_lines(&self) -> Result<SourceLines> {
        match self {
            DebugInfo::Pdb(p) => p.innermost_source_lines(),
            DebugInfo::StaticLibrary(l) => l.source_lines(true),
            _ => self.source_lines(),
        }
    }

    /// The parameters and locals of the function whose code starts at
    /// `addr`, with where each lives (looked for in `compiland` first),
    /// or `None` if no function starts there.
    pub fn variables(
        &self,
        compiland: Option<u32>,
        addr: u64,
    ) -> Result<Option<FunctionVariables>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().variables(n.own(compiland), addr),
            DebugInfo::Pdb(p) => p.variables(compiland, addr),
            DebugInfo::StaticLibrary(l) => l.variables(addr),
            DebugInfo::Dwarf(d) => d.variables(compiland, addr),
            DebugInfo::Clr(c) => Ok(c.variables(addr)),
            DebugInfo::Bytecode(c) => Ok(c.variables(addr)),
            DebugInfo::Bitcode(c) => Ok(c.variables(addr)),
        }
    }

    /// The frame base of the function at `function`, as a DWARF expression
    /// (`DW_AT_frame_base`; a PDB has none).
    pub fn frame_base(&self, function: u64) -> Option<Vec<u8>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().frame_base(function),
            DebugInfo::Pdb(_) => None,
            DebugInfo::StaticLibrary(l) => l.frame_base(function),
            DebugInfo::Dwarf(d) => d.frame_base_expr(function),
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) | DebugInfo::Bitcode(_) => None,
        }
    }

    /// What the call in the function at `function` that returns to
    /// `return_address` passed in registers, where the debug information
    /// says (DWARF's call sites; a PDB has none): each register's value as
    /// an expression in the caller's frame. A debugger evaluates these for
    /// `DW_OP_entry_value` in the callee.
    pub fn call_site_values(&self, function: u64, return_address: u64) -> Vec<CallSiteValue> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().call_site_values(function, return_address),
            DebugInfo::Pdb(_) => Vec::new(),
            DebugInfo::StaticLibrary(l) => l.call_site_values(function, return_address),
            DebugInfo::Dwarf(d) => d.call_site_values(function, return_address),
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) | DebugInfo::Bitcode(_) => Vec::new(),
        }
    }

    /// Every annotation, by address; `None` for DWARF, which doesn't record
    /// them.
    pub fn annotations(&self) -> Result<Option<Vec<Annotation>>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().annotations(),
            DebugInfo::Pdb(p) => p.annotations().map(Some),
            DebugInfo::StaticLibrary(l) => l.annotations(),
            DebugInfo::Dwarf(_) => Ok(None),
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) | DebugInfo::Bitcode(_) => Ok(None),
        }
    }

    /// The groups, sorted by address; `None` for DWARF, which doesn't
    /// record them.
    pub fn groups(&self) -> Result<Option<Vec<Group>>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().groups(),
            DebugInfo::Pdb(p) => p.groups().map(Some),
            DebugInfo::StaticLibrary(_) => Ok(None),
            DebugInfo::Dwarf(_) => Ok(None),
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) | DebugInfo::Bitcode(_) => Ok(None),
        }
    }

    /// Every symbol with an address, sorted by address (then kind, then
    /// name): procedures, separated and lexical blocks, thunks, labels,
    /// data (module-local and global), and publics. A symbol recorded in
    /// more than one place (a static both in its module and in the global
    /// symbols, say) appears once. Data sizes come from their types;
    /// symbols whose section is unknown are left out.
    pub fn symbols(&self) -> Result<Vec<Symbol>> {
        match self {
            DebugInfo::NativeAot(n) => n.symbols(),
            DebugInfo::Pdb(p) => p.symbols(),
            DebugInfo::StaticLibrary(l) => l.symbols(),
            DebugInfo::Dwarf(d) => d.symbols(),
            DebugInfo::Clr(c) => Ok(c.symbols()),
            DebugInfo::Bytecode(c) => Ok(c.symbols()),
            DebugInfo::Bitcode(c) => Ok(c.symbols()),
        }
    }

    /// The variables at fixed addresses whose names and sizes DWARF gives
    /// (thread-local ones left out), sorted by address, the largest at an
    /// address first: what [`DebugInfo::symbols`] says of data, but by the
    /// symbols' names, and in a fraction of its time. For a file without a
    /// symbol table of data (a WebAssembly module); `None` for a PDB, not
    /// read so.
    pub fn data_symbols(&self) -> Option<Vec<DataSymbol>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().data_symbols(),
            DebugInfo::Pdb(_) => None,
            DebugInfo::StaticLibrary(l) => l.data_symbols(),
            DebugInfo::Dwarf(d) => Some(d.data_symbols()),
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) | DebugInfo::Bitcode(_) => None,
        }
    }

    /// How each compiland was compiled (by index in
    /// [`DebugInfo::compilands`]), as the debug information records it
    /// (see [`options`]).
    pub fn compile_options(&self) -> Result<Vec<CompileOptions>> {
        match self {
            DebugInfo::NativeAot(n) => {
                n.extended(n.debug().compile_options()?, CompileOptions::default())
            }
            DebugInfo::Pdb(p) => p.compile_options(),
            DebugInfo::StaticLibrary(l) => l.compile_options(),
            DebugInfo::Dwarf(d) => d.compile_options(),
            DebugInfo::Clr(c) => Ok(vec![CompileOptions::default(); c.compilands().len()]),
            DebugInfo::Bytecode(c) => Ok(vec![CompileOptions::default(); c.compilands().len()]),
            DebugInfo::Bitcode(c) => Ok(vec![CompileOptions::default(); c.compilands().len()]),
        }
    }

    /// Whether it describes any Rust, as told at once: by its units'
    /// languages (DWARF's), or its objects' names (a PDB's: rustc's end in
    /// `.rcgu.o`) and the first of their languages. Of a PDB of very many
    /// objects, Rust's among them renamed, [`DebugInfo::compile_options`]
    /// can say more.
    pub fn has_rust(&self) -> bool {
        match self {
            DebugInfo::NativeAot(n) => n.debug().has_rust(),
            DebugInfo::Pdb(p) => p.has_rust(),
            DebugInfo::StaticLibrary(l) => l.has_rust(),
            DebugInfo::Dwarf(d) => d.has_rust(),
            DebugInfo::Bitcode(b) => b.rust_compilands().contains(&true),
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) => false,
        }
    }

    /// Whether each compiland is rustc's, by its number (one past the end
    /// isn't).
    pub fn rust_compilands(&self) -> Vec<bool> {
        match self {
            DebugInfo::NativeAot(n) => {
                let own = n.debug().rust_compilands();
                n.extended(own, false).unwrap_or_default()
            }
            DebugInfo::Pdb(p) => p.rust_compilands(),
            DebugInfo::StaticLibrary(l) => l.rust_compilands(),
            DebugInfo::Dwarf(d) => d.rust_compilands(),
            DebugInfo::Clr(c) => vec![false; c.compilands().len()],
            DebugInfo::Bytecode(c) => vec![false; c.compilands().len()],
            DebugInfo::Bitcode(b) => b.rust_compilands(),
        }
    }

    /// What the linker did to functions, where the debug information
    /// shows it (`None` for a PDB, which describes only what was kept).
    pub fn discarded_functions(&self) -> Result<Option<DiscardedFunctions>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().discarded_functions(),
            DebugInfo::Pdb(_) => Ok(None),
            // (No linker has read it.)
            DebugInfo::StaticLibrary(_) => Ok(None),
            DebugInfo::Dwarf(d) => d.discarded_functions().map(Some),
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) | DebugInfo::Bitcode(_) => Ok(None),
        }
    }

    /// The definitions of the variables at `wanted`'s (address,
    /// compiland) pairs: whether each is constant, and (DWARF's) where it
    /// is declared. (A PDB records no declarations: its variables' types
    /// say which are constant.)
    pub fn variable_definitions(
        &self,
        wanted: &turbonop_hash::Set<(u64, u32)>,
    ) -> Result<turbonop_hash::Map<(u64, u32), VariableDefinition>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().variable_definitions(wanted),
            DebugInfo::Pdb(_) => {
                let mut out = turbonop_hash::Map::default();
                for s in self.symbols()? {
                    let Some(c) = s.compiland else { continue };
                    if s.kind != SymbolKind::Data || !wanted.contains(&(s.addr, c)) {
                        continue;
                    }
                    out.insert(
                        (s.addr, c),
                        VariableDefinition {
                            declared: None,
                            constant: self.is_const(TypeRef(s.type_index)),
                        },
                    );
                }
                Ok(out)
            }
            DebugInfo::StaticLibrary(l) => l.variable_definitions(wanted),
            DebugInfo::Dwarf(d) => d.variable_definitions(wanted),
            DebugInfo::Bitcode(b) => {
                let found = b.variable_definitions(wanted).into_iter();
                Ok(found
                    .map(|(of, declared, ty)| {
                        let constant = self.is_const(ty);
                        (of, VariableDefinition { declared, constant })
                    })
                    .collect())
            }
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) => Ok(turbonop_hash::Map::default()),
        }
    }

    /// Whether type `ty` is `const` (an array's, if its elements are),
    /// through qualifiers (a PDB has no typedefs in types).
    fn is_const(&self, ty: TypeRef) -> bool {
        let mut ty = ty;
        // (A few levels: typedefs and arrays of arrays.)
        for _ in 0..16 {
            match self.type_shape(ty) {
                TypeShape::Modified { qualifiers, base } => {
                    if qualifiers.is_const {
                        return true;
                    }
                    ty = base;
                }
                TypeShape::Array { element, .. } => ty = element,
                _ => return false,
            }
        }
        false
    }

    /// Every class definition, with its direct bases and its methods, as
    /// the debug information has them (see
    /// [`DebugInfo::program_classes`] for each just once).
    pub fn classes(&self) -> Result<Vec<Class>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().classes(),
            DebugInfo::Pdb(p) => p.classes(),
            DebugInfo::StaticLibrary(l) => l.classes(),
            DebugInfo::Dwarf(d) => d.classes(),
            DebugInfo::Bitcode(b) => Ok(b.classes()),
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) => Ok(Vec::new()),
        }
    }

    /// Whether [`DebugInfo::layouts`] name their parts' types (a PDB's are
    /// named only in one type's own [`DebugInfo::layout`]).
    pub fn layouts_name_types(&self) -> bool {
        match self {
            DebugInfo::NativeAot(n) => n.debug().layouts_name_types(),
            DebugInfo::Dwarf(_) | DebugInfo::Bitcode(_) => true,
            DebugInfo::StaticLibrary(l) => l.layouts_name_types(),
            _ => false,
        }
    }

    /// Every class definition of the program, each once, with its direct
    /// bases and its methods. (A PDB has one of each already; in DWARF each
    /// unit has its own copies, and may only declare a base that another
    /// defines.)
    pub fn program_classes(&self) -> Result<Vec<Class>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().program_classes(),
            DebugInfo::Pdb(p) => p.classes(),
            DebugInfo::StaticLibrary(l) => l.program_classes(),
            DebugInfo::Dwarf(d) => d.program_classes(),
            DebugInfo::Bitcode(b) => Ok(b.program_classes()),
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) => Ok(Vec::new()),
        }
    }

    /// The structure of type `ty`.
    pub fn type_shape(&self, ty: TypeRef) -> TypeShape {
        match self {
            DebugInfo::NativeAot(n) => n.debug().type_shape(ty),
            DebugInfo::Pdb(p) => p.type_shape(ty),
            DebugInfo::StaticLibrary(l) => l.type_shape(ty),
            DebugInfo::Dwarf(d) => d.type_shape(ty),
            DebugInfo::Clr(c) => c.type_shape(ty),
            DebugInfo::Bitcode(b) => b.type_shape(ty),
            DebugInfo::Bytecode(_) => TypeShape::Unknown,
        }
    }

    /// The size in bytes of type `ty`, if known.
    pub fn type_size(&self, ty: TypeRef) -> Option<u64> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().type_size(ty),
            DebugInfo::Pdb(p) => p.type_size(ty),
            DebugInfo::StaticLibrary(l) => l.type_size(ty),
            DebugInfo::Dwarf(d) => d.type_size(ty),
            DebugInfo::Clr(c) => c.type_size(ty),
            DebugInfo::Bitcode(b) => b.type_size(ty),
            DebugInfo::Bytecode(_) => None,
        }
    }

    /// The enumerators of the enumeration `ty`, if it is one.
    pub fn enumerators(&self, ty: TypeRef) -> Option<Enumerators> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().enumerators(ty),
            DebugInfo::Pdb(p) => p.enumerators(ty),
            DebugInfo::StaticLibrary(l) => l.enumerators(ty),
            DebugInfo::Dwarf(d) => d.enumerators(ty),
            DebugInfo::Bitcode(b) => b.enumerators(ty),
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) => None,
        }
    }

    /// The name of type `ty`: a Rust type's as Rust, any other's as C++.
    /// (See [`DebugInfo::type_spelling`] for which it is.)
    pub fn type_name(&self, ty: TypeRef) -> String {
        match self {
            DebugInfo::NativeAot(n) => n.dotnet_name(n.debug().type_name(ty)),
            DebugInfo::Pdb(p) => p.type_name_as(ty, p.type_spelling(ty)),
            DebugInfo::StaticLibrary(l) => l.type_name(ty),
            DebugInfo::Dwarf(d) => d.type_name(ty),
            DebugInfo::Clr(c) => c.type_name(ty),
            DebugInfo::Bitcode(b) => b.type_name(ty),
            DebugInfo::Bytecode(_) => String::new(),
        }
    }

    /// The name of type `ty`, found where the code or the type around it is
    /// `spelling`'s: a PDB's `unsigned __int64` is the `u64` of a Rust
    /// structure and of a C++ one alike. (DWARF names each language's own.)
    pub fn type_name_as(&self, ty: TypeRef, spelling: TypeSpelling) -> String {
        match self {
            DebugInfo::NativeAot(n) => n.dotnet_name(n.debug().type_name_as(ty, spelling)),
            DebugInfo::Pdb(p) => p.type_name_as(ty, spelling),
            DebugInfo::StaticLibrary(l) => l.type_name_as(ty, spelling),
            DebugInfo::Dwarf(d) => d.type_name(ty),
            DebugInfo::Clr(c) => c.type_name(ty),
            DebugInfo::Bitcode(b) => b.type_name(ty),
            DebugInfo::Bytecode(_) => String::new(),
        }
    }

    /// Whose spelling the types of `compiland`'s own variables are in: its
    /// language's.
    pub fn compiland_spelling(&self, compiland: u32) -> TypeSpelling {
        match self {
            DebugInfo::NativeAot(n) => n
                .debug()
                .compiland_spelling(n.own(Some(compiland)).unwrap_or(0)),
            DebugInfo::Pdb(p) => p.compiland_spelling(compiland),
            DebugInfo::StaticLibrary(l) => l.compiland_spelling(compiland),
            DebugInfo::Dwarf(d) => d.compiland_spelling(compiland),
            DebugInfo::Bitcode(b) => b.compiland_spelling(compiland),
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) => TypeSpelling::Cpp,
        }
    }

    /// Whose spelling [`DebugInfo::type_name`] names `ty` in: Rust's, if it
    /// is made of a structure or enumeration that is Rust's.
    pub fn type_spelling(&self, ty: TypeRef) -> TypeSpelling {
        match self {
            DebugInfo::NativeAot(n) => n.debug().type_spelling(ty),
            DebugInfo::Pdb(p) => p.type_spelling(ty),
            DebugInfo::StaticLibrary(l) => l.type_spelling(ty),
            DebugInfo::Dwarf(d) => d.type_spelling(ty),
            DebugInfo::Bitcode(b) => b.type_spelling(ty),
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) => TypeSpelling::Cpp,
        }
    }

    /// The layout of the class, structure, or union `ty`, if it is one with
    /// a definition here.
    pub fn layout(&self, ty: TypeRef) -> Option<layout::Layout> {
        match self {
            DebugInfo::NativeAot(n) => Some(n.dotnet_layout(n.debug().layout(ty)?)),
            DebugInfo::Pdb(p) => p.layout(ty),
            DebugInfo::StaticLibrary(l) => l.layout(ty),
            DebugInfo::Dwarf(d) => d.layout(ty),
            DebugInfo::Clr(c) => c.layout(ty),
            DebugInfo::Bitcode(b) => b.layout(ty),
            DebugInfo::Bytecode(_) => None,
        }
    }

    /// Every defined class, structure, and union (one per key), with its
    /// layout. (PDB layouts' parts here are unnamed: [`DebugInfo::layout`]
    /// names them.)
    pub fn layouts(&self) -> Result<Vec<layout::Layout>> {
        match self {
            DebugInfo::NativeAot(n) => {
                let all = n.debug().layouts()?.into_iter();
                Ok(all.map(|l| n.dotnet_layout(l)).collect())
            }
            DebugInfo::Pdb(p) => p.layouts(),
            DebugInfo::StaticLibrary(l) => l.layouts(),
            DebugInfo::Dwarf(d) => d.layouts(),
            DebugInfo::Clr(c) => Ok(c.layouts()),
            DebugInfo::Bitcode(b) => Ok(b.layouts()),
            DebugInfo::Bytecode(_) => Ok(Vec::new()),
        }
    }

    /// Where type `ty` is defined: its source file and line, if the debug
    /// information records them (a PDB's `LF_UDT_SRC_LINE` records; DWARF's
    /// `DW_AT_decl_file` and `DW_AT_decl_line`).
    pub fn type_definition(&self, ty: TypeRef) -> Option<(String, u32)> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().type_definition(ty),
            DebugInfo::Pdb(p) => p.type_definition(ty),
            DebugInfo::StaticLibrary(l) => l.type_definition(ty),
            DebugInfo::Dwarf(d) => d.type_definition(ty),
            DebugInfo::Bitcode(b) => b.type_definition(ty),
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) => None,
        }
    }

    /// What the debug information records about the link; `None` for
    /// DWARF, which records nothing of it.
    pub fn linker_info(&self) -> Result<Option<LinkerInfo>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().linker_info(),
            DebugInfo::Pdb(p) => p.linker_info().map(Some),
            DebugInfo::StaticLibrary(_) => Ok(None),
            DebugInfo::Dwarf(_) => Ok(None),
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) | DebugInfo::Bitcode(_) => Ok(None),
        }
    }

    /// The bitcode file, if this is one's.
    pub fn bitcode(&self) -> Option<&bitcode_backend::BitcodeInfo<'data>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().bitcode(),
            DebugInfo::Bitcode(b) => Some(b),
            _ => None,
        }
    }

    /// The file of Java's or Android's bytecode it is of, if it is one's.
    pub fn bytecode(&self) -> Option<&bytecode_backend::BytecodeInfo<'data>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().bytecode(),
            DebugInfo::Bytecode(b) => Some(b),
            _ => None,
        }
    }

    /// The paths of the source files whose text the debug information has
    /// itself: a portable PDB may.
    pub fn embedded_sources(&self) -> Vec<String> {
        self.clr()
            .map_or_else(Vec::new, clr_backend::ClrInfo::embedded_sources)
    }

    /// The text of the source file that the debug information has as `path`,
    /// if it has that too.
    pub fn embedded_source(&self, path: &str) -> Option<Vec<u8>> {
        self.clr()?.embedded_source(path)
    }

    /// The source links that the debug information has, which say where on
    /// the Web its source files are: each is JSON, as its compiler was given
    /// it.
    pub fn source_links(&self) -> Vec<Vec<u8>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().source_links(),
            DebugInfo::Pdb(p) => p.source_links(),
            DebugInfo::Clr(c) => c.source_links(),
            _ => Vec::new(),
        }
    }

    /// The .NET metadata, if this is that.
    pub fn clr(&self) -> Option<&clr_backend::ClrInfo<'data>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().clr(),
            DebugInfo::Clr(c) => Some(c),
            _ => None,
        }
    }

    /// The program that .NET compiled ahead of time, if this is one's.
    pub fn native_aot(&self) -> Option<&native_aot_backend::NativeAotInfo<'data>> {
        match self {
            DebugInfo::NativeAot(n) => Some(n),
            _ => None,
        }
    }

    /// The underlying PDB reader, if this is a PDB.
    pub fn pdb(&self) -> Option<&turbonop_pdb::Pdb<'data>> {
        match self {
            DebugInfo::NativeAot(n) => n.debug().pdb(),
            DebugInfo::Pdb(p) => Some(p.pdb()),
            DebugInfo::StaticLibrary(_) => None,
            DebugInfo::Dwarf(_) => None,
            DebugInfo::Clr(_) | DebugInfo::Bytecode(_) | DebugInfo::Bitcode(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(inlinee: &str, function: u64, ranges: &[(u64, u64)], depth: u32) -> InlineSite {
        let names = [
            "outer", "inner", "a", "b", "f", "x", "y", "deep1", "deep2", "wide", "big", "in", "h",
        ];
        InlineSite {
            inlinee: u32::try_from(names.iter().position(|n| *n == inlinee).unwrap()).unwrap(),
            function,
            ranges: ranges.to_vec(),
            compiland: 0,
            depth,
        }
    }

    fn sizes(sites: Vec<InlineSite>) -> Vec<(String, u64)> {
        let names = [
            "outer", "inner", "a", "b", "f", "x", "y", "deep1", "deep2", "wide", "big", "in", "h",
        ];
        let mut v: Vec<(String, u64)> = exclusive_sizes(sites)
            .into_iter()
            .map(|(s, b)| (names[s.inlinee as usize].to_string(), b))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn nested_sites_own_their_bytes() {
        // outer covers 0x100-0x140; inner, nested, 0x110-0x120.
        let got = sizes(vec![
            site("outer", 0x100, &[(0x100, 0x40)], 0),
            site("inner", 0x100, &[(0x110, 0x10)], 1),
        ]);
        assert_eq!(got, [("inner".into(), 0x10), ("outer".into(), 0x30)]);
        // Disjoint ranges count whole; a site adjacent to another too.
        let got = sizes(vec![
            site("a", 0, &[(0, 4), (8, 4)], 0),
            site("b", 0, &[(4, 4)], 0),
        ]);
        assert_eq!(got, [("a".into(), 8), ("b".into(), 4)]);
    }

    #[test]
    fn a_damaged_sites_size_saturates() {
        let site = site("a", 0, &[(0, u64::MAX), (8, 8)], 0);
        assert_eq!(site.size(), u64::MAX);
    }

    #[test]
    fn folded_copies_count_once() {
        // Two modules' records of one folded function: one site.
        let got = sizes(vec![
            site("f", 0x10, &[(0x10, 8)], 0),
            site("f", 0x10, &[(0x10, 8)], 0),
        ]);
        assert_eq!(got, [("f".into(), 8)]);
        // Different inlinees over the same bytes, same depth: the bytes go
        // to one of them.
        let got = exclusive_sizes(vec![site("x", 0, &[(0, 8)], 0), site("y", 0, &[(0, 8)], 0)]);
        assert_eq!(got.iter().map(|g| g.1).sum::<u64>(), 8);
    }

    #[test]
    fn overlaps_of_every_shape() {
        // Claimed [10, 20) and [30, 40); then [5, 45): 5 + 10 + 5 bytes new.
        let got = exclusive_sizes(vec![
            site("deep1", 0, &[(10, 10)], 2),
            site("deep2", 0, &[(30, 10)], 2),
            site("wide", 0, &[(5, 40)], 1),
        ]);
        let wide = got.iter().find(|g| g.0.inlinee == 9).unwrap().1;
        assert_eq!(wide, 20);
        // A range inside a claimed one: nothing; an empty one: nothing.
        let got = sizes(vec![
            site("big", 0, &[(0, 100)], 1),
            site("in", 0, &[(10, 5), (50, 0)], 0),
        ]);
        assert_eq!(got, [("big".into(), 100), ("in".into(), 0)]);
        assert!(exclusive_sizes(Vec::new()).is_empty());
        // Against a serial claim of every site in order, on random sites
        // (overlapping within and across functions).
        let mut seed = 0x1234_5678u64;
        let mut rand = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let mut sites = Vec::new();
        for k in 0..3000u32 {
            let function = rand(200) * 100;
            let ranges: Vec<(u64, u64)> = (0..1 + rand(3))
                .map(|_| (function + rand(150), 1 + rand(40)))
                .collect();
            let names = [
                "outer", "inner", "a", "b", "f", "x", "y", "deep1", "deep2", "wide",
            ];
            sites.push(site(
                names[k as usize % names.len()],
                function,
                &ranges,
                u32::try_from(rand(4)).unwrap(),
            ));
        }
        let got = exclusive_sizes(sites.clone());
        // (The serial algorithm, as it was.)
        let first = |s: &InlineSite| s.ranges.first().map_or(0, |r| r.0);
        let mut want = sites;
        want.sort_unstable_by_key(|s| (s.function, first(s), s.inlinee, s.ranges.len(), s.depth));
        want.dedup_by(|a, b| {
            a.function == b.function && a.ranges == b.ranges && a.inlinee == b.inlinee
        });
        let mut own = vec![0u64; want.len()];
        let mut claimed = std::collections::BTreeMap::new();
        let mut touched = Vec::new();
        let mut start = 0;
        while start < want.len() {
            let mut end = start + 1;
            while end < want.len() && want[end].function == want[start].function {
                end += 1;
            }
            let mut order: Vec<usize> = (start..end).collect();
            order.sort_unstable_by_key(|&i| (std::cmp::Reverse(want[i].depth), first(&want[i])));
            for i in order {
                for &(at, size) in &want[i].ranges {
                    own[i] += claim(&mut claimed, &mut touched, at, at + size);
                }
            }
            start = end;
        }
        let want: Vec<(InlineSite, u64)> = want.into_iter().zip(own).collect();
        assert_eq!(got, want);
        // Hostile: a range running past the address space.
        let got = exclusive_sizes(vec![site("h", 0, &[(u64::MAX - 4, 100)], 0)]);
        assert_eq!(got[0].1, 4);
    }
}
