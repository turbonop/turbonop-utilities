//! `/GUARD:CF`'s tables, as link.exe builds them: the control-flow guard
//! function table (`.gfids`: every function whose address the program
//! takes, as the objects' `.gfids$y` sections list them, and the entry
//! point), the address-taken import table (`.giats`, from `.giats$y`), the
//! long-jump target table (`.gljmp`, from `.gljmp$y`), and with
//! `/GUARD:EHCONT` the EH continuation table (`.gehcont`, from
//! `.gehcont$y`). Each table is its targets' RVAs, sorted, each once (4
//! bytes each); the load configuration finds them through the
//! `__guard_*` symbols link.exe defines.
//!
//! An object not compiled with `/guard:cf` (`@feat.00` without 0x800, or
//! none) lists nothing, so link.exe takes as targets every function it
//! might take the address of: each function a `REL32` or `ADDR64`
//! relocation of it refers to (from any of its sections in the image),
//! calls included, as the function's definition says (typed a function, in
//! a code section; an import's thunk). Other relocations (`ADDR32NB`, as
//! unwind data's, `REL32_1` to `_5`, `SECREL`, `SECTION`) don't make
//! targets, nor does a symbol typed a function where it's referred to but
//! not where it's defined. ARM64's that make targets: `PAGEBASE_REL21`,
//! `REL21`, `PAGEOFFSET_12A` and `ADDR64` (not branches, so not calls);
//! x86's, `DIR32` (not `REL32`: calls aren't).

use crate::object::{Selection, SymbolKind, scn};
use crate::resolve::{Def, FileKind, NONE, Resolved};

/// What the `__guard_*` symbols link.exe defines are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Symbol {
    /// A table's address (0 functions, 1 imports, 2 long jumps, 3 EH
    /// continuations; 0 if it is empty).
    Table(u8),
    /// A table's count of entries.
    Count(u8),
    /// `__guard_flags`.
    Flags,
}

impl Symbol {
    /// The symbol a name is, with `/GUARD:CF`.
    pub fn of(name: &[u8]) -> Option<Symbol> {
        Some(match name {
            b"__guard_fids_table" => Symbol::Table(0),
            b"__guard_fids_count" => Symbol::Count(0),
            b"__guard_iat_table" => Symbol::Table(1),
            b"__guard_iat_count" => Symbol::Count(1),
            b"__guard_longjmp_table" => Symbol::Table(2),
            b"__guard_longjmp_count" => Symbol::Count(2),
            b"__guard_eh_cont_table" => Symbol::Table(3),
            b"__guard_eh_cont_count" => Symbol::Count(3),
            b"__guard_flags" => Symbol::Flags,
            _ => return None,
        })
    }
}

/// The group (input section name) each table is in, as link.exe names it.
pub const GROUPS: [&[u8]; 4] = [b".gfids", b".giats", b".gljmp", b".gehcont"];

/// Where a table's entry points: a chunk and an offset in it, or an
/// import's address table slot (its import file).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    /// A chunk (its index) and an offset.
    Chunk(u32, u32),
    /// An import's slot (the import file).
    Slot(u32),
}

/// The tables' entries, each table's places once (in no order: they are
/// sorted by address when written).
#[derive(Clone, Debug, Default)]
pub struct Tables {
    /// The functions (`.gfids`).
    pub functions: Vec<Place>,
    /// The functions' metadata, by place (link.exe's `IMAGE_GUARD_FLAG_`
    /// bits: 1 for a function `/GUARDSYM` suppresses, 2 for an exported
    /// function nothing else makes a target, its export suppressed); absent
    /// is 0. A place here needn't be in the table.
    pub function_flags: turbonop_hash::Map<Place, u8>,
    /// The address-taken imports (`.giats`).
    pub imports: Vec<Place>,
    /// The long-jump targets (`.gljmp`).
    pub long_jumps: Vec<Place>,
    /// The long-jump targets the objects list, each time listed: link.exe's
    /// count of them, and its table's room (the targets once each, then
    /// zeros).
    pub long_jumps_listed: u32,
    /// The EH continuation targets (`.gehcont`), with `/GUARD:EHCONT`.
    pub eh_continuations: Vec<Place>,
}

impl Tables {
    /// Table `i`'s entries (as `Symbol::Table` numbers them).
    pub fn table(&self, i: u8) -> &[Place] {
        match i {
            0 => &self.functions,
            1 => &self.imports,
            2 => &self.long_jumps,
            _ => &self.eh_continuations,
        }
    }

    /// Table `i`'s count, as its `Symbol::Count` gives it, and its room in
    /// entries: its entries', or for the long-jump table the targets as
    /// often as the objects list them (link.exe 14.52's).
    pub fn count(&self, i: u8) -> u32 {
        if i == 2 {
            self.long_jumps_listed
        } else {
            crate::n32(self.table(i).len())
        }
    }
}

/// The tables' entries for `r` (with `/GUARD:CF`): `chunk_of(file,
/// section)` is a section's chunk (`u32::MAX` if not in the image),
/// `thunk_of(import)` an import's thunk's, `delay_thunks` the delay-loaded
/// imports' `__imp_load_` thunks' chunks.
pub fn tables(
    r: &Resolved,
    chunk_of: &(dyn Fn(u32, u32) -> u32 + Sync),
    thunk_of: &(dyn Fn(u32) -> Option<u32> + Sync),
    delay_thunks: &[u32],
) -> Tables {
    let mut t = Tables::default();
    let mut seen: [turbonop_hash::Set<Place>; 4] = Default::default();
    // Where global `g` is.
    let global = |mut g: u32| -> Option<Place> {
        for _ in 0..64 {
            return match r.globals[g as usize].def {
                Def::Alias(to) => {
                    g = to;
                    continue;
                }
                Def::Section {
                    file,
                    section,
                    value,
                } => {
                    let c = chunk_of(file, section);
                    (c != u32::MAX).then_some(Place::Chunk(c, value))
                }
                Def::ImportThunk(f) => thunk_of(f).map(|c| Place::Chunk(c, 0)),
                Def::ImportAddress(f) => Some(Place::Slot(f)),
                _ => None,
            };
        }
        None
    };
    // (Each file's tables' places found on every core, in order; then
    // each place's first kept, in order.)
    let found: Vec<Vec<(usize, Place)>> = turbonop_par::map_range(r.files.len(), 64, |f| {
        let mut out = Vec::new();
        let FileKind::Object {
            object,
            globals,
            kept,
        } = &r.files[f].kind
        else {
            return out;
        };
        for (s, sec) in object.sections.iter().enumerate() {
            let which = match sec.name(object) {
                b".gfids$y" => 0,
                b".giats$y" => 1,
                b".gljmp$y" if r.config.guard_longjmp => 2,
                b".gehcont$y" if r.config.guard_ehcont => 3,
                _ => continue,
            };
            // A table goes with what it describes: an associative one with
            // its function (in the image, or folded into one that is), the
            // rest with the object.
            let wanted = match sec.comdat {
                Some(Selection::Associative(parent)) => chunk_of(crate::n32(f), parent) != u32::MAX,
                _ => kept.get(s).copied().unwrap_or(false),
            };
            if !wanted {
                continue;
            }
            for &k in sec.data(object).as_chunks::<4>().0 {
                let k = u32::from_le_bytes(k);
                let place = match globals.get(k as usize) {
                    Some(&g) if g != NONE => global(g),
                    _ => match object.symbols.get(k as usize).map(|s| s.kind) {
                        Some(SymbolKind::Local { section, value }) => {
                            let c = chunk_of(crate::n32(f), section);
                            (c != u32::MAX).then_some(Place::Chunk(c, value))
                        }
                        _ => None,
                    },
                };
                if let Some(p) = place {
                    out.push((which, p));
                }
            }
        }
        out
    });
    for (which, p) in found.into_iter().flatten() {
        if which == 2 {
            t.long_jumps_listed += 1;
        }
        if seen[which].insert(p) {
            match which {
                0 => t.functions.push(p),
                1 => t.imports.push(p),
                2 => t.long_jumps.push(p),
                _ => t.eh_continuations.push(p),
            }
        }
    }
    // The functions objects not compiled with /guard:cf may take the
    // address of.
    for p in unguarded(r, chunk_of, &global) {
        if seen[0].insert(p) {
            t.functions.push(p);
        }
    }
    // The entry point is a valid target too; and with delay loading, its
    // helper (x64's tail merges call it; not ARM64's, whose `bl` it is).
    let helper = (!delay_thunks.is_empty() && !r.config.target_machine().is_arm64())
        .then(|| r.names.get(r.config.target_machine().delay_load_helper()))
        .flatten();
    for p in r.entry.into_iter().chain(helper).filter_map(global) {
        if seen[0].insert(p) {
            t.functions.push(p);
        }
    }
    // An exported function is too, its export suppressed (flag 2) unless
    // something else made it a target.
    // (A function by its symbol's type, as link.exe 14.52 goes: not a
    // label without one, nor data; whatever `DATA` says of it.)
    for g in exported_functions(r) {
        if let Some(p) = global(g)
            && seen[0].insert(p)
        {
            t.functions.push(p);
            *t.function_flags.entry(p).or_default() |= 2;
        }
    }
    // A function a `/GUARDSYM:name,S` directive names: "suppressed" (flag
    // 1). Its metadata gives the table a byte per entry whether or not the
    // function is in it, as link.exe's (the CRT's riscchandler.obj names
    // `__C_specific_handler`, which no table lists).
    for name in &r.config.guard_symbols {
        if let Some(g) = r.names.get(name.as_bytes())
            && let Some(p) = global(g)
        {
            *t.function_flags.entry(p).or_default() |= 1;
        }
    }
    t
}

/// The exports that are functions, as globals, in the exports' order.
fn exported_functions(r: &Resolved) -> Vec<u32> {
    let exported: Vec<u32> = r
        .config
        .exports
        .iter()
        .filter_map(|e| r.names.get(crate::exports::target(e).as_bytes()))
        .collect();
    // What each is an alias of, and the file that defines that: each such
    // file's symbols read once, however many it exports.
    let mut wanted: turbonop_hash::Map<u32, turbonop_hash::Set<u32>> =
        turbonop_hash::Map::default();
    let definition = |mut g: u32| {
        for _ in 0..64 {
            match r.globals[g as usize].def {
                Def::Alias(to) => g = to,
                _ => break,
            }
        }
        g
    };
    for &g in &exported {
        let g = definition(g);
        if let Def::Section { file, .. } = r.globals[g as usize].def {
            wanted.entry(file).or_default().insert(g);
        }
    }
    let mut functions = turbonop_hash::Set::default();
    for (file, wanted) in &wanted {
        let FileKind::Object {
            object, globals, ..
        } = &r.files[*file as usize].kind
        else {
            continue;
        };
        for (s, g) in object.symbols.iter().zip(globals.iter()) {
            if wanted.contains(g)
                && let SymbolKind::Defined { section, .. } = s.kind
                && is_function(object, s.ty, section)
            {
                functions.insert(*g);
            }
        }
    }
    // (An import's thunk is a function.)
    exported
        .into_iter()
        .filter(|&g| {
            let g = definition(g);
            functions.contains(&g) || matches!(r.globals[g as usize].def, Def::ImportThunk(_))
        })
        .collect()
}

/// Whether the image is "instrumented": an object was compiled with
/// `/guard:cf`, or the image has exports (link.exe's own object of them,
/// the `.exp`, says it was).
pub fn instrumented(config: &crate::config::Config, files: &[crate::resolve::File]) -> bool {
    !config.exports.is_empty()
        || config.def.is_some()
        || files
            .iter()
            .any(|f| matches!(&f.kind, FileKind::Object { object, .. } if guarded(object)))
}

/// Whether an object was compiled with `/guard:cf` (`@feat.00`'s 0x800).
fn guarded(object: &crate::object::Object) -> bool {
    object.feat_00.is_some_and(|x| x & 0x800 != 0)
}

/// Whether a symbol is defined as a function: typed one, in a code
/// section.
fn is_function(object: &crate::object::Object, ty: u16, section: u32) -> bool {
    ty & 0x30 == 0x20
        && object
            .sections
            .get(section as usize)
            .is_some_and(|s| s.characteristics & (scn::CNT_CODE | scn::MEM_EXECUTE) != 0)
}

/// The places of the functions the objects not compiled with `/guard:cf`
/// refer to by a `REL32` or `ADDR64` relocation (ARM64's: `PAGEBASE_REL21`,
/// `REL21`, `PAGEOFFSET_12A`, `ADDR64`) (in no order, perhaps more than
/// once), `global` placing a global symbol.
fn unguarded(
    r: &Resolved,
    chunk_of: &(dyn Fn(u32, u32) -> u32 + Sync),
    global: &(dyn Fn(u32) -> Option<Place> + Sync),
) -> Vec<Place> {
    use turbonop_coff::relocation::{amd64, arm64, i386};
    // (ARM64's: an address made (`adrp`, `adr`, `add`) or stored; not a
    // branch, a load's offset, `ADDR32`, `REL32`: link.exe 14.52's. x86's:
    // an address, `DIR32`, not a call's `REL32`: the x86 CRT's assembler,
    // exsup4.obj's `__unwind_handler4`, 87tran.obj's, 87disp.obj's.)
    let takes: &[u16] = if r.config.target_machine().is_arm64() {
        &[
            arm64::PAGEBASE_REL21,
            arm64::REL21,
            arm64::PAGEOFFSET_12A,
            arm64::ADDR64,
        ]
    } else if r.config.target_machine().is_x86() {
        &[i386::DIR32]
    } else {
        &[amd64::ADDR64, amd64::REL32]
    };
    let files: Vec<u32> = r
        .files
        .iter()
        .enumerate()
        .filter(|(_, f)| matches!(&f.kind, FileKind::Object { object, .. } if !guarded(object)))
        .map(|(i, _)| crate::n32(i))
        .collect();
    if files.is_empty() {
        return Vec::new();
    }
    // Which globals are defined as functions: by the symbol that defines
    // each (where it's referred to, it may be typed otherwise), or an
    // import's thunk.
    // (A list for each stretch of files, not each file.)
    const STRETCH: usize = 64;
    let defined: Vec<Vec<u32>> = turbonop_par::map_range(r.files.len().div_ceil(STRETCH), 1, |k| {
        let mut mine = Vec::new();
        for f in k * STRETCH..((k + 1) * STRETCH).min(r.files.len()) {
            let FileKind::Object {
                object, globals, ..
            } = &r.files[f].kind
            else {
                continue;
            };
            for (k, sym) in object.symbols.iter().enumerate() {
                if let SymbolKind::Defined { section, .. } = sym.kind
                    && is_function(object, sym.ty, section)
                    && let Some(&g) = globals.get(k)
                    && g != NONE
                    && matches!(r.globals[g as usize].def,
                    Def::Section { file, section: s, .. } if file as usize == f && s == section)
                {
                    mine.push(g);
                }
            }
        }
        mine
    });
    let mut function = vec![false; r.globals.len()];
    for g in defined.into_iter().flatten() {
        function[g as usize] = true;
    }
    for (g, x) in r.globals.iter().enumerate() {
        if matches!(x.def, Def::ImportThunk(_)) {
            function[g] = true;
        }
    }
    // A global, its aliases followed.
    let target = |mut g: u32| -> u32 {
        for _ in 0..64 {
            match r.globals[g as usize].def {
                Def::Alias(to) => g = to,
                _ => break,
            }
        }
        g
    };
    let found: Vec<Vec<Place>> = turbonop_par::map(&files, 1, |&f| {
        let FileKind::Object {
            object, globals, ..
        } = &r.files[f as usize].kind
        else {
            return Vec::new();
        };
        let mut mine = Vec::new();
        for (s, sec) in object.sections.iter().enumerate() {
            if !sec.is_image(object) || chunk_of(f, crate::n32(s)) == u32::MAX {
                continue;
            }
            for rel in sec.relocations(object) {
                if !takes.contains(&rel.kind.get()) {
                    continue;
                }
                let k = rel.symbol_table_index.get();
                let place = match globals.get(k as usize) {
                    Some(&g) if g != NONE => {
                        let g = target(g);
                        if function[g as usize] {
                            global(g)
                        } else {
                            None
                        }
                    }
                    _ => match object.symbols.get(k as usize) {
                        Some(sym) => match sym.kind {
                            SymbolKind::Local { section, value }
                                if is_function(object, sym.ty, section) =>
                            {
                                let c = chunk_of(f, section);
                                (c != u32::MAX).then_some(Place::Chunk(c, value))
                            }
                            _ => None,
                        },
                        None => None,
                    },
                };
                if let Some(p @ Place::Chunk(..)) = place {
                    mine.push(p);
                }
            }
        }
        mine
    });
    found.into_iter().flatten().collect()
}

/// The bytes of each table entry: 4 (the RVA), and 5 when a function has
/// metadata (then each entry of every table has a byte of it, 0 but the
/// functions').
pub fn entry_size(t: &Tables) -> u32 {
    if t.function_flags.is_empty() { 4 } else { 5 }
}

/// The load configuration's `__guard_flags` with `/GUARD:CF`, as link.exe
/// sets them: instrumented (if an object was compiled for it), the
/// function table present, the delay-load IAT
/// protected and in its own section, export suppression information
/// present, the long-jump table present (and with `/GUARD:EHCONT` the EH
/// continuation table).
/// The function table's stride (its entries' metadata bytes) is the top
/// nibble: link.exe's entry size less 4, also when it has no table (0 less
/// 4).
pub fn flags(r: &Resolved, t: &Tables) -> u32 {
    let mut f = 0x0001_7500;
    // (Without the long-jump table with /GUARD:NOLONGJMP.)
    if !r.config.guard_longjmp {
        f &= !0x0001_0000;
    }
    if !instrumented(&r.config, &r.files) {
        f &= !0x100;
    }
    if r.config.guard_ehcont {
        f |= 0x0040_0000;
    }
    // (Guarded memcpy present.)
    if r.config.guard_memcpy {
        f |= 0x0200_0000;
    }
    let entry = if t.functions.is_empty() {
        0
    } else {
        entry_size(t)
    };
    entry.wrapping_sub(4) << 28 | f
}
