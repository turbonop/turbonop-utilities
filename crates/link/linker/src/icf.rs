//! Identical COMDAT folding (`/OPT:ICF`): COMDATs that are read-only
//! (code, constant data) and the same — contents, characteristics, name,
//! relocations, what those refer to, and their associative sections
//! (unwind data) — are kept once.
//!
//! As mold's ICF does: every candidate's own parts are hashed (in
//! parallel); then, round by round, each candidate's hash is mixed with
//! the hashes of the candidates its relocations refer to, until the
//! number of distinct hashes stops growing. Candidates with one final
//! hash (128 bits: two independent 64-bit hashes) are one class, kept as
//! its member that comes first in the image (its group, then the link's
//! order: deterministic).

use std::hash::{BuildHasher, Hasher};

use crate::object::{Selection, SymbolKind, scn};
use crate::resolve::{Def, FileKind, NONE, Resolved};

/// A 128-bit digest.
type Digest = (u64, u64);

/// A file's sections' associative sections: by parent, then section (in
/// two lists, not a list per parent).
#[derive(Default)]
struct Children {
    parents: Vec<u32>,
    kids: Vec<u32>,
}

impl Children {
    /// Made of (parent, section) pairs.
    fn of(mut pairs: Vec<(u32, u32)>) -> Self {
        pairs.sort_unstable();
        let (parents, kids) = pairs.into_iter().unzip();
        Self { parents, kids }
    }

    /// `parent`'s associative sections, in order.
    fn of_parent(&self, parent: u32) -> &[u32] {
        let start = self.parents.partition_point(|&p| p < parent);
        let end = start + self.parents[start..].partition_point(|&p| p == parent);
        &self.kids[start..end]
    }

    /// Each parent and its associative sections.
    fn iter(&self) -> impl Iterator<Item = (u32, &[u32])> {
        self.parents
            .chunk_by(|a, b| a == b)
            .scan(0usize, |at, run| {
                let kids = &self.kids[*at..*at + run.len()];
                *at += run.len();
                Some((run[0], kids))
            })
    }
}

/// One file's candidates (its sections, in order) and each section's
/// associative sections.
struct Scan {
    candidates: Vec<u32>,
    children: Children,
    /// Under `/DEBUG`, each associative debug section's parent, sorted:
    /// a section's number of them, its run's length.
    debug: Vec<u32>,
}

/// How a relocation's target is described, for hashing: a candidate (by
/// its index, and the offset into it), or anything else by identity.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum Target {
    Candidate(u32, u32),
    Global(u32),
    Local(u32, u32, u32),
    Nowhere,
}

/// A hasher of two independent 64-bit hashes.
struct Hash2 {
    a: turbonop_hash::Hash,
    b: turbonop_hash::Hash,
}

impl Hash2 {
    fn new() -> Hash2 {
        let s = turbonop_hash::State::default();
        let mut a = s.build_hasher();
        let mut b = s.build_hasher();
        a.write_u64(0x5A5A_5A5A_1111_1111);
        b.write_u64(0xC3C3_C3C3_2222_2222);
        Hash2 { a, b }
    }
    fn bytes(&mut self, v: &[u8]) {
        self.a.write(v);
        self.b.write(v);
    }
    fn u64(&mut self, v: u64) {
        self.a.write_u64(v);
        self.b.write_u64(v);
    }
    fn digest(&self) -> Digest {
        (self.a.finish(), self.b.finish())
    }
}

/// What `/OPT:ICF` folds (see [`fold`]): each folded section's leader,
/// the section it is folded into, and each leader's class's largest
/// alignment. (Found by the section's number, without hashing: each
/// file's sections numbered from `base[file]`.)
#[derive(Default)]
pub struct Folds {
    /// Each file's first section's number; the number of sections last.
    base: Vec<usize>,
    /// Each section's candidate (by its number), or `u32::MAX`.
    index: Vec<u32>,
    /// The candidates: (file, section).
    candidates: Vec<(u32, u32)>,
    /// Each candidate's leader (a candidate), or `u32::MAX` for one not
    /// folded.
    leader: Vec<u32>,
    /// Each leader's class's largest alignment (as link.exe places main's
    /// unwind data on 8 bytes when handlers.obj's, aligned on 8, is folded
    /// into it); 0 for a candidate that leads no class.
    align: Vec<u32>,
    /// How many sections are folded.
    folded: usize,
}

impl Folds {
    /// File `f`'s section `s`'s candidate, if it is one.
    fn candidate(&self, f: u32, s: u32) -> Option<usize> {
        let (&b, &e) = (self.base.get(f as usize)?, self.base.get(f as usize + 1)?);
        let i = b + s as usize;
        let c = *self.index.get(i).filter(|_| i < e)?;
        (c != u32::MAX).then_some(c as usize)
    }

    /// Whether no section is folded.
    pub fn is_empty(&self) -> bool {
        self.folded == 0
    }

    /// The section file `f`'s section `s` is folded into (file, section),
    /// if it is folded.
    pub fn get(&self, f: u32, s: u32) -> Option<(u32, u32)> {
        let l = self.leader[self.candidate(f, s)?];
        (l != u32::MAX).then(|| self.candidates[l as usize])
    }

    /// Whether file `f`'s section `s` is folded.
    pub fn contains(&self, f: u32, s: u32) -> bool {
        self.get(f, s).is_some()
    }

    /// The largest alignment of the class file `f`'s section `s` leads, if
    /// it leads one.
    pub fn leader_align(&self, f: u32, s: u32) -> Option<u32> {
        let a = self.align[self.candidate(f, s)?];
        (a != 0).then_some(a)
    }

    /// Each folded section and its leader (both (file, section)).
    pub fn iter(&self) -> impl Iterator<Item = ((u32, u32), (u32, u32))> + '_ {
        self.leader
            .iter()
            .enumerate()
            .filter(|&(_, &l)| l != u32::MAX)
            .map(|(c, &l)| (self.candidates[c], self.candidates[l as usize]))
    }
}

/// Whether an associative section is bookkeeping, not part of what its
/// COMDAT is: debug information and /GUARD's tables.
fn is_bookkeeping(name: &[u8]) -> bool {
    name.starts_with(b".debug")
        || matches!(
            name,
            b".gfids$y" | b".giats$y" | b".gljmp$y" | b".gehcont$y"
        )
}

/// Whether an object is a compiler's (C or C++, by its `@comp.id`, or one
/// that doesn't say: LLVM's), not an assembler's (MASM's).
pub(crate) fn is_compiled(object: &crate::object::Object) -> bool {
    object
        .comp_id
        .is_none_or(|id| (0x104..=0x109).contains(&(id >> 16)))
}

/// Whether file `f`'s section `s` is one `/OPT:ICF` may fold (if it is in
/// the image): a read-only COMDAT of code, unwind data or a vtable, or a
/// read-only section associated with one. (The PDB's section contributions
/// carry these sections' hashes: see `pdb::data_crcs`.)
pub(crate) fn is_candidate(r: &Resolved, f: usize, s: usize) -> bool {
    let FileKind::Object { object, .. } = &r.files[f].kind else {
        return false;
    };
    let Some(sec) = object.sections.get(s) else {
        return false;
    };
    let Some((selection, _)) = sec.comdat else {
        return false;
    };
    // An assembler's code folds too (x86's libvcruntime memmove.obj into
    // memcpy.obj; measured on x64 alike). (libvcruntime's x64
    // __NLG_Dispatch2 and __NLG_Return2 stay apart for their associative
    // .gsspr$y and .gssep$x sections, below.)
    let c = sec.characteristics;
    let read_only = c & scn::MEM_WRITE == 0;
    let code = c & scn::MEM_EXECUTE != 0;
    // Unwind data folds too (link.exe shares identical .xdata); other data
    // doesn't (link.exe keeps every constant apart: .00cfg's pointers,
    // `static const` objects).
    let unwind = sec.name(object).starts_with(b".xdata");
    if let Selection::Associative(_) = selection {
        // Associative code folds too (C++ EH funclets, .text$x, as link.exe
        // folds them), and so does a function's other read-only data (its
        // C++ EH FuncInfo, in .rdata: libucrt's $cppxdata$__acrt_getptd_head
        // folds into an identical one, though the functions don't), but not
        // its .pdata entry, debug information or /GUARD's tables.
        // Of its data, only what defines a C++ EH `FuncInfo` (`$cppxdata$`)
        // or a vtable (`??_7`) does.
        let executable = c & scn::MEM_EXECUTE != 0;
        let labelled = || {
            object.symbols.iter().any(|sym| {
                matches!(
                    sym.kind,
                    SymbolKind::Defined { section, .. } | SymbolKind::Local { section, .. }
                        if section as usize == s
                ) && (sym.name(object).starts_with(b"$cppxdata$")
                    || sym.name(object).starts_with(b"??_7"))
            })
        };
        return read_only
            && !is_bookkeeping(sec.name(object))
            && sec.name(object) != b".pdata"
            && !(executable && !code)
            && (executable || unwind || labelled());
    }
    // Of other read-only data, only vtables (a COMDAT named `??_7`) and the
    // generated code's constants (below): link.exe folds identical ones
    // (LLVM's CheckAllNode's and CheckAnyNode's, whose destructors fold),
    // and no other constant (not `??_8`, `??_R`, `??_C`, `?x@@3QBHB`,
    // however identical).
    let leader = object
        .comdat_leaders
        .get(s)
        .and_then(|&l| object.symbols.get(l as usize))
        .map_or(&b""[..], |sym| sym.name(object));
    let vtable = leader.starts_with(b"??_7");
    // (Nor a dynamic initializer or atexit destructor, `??__E` and `??__F`,
    // whatever its group: link.exe folds none of LLVM's two thousand.)
    let dynamic = leader.starts_with(b"??__E") || leader.starts_with(b"??__F");
    // But the generated code's constants fold unless the back end says
    // their address is taken (`CodeGen6`'s second output: a table only read
    // through folds, one whose address escapes doesn't).
    let generated = r.files[f].name == crate::resolve::LTCG_FILE;
    let loose = generated
        && c & scn::CNT_INITIALIZED_DATA != 0
        && !r.ltcg_address_taken.get(s).copied().unwrap_or(true);
    read_only && (code || unwind || vtable || loose) && !dynamic
}

/// The sections `/OPT:ICF` folds. `live` says which sections are in the
/// image.
pub fn fold(r: &Resolved, live: &[Vec<bool>]) -> Folds {
    let started = std::time::Instant::now();
    // The candidates, in link order, and each one's associative sections:
    // file by file, in parallel.
    let mut base = Vec::with_capacity(r.files.len() + 1);
    let mut total = 0usize;
    for file in &r.files {
        base.push(total);
        if let FileKind::Object { object, .. } = &file.kind {
            total += object.sections.len();
        }
    }
    base.push(total);
    let with_debug = r.config.debug != crate::config::Debug::None;
    let scans: Vec<Scan> = turbonop_par::map_range(r.files.len(), 64, |f| {
        let mut candidates: Vec<u32> = Vec::new();
        let mut children: Vec<(u32, u32)> = Vec::new();
        let mut debug: Vec<u32> = Vec::new();
        let FileKind::Object { object, .. } = &r.files[f].kind else {
            return Scan {
                candidates,
                children: Children::default(),
                debug,
            };
        };
        // Only the C/C++ compiler's code folds (link.exe keeps an assembler's
        // functions apart, as identical as they are: libvcruntime's
        // __NLG_Dispatch2 and __NLG_Return2; their unwind data still folds).
        let compiled = object
            .comp_id
            .is_none_or(|id| (0x104..=0x109).contains(&(id >> 16)));
        // The sections that define a C++ EH `FuncInfo` (`$cppxdata$`) or a
        // vtable (`??_7`): of associative data, only such sections fold (and
        // let their functions fold). Found when first needed.
        let mut labelled: Option<Vec<bool>> = None;
        let mut is_labelled = |s: usize| {
            labelled.get_or_insert_with(|| {
                let mut v = vec![false; object.sections.len()];
                for sym in &object.symbols {
                    if let SymbolKind::Defined { section, .. } | SymbolKind::Local { section, .. } =
                        sym.kind
                        && (sym.name(object).starts_with(b"$cppxdata$")
                            || sym.name(object).starts_with(b"??_7"))
                        && let Some(at) = v.get_mut(section as usize)
                    {
                        *at = true;
                    }
                }
                v
            })[s]
        };
        for (s, sec) in object.sections.iter().enumerate() {
            // Under `/DEBUG`, link.exe keeps a function with debug information
            // apart from one without: it counts each COMDAT's associative
            // debug sections (`.debug$S`, `.debug$T`, `.debug$F`; neither
            // their contents nor their order among the other associative
            // sections matter), and folds only COMDATs with as many (std's
            // `Error::provide`, a `ret` with a `.debug$S`, stays apart from
            // the allocator shim's `ret`, which has none).
            if with_debug
                && sec.name(object).starts_with(b".debug$")
                && let Some((Selection::Associative(parent), _)) = sec.comdat
            {
                debug.push(parent);
            }
            if !live[f][s] {
                continue;
            }
            let Some((selection, _)) = sec.comdat else {
                continue;
            };
            let c = sec.characteristics;
            let read_only = c & scn::MEM_WRITE == 0;
            let code = c & scn::MEM_EXECUTE != 0 && compiled;
            // Unwind data folds too (link.exe shares identical .xdata);
            // other data doesn't (link.exe keeps every constant apart:
            // .00cfg's pointers, `static const` objects).
            let unwind = sec.name(object).starts_with(b".xdata");
            if let Selection::Associative(parent) = selection {
                // Debug information and /GUARD's tables don't count.
                let bookkeeping = sec.name(object).starts_with(b".debug")
                    || matches!(
                        sec.name(object),
                        b".gfids$y" | b".giats$y" | b".gljmp$y" | b".gehcont$y"
                    );
                if !bookkeeping {
                    children.push((parent, crate::n32(s)));
                }
                // Associative code folds too (C++ EH funclets, .text$x,
                // as link.exe folds them), and so does a function's C++ EH
                // FuncInfo (read-only data defining `$cppxdata$`, in .rdata:
                // libucrt's $cppxdata$__acrt_getptd_head folds into an
                // identical one), but not its .pdata entry, nor other
                // associative data (LLVM's jump tables, no symbol but the
                // section's, never fold).
                let executable = c & scn::MEM_EXECUTE != 0;
                if !read_only
                    || bookkeeping
                    || sec.name(object) == b".pdata"
                    || (executable && !code)
                {
                    continue;
                }
                if !executable && !unwind && !is_labelled(s) {
                    continue;
                }
                candidates.push(crate::n32(s));
                continue;
            }
            if is_candidate(r, f, s) {
                candidates.push(crate::n32(s));
            }
        }
        // A COMDAT with an associative section other than code, unwind data
        // (`.xdata`, `.pdata`), debug information and the read-only data
        // that folds (a `$cppxdata$` FuncInfo) never folds, however
        // identical: link.exe keeps apart any two functions with an
        // associative `.rdata` that defines no such symbol (LLVM's jump
        // tables, as rustc's `decode_error_kind` has), or with any
        // writable data.
        let children = Children::of(children);
        debug.sort_unstable();
        let mut blocked: Vec<u32> = Vec::new();
        for (parent, kids) in children.iter() {
            let mut blocks = |k: u32| {
                let kid = &object.sections[k as usize];
                let c = kid.characteristics;
                !(c & scn::MEM_EXECUTE != 0
                    || kid.name(object).starts_with(b".xdata")
                    || kid.name(object) == b".pdata")
                    && (c & scn::MEM_WRITE != 0 || !is_labelled(k as usize))
            };
            if kids.iter().any(|&k| blocks(k)) {
                blocked.push(parent);
            }
        }
        if !blocked.is_empty() {
            let mut keep = vec![true; object.sections.len()];
            for &b in &blocked {
                if let Some(k) = keep.get_mut(b as usize) {
                    *k = false;
                }
            }
            candidates.retain(|&s| keep[s as usize]);
        }
        Scan {
            candidates,
            children,
            debug,
        }
    });
    // Each section's candidate (by its number, `base[file] + section`).
    let mut index = vec![u32::MAX; total];
    let mut candidates: Vec<(u32, u32)> = Vec::new();
    for (f, scan) in scans.iter().enumerate() {
        for &s in &scan.candidates {
            index[base[f] + s as usize] = crate::n32(candidates.len());
            candidates.push((crate::n32(f), s));
        }
    }
    if candidates.len() < 2 {
        return Folds::default();
    }

    // Where a relocation of file `f` to its symbol `k` goes.
    let target = |f: u32, k: u32| -> Target {
        let FileKind::Object {
            object, globals, ..
        } = &r.files[f as usize].kind
        else {
            return Target::Nowhere;
        };
        let at = |file: u32, section: u32, value: u32| {
            let c = base
                .get(file as usize)
                .and_then(|&b| index.get(b + section as usize))
                .copied()
                .unwrap_or(u32::MAX);
            if c == u32::MAX {
                Target::Local(file, section, value)
            } else {
                Target::Candidate(c, value)
            }
        };
        match globals.get(k as usize) {
            Some(&g) if g != NONE => {
                let mut g = g;
                for _ in 0..64 {
                    match r.globals[g as usize].def {
                        Def::Alias(t) => g = t,
                        Def::Section {
                            file,
                            section,
                            value,
                        } => return at(file, section, value),
                        _ => return Target::Global(g),
                    }
                }
                Target::Global(g)
            }
            _ => match object.symbols.get(k as usize).map(|s| s.kind) {
                Some(SymbolKind::Local { section, value }) => at(f, section, value),
                _ => Target::Nowhere,
            },
        }
    };

    // Each candidate's own parts, and the candidates it refers to.
    let gathered = started.elapsed();
    // (Each candidate's edges added to its stretch's one list, not a list
    // of its own: 2.4 million lists on chrome.dll.)
    let part = |&(f, s): &(u32, u32), edges: &mut Vec<u32>| -> (Digest, u32) {
        let FileKind::Object { object, .. } = &r.files[f as usize].kind else {
            return ((0, 0), 1);
        };
        let sec = &object.sections[s as usize];
        let mut h = Hash2::new();
        // (The name without its `$` suffix: link.exe folds a .text$di
        // function into a .text$mn one.)
        let name = sec.name(object);
        let base = name
            .iter()
            .position(|&b| b == b'$')
            .map_or(name, |p| &name[..p]);
        h.bytes(base);
        h.u64(u64::from(sec.characteristics & scn::OUTPUT_MASK));
        h.u64(u64::from(sec.size));
        h.bytes(sec.data(object));
        h.u64({
            let debug = &scans[f as usize].debug;
            let start = debug.partition_point(|&p| p < s);
            debug[start..].partition_point(|&p| p == s) as u64
        });
        let kids: &[u32] = scans[f as usize].children.of_parent(s);
        let hash_relocations = |h: &mut Hash2,
                                sec: &crate::object::Section,
                                own: (u32, u32),
                                code: bool,
                                edges: &mut Vec<u32>| {
            h.u64(sec.relocations(object).len() as u64);
            for rel in sec.relocations(object) {
                h.u64(u64::from(rel.virtual_address.get()));
                h.u64(u64::from(rel.kind.get()));
                // The symbol's type, as the referring object writes it:
                // link.exe keeps a call through a function symbol (type
                // 0x20) apart from one through a symbol of no type, the
                // same function as they name (std's drop glue calls its own
                // `Arc<Inner>::drop_slow`, a function; procupine's copy
                // calls it undefined, of no type, as rustc writes
                // undefined symbols).
                h.u64(u64::from(
                    object
                        .symbols
                        .get(rel.symbol_table_index.get() as usize)
                        .map_or(0, |s| s.ty),
                ));
                match target(f, rel.symbol_table_index.get()) {
                    // A reference to the parent itself (a .pdata entry's
                    // function) is the same in every copy, as long as it
                    // names the parent the same way: link.exe keeps a copy
                    // whose .pdata names the function's own COMDAT symbol
                    // (a static function's, as cl writes it: LIBCMTD's
                    // ReadNoFence64, LLVM's vector<GPUEntry>::_Change_array)
                    // apart from one whose .pdata names a label in it
                    // (`$LN4`, an external function's).
                    // (But the code's own calls to itself are as any other's,
                    // by what they fold to, as link.exe sees them: LLVM's
                    // traceBitCast and traceGEP, identical but for calling
                    // themselves and each other, fold.)
                    Target::Candidate(c, v) if candidates[c as usize] == own && !code => {
                        // (And by that symbol's kind: a static one isn't an
                        // external one.)
                        let k = rel.symbol_table_index.get();
                        let how = if object.comdat_leaders.get(own.1 as usize) == Some(&k) {
                            if object
                                .symbols
                                .get(k as usize)
                                .is_some_and(crate::object::Symbol::is_external)
                            {
                                8
                            } else {
                                7
                            }
                        } else {
                            1
                        };
                        h.u64(how);
                        h.u64(u64::from(v));
                    }
                    // Another candidate: by what it folds to (its digest,
                    // round by round), and by the kind of symbol that names
                    // it: link.exe keeps a jump through an external symbol
                    // apart from one through a static symbol, even when the
                    // targets fold (LLVM's static get_deleter).
                    Target::Candidate(c, v) => {
                        let external = object
                            .symbols
                            .get(rel.symbol_table_index.get() as usize)
                            .is_some_and(crate::object::Symbol::is_external);
                        h.u64(if external { 2 } else { 9 });
                        h.u64(u64::from(v));
                        edges.push(c);
                    }
                    Target::Global(g) => {
                        h.u64(3);
                        h.u64(u64::from(g));
                    }
                    // One of the copy's own associative sections (its
                    // .pdata's .xdata): by its place among them, the same
                    // in every copy.
                    Target::Local(file, section, value) if file == f && kids.contains(&section) => {
                        h.u64(6);
                        h.u64(kids.iter().position(|&k| k == section).unwrap_or(0) as u64);
                        h.u64(u64::from(value));
                    }
                    Target::Local(file, section, value) => {
                        h.u64(4);
                        h.u64(u64::from(file));
                        h.u64(u64::from(section));
                        h.u64(u64::from(value));
                    }
                    Target::Nowhere => h.u64(5),
                }
            }
        };
        hash_relocations(&mut h, sec, (f, s), true, edges);
        // The associative sections (unwind data), in order.
        {
            for &k in kids {
                let kid = &object.sections[k as usize];
                h.bytes(kid.name(object));
                h.u64(u64::from(kid.size));
                h.bytes(kid.data(object));
                hash_relocations(&mut h, kid, (f, s), false, edges);
            }
        }
        (h.digest(), sec.alignment())
    };
    const CANDIDATES: usize = 1024;
    let stretches = turbonop_par::map_range(candidates.len().div_ceil(CANDIDATES), 1, |k| {
        let mine = &candidates[k * CANDIDATES..((k + 1) * CANDIDATES).min(candidates.len())];
        let mut flat = Vec::new();
        let mut each = Vec::with_capacity(mine.len());
        for c in mine {
            let (d, a) = part(c, &mut flat);
            each.push((d, a, crate::n32(flat.len())));
        }
        (each, flat)
    });
    let mut digests: Vec<Digest> = Vec::with_capacity(candidates.len());
    let mut aligns: Vec<u32> = Vec::with_capacity(candidates.len());
    let mut edges = Edges {
        flat: Vec::with_capacity(stretches.iter().map(|s| s.1.len()).sum()),
        starts: Vec::with_capacity(candidates.len() + 1),
    };
    edges.starts.push(0);
    for (each, flat) in stretches {
        let base = crate::n32(edges.flat.len());
        for (d, a, end) in each {
            digests.push(d);
            aligns.push(a);
            edges.starts.push(base + end);
        }
        edges.flat.extend_from_slice(&flat);
    }
    let hashed = started.elapsed();

    // The classes: candidates with the same digest, then split, round by
    // round, by the classes their targets are in, until none splits (as
    // mixing each digest with its targets' digests, round by round, would,
    // but only the classes of two or more are looked at again, by their
    // targets' classes exactly). A class is a run of `order`, its number
    // the run's start.
    let n = candidates.len();
    // (Sorted by digest in buckets, by the digest's low byte, in parallel:
    // where a class's run is doesn't matter, only what's in it.)
    const BUCKETS: usize = 256;
    let piece = n.div_ceil(turbonop_par::threads() * 4).max(4096);
    // (Each piece's candidates by bucket, in one list: each bucket's
    // start in it, counted first.)
    let byte = |i: usize| usize::from(digests[i].0.to_le_bytes()[0]);
    let scattered = turbonop_par::map_range(n.div_ceil(piece), 1, |p| {
        let range = p * piece..n.min((p + 1) * piece);
        let mut starts = [0u32; BUCKETS + 1];
        for i in range.clone() {
            starts[byte(i) + 1] += 1;
        }
        for k in 0..BUCKETS {
            starts[k + 1] += starts[k];
        }
        let mut at = starts;
        let mut flat = vec![0u32; range.len()];
        for i in range {
            let b = &mut at[byte(i)];
            flat[*b as usize] = crate::n32(i);
            *b += 1;
        }
        (starts, flat)
    });
    let buckets = turbonop_par::map_range(BUCKETS, 1, |k| {
        /// Bucket `k`'s part of a piece's list.
        fn mine((starts, flat): &([u32; BUCKETS + 1], Vec<u32>), k: usize) -> &[u32] {
            &flat[starts[k] as usize..starts[k + 1] as usize]
        }
        let mut v: Vec<(Digest, u32)> =
            Vec::with_capacity(scattered.iter().map(|s| mine(s, k).len()).sum());
        for s in &scattered {
            v.extend(mine(s, k).iter().map(|&i| (digests[i as usize], i)));
        }
        v.sort_unstable();
        v
    });
    drop(scattered);
    drop(digests);
    // Each bucket's runs of equal digests (by their places in the order),
    // found on every core, each bucket's digests beside its candidates.
    let mut offsets = Vec::with_capacity(BUCKETS);
    let mut total = 0usize;
    for b in &buckets {
        offsets.push(total);
        total += b.len();
    }
    let bucket_runs = turbonop_par::map_range(BUCKETS, 1, |k| {
        let (v, base) = (&buckets[k], offsets[k]);
        let mut runs = Vec::new();
        let mut at = 0;
        while at < v.len() {
            let mut end = at + 1;
            while end < v.len() && v[end].0 == v[at].0 {
                end += 1;
            }
            runs.push((crate::n32(base + at), crate::n32(base + end)));
            at = end;
        }
        runs
    });
    let mut order: Vec<u32> = Vec::with_capacity(n);
    for b in &buckets {
        order.extend(b.iter().map(|&(_, i)| i));
    }
    drop(buckets);
    let mut class = vec![0u32; n];
    // (Each class's end, by its number: one past it, for a class of one.)
    let mut end_of: Vec<u32> = (1..=crate::n32(n)).collect();
    let mut runs: Vec<(u32, u32)> = Vec::new();
    for (a, b) in bucket_runs.into_iter().flatten() {
        for &i in &order[a as usize..b as usize] {
            class[i as usize] = a;
        }
        end_of[a as usize] = b;
        if b - a >= 2 {
            runs.push((a, b));
        }
    }
    // Who refers to each candidate (its referrers are
    // `referrers[first[c]..first[c + 1]]`): a class is looked at again only
    // when a candidate one of its members refers to changed class.
    // (Counted and filled on every core: the order of a candidate's
    // referrers doesn't matter, only which they are.)
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
    let counts: Vec<AtomicU32> = (0..=n).map(|_| AtomicU32::new(0)).collect();
    turbonop_par::map_range(edges.len(), 4096, |i| {
        for &t in &edges[i] {
            counts[t as usize + 1].fetch_add(1, Relaxed);
        }
    });
    let mut first: Vec<u32> = counts.into_iter().map(AtomicU32::into_inner).collect();
    for k in 0..n {
        first[k + 1] += first[k];
    }
    let next: Vec<AtomicU32> = first[..n].iter().map(|&f| AtomicU32::new(f)).collect();
    let filled: Vec<AtomicU32> = (0..first[n]).map(|_| AtomicU32::new(0)).collect();
    turbonop_par::map_range(n, 4096, |i| {
        for &t in &edges[i] {
            let at = next[t as usize].fetch_add(1, Relaxed);
            filled[at as usize].store(crate::n32(i), Relaxed);
        }
    });
    drop(next);
    let referrers: Vec<u32> = filled.into_iter().map(AtomicU32::into_inner).collect();
    let mut queued = vec![false; n];
    let classed = started.elapsed();
    let mut rounds = 0;
    while !runs.is_empty() {
        rounds += 1;
        // Each run's members by their targets' classes (then by number),
        // and where it splits.
        // Whether candidates `i` and `j`'s targets are in the same classes.
        let same = |i: u32, j: u32| {
            let (x, y) = (&edges[i as usize], &edges[j as usize]);
            x.len() == y.len()
                && x.iter()
                    .zip(y)
                    .all(|(&p, &q)| class[p as usize] == class[q as usize])
        };
        // (In parallel only when there's much to do: a round is little work,
        // and a parallel step waits for its slowest thread, which on a busy
        // machine costs more than the round. On chrome.dll, rounds of tens
        // of thousands of classes took 0.35 s on one thread.)
        let split = turbonop_par::map(&runs, 1 << 13, |&(a, b)| {
            // (Most classes don't split: seen at a glance.)
            let members = &order[a as usize..b as usize];
            if members[1..].iter().all(|&i| same(i, members[0])) {
                return (a, b, Vec::new(), Vec::new());
            }
            // (By their targets' classes, compared in place: no key made.)
            let key = |i: u32| edges[i as usize].iter().map(|&t| class[t as usize]);
            let mut members = members.to_vec();
            members.sort_unstable_by(|&i, &j| key(i).cmp(key(j)).then(i.cmp(&j)));
            let mut cuts = Vec::new();
            for k in 1..members.len() {
                if !same(members[k], members[k - 1]) {
                    cuts.push(a + crate::n32(k));
                }
            }
            (a, b, members, cuts)
        });
        // The classes split; the candidates that changed class (all but
        // the first part's: it keeps the class's number).
        let mut moved = Vec::new();
        for (a, b, members, cuts) in split {
            if cuts.is_empty() {
                continue;
            }
            order[a as usize..b as usize].copy_from_slice(&members);
            let mut start = a;
            for end in cuts.into_iter().chain(std::iter::once(b)) {
                for &i in &order[start as usize..end as usize] {
                    class[i as usize] = start;
                    if start != a {
                        moved.push(i);
                    }
                }
                end_of[start as usize] = end;
                start = end;
            }
        }
        // Next round, the classes of two or more with a member that refers
        // to a candidate that changed class (no other can split); none, and
        // the classes are final.
        let mut next = Vec::new();
        for &m in &moved {
            for &i in &referrers[first[m as usize] as usize..first[m as usize + 1] as usize] {
                let c = class[i as usize];
                let end = end_of[c as usize];
                if end - c >= 2 && !queued[c as usize] {
                    queued[c as usize] = true;
                    next.push((c, end));
                }
            }
        }
        for &(c, _) in &next {
            queued[c as usize] = false;
        }
        runs = next;
    }

    let refined = started.elapsed();
    // Each class's leader: its member first in the image's order, as
    // link.exe keeps (its group, by name, then the link's order: a
    // .text$di copy before a .text$mn one).
    let name = |i: usize| {
        let (f, s) = candidates[i];
        match &r.files[f as usize].kind {
            FileKind::Object { object, .. } => object.sections[s as usize].name(object),
            FileKind::Import { .. } => &b""[..],
        }
    };
    // (Each class of two or more: its run in `order`, and its number. A
    // run starts where a member's class isn't the one before it's: found
    // by stretches, on every core.)
    const STRETCH: usize = 1 << 15;
    let starts: Vec<u32> = turbonop_par::map_range(n.div_ceil(STRETCH), 1, |k| {
        let end = ((k + 1) * STRETCH).min(n);
        (k * STRETCH..end)
            .filter(|&i| i == 0 || class[order[i] as usize] != class[order[i - 1] as usize])
            .map(crate::n32)
            .collect::<Vec<u32>>()
    })
    .concat();
    let classes: Vec<(u32, u32, u32)> = starts
        .iter()
        .zip(
            starts
                .iter()
                .skip(1)
                .copied()
                .chain(std::iter::once(crate::n32(n))),
        )
        .filter(|&(&a, b)| b - a >= 2)
        .map(|(&a, b)| (a, b, class[order[a as usize] as usize]))
        .collect();
    // (And its class's largest alignment.)
    let leaders = turbonop_par::map(&classes, 64, |&(a, b, _)| {
        let members = &order[a as usize..b as usize];
        let leader = members
            .iter()
            .copied()
            .min_by(|&x, &y| (name(x as usize), x).cmp(&(name(y as usize), y)))
            .unwrap_or(members[0]);
        let align = members
            .iter()
            .map(|&i| aligns[i as usize])
            .max()
            .unwrap_or(1);
        (leader, align)
    });
    // Each candidate's leader and alignment, by its class's (on every
    // core).
    let mut class_leader = vec![(u32::MAX, 0u32); n];
    let mut folded = 0usize;
    for (&(a, b, c), &(leader, align)) in classes.iter().zip(&leaders) {
        class_leader[c as usize] = (leader, align);
        folded += (b - a) as usize - 1;
    }
    let leader: Vec<u32> = turbonop_par::map_range(n, 1 << 14, |i| {
        let l = class_leader[class[i] as usize].0;
        if l == crate::n32(i) { u32::MAX } else { l }
    });
    let align: Vec<u32> = turbonop_par::map_range(n, 1 << 14, |i| {
        let (l, a) = class_leader[class[i] as usize];
        if l == crate::n32(i) { a } else { 0 }
    });
    if r.config.time {
        eprintln!(
            "turbonop-link:     ICF: {} candidates gathered {:.3} ms, hashed {:.3} ms, classes {:.3} ms, {rounds} rounds {:.3} ms, leaders {:.3} ms",
            candidates.len(),
            gathered.as_secs_f64() * 1e3,
            (hashed - gathered).as_secs_f64() * 1e3,
            (classed - hashed).as_secs_f64() * 1e3,
            (refined - classed).as_secs_f64() * 1e3,
            (started.elapsed() - refined).as_secs_f64() * 1e3,
        );
    }
    // (Millions of small vectors freed on a thread of their own: the link
    // goes on.)
    std::thread::spawn(move || drop((edges, scans, referrers, order, class)));
    Folds {
        base,
        index,
        candidates,
        leader,
        align,
        folded,
    }
}

/// Each candidate's edges (the candidates it refers to), one after another
/// in one list: candidate `i`'s are `flat[starts[i]..starts[i + 1]]`.
struct Edges {
    flat: Vec<u32>,
    starts: Vec<u32>,
}

impl Edges {
    /// How many candidates.
    fn len(&self) -> usize {
        self.starts.len() - 1
    }
}

impl std::ops::Index<usize> for Edges {
    type Output = [u32];

    fn index(&self, i: usize) -> &[u32] {
        &self.flat[self.starts[i] as usize..self.starts[i + 1] as usize]
    }
}
