//! The sections that may fold, and what is associated with each.

use crate::index::{FileId, List, Place, SectionId};
use crate::object::{Object, Selection, Symbol, SymbolKind, scn};
use crate::resolve::{FileKind, Resolved};

/// A file's sections' associative sections: by parent, then section (in
/// two lists, not a list per parent).
#[derive(Default)]
pub(super) struct Children {
    parents: Vec<SectionId>,
    kids: Vec<SectionId>,
}

impl Children {
    /// Made of (parent, section) pairs.
    fn of(mut pairs: Vec<(SectionId, SectionId)>) -> Self {
        pairs.sort_unstable();
        let (parents, kids) = pairs.into_iter().unzip();
        Self { parents, kids }
    }

    /// `parent`'s associative sections, in order.
    pub(super) fn of_parent(&self, parent: SectionId) -> &[SectionId] {
        let start = self.parents.partition_point(|&p| p < parent);
        let end = start + self.parents[start..].partition_point(|&p| p == parent);
        &self.kids[start..end]
    }

    /// Each parent and its associative sections.
    fn iter(&self) -> impl Iterator<Item = (SectionId, &[SectionId])> {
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
#[derive(Default)]
pub(super) struct Scan {
    candidates: Vec<SectionId>,
    pub(super) children: Children,
    /// Under `/DEBUG`, each associative debug section's parent, sorted:
    /// a section's number of them, its run's length.
    debug: Vec<SectionId>,
}

impl Scan {
    /// How many associative debug sections section `s` has, under `/DEBUG`.
    pub(super) fn debug_sections(&self, s: SectionId) -> usize {
        let start = self.debug.partition_point(|&p| p < s);
        self.debug[start..].partition_point(|&p| p == s)
    }
}

/// The candidates, in the link's order.
pub(super) struct Candidates {
    /// Each file's first section's number; the number of sections last.
    pub(super) base: Vec<usize>,
    /// Each section's candidate (by its number, `base[file] + section`), or
    /// `u32::MAX`.
    pub(super) index: Vec<u32>,
    /// The candidates: (file, section).
    pub(super) list: Vec<(FileId, SectionId)>,
    /// What each file has.
    pub(super) scans: List<FileId, Scan>,
}

impl Candidates {
    /// The candidates of the sections in the image, which `live` says: file
    /// by file, in parallel.
    pub(super) fn find(r: &Resolved, live: &List<FileId, List<SectionId, bool>>) -> Self {
        let mut base = Vec::with_capacity(r.files.len() + 1);
        let mut total = 0usize;
        for file in &r.files {
            base.push(total);
            if let FileKind::Object { object, .. } = &file.kind {
                total += object.sections.len();
            }
        }
        base.push(total);
        let scans = r.files.map_places(64, |f| match &r.files[f].kind {
            FileKind::Object { object, .. } => scan(r, f, object, &live[f]),
            FileKind::Import { .. } => Scan::default(),
        });
        let mut index = vec![u32::MAX; total];
        let mut list: Vec<(FileId, SectionId)> = Vec::new();
        for (f, scan) in scans.enumerate() {
            for &s in &scan.candidates {
                index[base[f.index()] + s.index()] = crate::n32(list.len());
                list.push((f, s));
            }
        }
        Self {
            base,
            index,
            list,
            scans,
        }
    }
}

/// The candidates of file `f`, `object`, whose sections in the image are
/// `live`.
fn scan(r: &Resolved, f: FileId, object: &Object, live: &List<SectionId, bool>) -> Scan {
    let with_debug = r.config.debug != crate::config::Debug::None;
    let mut candidates: Vec<SectionId> = Vec::new();
    let mut children: Vec<(SectionId, SectionId)> = Vec::new();
    let mut debug: Vec<SectionId> = Vec::new();
    // Which sections a symbol labels ([`label_of`]). Found when first
    // needed, for all of them.
    let mut labelled: Option<List<SectionId, bool>> = None;
    let mut is_labelled = |s: SectionId| {
        labelled.get_or_insert_with(|| {
            let mut v = object.sections.filled(false);
            for sym in &object.symbols {
                if let Some(at) = label_of(object, sym).and_then(|s| v.get_mut(s)) {
                    *at = true;
                }
            }
            v
        })[s]
    };
    for (s, sec) in object.sections.enumerate() {
        // Under `/DEBUG`, link.exe keeps a function with debug information
        // apart from one without: it counts each COMDAT's associative
        // debug sections (`.debug$S`, `.debug$T`, `.debug$F`; neither
        // their contents nor their order among the other associative
        // sections matter), and folds only COMDATs with as many (std's
        // `Error::provide`, a `ret` with a `.debug$S`, stays apart from
        // the allocator shim's `ret`, which has none).
        if with_debug
            && sec.name(object).starts_with(b".debug$")
            && let Some(Selection::Associative(parent)) = sec.comdat
        {
            debug.push(parent);
        }
        if !live[s] {
            continue;
        }
        // (Debug information and /GUARD's tables don't count.)
        if let Some(Selection::Associative(parent)) = sec.comdat
            && !is_bookkeeping(sec.name(object))
        {
            children.push((parent, s));
        }
        if may_fold(r, f, object, s, &mut is_labelled) {
            candidates.push(s);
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
    let mut blocked: Vec<SectionId> = Vec::new();
    for (parent, kids) in children.iter() {
        let mut blocks = |k: SectionId| {
            let kid = &object.sections[k];
            let c = kid.characteristics;
            !(c & scn::MEM_EXECUTE != 0
                || kid.name(object).starts_with(b".xdata")
                || kid.name(object) == b".pdata")
                && (c & scn::MEM_WRITE != 0 || !is_labelled(k))
        };
        if kids.iter().any(|&k| blocks(k)) {
            blocked.push(parent);
        }
    }
    if !blocked.is_empty() {
        let mut keep = object.sections.filled(true);
        for &b in &blocked {
            if let Some(k) = keep.get_mut(b) {
                *k = false;
            }
        }
        candidates.retain(|&s| keep[s]);
    }
    Scan {
        candidates,
        children,
        debug,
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

/// Whether file `f`'s section `s` is one `/OPT:ICF` may fold (if it is in
/// the image): a read-only COMDAT of code, unwind data or a vtable, or a
/// read-only section associated with one. (The PDB's section contributions
/// carry these sections' hashes: see `pdb::data_crcs`.)
pub(crate) fn is_candidate(r: &Resolved, f: FileId, s: SectionId) -> bool {
    let FileKind::Object { object, .. } = &r.files[f].kind else {
        return false;
    };
    may_fold(r, f, object, s, &mut |s| {
        object
            .symbols
            .iter()
            .any(|sym| label_of(object, sym) == Some(s))
    })
}

/// The section `sym` defines as a C++ EH `FuncInfo` (`$cppxdata$`) or a vtable
/// (`??_7`), if it does: of associative data, only such a section folds, or
/// lets its function fold.
fn label_of(object: &Object, sym: &Symbol) -> Option<SectionId> {
    let (SymbolKind::Defined { section, .. } | SymbolKind::Local { section, .. }) = sym.kind else {
        return None;
    };
    let name = sym.name(object);
    (name.starts_with(b"$cppxdata$") || name.starts_with(b"??_7")).then_some(section)
}

/// [`is_candidate`], for section `s` of the object `object` (file `f`);
/// `is_labelled` says whether a section is one a symbol defines as
/// [`label_of`] has it.
fn may_fold(
    r: &Resolved,
    f: FileId,
    object: &Object,
    s: SectionId,
    is_labelled: &mut impl FnMut(SectionId) -> bool,
) -> bool {
    let Some(sec) = object.sections.get(s) else {
        return false;
    };
    let Some(selection) = sec.comdat else {
        return false;
    };
    let c = sec.characteristics;
    let read_only = c & scn::MEM_WRITE == 0;
    let code = c & scn::MEM_EXECUTE != 0;
    // Unwind data folds too (link.exe shares identical .xdata); other data
    // doesn't (link.exe keeps every constant apart: .00cfg's pointers,
    // `static const` objects).
    let unwind = sec.name(object).starts_with(b".xdata");
    if let Selection::Associative(_) = selection {
        // Associative code folds too (C++ EH funclets, .text$x, as link.exe
        // folds them), if a C or C++ compiler made it; and so does a function's
        // C++ EH FuncInfo (in .rdata: libucrt's $cppxdata$__acrt_getptd_head
        // folds into an identical one, though the functions don't), but not
        // its .pdata entry, debug information or /GUARD's tables, nor other
        // data (LLVM's jump tables, no symbol but the section's, never fold).
        let name = sec.name(object);
        return read_only
            && !is_bookkeeping(name)
            && name != b".pdata"
            && if code {
                object.comp_id.is_none_or(crate::link_exe::is_c_or_cpp)
            } else {
                unwind || is_labelled(s)
            };
    }
    // (An assembler's own code folds: x86's libvcruntime memmove.obj into
    // memcpy.obj; measured on x64 alike. libvcruntime's x64 __NLG_Dispatch2
    // and __NLG_Return2 stay apart for their associative .gsspr$y and
    // .gssep$x sections: see [`scan`].)
    // Of other read-only data, only vtables (a COMDAT named `??_7`) and the
    // generated code's constants (below): link.exe folds identical ones
    // (LLVM's CheckAllNode's and CheckAnyNode's, whose destructors fold),
    // and no other constant (not `??_8`, `??_R`, `??_C`, `?x@@3QBHB`,
    // however identical).
    let leader = object
        .comdat_leaders
        .get(s)
        .and_then(|&l| object.symbols.get(l?))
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
