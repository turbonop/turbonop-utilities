//! Each candidate's own parts, hashed, and the candidates it refers to.

use super::candidates::Candidates;
use crate::index::{FileId, GlobalId, Place, SectionId, SymbolId};
use crate::object::{Object, Section, Symbol, SymbolKind, scn};
use crate::resolve::{Def, FileKind, Resolved};
use std::hash::{BuildHasher, Hasher};

/// A 128-bit digest.
pub(super) type Digest = (u64, u64);

/// How a relocation's target is described, for hashing: a candidate (by
/// its index, and the offset into it), or anything else by identity.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum Target {
    Candidate(u32, u32),
    Global(GlobalId),
    Local(FileId, SectionId, u32),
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

/// What a relocation refers to, as its first word in the hash.
mod refers_to {
    /// The section's own COMDAT, by a name other than its symbol.
    pub const ITSELF_OTHERWISE: u64 = 1;
    /// A candidate, by an external symbol.
    pub const CANDIDATE: u64 = 2;
    pub const GLOBAL: u64 = 3;
    /// A section that isn't a candidate.
    pub const SECTION: u64 = 4;
    pub const NOWHERE: u64 = 5;
    /// One of the candidate's associative sections.
    pub const ASSOCIATIVE: u64 = 6;
    /// The section's own COMDAT, by its symbol, a static one.
    pub const ITSELF_STATIC: u64 = 7;
    /// The section's own COMDAT, by its symbol, an external one.
    pub const ITSELF_EXTERNAL: u64 = 8;
    /// A candidate, by a static symbol.
    pub const CANDIDATE_STATIC: u64 = 9;
}

/// Each candidate's edges (the candidates it refers to), one after another
/// in one list: candidate `i`'s are `flat[starts[i]..starts[i + 1]]`.
pub(super) struct Edges {
    flat: Vec<u32>,
    starts: Vec<u32>,
}

impl Edges {
    /// How many candidates.
    pub(super) fn len(&self) -> usize {
        self.starts.len() - 1
    }
}

impl std::ops::Index<usize> for Edges {
    type Output = [u32];

    fn index(&self, i: usize) -> &[u32] {
        &self.flat[self.starts[i] as usize..self.starts[i + 1] as usize]
    }
}

/// The candidates' own parts, hashed.
pub(super) struct Hashed {
    /// Each candidate's digest.
    pub(super) digests: Vec<Digest>,
    /// Each candidate's alignment.
    pub(super) aligns: Vec<u32>,
    pub(super) edges: Edges,
}

/// Hashes each candidate's own parts. (Each one's edges are added to its
/// stretch's one list, not a list of its own: 2.4 million lists on
/// chrome.dll.)
pub(super) fn hash(r: &Resolved, candidates: &Candidates) -> Hashed {
    const CANDIDATES: usize = 1024;
    let list = &candidates.list;
    let stretches = turbonop_par::map_range(list.len().div_ceil(CANDIDATES), 1, |k| {
        let mine = &list[k * CANDIDATES..((k + 1) * CANDIDATES).min(list.len())];
        let mut flat = Vec::new();
        let mut each = Vec::with_capacity(mine.len());
        for &(f, s) in mine {
            let (d, a) = match &r.files[f].kind {
                FileKind::Object { object, .. } => {
                    let file = File {
                        r,
                        candidates,
                        f,
                        object,
                    };
                    file.hash(s, &mut flat)
                }
                FileKind::Import { .. } => ((0, 0), 1),
            };
            each.push((d, a, crate::n32(flat.len())));
        }
        (each, flat)
    });
    let mut digests: Vec<Digest> = Vec::with_capacity(list.len());
    let mut aligns: Vec<u32> = Vec::with_capacity(list.len());
    let mut edges = Edges {
        flat: Vec::with_capacity(stretches.iter().map(|s| s.1.len()).sum()),
        starts: Vec::with_capacity(list.len() + 1),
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
    Hashed {
        digests,
        aligns,
        edges,
    }
}

/// A file whose candidates are hashed.
struct File<'a> {
    r: &'a Resolved,
    candidates: &'a Candidates,
    /// Its number.
    f: FileId,
    object: &'a Object,
}

impl File<'_> {
    /// Candidate `s`'s digest and alignment; the candidates it refers to are
    /// added to `edges`.
    fn hash(&self, s: SectionId, edges: &mut Vec<u32>) -> (Digest, u32) {
        let object = self.object;
        let scan = &self.candidates.scans[self.f];
        let sec = &object.sections[s];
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
        h.u64(scan.debug_sections(s) as u64);
        let kids = scan.children.of_parent(s);
        self.hash_relocations(&mut h, sec, s, kids, true, edges);
        // The associative sections (unwind data), in order.
        for &k in kids {
            let kid = &object.sections[k];
            h.bytes(kid.name(object));
            h.u64(u64::from(kid.size));
            h.bytes(kid.data(object));
            self.hash_relocations(&mut h, kid, s, kids, false, edges);
        }
        (h.digest(), sec.alignment())
    }

    /// Hashes the relocations of `sec`: candidate `own`'s code (if `code`),
    /// or one of its associative sections, `kids`.
    fn hash_relocations(
        &self,
        h: &mut Hash2,
        sec: &Section,
        own: SectionId,
        kids: &[SectionId],
        code: bool,
        edges: &mut Vec<u32>,
    ) {
        let object = self.object;
        h.u64(sec.relocations(object).len() as u64);
        for rel in sec.relocations(object) {
            let k = SymbolId::of(rel);
            let symbol = object.symbols.get(k);
            h.u64(u64::from(rel.virtual_address.get()));
            h.u64(u64::from(rel.kind.get()));
            // The symbol's type, as the referring object writes it:
            // link.exe keeps a call through a function symbol (type
            // 0x20) apart from one through a symbol of no type, the
            // same function as they name (std's drop glue calls its own
            // `Arc<Inner>::drop_slow`, a function; procupine's copy
            // calls it undefined, of no type, as rustc writes
            // undefined symbols).
            h.u64(u64::from(symbol.map_or(0, |s| s.ty)));
            match self.target(k) {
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
                Target::Candidate(c, v)
                    if self.candidates.list[c as usize] == (self.f, own) && !code =>
                {
                    // (And by that symbol's kind: a static one isn't an
                    // external one.)
                    let how = if object.comdat_leaders.get(own) != Some(&Some(k)) {
                        refers_to::ITSELF_OTHERWISE
                    } else if symbol.is_some_and(Symbol::is_external) {
                        refers_to::ITSELF_EXTERNAL
                    } else {
                        refers_to::ITSELF_STATIC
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
                    h.u64(if symbol.is_some_and(Symbol::is_external) {
                        refers_to::CANDIDATE
                    } else {
                        refers_to::CANDIDATE_STATIC
                    });
                    h.u64(u64::from(v));
                    edges.push(c);
                }
                Target::Global(g) => {
                    h.u64(refers_to::GLOBAL);
                    h.u64(u64::from(g.raw()));
                }
                // One of the copy's own associative sections (its
                // .pdata's .xdata): by its place among them, the same
                // in every copy.
                Target::Local(file, section, value)
                    if file == self.f && kids.contains(&section) =>
                {
                    h.u64(refers_to::ASSOCIATIVE);
                    h.u64(kids.iter().position(|&k| k == section).unwrap_or(0) as u64);
                    h.u64(u64::from(value));
                }
                Target::Local(file, section, value) => {
                    h.u64(refers_to::SECTION);
                    h.u64(u64::from(file.raw()));
                    h.u64(u64::from(section.raw()));
                    h.u64(u64::from(value));
                }
                Target::Nowhere => h.u64(refers_to::NOWHERE),
            }
        }
    }

    /// Where a relocation of the file to its symbol `k` goes.
    fn target(&self, k: SymbolId) -> Target {
        let FileKind::Object { globals, .. } = &self.r.files[self.f].kind else {
            return Target::Nowhere;
        };
        let at = |file: FileId, section: SectionId, value: u32| {
            let c = self
                .candidates
                .base
                .get(file.index())
                .and_then(|&b| self.candidates.index.get(b + section.index()))
                .copied()
                .unwrap_or(u32::MAX);
            if c == u32::MAX {
                Target::Local(file, section, value)
            } else {
                Target::Candidate(c, value)
            }
        };
        match globals.get(k) {
            Some(&Some(g)) => {
                let g = self.r.definition(g);
                match self.r.globals[g].def {
                    Def::Section {
                        file,
                        section,
                        value,
                    } => at(file, section, value),
                    _ => Target::Global(g),
                }
            }
            _ => match self.object.symbols.get(k).map(|s| s.kind) {
                Some(SymbolKind::Local { section, value }) => at(self.f, section, value),
                _ => Target::Nowhere,
            },
        }
    }
}
