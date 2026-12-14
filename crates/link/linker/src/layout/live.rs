//! What stays in the image: what the roots refer to, and what that does.

use super::chunk::{Chunk, ChunkKind};
use super::groups::Group;
use super::section_names::{dropped, guard_tables_left_in, is_guard_table};
use crate::object::{Selection, SymbolKind, scn};
use crate::resolve::{Def, FileKind, Resolved};
use turbonop_hash::Map;

/// What is live: input sections, commons, imports, thunks.
pub(super) struct Live {
    pub sections: Vec<Vec<bool>>,
    pub commons: Vec<u32>,
    pub imports: Vec<bool>,
    pub thunks: Vec<bool>,
}

/// What [`mark`] walks: every file's sections, numbered one after another
/// (file `f`'s from `base[f]`); which can be in the image; each one's
/// associative sections (a list through `first_child` and
/// `next_sibling`); and the sections live whatever refers to them (all
/// but COMDATs, under /OPT:REF). The same for both of the layout's marks.
pub(super) struct MarkGraph {
    base: Vec<usize>,
    eligible: Vec<bool>,
    first_child: Vec<u32>,
    next_sibling: Vec<u32>,
    frontier: Vec<u32>,
}

impl MarkGraph {
    /// `r`'s graph, file by file in parallel.
    pub fn new(r: &Resolved) -> MarkGraph {
        let gc = r.config.gc_sections();
        let n = r.files.len();
        let mut base = Vec::with_capacity(n + 1);
        let mut total = 0usize;
        for f in &r.files {
            base.push(total);
            if let FileKind::Object { object, .. } = &f.kind {
                total += object.sections.len();
            }
        }
        base.push(total);
        // (Made in place: each file's stretch of the arrays filled on
        // whichever core is free, its frontier beside it.)
        let mut eligible = vec![false; total];
        let mut first_child = vec![u32::MAX; total];
        let mut next_sibling = vec![u32::MAX; total];
        type Piece<'a> = (
            usize,
            &'a mut [bool],
            &'a mut [u32],
            &'a mut [u32],
            Vec<u32>,
        );
        let mut pieces: Vec<Piece<'_>> = Vec::with_capacity(n);
        {
            let (mut e, mut c, mut x) = (
                &mut eligible[..],
                &mut first_child[..],
                &mut next_sibling[..],
            );
            for f in 0..n {
                let len = base[f + 1] - base[f];
                let (e1, e2) = e.split_at_mut(len);
                let (c1, c2) = c.split_at_mut(len);
                let (x1, x2) = x.split_at_mut(len);
                pieces.push((f, e1, c1, x1, Vec::new()));
                (e, c, x) = (e2, c2, x2);
            }
        }
        let guard_left_in = guard_tables_left_in(&r.config);
        turbonop_par::for_each_chunk_mut(&mut pieces, 64, |part| {
            for (f, eligible, first_child, next_sibling, frontier) in part.iter_mut() {
                let f = *f;
                let FileKind::Object { object, kept, .. } = &r.files[f].kind else {
                    continue;
                };
                let m = object.sections.len();
                for (s, sec) in object.sections.iter().enumerate() {
                    if !kept[s] || !sec.is_image(object) || dropped(&r.config, sec.name(object)) {
                        continue;
                    }
                    let i = base[f] + s;
                    eligible[s] = true;
                    // (Even one of a function nothing refers to; not of
                    // one another object's copy replaced.)
                    if guard_left_in
                        && is_guard_table(sec.name(object))
                        && let Some(Selection::Associative(parent)) = sec.comdat
                    {
                        if kept.get(parent as usize) == Some(&true) {
                            frontier.push(crate::n32(i));
                        }
                        continue;
                    }
                    match sec.comdat {
                        Some(Selection::Associative(parent)) => {
                            let p = parent as usize;
                            if p < m {
                                next_sibling[s] = first_child[p];
                                first_child[p] = crate::n32(i);
                            }
                        }
                        Some(_) if gc => {}
                        _ => frontier.push(crate::n32(i)),
                    }
                }
            }
        });
        let frontier: Vec<u32> = pieces.into_iter().flat_map(|p| p.4).collect();
        MarkGraph {
            base,
            eligible,
            first_child,
            next_sibling,
            frontier,
        }
    }
}

/// Marks what the image keeps: every kept non-COMDAT section and what
/// it refers to (with `/OPT:REF`, COMDATs only if something live refers
/// to them; without, every kept one), associative sections with theirs.
///
/// Breadth first, on every core: each step's sections are split across
/// the threads, and a section is claimed by the first thread to flag it,
/// so each is visited once. What is live is a set, the same whatever the
/// threads' order.
pub(super) fn mark(
    r: &Resolved,
    graph: &MarkGraph,
    roots: &[u32],
    folded: &crate::icf::Folds,
) -> Live {
    use std::sync::atomic::{AtomicBool, Ordering};
    let gc = r.config.gc_sections();
    let n = r.files.len();
    let started = std::time::Instant::now();
    let base = &graph.base;
    let total = base[n];
    let (first_child, next_sibling) = (&graph.first_child, &graph.next_sibling);
    let mut frontier = graph.frontier.clone();
    // A folded section's references are its leader's (and it is never
    // live itself).
    let mut eligible = std::borrow::Cow::Borrowed(&graph.eligible[..]);
    let mut redirect: Vec<u32> = Vec::new();
    if !folded.is_empty() {
        redirect = (0..crate::n32(total)).collect();
        let e = eligible.to_mut();
        for ((f, s), (lf, ls)) in folded.iter() {
            let i = base[f as usize] + s as usize;
            redirect[i] = crate::n32(base[lf as usize] + ls as usize);
            e[i] = false;
        }
    }
    let redirect = |i: usize| redirect.get(i).map_or(i, |&t| t as usize);
    let live: Vec<AtomicBool> = (0..total).map(|_| AtomicBool::new(false)).collect();
    let imports: Vec<AtomicBool> = (0..n).map(|_| AtomicBool::new(false)).collect();
    let thunks: Vec<AtomicBool> = (0..n).map(|_| AtomicBool::new(false)).collect();
    // Section `i`'s file, by its number.
    let file_of = |i: usize| base.partition_point(|&b| b <= i) - 1;
    // Claims section `i` if it can be in the image and isn't yet live.
    // (Read first: most are live already, and a read leaves the line
    // shared where a swap takes it from every other core: a section
    // everything refers to was taken back and forth by all of them.)
    let claim = |i: usize| {
        let i = redirect(i);
        eligible[i] && !live[i].load(Ordering::Relaxed) && !live[i].swap(true, Ordering::Relaxed)
    };
    // Sets `flag` (read first, as `claim`).
    let set = |flag: &AtomicBool| {
        if !flag.load(Ordering::Relaxed) {
            flag.store(true, Ordering::Relaxed);
        }
    };
    // What global `g` keeps: a section (pushed to `next` if newly
    // claimed), a common, an import.
    // (A delay-loaded import keeps the helper that its DLL's tail merge
    // calls.)
    let helper = (!r.config.delay_load.is_empty())
        .then(|| r.names.get(r.config.target_machine().delay_load_helper()))
        .flatten();
    let helper_of = |f: u32| {
        helper.filter(|_| {
            matches!(
                r.files[f as usize].kind,
                FileKind::Import { delay: true, .. }
            )
        })
    };
    let global = |g: u32, next: &mut Vec<u32>, commons: &mut Vec<u32>| {
        let (mut g, mut helped) = (g, false);
        loop {
            g = r.definition(g);
            match r.globals[g as usize].def {
                // (A locally imported symbol's pointer keeps what it
                // points to, whose name is shorter: they end.)
                Def::LocalImport(t) => g = t,
                Def::Section { file, section, .. } => {
                    let i = redirect(base[file as usize] + section as usize);
                    if claim(i) {
                        next.push(crate::n32(i));
                    }
                    return;
                }
                Def::Common { .. } => {
                    commons.push(g);
                    return;
                }
                Def::ImportAddress(f) => {
                    set(&imports[f as usize]);
                    match helper_of(f).filter(|_| !helped) {
                        Some(h) => (g, helped) = (h, true),
                        None => return,
                    }
                }
                Def::ImportThunk(f) => {
                    set(&imports[f as usize]);
                    set(&thunks[f as usize]);
                    match helper_of(f).filter(|_| !helped) {
                        Some(h) => (g, helped) = (h, true),
                        None => return,
                    }
                }
                _ => return,
            }
        }
    };
    let mut commons = Vec::new();
    let setup = started.elapsed();
    frontier.retain(|&i| claim(i as usize));
    for &g in roots {
        global(g, &mut frontier, &mut commons);
    }
    // Every section reachable from the frontier, by whichever thread is
    // free (no steps to wait at: see turbonop_par::traverse).
    let parallel = total >= 4096;
    let found = turbonop_par::traverse(frontier, parallel, Vec::new, |i, more, commons| {
        let i = i as usize;
        let f = file_of(i);
        let s = i - base[f];
        let mut c = first_child[i];
        while c != u32::MAX {
            if claim(c as usize) {
                more.push(crate::n32(redirect(c as usize)));
            }
            c = next_sibling[c as usize];
        }
        let FileKind::Object {
            object, globals, ..
        } = &r.files[f].kind
        else {
            return;
        };
        for rel in object.sections[s].relocations(object) {
            let k = rel.symbol_table_index.get() as usize;
            match globals.get(k) {
                Some(&g) if g != crate::resolve::NONE => global(g, more, commons),
                _ => {
                    if let Some(sym) = object.symbols.get(k)
                        && let SymbolKind::Local { section, .. } = sym.kind
                    {
                        let t = redirect(base[f] + section as usize);
                        if claim(t) {
                            more.push(crate::n32(t));
                        }
                    }
                }
            }
        }
    });
    for c in found {
        commons.extend(c);
    }
    if r.config.time {
        eprintln!(
            "turbonop-link:     mark: setup {:.3} ms, traversal {:.3} ms, {total} sections",
            setup.as_secs_f64() * 1e3,
            (started.elapsed() - setup).as_secs_f64() * 1e3
        );
    }
    // Commons go at the end of .bss, by the first file that defines each
    // (link.exe allocates them module by module): the command line's, then
    // each library's, the last loaded first in each (LIBCMT's
    // ucrt_detection.obj's __scrt_ucrt_dll_is_in_use before
    // dyn_tls_dtor.obj's __dyn_tls_dtor_callback before dyn_tls_init.obj's
    // __dyn_tls_init_callback); one file's from its last symbol to its
    // first. The code generated for /GL objects joins the link last, and so
    // do its commons.
    let owner = |g: u32| -> (u32, u32) {
        let Def::Common { file, .. } = r.globals[g as usize].def else {
            return (0, 0);
        };
        if r.files[file as usize].name == crate::resolve::LTCG_FILE {
            return (u32::MAX, 0);
        }
        match r.files[file as usize].library {
            None => (0, u32::MAX - file),
            Some(lib) => (lib + 1, u32::MAX - file),
        }
    };
    // (Without /OPT:REF, every common, referenced or not, as link.exe
    // keeps them.)
    if !gc {
        commons.extend(
            (r.commons.iter().copied())
                .filter(|&g| matches!(r.globals[g as usize].def, Def::Common { .. })),
        );
    }
    // (Each one's place among its file's symbols.)
    let mut symbol_of: Map<u32, usize> = Map::default();
    let mut definers: Vec<u32> = commons
        .iter()
        .filter_map(|&g| match r.globals[g as usize].def {
            Def::Common { file, .. } => Some(file),
            _ => None,
        })
        .collect();
    definers.sort_unstable();
    definers.dedup();
    for f in definers {
        let FileKind::Object {
            object, globals, ..
        } = &r.files[f as usize].kind
        else {
            continue;
        };
        for (i, (s, &g)) in object.symbols.iter().zip(globals.iter()).enumerate() {
            if matches!(s.kind, SymbolKind::Common(_))
                && matches!(r.globals.get(g as usize), Some(g) if matches!(g.def, Def::Common { file, .. } if file == f))
            {
                symbol_of.insert(g, i);
            }
        }
    }
    commons.sort_unstable_by_key(|g| (owner(*g), std::cmp::Reverse(symbol_of.get(g)), *g));
    commons.dedup();
    let sections = turbonop_par::map_range(n, 256, |f| {
        (base[f]..base[f + 1])
            .map(|i| live[i].load(Ordering::Relaxed))
            .collect()
    });
    let mut live = Live {
        sections,
        commons,
        imports: imports.iter().map(|b| b.load(Ordering::Relaxed)).collect(),
        thunks: thunks.iter().map(|b| b.load(Ordering::Relaxed)).collect(),
    };
    // Without /OPT:REF, link.exe keeps every loaded import, and a thunk for
    // each loaded function import, referenced or not.
    if !gc {
        for (f, file) in r.files.iter().enumerate() {
            if let FileKind::Import { thunk, .. } = &file.kind {
                live.imports[f] = true;
                live.thunks[f] |= thunk.is_some();
            }
        }
    }
    live
}

/// Leaves in `guard`'s function table those in sections the image can
/// execute: `executed` says whether a group's output section is
/// (its attributes the inputs', a merge's or `/SECTION`'s).
///
/// On every core: a large program has many targets, each in an object's
/// section, whose characteristics are all that's looked at unless code
/// went where nothing is executed.
pub(super) fn keep_executed(
    r: &Resolved,
    guard: &mut crate::guard::Tables,
    chunks: &[Chunk],
    groups: &[Group],
    executed: &dyn Fn(&Group) -> bool,
) {
    let x86 = r.config.target_machine().is_x86();
    let functions = &guard.functions;
    let not: turbonop_hash::Set<(&[u8], u32)> = groups
        .iter()
        .filter(|g| !executed(g))
        .map(|g| (g.name.as_slice(), g.characteristics))
        .collect();
    // (What the linker makes that a table lists, its thunks, is in .text.)
    const CODE: u32 = scn::CNT_CODE | scn::MEM_EXECUTE | scn::MEM_READ;
    let is_code_kept = !not.iter().any(|(_, c)| c & scn::MEM_EXECUTE != 0);
    let is_executed = |p: &crate::guard::Place| {
        let crate::guard::Place::Chunk(c, _) = *p else {
            return true;
        };
        let key = match chunks[c as usize].kind {
            ChunkKind::Input(f, s) => match &r.files[f as usize].kind {
                FileKind::Object { object, .. } => {
                    let section = &object.sections[s as usize];
                    let c = section.characteristics;
                    if is_code_kept && c & scn::MEM_EXECUTE != 0 {
                        return true;
                    }
                    let name = section.name(object);
                    (name, crate::merge::output_characteristics(name, c, x86))
                }
                _ => return true,
            },
            _ => (b".text".as_slice(), CODE),
        };
        !not.contains(&key)
    };
    const STRETCH: usize = 1 << 12;
    let stretch = |i: usize| &functions[i * STRETCH..functions.len().min((i + 1) * STRETCH)];
    let all = turbonop_par::map_range(functions.len().div_ceil(STRETCH), 1, |i| {
        stretch(i).iter().all(is_executed)
    });
    if all.contains(&false) {
        guard.functions = turbonop_par::kept(functions, |i| is_executed(&functions[i]));
    }
}

/// The section (file, section) that .pdata section `s` of file `f` is the
/// unwind entry of: what its first relocation (the function's start) refers to.
pub(super) fn pdata_function(r: &Resolved, f: usize, s: usize) -> Option<(u32, u32)> {
    let FileKind::Object {
        object, globals, ..
    } = &r.files[f].kind
    else {
        return None;
    };
    let rel = object.sections[s]
        .relocations(object)
        .iter()
        .find(|rel| rel.virtual_address.get() == 0)?;
    let k = rel.symbol_table_index.get() as usize;
    match globals.get(k) {
        Some(&g) if g != crate::resolve::NONE => match r.globals[g as usize].def {
            Def::Section { file, section, .. } => Some((file, section)),
            _ => None,
        },
        _ => match object.symbols.get(k)?.kind {
            SymbolKind::Local { section, .. } => Some((crate::n32(f), section)),
            _ => None,
        },
    }
}

/// Whether file `f`'s section `s` stayed (a COMDAT copy that lost didn't; what is
/// associated with it may still say it did).
pub(super) fn kept_section(r: &Resolved, f: usize, s: usize) -> bool {
    match &r.files[f].kind {
        FileKind::Object { kept, .. } => kept[s],
        FileKind::Import { .. } => false,
    }
}
