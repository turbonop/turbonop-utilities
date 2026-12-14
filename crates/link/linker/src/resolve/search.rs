//! The search of the libraries for what is undefined.

use super::Linker;
use super::global::{Def, Global, NONE};
use super::library::{Searched, member_bytes, member_machine};
use super::prefetch::{Prefetch, PrefetchState, Session};
use turbonop_hash::Set;

/// The pending names' members in a library, as a walk starts: (position,
/// member) for those it has, by position, among the first `upto`.
struct Members {
    hits: Vec<(u32, u64)>,
    upto: usize,
}

impl Linker {
    /// Whether a name the link refers to has no definition yet, so that
    /// link.exe opens the next library: those it would define itself once
    /// the libraries were searched (`__ImageBase`), and any weak external,
    /// count.
    fn anything_undefined(&self) -> bool {
        self.globals.iter().any(|g| match g.def {
            Def::Undefined => g.referenced_by != NONE || g.weak.is_some(),
            Def::Alias(_) => g.alternate && g.referenced_by != NONE,
            Def::Synthetic(_) => g.referenced_by != NONE,
            _ => false,
        }) || (self.load_config_wanted
            && self
                .names
                .get(&self.config.symbol(b"_load_config_used")[..])
                .is_some_and(|g| self.globals[g as usize].def == Def::Undefined))
    }

    /// Whether `g` still wants a definition a library could give.
    pub fn wanted(g: &Global) -> bool {
        match g.def {
            Def::Undefined => match g.weak {
                // A weak external that searches no library takes its
                // default instead: `IMAGE_WEAK_EXTERN_SEARCH_NOLIBRARY`
                // (1), and `IMAGE_WEAK_EXTERN_SEARCH_ALIAS` (3), which
                // link.exe doesn't search for either, even for a name
                // other objects refer to plainly (clang-cl's `??_E`
                // destructors alias `??_G` so; Chromium's chrome.dll).
                Some((_, _, 1 | 3)) => false,
                _ => g.referenced_by != NONE || g.optional,
            },
            // (An /ALTERNATENAME's source is still looked for.)
            Def::Alias(_) => g.alternate,
            _ => false,
        }
    }

    /// Forgets what the libraries' walks looked up: for names pending
    /// again (not only those pending then and new ones).
    pub fn forget_lookups(&mut self) {
        for library in &mut self.libraries {
            library.looked_upto = 0;
            library.found.clear();
        }
    }

    /// Searches the libraries as `link.exe` does (see the module's
    /// documentation).
    pub fn search_libraries(&mut self) {
        let prefetch = Prefetch {
            state: std::sync::Mutex::new(PrefetchState::default()),
            work: std::sync::Condvar::new(),
            ready: std::sync::Condvar::new(),
        };
        let prefetch = &prefetch;
        std::thread::scope(|scope| {
            let mut helpers = Vec::new();
            self.search_with(prefetch, &mut || {
                if helpers.is_empty() {
                    // (Three at most: parsing a member is mostly its pages'
                    // first touches, and a process's faults are taken one
                    // at a time; more helpers spin in the kernel waiting
                    // for each other. chrome.dll on 32 threads: 31 helpers
                    // took 178.3 s of CPU in 14.48 s; 5, 174.6 in 14.26;
                    // 3, 171.8 in 14.18; 2, 172.3 in 14.27; 1, 171.0 in
                    // 15.03.)
                    const MOST_HELPERS: usize = 3;
                    let n = turbonop_par::threads().saturating_sub(1).min(MOST_HELPERS);
                    helpers.extend((0..n).map(|_| scope.spawn(move || prefetch.work())));
                }
            });
            prefetch.shut_down();
            for h in helpers {
                h.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
            }
        });
    }

    /// The search, its members parsed by `prefetch`'s helpers (started by
    /// `start` when a walk first needs them).
    fn search_with(&mut self, prefetch: &Prefetch, start: &mut dyn FnMut()) {
        loop {
            let mut loaded_any = false;
            // The command line's libraries in their order, then the default
            // libraries in the order objects named them (a library named
            // during the search joins the end).
            let mut position = 0;
            // (Sorted again only when a library is added: each addition, and
            // nothing else, changes the order, and counts.)
            let mut order: (u32, Vec<Searched>) = (u32::MAX, Vec::new());
            // (The files there were when the pending names were last cut to
            // those still wanted: only a file added since (or an alias, or
            // the load configuration, between rounds) makes one unwanted.)
            let mut cut_at_files = usize::MAX;
            loop {
                if order.0 != self.next_library_order {
                    order = (self.next_library_order, self.search_order());
                }
                let Some(&searched) = order.1.get(position) else {
                    break;
                };
                position += 1;
                let lib = match searched {
                    Searched::Library(lib) => lib,
                    // (Not opened if nothing is undefined any more; else
                    // the link ends there.)
                    Searched::Unopened(i) => {
                        if self.anything_undefined() {
                            self.errors.push(self.unopened[i].error.clone());
                            return;
                        }
                        continue;
                    }
                };
                if self.libraries[lib].unread.is_some() && self.anything_undefined() {
                    let library = &mut self.libraries[lib];
                    if let (Some(given), Some(reads)) =
                        (library.unread.take(), &self.config.found.reads)
                    {
                        reads.note(crate::reads::Read::DefaultLib {
                            given,
                            path: library.path.clone(),
                        });
                    }
                }
                // link.exe's walk: the undefined symbols in order, a member
                // loaded as soon as one is found (what it leaves undefined
                // joins the end of the list, and is reached in this walk).
                // Members are parsed ahead, on the other threads, while the
                // walk goes on: all the list needs now, then what each
                // parsed member's undefined symbols lead to in the library.
                if cut_at_files != self.files.len() {
                    cut_at_files = self.files.len();
                    let mut pending = std::mem::take(&mut self.pending);
                    pending.retain(|&g| Self::wanted(&self.globals[g as usize]));
                    self.pending = pending;
                }
                // (Searched for the first time, a name wanted (not only
                // one the link looks for itself, `_load_config_used`): its
                // machine, its first member's. Of another than the target's, it
                // isn't searched: LNK4272.)
                if self.libraries[lib].foreign.is_none()
                    && self
                        .pending
                        .iter()
                        .any(|&g| !self.globals[g as usize].optional)
                {
                    let library = &self.libraries[lib];
                    let at = library.path.display().to_string();
                    let m = library.archive.files().find_map(|m| {
                        member_bytes(&library.archive, &at, &m)
                            .ok()
                            .and_then(member_machine)
                    });
                    let foreign = match (self.config.machine, m) {
                        (Some(t), Some(m)) if !t.searches(m) => {
                            self.wrong_machine.push((crate::n32(lib), m));
                            true
                        }
                        _ => false,
                    };
                    self.libraries[lib].foreign = Some(foreign);
                }
                if self.libraries[lib].foreign == Some(true) {
                    continue;
                }
                // (Nothing named since its last walk, which left nothing to
                // load: this one would find what that one did, all loaded.)
                let library = &self.libraries[lib];
                if library.looked_upto != 0
                    && library.looked_upto as usize == self.globals.len()
                    && library.found.is_empty()
                {
                    self.walks_skipped += 1;
                    continue;
                }
                let waited = std::time::Instant::now();
                self.libraries[lib].index.get();
                self.t_index += waited.elapsed();
                self.walks += 1;
                // (A small library's first walk: its names found among the
                // link's, rather than every pending name looked for in it:
                // what it has of them is the same.)
                if self.libraries[lib].looked_upto == 0
                    && self.libraries[lib].index.built.len() * 4 < self.pending.len()
                {
                    let mut found: Vec<(u32, u64)> = self.libraries[lib]
                        .index
                        .built
                        .iter_hashed()
                        .filter_map(|(h, name, &m)| self.names.get_hashed(h, name).map(|g| (g, m)))
                        .collect();
                    self.walk_lookups += self.libraries[lib].index.built.len();
                    found.sort_unstable();
                    let library = &mut self.libraries[lib];
                    library.found = found;
                    library.looked_upto = crate::n32(self.globals.len());
                }
                // Each pending name's member, if the library has it: looked
                // up once (the walk takes them from here); not again for a
                // name its last walk looked up. (Not on other cores: a
                // library's walk is short, and threads started for each one
                // cost more than the lookups.)
                // (The pending names' members, where the library has them:
                // (position, member), by position. Those looked up by its
                // last walk are among `found`: when the names are in order,
                // as names joining the list are new ones, found there, not
                // each name looked for in it.)
                let members: Members = {
                    let library = &self.libraries[lib];
                    let (index, upto, found) =
                        (&library.index.built, library.looked_upto, &library.found);
                    let pending = &self.pending;
                    let mut hits: Vec<(u32, u64)> = Vec::new();
                    let cut = if pending.is_sorted_by(|a, b| a < b) {
                        let cut = pending.partition_point(|&g| g < upto);
                        let old = &pending[..cut];
                        hits.extend(found.iter().filter_map(|&(g, m)| {
                            old.binary_search(&g).ok().map(|p| (crate::n32(p), m))
                        }));
                        cut
                    } else {
                        hits.extend(pending.iter().enumerate().filter_map(|(p, &g)| {
                            (g < upto)
                                .then(|| found.binary_search_by_key(&g, |e| e.0).ok())
                                .flatten()
                                .map(|k| (crate::n32(p), found[k].1))
                        }));
                        0
                    };
                    let mut lookups = 0usize;
                    for (p, &g) in pending.iter().enumerate().skip(cut) {
                        if g < upto {
                            continue;
                        }
                        lookups += 1;
                        if let Some(&m) =
                            index.get_hashed(self.hashes[g as usize], self.globals[g as usize].name)
                        {
                            hits.push((crate::n32(p), m));
                        }
                    }
                    if cut == 0 {
                        hits.sort_unstable_by_key(|h| h.0);
                    }
                    self.walk_lookups += lookups;
                    Members {
                        hits,
                        upto: pending.len(),
                    }
                };
                let first: Vec<u64> = {
                    let library = &self.libraries[lib];
                    let mut seen = Set::default();
                    members
                        .hits
                        .iter()
                        .map(|h| h.1)
                        .filter(|m| !library.loaded.contains(m) && seen.insert(*m))
                        .collect()
                };
                if first.is_empty() {
                    // (Every pending name looked up, none of a member not
                    // loaded: none for the next walk.)
                    let library = &mut self.libraries[lib];
                    library.found.clear();
                    library.looked_upto = crate::n32(self.globals.len());
                    continue;
                }
                start();
                let library = &mut self.libraries[lib];
                let done = std::mem::take(&mut library.parsed);
                prefetch.begin(Session {
                    index: library.index.built.clone(),
                    archive: library.archive,
                    path: library.path.display().to_string().into(),
                    queue: first
                        .iter()
                        .filter(|m| !done.contains_key(m))
                        .copied()
                        .collect(),
                    requested: library
                        .loaded
                        .iter()
                        .chain(done.keys())
                        .chain(&first)
                        .copied()
                        .collect(),
                    started: done.keys().copied().collect(),
                    done,
                });
                let index = library.index.built.clone();
                let hits = self.walk(lib, &index, &members, prefetch, &mut loaded_any);
                self.libraries[lib].parsed = prefetch.end();
                // (What the walk found and didn't load, for the next one;
                // every name now looked up.)
                let library = &mut self.libraries[lib];
                let mut found: Vec<(u32, u64)> = hits
                    .into_iter()
                    .filter(|(_, m)| !library.loaded.contains(m))
                    .collect();
                found.sort_unstable();
                found.dedup_by_key(|e| e.0);
                library.found = found;
                library.looked_upto = crate::n32(self.globals.len());
            }
            if !loaded_any && !self.want_exports() && !self.resolve_aliases() {
                // Once nothing more is needed, link.exe looks for the load
                // configuration (a last round, if a library has it); with
                // /GL objects, once their code is generated. Only for an
                // image with a security cookie (`__security_cookie`
                // defined) or `/GUARD`, as link.exe looks: a DLL of
                // plain C code with /NOENTRY has none, from LIBCMT or not,
                // on x86 and x64.
                let cookie = self
                    .names
                    .get(&self.config.symbol(b"__security_cookie")[..])
                    .is_some_and(|g| self.globals[g as usize].def != Def::Undefined);
                if !self.load_config_wanted
                    && self.stand_ins.is_empty()
                    && (cookie || self.config.guarded())
                {
                    self.load_config_wanted = true;
                    let g = self.intern_symbol(b"_load_config_used");
                    let global = &mut self.globals[g as usize];
                    global.optional = true;
                    if global.def == Def::Undefined {
                        self.pending.push(g);
                        self.forget_lookups();
                        continue;
                    }
                }
                break;
            }
        }
    }

    /// One walk of library `lib` (its index `index`, taken out of it for
    /// the walk), its members parsed by `prefetch`. (`members`: the first
    /// pending names' members, looked up already.) Returns each name found
    /// in it, with its member (every pending name looked up).
    fn walk(
        &mut self,
        lib: usize,
        index: &turbonop_hash::Names<'static, u64>,
        members: &Members,
        prefetch: &Prefetch,
        loaded_any: &mut bool,
    ) -> Vec<(u32, u64)> {
        let mut logged = false;
        let mut hits = Vec::new();
        let mut next = 0;
        let mut i = 0;
        while i < self.pending.len() {
            // (Those looked up already: from one with a member to the next.
            // Then those the walk adds, looked up as it reaches them.)
            let found = if i < members.upto {
                match members.hits.get(next) {
                    Some(&(p, m)) => {
                        next += 1;
                        i = p as usize;
                        Some(m)
                    }
                    None => {
                        i = members.upto;
                        continue;
                    }
                }
            } else {
                let g = self.pending[i];
                self.walk_lookups += 1;
                index
                    .get_hashed(self.hashes[g as usize], self.globals[g as usize].name)
                    .copied()
            };
            let g = self.pending[i];
            i += 1;
            // (Looked up, wanted or not: the next walk knows it.)
            let Some(member) = found else {
                continue;
            };
            hits.push((g, member));
            if !Self::wanted(&self.globals[g as usize]) {
                continue;
            }
            if self.libraries[lib].loaded.contains(&member) {
                continue;
            }
            let start = std::time::Instant::now();
            let parsed = prefetch.get(member);
            self.t_members += start.elapsed();
            if self.config.verbose {
                if !logged {
                    self.log.push(format!(
                        "    Searching {}:",
                        self.libraries[lib].path.display()
                    ));
                    logged = true;
                }
                self.log.push(format!(
                    "      Found {}",
                    String::from_utf8_lossy(self.globals[g as usize].name)
                ));
            }
            self.libraries[lib].loaded.insert(member);
            self.libraries[lib].found_by.push((g, member));
            match parsed {
                Ok((name, kind)) => {
                    self.loading_from = Some(crate::n32(lib));
                    self.loading_member = Some(member);
                    self.add(name, kind);
                    self.loading_from = None;
                }
                Err(e) => self.errors.push(e),
            }
            *loaded_any = true;
        }
        hits
    }
}
