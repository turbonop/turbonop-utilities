//! Link-time code generation (`/LTCG`, for `/GL` objects), as link.exe does
//! it (docs/turbonop-link-c2.md). Symbol resolution drives it (`resolve.rs`'s
//! [`Ltcg`]), through [`Host`]:
//!
//! 1. Each `/GL` object, on the command line or a library's member, is
//!    opened by the back end (`c2.dll`, loaded for the first one) as it
//!    loads. Its publics (with what each definition refers to) and its
//!    directives come back, and a stand-in COFF object with its definitions,
//!    references and directives takes its place while symbols are resolved,
//!    so that the libraries load as they will.
//! 2. Once the libraries are searched, the back end generates code for the
//!    program from three lists of its handles ([`lists`]): the IL
//!    definitions something outside the IL refers to (the roots), the IL's
//!    references that are imports called directly, and (with `/OPT:REF`)
//!    the IL's COMDATs and data nothing reaches.
//! 3. The generated object replaces the stand-ins, and the link goes on.
//!
//! Still a first version: the back end's code-generation switches are
//! `-GA` or `-GD`, and `-ThrowingNew`; no incremental LTCG, no PGO.

use crate::diagnostic::{Code, Diagnostic};
use crate::object::scn;
use std::path::{Path, PathBuf};

use turbonop_hash::{Map, Set};

use crate::c2::{Backend, IlObject, Lists};
use crate::config::Config;
use crate::resolve::{Def, FileKind, GeneratedCode, Ltcg, LtcgView, NONE};

/// Where the back end is: `/TURBONOP:c2=<path>`, else `c2.dll` beside the
/// `link.exe` (or `cl.exe`) found on `PATH`.
pub fn find_backend(config: &Config) -> Option<PathBuf> {
    if let Some(p) = &config.turbonop.c2 {
        return Some(p.clone());
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).find_map(|dir| {
        let c2 = dir.join("c2.dll");
        (c2.is_file() && (dir.join("link.exe").is_file() || dir.join("cl.exe").is_file()))
            .then_some(c2)
    })
}

/// The switches link.exe initializes the back end with, in its order:
/// `/CGTHREADS`'s, `/D2`'s and `/LTCGASMLIST`'s, as given; `-optref` with `/OPT:REF`;
/// `-guardcompat4` with `/GUARD:CF` or `/GUARD:EHCONT`; `-msilDebug` with `/DEBUG`.
pub fn init_switches(config: &Config) -> Vec<&str> {
    let mut s: Vec<&str> = (config.back_end_switches.iter())
        .map(String::as_str)
        .collect();
    if config.gc_sections() {
        s.push("-optref");
    }
    if config.guard_cf || config.guard_ehcont {
        s.push("-guardcompat4");
    }
    if config.debug != crate::config::Debug::None {
        s.push("-msilDebug");
    }
    s
}

/// A `/GL` object the back end opened, as the link has it.
struct Opened {
    /// Its file in the link (its stand-in's).
    place: u32,
    /// Its publics and directives.
    object: IlObject,
    /// Its definitions (indices into its publics), in its stand-in's order:
    /// section `i + 1` (0-based) is definition `i`'s.
    defs: Vec<usize>,
}

/// The link's link-time code generation: the back end, loaded for the
/// first `/GL` object, and the objects it opened.
#[derive(Default)]
pub struct Host {
    backend: Option<Backend>,
    opened: Vec<Opened>,
}

impl Host {
    /// No back end yet: it's loaded when a `/GL` object first needs it.
    pub fn new() -> Host {
        Host::default()
    }
}

fn leak(bytes: Vec<u8>) -> &'static [u8] {
    Box::leak(bytes.into_boxed_slice())
}

impl Ltcg for Host {
    fn open(
        &mut self,
        config: &Config,
        place: u32,
        path: &Path,
        offset: u64,
        data: &'static [u8],
    ) -> Result<&'static [u8], String> {
        if self.backend.is_none() {
            let c2 = find_backend(config).ok_or(
                "link-time code generation needs the compiler's back end, c2.dll: not found (give /TURBONOP:c2=<path>, or run from a Visual C++ developer prompt)",
            )?;
            self.backend = Some(Backend::load(&c2, &init_switches(config))?);
        }
        let backend = self.backend.as_mut().ok_or("no back end")?;
        let too_big = || format!("{}: too big for the back end", path.display());
        let offset = u32::try_from(offset).map_err(|_| too_big())?;
        let size = u32::try_from(data.len()).map_err(|_| too_big())?;
        // (link.exe gives the machine once it knows it: after the link's
        // first file, or with /MACHINE.)
        let machine_known = place > 0 || config.machine.is_some();
        let object = backend.open(path, offset, size, machine_known)?;
        let defs = (0..object.publics.len())
            .filter(|&i| is_definition(object.publics[i].kind))
            .collect();
        let bytes = leak(stand_in(&object).ok_or_else(too_big)?);
        self.opened.push(Opened {
            place,
            object,
            defs,
        });
        Ok(bytes)
    }

    fn generate(&mut self, link: &LtcgView<'_>) -> Result<GeneratedCode, Vec<Diagnostic>> {
        let err = |m: String| vec![Diagnostic::error(Code::CODE_GENERATION_FAILED, m)];
        let (roots, imports, dead) = lists(&self.opened, link);
        let backend = self
            .backend
            .as_mut()
            .ok_or_else(|| err("no back end".into()))?;
        // (-ThrowingNew when a loaded object asked for it, as the CRT's
        // operator new does with its /THROWINGNEW directive: then a
        // program's `new` never returns null.)
        let mut switches: Vec<&str> = vec![if link.config.dll { "-GD" } else { "-GA" }];
        if link.config.throwing_new {
            switches.push("-ThrowingNew");
        }
        let lists = Lists {
            roots: &roots,
            imports: &imports,
            dead: &dead,
        };
        // (Said where link.exe says it, on the link's output; with
        // /LTCG:STATUS too: its progress meter isn't drawn.)
        crate::say("Compiling the /GL objects");
        let mut generated = backend.generate(&switches, &lists).map_err(err)?;
        crate::say("Compiled the /GL objects");
        if let Some(p) = &link.config.turbonop.ltcg_keep_raw {
            // (The generated object as the back end gives it, before its
            // sections are put in link.exe's order: for study.)
            let _ = std::fs::write(p, &generated.coff);
        }
        let new_number = order_code(&mut generated.coff, &generated.code_order);
        if let Some(p) = &link.config.turbonop.ltcg_keep {
            // (The generated object, kept for study.)
            let _ = std::fs::write(p, &generated.coff);
        }
        // The sections whose address is taken, by their new numbers.
        let mut address_taken = vec![false; new_number.len().saturating_sub(1)];
        for &s in &generated.address_taken {
            if let Some(&n) = new_number.get(s as usize)
                && let Some(t) = n.checked_sub(1).and_then(|i| address_taken.get_mut(i))
            {
                *t = true;
            }
        }
        let place: Map<u64, u32> = self
            .opened
            .iter()
            .map(|o| (o.object.token, o.place))
            .collect();
        let places = generated
            .files
            .iter()
            .map(|t| place.get(t).copied().unwrap_or(NONE))
            .collect();
        Ok(GeneratedCode {
            coff: leak(generated.coff),
            places,
            address_taken,
        })
    }
}

/// Puts the generated object's code in link.exe's order: the order the
/// back end gives (`CodeGen6`'s first output, `code_order`: each `/GL`
/// object's code in its source's order), an associative section with the
/// one it is associated with. Data keeps the back end's order, as does
/// code it doesn't list. Only the section table is reordered (and the
/// symbols' section numbers with it): the contents stay. Returns each
/// section's new number, by its old one (both 1-based).
fn order_code(coff: &mut [u8], code_order: &[u32]) -> Vec<usize> {
    let u16_at = |b: &[u8], at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
    let u32_at = |b: &[u8], at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    if coff.len() < 20 {
        return Vec::new();
    }
    // A /bigobj object (as the generated code is written: 20-byte symbol
    // records, 32-bit section numbers) or a regular one.
    let bigobj = coff.len() >= 56
        && coff[..4] == [0, 0, 0xFF, 0xFF]
        && coff[12..28] == turbonop_coff::BIGOBJ_CLASS_ID;
    let (nsec, symbols_at, nsyms, headers_at, stride) = if bigobj {
        (
            u32_at(coff, 44) as usize,
            u32_at(coff, 48) as usize,
            u32_at(coff, 52) as usize,
            56,
            20,
        )
    } else {
        (
            usize::from(u16_at(coff, 2)),
            u32_at(coff, 8) as usize,
            u32_at(coff, 12) as usize,
            20 + usize::from(u16_at(coff, 16)),
            18,
        )
    };
    // A record's section number (unsigned: a regular object may have up to
    // 65,279 sections; the reserved numbers are past any section), storage
    // class and auxiliary count; an associative section definition's
    // section (a /bigobj's high half at 16).
    let section_of = |coff: &[u8], at: usize| -> usize {
        if bigobj {
            u32_at(coff, at + 12) as usize
        } else {
            usize::from(u16_at(coff, at + 12))
        }
    };
    let class_at = stride - 2;
    let associated = |coff: &[u8], aux: usize| -> usize {
        let low = usize::from(u16_at(coff, aux + 12));
        if bigobj {
            low | usize::from(u16_at(coff, aux + 16)) << 16
        } else {
            low
        }
    };
    let strings_at = symbols_at + stride * nsyms;
    if nsec < 2 || headers_at + 40 * nsec > coff.len() || strings_at > coff.len() {
        return (0..=nsec).collect();
    }
    // For an associative section, the section it goes with (1-based).
    let mut parent = vec![0usize; nsec + 1];
    let mut i = 0;
    while i < nsyms {
        let at = symbols_at + stride * i;
        let s = section_of(coff, at);
        let class = coff[at + class_at];
        let naux = usize::from(coff[at + class_at + 1]);
        // A section's definition: its selection, and with 5 the section it
        // is associated with.
        if (1..=nsec).contains(&s) && naux > 0 && class == 3 && i + 1 < nsyms {
            let aux = at + stride;
            if coff[aux + 14] == 5 {
                parent[s] = associated(coff, aux);
            }
        }
        i += 1 + naux;
    }
    // Each code section's place in the back end's order.
    let mut ordered: Vec<Option<usize>> = vec![None; nsec + 1];
    for (j, &s) in code_order.iter().enumerate() {
        if let Some(o) = ordered.get_mut(s as usize)
            && o.is_none()
        {
            *o = Some(j);
        }
    }
    let key_of = |s: usize| ordered.get(s).copied().flatten();
    // (Only code moves: link.exe keeps the back end's order for data, across
    // the whole generated object.)
    let is_code = |s: usize| u32_at(coff, headers_at + 40 * (s - 1) + 36) & scn::CNT_CODE != 0;
    let keys: Vec<Option<usize>> = (0..=nsec)
        .map(|s| {
            let owner = if parent[s] != 0 && parent[s] != s {
                parent[s]
            } else {
                s
            };
            if s == 0 || !(1..=nsec).contains(&owner) || !is_code(owner) {
                None
            } else {
                key_of(owner)
            }
        })
        .collect();
    let placed: Vec<usize> = (1..=nsec).filter(|&s| keys[s].is_some()).collect();
    let mut sorted = placed.clone();
    sorted.sort_by_key(|&s| (keys[s], s));
    if sorted == placed {
        return (0..=nsec).collect();
    }
    // new_number[old] = new; the table rewritten.
    let mut new_number: Vec<usize> = (0..=nsec).collect();
    for (&slot, &s) in placed.iter().zip(&sorted) {
        new_number[s] = slot;
    }
    let old: Vec<u8> = coff[headers_at..headers_at + 40 * nsec].to_vec();
    for s in 1..=nsec {
        let to = headers_at + 40 * (new_number[s] - 1);
        coff[to..to + 40].copy_from_slice(&old[40 * (s - 1)..40 * s]);
    }
    // (Each number written back in its record's own width: a /bigobj's
    // section numbers in 32 bits, an associative definition's in two
    // 16-bit halves.)
    let mut i = 0;
    while i < nsyms {
        let at = symbols_at + stride * i;
        let s = section_of(coff, at);
        let class = coff[at + class_at];
        let naux = usize::from(coff[at + class_at + 1]);
        if (1..=nsec).contains(&s) {
            let n = new_number[s];
            if bigobj {
                let n = u32::try_from(n).unwrap_or(0);
                coff[at + 12..at + 16].copy_from_slice(&n.to_le_bytes());
            } else {
                let n = u16::try_from(n).unwrap_or(0);
                coff[at + 12..at + 14].copy_from_slice(&n.to_le_bytes());
            }
            if naux > 0 && class == 3 && i + 1 < nsyms && coff[at + stride + 14] == 5 {
                let aux = at + stride;
                let p = associated(coff, aux);
                if (1..=nsec).contains(&p) {
                    let n = u32::try_from(new_number[p]).unwrap_or(0);
                    let [a, b, c, d] = n.to_le_bytes();
                    coff[aux + 12..aux + 14].copy_from_slice(&[a, b]);
                    if bigobj {
                        coff[aux + 16..aux + 18].copy_from_slice(&[c, d]);
                    }
                }
            }
        }
        i += 1 + naux;
    }
    new_number
}

/// Whether a public of kind (`SymType`) `kind` is a definition its stand-in
/// has: an external definition (2) or data (4). (1 is a reference, 8 a
/// static.)
fn is_definition(kind: u32) -> bool {
    matches!(kind, 2 | 4)
}

/// `CodeGen6`'s three lists, as link.exe makes them (docs/turbonop-link-c2.md),
/// from one walk of what is reachable before code generation, across the
/// native objects' sections and the IL's definitions (`RgISymRefs`):
///
/// - **The roots:** the IL definitions that a live native section names,
///   or whose COMDAT a live native section has a copy of; and the entry
///   point, the exports and the `/INCLUDE`s.
/// - **The imports:** the IL's references that resolved to an import's
///   thunk (a function imported without `__declspec(dllimport)`).
/// - **The dead:** with `/OPT:REF`, the IL's COMDATs and data (kind 4)
///   that won and that the walk doesn't reach.
///
/// The walk starts from the entry point, the exports and the `/INCLUDE`s,
/// the native sections `/OPT:REF` keeps anyway (not COMDATs; every one
/// without `/OPT:REF`), and the IL's definitions that aren't COMDATs. A
/// live native section leads to what its relocations name and to its
/// associative sections; an IL definition to what it refers to (a weak
/// alias, kind 6, to its default). A handle no object lists leads nowhere,
/// as link.exe's lists show.
fn lists(opened: &[Opened], link: &LtcgView<'_>) -> (Vec<u64>, Vec<u64>, Vec<u64>) {
    use crate::object::{Selection, SymbolKind};

    /// A step of the walk: an IL definition (object, public), or a native
    /// object's section (file, section).
    enum Item {
        Il((usize, usize)),
        Native(u32, u32),
    }

    let gc = link.config.gc_sections();
    let by_place: Map<u32, usize> = opened
        .iter()
        .enumerate()
        .map(|(k, o)| (o.place, k))
        .collect();
    // A global's definition, aliases followed: which object's which public,
    // if it is the IL's.
    let winner = |mut g: u32| -> Option<(usize, usize)> {
        for _ in 0..64 {
            match link.globals.get(g as usize)?.def {
                Def::Alias(t) => g = t,
                Def::Section { file, section, .. } => {
                    let &k = by_place.get(&file)?;
                    let i = usize::try_from(section).ok()?.checked_sub(1)?;
                    return opened[k].defs.get(i).map(|&j| (k, j));
                }
                _ => return None,
            }
        }
        None
    };
    let global = |name: &[u8]| link.names.get(name);
    let handle = |(k, j): (usize, usize)| opened[k].object.publics[j].handle;
    // Each name's first IL definition.
    let mut first_def: Map<&[u8], (usize, usize)> = Map::default();
    for (k, o) in opened.iter().enumerate() {
        for &j in &o.defs {
            first_def.entry(&o.object.publics[j].name).or_insert((k, j));
        }
    }
    // (A definition refers to its own object's publics. Handles are unique
    // within an object only: a reference's may be another object's too.)
    let at: Vec<Map<u64, usize>> = opened
        .iter()
        .map(|o| {
            let mut m = Map::default();
            for (j, p) in o.object.publics.iter().enumerate() {
                m.entry(p.handle).or_insert(j);
            }
            m
        })
        .collect();
    let mut anywhere: Map<u64, Vec<(usize, usize)>> = Map::default();
    for (k, o) in opened.iter().enumerate() {
        for (j, p) in o.object.publics.iter().enumerate() {
            anywhere.entry(p.handle).or_default().push((k, j));
        }
    }
    // The native objects' sections: each one's associative sections, and
    // the globals each defines.
    let native = |f: usize| -> bool {
        !by_place.contains_key(&crate::n32(f)) && link.files[f].idata.is_none()
    };
    let mut children: Map<(u32, u32), Vec<u32>> = Map::default();
    let mut defines: Map<(u32, u32), Vec<u32>> = Map::default();
    let mut lost: Map<u32, Vec<u32>> = Map::default();
    for (f, file) in link.files.iter().enumerate() {
        let FileKind::Object {
            object,
            globals,
            kept,
        } = &file.kind
        else {
            continue;
        };
        if !native(f) {
            continue;
        }
        let fi = crate::n32(f);
        for (s, sec) in object.sections.iter().enumerate() {
            if let Some(Selection::Associative(parent)) = sec.comdat {
                children
                    .entry((fi, parent))
                    .or_default()
                    .push(crate::n32(s));
            }
        }
        // Each copy it has: by section if it won, by file if it lost.
        for (k, sym) in object.symbols.iter().enumerate() {
            if let SymbolKind::Defined { section, .. } = sym.kind
                && let Some(&g) = globals.get(k)
                && g != NONE
            {
                if kept.get(section as usize).copied().unwrap_or(true) {
                    defines.entry((fi, section)).or_default().push(g);
                } else {
                    lost.entry(fi).or_default().push(g);
                }
            }
        }
    }

    let mut roots = Vec::new();
    let mut rooted: Set<(usize, usize)> = Set::default();
    let mut live: Set<(usize, usize)> = Set::default();
    let mut live_native: Set<(u32, u32)> = Set::default();
    let mut live_files: Set<u32> = Set::default();
    let mut work: Vec<Item> = Vec::new();
    // What global `g` leads to (aliases followed): an IL definition (a
    // root, if `from_native`), or a native section.
    let reach = |g: u32,
                 from_native: bool,
                 work: &mut Vec<Item>,
                 roots: &mut Vec<u64>,
                 rooted: &mut Set<(usize, usize)>| {
        let mut t = g;
        for _ in 0..64 {
            let Some(x) = link.globals.get(t as usize) else {
                return;
            };
            // (A weak external not yet defined: its default.)
            if x.def == Def::Undefined
                && let Some((f, k, _)) = x.weak
                && let Some(FileKind::Object {
                    object, globals, ..
                }) = link.files.get(f as usize).map(|f| &f.kind)
            {
                match globals.get(k as usize) {
                    Some(&n) if n != NONE && n != t => {
                        t = n;
                        continue;
                    }
                    _ => {
                        if let Some(sym) = object.symbols.get(k as usize)
                            && let SymbolKind::Local { section, .. } = sym.kind
                            && native(f as usize)
                        {
                            work.push(Item::Native(f, section));
                        }
                        return;
                    }
                }
            }
            match Some(x.def) {
                Some(Def::Alias(n) | Def::LocalImport(n)) => t = n,
                Some(Def::Section { file, section, .. }) => {
                    if by_place.contains_key(&file) {
                        if let Some(d) = winner(t) {
                            if from_native && rooted.insert(d) {
                                roots.push(handle(d));
                            }
                            work.push(Item::Il(d));
                        }
                    } else if native(file as usize) {
                        work.push(Item::Native(file, section));
                    }
                    return;
                }
                _ => return,
            }
        }
    };
    // The entry point, the exports, the /INCLUDEs.
    let named: Vec<&str> = link
        .config
        .exports
        .iter()
        .map(crate::exports::target)
        .chain(link.config.includes.iter().map(String::as_str))
        .collect();
    for g in link
        .entry
        .into_iter()
        .chain(named.iter().filter_map(|n| global(n.as_bytes())))
    {
        reach(g, true, &mut work, &mut roots, &mut rooted);
    }
    // The native sections kept anyway, and the IL's non-COMDAT definitions.
    for (f, file) in link.files.iter().enumerate() {
        let FileKind::Object { object, kept, .. } = &file.kind else {
            continue;
        };
        if !native(f) {
            continue;
        }
        for (s, sec) in object.sections.iter().enumerate() {
            if kept.get(s).copied().unwrap_or(true)
                && sec.is_image(object)
                && (!gc || sec.comdat.is_none())
            {
                work.push(Item::Native(crate::n32(f), crate::n32(s)));
            }
        }
    }
    for (k, o) in opened.iter().enumerate() {
        for (j, p) in o.object.publics.iter().enumerate() {
            // Statics and the definitions that aren't COMDATs. (Kind 4,
            // data, the back end leaves out as it does a COMDAT: link.exe
            // lists it with them.)
            if p.kind == 8 || (p.kind == 2 && p.comdat.is_none()) {
                work.push(Item::Il((k, j)));
            }
            // A weak alias's default (`??_E`'s `??_G`): the object refers
            // to it, as a weak external's record does [obs: link.exe's
            // dead list for llvm-min-tblgen, 3,655 names, matched].
            if p.kind == 6
                && let Some(default) = p.default.as_deref()
            {
                work.extend(
                    o.defs
                        .iter()
                        .filter(|&&i| o.object.publics[i].name == default)
                        .map(|&i| Item::Il((k, i))),
                );
                if let Some(d) = first_def.get(default) {
                    work.push(Item::Il(*d));
                }
            }
        }
    }
    while let Some(item) = work.pop() {
        match item {
            Item::Native(f, s) => {
                if !live_native.insert((f, s)) {
                    continue;
                }
                // A file's copies that lost to the IL's: the IL's are rooted
                // once the file is in the image (as link.exe roots the
                // IL's vtables and RTTI that a native member also has).
                if live_files.insert(f) {
                    for &g in lost.get(&f).map_or(&[][..], Vec::as_slice) {
                        if let Some(&d) = first_def.get(link.globals[g as usize].name) {
                            if rooted.insert(d) {
                                roots.push(handle(d));
                            }
                            work.push(Item::Il(d));
                        }
                    }
                }
                let FileKind::Object {
                    object, globals, ..
                } = &link.files[f as usize].kind
                else {
                    continue;
                };
                let Some(sec) = object.sections.get(s as usize) else {
                    continue;
                };
                for &c in children.get(&(f, s)).map_or(&[][..], Vec::as_slice) {
                    work.push(Item::Native(f, c));
                }
                for rel in sec.relocations(object) {
                    let k = rel.symbol_table_index.get() as usize;
                    match globals.get(k) {
                        Some(&g) if g != NONE => {
                            reach(g, true, &mut work, &mut roots, &mut rooted);
                        }
                        _ => {
                            if let Some(sym) = object.symbols.get(k)
                                && let SymbolKind::Local { section, .. } = sym.kind
                            {
                                work.push(Item::Native(f, section));
                            }
                        }
                    }
                }
                // A copy of a COMDAT the IL has too: the IL's is rooted (as
                // link.exe roots it, whichever copy won).
                for &g in defines.get(&(f, s)).map_or(&[][..], Vec::as_slice) {
                    if let Some(&d) = first_def.get(link.globals[g as usize].name) {
                        if rooted.insert(d) {
                            roots.push(handle(d));
                        }
                        work.push(Item::Il(d));
                    }
                }
            }
            Item::Il(d) => {
                if !live.insert(d) {
                    continue;
                }
                // (Handle 0 refers to nothing: an empty field, as a throw's
                // information has.)
                for h in opened[d.0].object.publics[d.1]
                    .refs
                    .iter()
                    .filter(|&&h| h != 0)
                {
                    // (Its own object's public; a definition's references
                    // are also other objects' publics, the back end's
                    // symbols being one per name.)
                    let found: Vec<(usize, usize)> = match at[d.0].get(h) {
                        Some(&j) => vec![(d.0, j)],
                        // (Else the latest object opened by then that
                        // lists it: the back end's handles are pointers,
                        // which an object opened later may reuse.)
                        None => anywhere
                            .get(h)
                            .and_then(|v| v.iter().rev().find(|&&(k, _)| k <= d.0))
                            .copied()
                            .into_iter()
                            .collect(),
                    };
                    for r in found {
                        let p = &opened[r.0].object.publics[r.1];
                        let mut names = vec![&p.name[..]];
                        match p.kind {
                            // A reference: what it resolved to.
                            1 => {}
                            // A definition, and (a copy that lost) the copy
                            // that won.
                            2 | 4 => work.push(Item::Il(r)),
                            8 => {
                                work.push(Item::Il(r));
                                names.clear();
                            }
                            // A weak alias: its default, this object's or the
                            // copy that won.
                            6 => {
                                if let Some(default) = p.default.as_deref() {
                                    let o = &opened[r.0];
                                    work.extend(
                                        o.defs
                                            .iter()
                                            .filter(|&&j| o.object.publics[j].name == default)
                                            .map(|&j| Item::Il((r.0, j))),
                                    );
                                    names.push(default);
                                }
                            }
                            // (Another kind: what it leads to isn't known.)
                            _ => continue,
                        }
                        for name in names {
                            if let Some(g) = global(name) {
                                reach(g, false, &mut work, &mut roots, &mut rooted);
                            }
                        }
                    }
                }
            }
        }
    }
    // Also a root: a live IL definition that a native section refers to,
    // live or not (as link.exe roots `SplitString`, which only a function
    // nothing calls refers to, and the IL itself reaches; but not one the
    // IL doesn't reach).
    for (f, file) in link.files.iter().enumerate() {
        let FileKind::Object {
            object,
            globals,
            kept,
        } = &file.kind
        else {
            continue;
        };
        if !native(f) {
            continue;
        }
        for (s, sec) in object.sections.iter().enumerate() {
            if !kept.get(s).copied().unwrap_or(true) || !sec.is_image(object) {
                continue;
            }
            for rel in sec.relocations(object) {
                if let Some(&g) = globals.get(rel.symbol_table_index.get() as usize)
                    && g != NONE
                    && let Some(d) = winner(g)
                    && live.contains(&d)
                    && rooted.insert(d)
                {
                    roots.push(handle(d));
                }
            }
        }
    }

    // The imports called directly.
    let mut imports = Vec::new();
    for o in opened {
        for p in o.object.publics.iter().filter(|p| p.kind == 1) {
            let mut g = global(&p.name);
            for _ in 0..64 {
                match g.and_then(|g| link.globals.get(g as usize)).map(|g| g.def) {
                    Some(Def::Alias(t)) => g = Some(t),
                    Some(Def::ImportThunk(_)) => {
                        imports.push(p.handle);
                        break;
                    }
                    _ => break,
                }
            }
        }
    }

    // The dead: the IL's COMDATs and data that aren't reached, each name's
    // first IL copy (the copy that won, if the IL's won; else the IL's
    // first, as link.exe lists the IL's copy of a COMDAT a native object
    // won when nothing reaches it).
    let mut dead = Vec::new();
    if gc {
        for (k, o) in opened.iter().enumerate() {
            for &j in &o.defs {
                let p = &o.object.publics[j];
                let ours = match global(&p.name).and_then(winner) {
                    Some(w) => w == (k, j),
                    None => first_def.get(&p.name[..]) == Some(&(k, j)),
                };
                if p.kind != 8
                    && (p.comdat.is_some() || p.kind == 4)
                    && !live.contains(&(k, j))
                    && ours
                {
                    dead.push(p.handle);
                }
            }
        }
    }
    if link.config.time {
        crate::tell(&format!(
            "turbonop-link:   LTCG lists: {} roots, {} imports, {} dead",
            roots.len(),
            imports.len(),
            dead.len()
        ));
    }
    (roots, imports, dead)
}

/// A COFF object standing in for a `/GL` object during the first
/// resolution: its directives, each definition in a section of its own (a
/// COMDAT as the IL's is), each reference undefined. (A `/bigobj` object's
/// form, whose section numbers are 32 bits: one object's definitions can be
/// more than 16 bits number.) `None` if it would be larger than 4 GB.
pub fn stand_in(object: &crate::c2::IlObject) -> Option<Vec<u8>> {
    let defs: Vec<&crate::c2::Public> = object
        .publics
        .iter()
        .filter(|p| matches!(p.kind, 2 | 4))
        .collect();
    let refs: Vec<&crate::c2::Public> = object.publics.iter().filter(|p| p.kind == 1).collect();
    let nsec = 1 + defs.len();
    let mut strings: Vec<u8> = vec![0; 4];
    let name8 = |n: &[u8], strings: &mut Vec<u8>| -> [u8; 8] {
        let mut r = [0u8; 8];
        if n.len() <= 8 {
            r[..n.len()].copy_from_slice(n);
        } else {
            // (Past 4 GB: refused at the end.)
            let off = u32::try_from(strings.len()).unwrap_or(u32::MAX);
            r[4..].copy_from_slice(&off.to_le_bytes());
            strings.extend_from_slice(n);
            strings.push(0);
        }
        r
    };
    const SYMBOL: usize = 20;
    let mut symbols = Vec::new();
    let put = |name: [u8; 8], section: u32, class: u8, aux: u8, symbols: &mut Vec<u8>| {
        symbols.extend_from_slice(&name);
        symbols.extend_from_slice(&0u32.to_le_bytes());
        symbols.extend_from_slice(&section.to_le_bytes());
        symbols.extend_from_slice(&0u16.to_le_bytes());
        symbols.push(class);
        symbols.push(aux);
    };
    // The directives' section, then one per definition (its section symbol
    // and its definition).
    let mut headers = Vec::new();
    const HEADER: usize = 56;
    let headers_size = HEADER + 40 * nsec;
    let header = |name: &[u8; 8], size: u32, at: u32, chars: u32, headers: &mut Vec<u8>| {
        headers.extend_from_slice(name);
        for v in [0, 0, size, at, 0, 0] {
            headers.extend_from_slice(&u32::to_le_bytes(v));
        }
        headers.extend_from_slice(&[0; 4]);
        headers.extend_from_slice(&chars.to_le_bytes());
    };
    header(
        b".drectve",
        u32::try_from(object.directives.len()).ok()?,
        u32::try_from(headers_size).ok()?,
        scn::LNK_INFO | scn::LNK_REMOVE | scn::aligned(1),
        &mut headers,
    );
    for (k, d) in defs.iter().enumerate() {
        let section = crate::n32(k + 2);
        let chars = if d.comdat.is_some() {
            scn::CODE | scn::LNK_COMDAT | scn::aligned(16)
        } else {
            scn::CODE | scn::aligned(16)
        };
        header(b".text$mn", 0, 0, chars, &mut headers);
        if let Some(selection) = d.comdat {
            put(
                name8(b".text$mn", &mut strings),
                section,
                3,
                1,
                &mut symbols,
            );
            let mut aux = [0u8; SYMBOL];
            // (No selection, or an associative section's, which names
            // another section that the stand-in hasn't: any copy.)
            aux[14] = if matches!(selection, 0 | 5) {
                2
            } else {
                selection
            };
            symbols.extend_from_slice(&aux);
        }
        put(name8(&d.name, &mut strings), section, 2, 0, &mut symbols);
    }
    for r in &refs {
        put(name8(&r.name, &mut strings), 0, 2, 0, &mut symbols);
    }
    let total = u32::try_from(strings.len()).ok()?;
    strings[..4].copy_from_slice(&total.to_le_bytes());
    // ANON_OBJECT_HEADER_BIGOBJ: Sig1 0, Sig2 0xFFFF, Version 2, Machine,
    // TimeDateStamp, ClassID, SizeOfData, Flags, MetaDataSize,
    // MetaDataOffset, NumberOfSections, PointerToSymbolTable,
    // NumberOfSymbols.
    let symbols_at = headers_size + object.directives.len();
    let mut o = Vec::with_capacity(symbols_at + symbols.len() + strings.len());
    for v in [0, 0xFFFF, 2, turbonop_coff::Machine::AMD64.0] {
        o.extend_from_slice(&u16::to_le_bytes(v));
    }
    o.extend_from_slice(&0u32.to_le_bytes());
    o.extend_from_slice(&turbonop_coff::BIGOBJ_CLASS_ID);
    o.extend_from_slice(&[0u8; 16]);
    for v in [nsec, symbols_at, symbols.len() / SYMBOL] {
        o.extend_from_slice(&u32::try_from(v).ok()?.to_le_bytes());
    }
    debug_assert_eq!(o.len(), HEADER);
    o.extend_from_slice(&headers);
    o.extend_from_slice(&object.directives);
    o.extend_from_slice(&symbols);
    o.extend_from_slice(&strings);
    Some(o)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::c2::Public;
    use crate::object::{Object, SymbolKind};

    /// The back end's switches for the options that give it any, as
    /// link.exe 14.52 gives them.
    #[test]
    fn the_back_ends_switches_are_link_exes() {
        let switches = |line: &str| -> String {
            let argv = line.split(' ').map(str::to_owned);
            let words = crate::args::command_line(argv, None, None, &|p| std::fs::read(p)).unwrap();
            init_switches(&crate::config::parse(&words, &mut Vec::new())).join(" ")
        };
        for (options, expected) in [
            ("/LTCG", "-optref"),
            ("/OPT:NOREF", ""),
            ("/DEBUG", "-msilDebug"),
            ("/PROFILE", "-optref -msilDebug"),
            ("/GUARD:CF /DEBUG", "-guardcompat4 -msilDebug"),
            ("/GUARD:EHCONT", "-optref -guardcompat4"),
            ("/GUARD:LONGJMP", "-optref"),
            ("/GUARD:MEMCPY", "-optref"),
            ("/D2:-a /CGTHREADS:4 /D2:-b", "-a -cgthreads4 -b -optref"),
            ("/CGTHREADS:0", "-optref"),
        ] {
            assert_eq!(switches(options), expected, "{options}");
        }
    }

    /// A stand-in has each definition in a section of its own, in order, a
    /// COMDAT as the IL's is, however many there are; and its references
    /// and directives.
    #[test]
    fn a_stand_in_has_a_section_for_each_definition() {
        let public = |name: String, kind, comdat| Public {
            name: name.into_bytes(),
            kind,
            handle: 0,
            comdat,
            refs: Vec::new(),
            size: 0,
            default: None,
        };
        // (More than 16 bits number: 65,535.)
        for n in [3usize, 40_000, 70_000] {
            let mut publics = vec![public("reference".to_owned(), 1, None)];
            publics.extend((0..n).map(|i| {
                // (Any; and associative, whose other section isn't here.)
                let comdat = (i % 2 == 1).then_some(if i % 4 == 1 { 2 } else { 5 });
                public(format!("definition{i}"), 2, comdat)
            }));
            let bytes = leak(
                stand_in(&IlObject {
                    publics,
                    directives: b"/INCLUDE:x".to_vec(),
                    token: 0,
                })
                .unwrap(),
            );
            let object = Object::parse(bytes).expect("an object");
            assert_eq!(object.sections.len(), 1 + n);
            assert_eq!(object.directives.len(), 1);
            let mut next = 0usize;
            for s in &object.symbols {
                let name = String::from_utf8_lossy(s.name(&object)).into_owned();
                match s.kind {
                    SymbolKind::Defined { section, .. } => {
                        assert_eq!(name, format!("definition{next}"));
                        assert_eq!(section as usize, 1 + next);
                        let comdat = object.sections[section as usize].comdat;
                        assert_eq!(comdat.is_some(), next % 2 == 1);
                        next += 1;
                    }
                    SymbolKind::Undefined => assert_eq!(name, "reference"),
                    _ => {}
                }
            }
            assert_eq!(next, n);
        }
    }
}
