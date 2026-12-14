//! Loading the inputs and resolving symbols: objects first (all of them,
//! parsed in parallel), then libraries searched as `link.exe` searches
//! them, then weak externals, alternate names, and the entry point.
//!
//! # How libraries are searched
//!
//! `link.exe` searches the libraries in order (the command line's, then
//! the default libraries in the order objects name them), each one for
//! every symbol undefined at that moment, until it defines no more; then
//! the next. When a pass over all of them has loaded anything, it starts
//! over from the first. So a symbol that becomes undefined while the third
//! library is searched comes from the third library if it defines it,
//! even if the first does too (lld-link takes it from the first, always).
//! turbonop-link does as `link.exe` does. Members are parsed ahead on other
//! threads, and each is added as the walk reaches the name it defines.
//!
//! The names are in the order the link met them: the command line's
//! `/INCLUDE`s and `/ENTRY`, then the objects' (a directive's `/INCLUDE`s
//! after its object's symbols), then an inferred entry point. The exports
//! join them only once nothing more is found, then weak externals' defaults
//! and alternate names, then the load configuration.
//!
//! # `/GL` objects
//!
//! An LTCG (`/GL`) object, on the command line or a library's member, is
//! handed to the link's [`Ltcg`] as it loads; what comes back, a stand-in
//! COFF object with its definitions, references and directives, is
//! resolved like any other. Once the search is over, the [`Ltcg`] generates
//! code for the program from the link as resolved. The stand-ins leave the
//! link, the generated object joins it, first (where link.exe lays it
//! out), and the libraries are searched again for what the code refers to,
//! as link.exe does. Nothing loaded before is unloaded, as with link.exe.

mod add;
mod aliases;
mod code_generation;
mod define;
mod driver;
mod entry_point;
mod file;
mod global;
mod guard;
mod hints;
mod input;
mod library;
mod names;
mod prefetch;
mod resolved;
mod search;
mod unresolved;
mod wanted;

use crate::config::{Config, Entry};
use crate::diagnostic::{Code, Diagnostic, member_name, shown_name};
use crate::paths::{InputKind, identify};
pub use code_generation::{GeneratedCode, LTCG_FILE, Ltcg, LtcgView};
use driver::win32_imports;
use entry_point::{Mains, entry_point, no_entry_point};
pub use file::{File, FileKind, GlObject, IdataPiece, dll_stem, sections_kept};
pub(crate) use global::definition;
pub use global::{Def, Global, NONE, Synthetic};
use global::{ends_undefined, globals_where};
pub use guard::{GuardSymbol, instrumented};
pub use input::LoadedKind;
pub(crate) use input::find_input;
use input::{Input, load, map};
pub use library::member_ordinals;
use library::{Disallowed, Library, Searched, Unopened, library_machine, with_lib};
pub(crate) use library::{library_directories, member_bytes};
pub use names::{shown_symbol, undecorated};
use prefetch::PARSED;
pub use resolved::Resolved;
pub(crate) use resolved::Walked;
use std::path::PathBuf;
use turbonop_hash::{Map, Set};
use unresolved::{PRECOMPILED_HEADER, precompiled_not_linked, referring_function};

struct Linker {
    config: Config,
    /// [`Resolved::commons`].
    commons: Vec<u32>,
    /// The exports' names, as objects' directives add exports.
    directives: crate::directives::Directives,
    /// What the command line wants: the `/INCLUDE`s, in order, then the
    /// entry point (link.exe reports these first when unresolved).
    command_line_wants: Vec<u32>,
    /// How far the search for the exports' symbols is.
    exports: wanted::ExportSearch,
    /// Each section name's (before any `$`) attribute sets so far, for
    /// LNK4078.
    section_attributes: Map<Vec<u8>, Vec<u32>>,
    files: Vec<File>,
    globals: Vec<Global>,
    names: crate::global_names::GlobalNames,
    /// Each global's name's hash ([`turbonop_hash::name_hash`]), by
    /// global: for the libraries' indexes.
    hashes: Vec<u32>,
    libraries: Vec<Library>,
    /// The libraries' paths, lower case, so that each is searched once.
    library_paths: Set<String>,
    /// The next library's place in the search (see [`Library`]).
    next_library_order: u32,
    /// The default libraries that couldn't be opened.
    unopened: Vec<Unopened>,
    /// Each `/WHOLEARCHIVE:lib`'s library, once an input is it:
    /// its index in `libraries`.
    whole_taken: Vec<Option<usize>>,
    /// `/DEFAULTLIB`s seen so far (lower case), so that each is added once.
    default_libs_seen: Set<String>,
    /// Each default library's name as it was first named (`MSVCRT`), by
    /// its stem: LNK4098 names it so.
    default_lib_names: Map<String, String>,
    errors: Vec<Diagnostic>,
    /// `LIB`'s directories.
    lib_env: Vec<PathBuf>,
    /// `/VERBOSE`'s lines.
    log: Vec<String>,
    /// Whether the load configuration has been asked for (after the
    /// rest of the search).
    load_config_wanted: bool,
    /// The library the file being added comes from.
    loading_from: Option<u32>,
    /// The member being loaded's offset (with `loading_from`).
    loading_member: Option<u64>,
    /// For a link that makes a PDB: each object's type records touched as
    /// it loads (see [`crate::warm`]).
    warm: Option<crate::warm::Warm>,
    /// Whether a delay-loaded import has asked for `__delayLoadHelper2`.
    delay_helper_wanted: bool,
    /// Globals that may want a library's definition: every new global,
    /// until it is seen not to (a definition is never taken back, so a
    /// global dropped from here never needs one again).
    pending: Vec<u32>,
    /// The `.res` files, in order: their names and contents.
    resources: Vec<(String, &'static [u8])>,
    /// Link-time code generation, until the code is generated.
    ltcg: Option<Box<dyn Ltcg>>,
    /// The `/GL` objects' stand-ins (their files), in the order they were
    /// opened.
    stand_ins: Vec<u32>,
    /// Whether code was generated for `/GL` objects.
    generated: bool,
    /// The `/GL` objects there were, where each was.
    ltcg_objects: Vec<GlObject>,
    /// Where the generated object joined the link (see [`Resolved`]).
    ltcg_join: u32,
    /// Where the export object would be among the files (see [`Resolved`]).
    export_object_at: u32,
    /// The generated object's symbols' objects (see [`Resolved`]).
    ltcg_origins: Vec<Option<u32>>,
    /// The generated object's address-taken sections (see [`Resolved`]).
    ltcg_address_taken: Vec<bool>,
    /// Time spent: reading libraries' indexes, parsing members, adding
    /// files' symbols.
    t_index: std::time::Duration,
    t_members: std::time::Duration,
    /// (For `/TIME+`: the libraries' walks, and the names they looked up.)
    walks: usize,
    walks_skipped: usize,
    walk_lookups: usize,
    /// /FAILIFMISMATCH's keys: the first value each was given, and by
    /// which file.
    mismatch_keys: Map<String, (String, String)>,
    /// How many files' /FAILIFMISMATCH values didn't match (LNK2038).
    mismatches: usize,
    /// Whether `/FORCE` let a problem through (LNK4088 once the image is
    /// made): a multiply defined symbol's.
    forced: bool,
    /// `/DISALLOWLIB`'s libraries, each once.
    disallowed: Vec<Disallowed>,
    t_add: std::time::Duration,
}

impl Linker {
    fn intern(&mut self, name: &'static [u8]) -> u32 {
        self.intern_hashed(name, turbonop_hash::name_hash(name))
    }

    /// [`Linker::intern`] for the symbol C name `name` is on the target
    /// machine (x86's decorated: `___ImageBase`).
    fn intern_symbol(&mut self, name: &[u8]) -> u32 {
        let symbol = self.config.symbol(name);
        match self.names.get(&symbol[..]) {
            Some(g) => g,
            None => self.intern(Box::leak(symbol.into_boxed_slice())),
        }
    }

    /// [`Linker::intern`], of a name whose hash is `hash` (worked out
    /// ahead, as its object was read).
    fn intern_hashed(&mut self, name: &'static [u8], hash: u32) -> u32 {
        // (One lookup, whether it's new or not.)
        let (g, found) = self.names.get_or_insert(hash, name);
        if found {
            return g;
        }
        self.hashes.push(hash);
        // A function override's name (`f_$fo$`) that nothing defines is the
        // image's base (RVA 0), as link.exe makes it without /FUNCTIONOVERRIDE:
        // no library is searched for it, and an /ALTERNATENAME for it is not
        // used (memcpy.obj's memcpy_$fo$; checkcfg.obj's
        // _guard_check_icall_$fo$). Only that suffix: `f$fo$` is searched for.
        let def = if name.ends_with(b"_$fo$") {
            Def::Synthetic(Synthetic::ImageBase)
        } else {
            Def::Undefined
        };
        self.globals.push(Global {
            name,
            def,
            weak: None,
            referenced_by: NONE,
            optional: false,
            alternate: false,
            alias_only: false,
            follows_leader: false,
        });
        self.pending.push(g);
        g
    }
}

/// Whether `errors` has a fatal one (link.exe's LNK1xxx), at which the link
/// ends: nothing after the first of them is said.
fn end_at_fatal(errors: &mut Vec<Diagnostic>) -> bool {
    let first = errors.iter().position(Diagnostic::is_fatal);
    if let Some(at) = first {
        errors.truncate(at + 1);
    }
    first.is_some()
}

/// The symbols the linker defines, for objects that refer to them.
const SYNTHETIC: &[&[u8]] = &[
    b"__guard_fids_count",
    b"__guard_fids_table",
    b"__guard_flags",
    b"__guard_iat_count",
    b"__guard_iat_table",
    b"__guard_longjmp_count",
    b"__guard_longjmp_table",
    b"__guard_eh_cont_count",
    b"__guard_eh_cont_table",
    b"__enclave_config",
    b"__dynamic_value_reloc_table",
    b"__CHPEMetadata",
];

/// Loads the inputs and resolves their symbols.
pub fn resolve(config: Config, errors: &mut Vec<Diagnostic>) -> Option<Resolved> {
    resolve_with(config, None, errors)
}

/// Loads the inputs and resolves their symbols, `/GL` objects' code
/// generated by `ltcg` (without it, a `/GL` object is an error).
pub fn resolve_with(
    config: Config,
    ltcg: Option<Box<dyn Ltcg>>,
    errors: &mut Vec<Diagnostic>,
) -> Option<Resolved> {
    let lib_env = library_directories();
    let mut l = Linker {
        config,
        directives: crate::directives::Directives::default(),
        command_line_wants: Vec::new(),
        exports: wanted::ExportSearch::default(),
        section_attributes: Map::default(),
        files: Vec::new(),
        globals: Vec::new(),
        commons: Vec::new(),
        names: crate::global_names::GlobalNames::default(),
        hashes: Vec::new(),
        libraries: Vec::new(),
        library_paths: Set::default(),
        next_library_order: 0,
        unopened: Vec::new(),
        whole_taken: Vec::new(),
        default_libs_seen: Set::default(),
        default_lib_names: Map::default(),
        errors: Vec::new(),
        lib_env,
        log: Vec::new(),
        pending: Vec::new(),
        load_config_wanted: false,
        loading_from: None,
        loading_member: None,
        warm: None,
        delay_helper_wanted: false,
        resources: Vec::new(),
        ltcg,
        stand_ins: Vec::new(),
        generated: false,
        ltcg_objects: Vec::new(),
        ltcg_join: 0,
        export_object_at: 0,
        ltcg_origins: Vec::new(),
        ltcg_address_taken: Vec::new(),
        t_index: std::time::Duration::ZERO,
        t_members: std::time::Duration::ZERO,
        walks: 0,
        walks_skipped: 0,
        walk_lookups: 0,
        t_add: std::time::Duration::ZERO,
        mismatch_keys: Map::default(),
        disallowed: Vec::new(),
        mismatches: 0,
        forced: false,
    };
    // (A PDB's: its objects' type and symbol records touched as they load,
    // while resolution leaves most processors idle. On 2 threads: faults
    // on more contend in the kernel, with resolution's own too; chrome.dll
    // took 246 s of CPU with 8, 240 with 4, 234 with 2, 242 with 1.)
    if l.config.debug != crate::config::Debug::None {
        l.warm = Some(crate::warm::Warm::start(2));
    }
    let mut times = Vec::new();
    let mut lap = std::time::Instant::now();
    // The command line's inputs: objects are read in parallel, then added
    // in order; libraries are searched later, in their order.
    let inputs = l.config.inputs.clone();
    let (lib_paths, lib_env) = (&l.config.lib_paths, &l.lib_env);
    let read = turbonop_par::map_balanced(&inputs, 1, |path| {
        let p = find_input(path, lib_paths, lib_env);
        let data = map(&p).map_err(|_| {
            Diagnostic::error(
                Code::CANNOT_OPEN_INPUT,
                format!("cannot open input file '{path}'"),
            )
        })?;
        let opened = p.clone();
        let input = match identify(data) {
            InputKind::Library => Input::Library(p),
            InputKind::Resources => Input::Resources(data),
            _ => {
                // (Its full path here, on every core: a call to the
                // file system each.)
                let full = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                let shown = full.display().to_string();
                let shown = shown.strip_prefix(r"\\?\").unwrap_or(&shown).to_owned();
                Input::Loaded(
                    match load(data, path)? {
                        LoadedKind::Il { data, .. } => LoadedKind::Il {
                            data,
                            path: Some(p),
                        },
                        kind => kind,
                    },
                    shown,
                )
            }
        };
        Ok((opened, input))
    });
    let objects_read = lap.elapsed();
    // (Room for the objects' names at once, rather than growing to it: a
    // bound, from their external symbols, that touches no memory.)
    let externals: usize = read
        .iter()
        .map(|r| match r {
            Ok((_, Input::Loaded(LoadedKind::Object(o), _))) => o.hashes.len(),
            _ => 0,
        })
        .sum();
    l.globals.reserve(externals);
    l.hashes.reserve(externals);
    l.names.reserve(externals);
    l.pending.reserve(externals);
    // The target machine, if /MACHINE doesn't give it: the first object's
    // (or import's), which decides how the linker's own names are
    // decorated (x86's `___ImageBase`).
    if l.config.machine.is_none() {
        l.config.machine = read
            .iter()
            .find_map(|r| match r {
                Ok((_, Input::Loaded(LoadedKind::Object(o), _))) => Some(o.machine),
                Ok((_, Input::Loaded(LoadedKind::Import(i), _))) => Some(i.machine),
                _ => None,
            })
            // (ARM64EC's alone is an error, said when it's added.)
            .filter(|&m| {
                m != turbonop_coff::Machine::UNKNOWN && m != turbonop_coff::Machine::ARM64EC
            })
            .and_then(crate::config::Machine::of_coff);
    }
    // `/SUBSYSTEM`'s version too low for that machine: LNK4010, the default
    // assumed, whatever else is wrong.
    if let Some(m) = l.config.settle_subsystem_version() {
        l.errors
            .push(Diagnostic::warning(Code::BAD_SUBSYSTEM_VERSION, m));
    }
    // (Where link.exe refuses an option the machine rules out: once the
    // first object says the machine, before the inputs after it.)
    let first_object = read
        .iter()
        .find(|r| !matches!(r, Ok((_, Input::Library(_) | Input::Resources(_)))));
    if matches!(first_object, Some(Ok(_)))
        && let Some(refused) = crate::loading::refused_option(&l.config)
    {
        errors.append(&mut l.errors);
        errors.push(refused);
        return None;
    }
    let image_base = l.intern_symbol(b"__ImageBase");
    l.globals[image_base as usize].def = Def::Synthetic(Synthetic::ImageBase);
    let volatile = l.intern_symbol(b"__volatile_metadata");
    l.globals[volatile as usize].def = Def::Synthetic(Synthetic::VolatileMetadata);
    // What the linker defines when nothing else does (after the libraries
    // were searched: a library's definition wins, as the CRT's of
    // __guard_xfg_check_icall_fptr).
    for &name in SYNTHETIC {
        let g = l.intern_symbol(name);
        l.globals[g as usize].optional = true;
    }
    // x86's SafeSEH table and its count (the load configuration's), which
    // the layout makes (named alike on every machine: `___safe_se_...`).
    if l.config.target_machine().is_x86() {
        for (name, what) in [
            (&b"___safe_se_handler_table"[..], Synthetic::SafeSehTable),
            (b"___safe_se_handler_count", Synthetic::SafeSehCount),
        ] {
            let g = l.intern(name);
            l.globals[g as usize].def = Def::Synthetic(what);
        }
    }
    // The command line's default libraries, searched before those the objects
    // name.
    for lib in l.config.default_libs.clone() {
        l.add_default_lib(&lib);
    }
    l.name_command_line_wants();
    let options_whole_archive = l.config.whole_archive.len();
    // An object named twice is taken once (link.exe's LNK4042).
    let mut objects_seen: Set<String> = Set::default();
    for (path, r) in inputs.iter().zip(read) {
        // (Noted for a repro case, in the command line's order, as found.)
        let r = r.map(|(opened, input)| {
            let found = opened.display().to_string();
            if let Some(reads) = &l.config.found.reads {
                reads.note(crate::reads::Read::Input { path: opened });
            }
            (found, input)
        });
        match r {
            Ok((found, Input::Loaded(kind, shown))) => {
                if !objects_seen.insert(shown.to_ascii_lowercase()) {
                    l.errors.push(
                        Diagnostic::warning(Code::OBJECT_TWICE, "given more than once; taken once")
                            .about_as_given(&found),
                    );
                    continue;
                }
                l.add(path.clone(), kind);
            }
            Ok((_, Input::Library(p))) => {
                if let Some(lib) = l.add_library(p)
                    && l.whole(path, lib)
                {
                    l.load_whole(lib);
                }
            }
            Ok((_, Input::Resources(data))) => l.resources.push((path.clone(), data)),
            Err(e) => l.errors.push(e),
        }
    }
    // A `/WHOLEARCHIVE` an object's directive gave: all of the libraries
    // given, those read before it too.
    let whole_archive = l.config.whole_archive.clone();
    if whole_archive[options_whole_archive..].contains(&None) {
        for lib in 0..l.libraries.len() {
            if l.libraries[lib].default.is_none() {
                l.load_whole(lib);
            }
        }
    }
    // A `/WHOLEARCHIVE:lib` no input is: one, after them.
    l.whole_taken.resize(whole_archive.len(), None);
    for (k, w) in whole_archive.into_iter().enumerate() {
        let Some(w) = w else { continue };
        if l.whole_taken[k].is_some() {
            continue;
        }
        match l.find_library(&w) {
            Some(p) => {
                if let Some(reads) = &l.config.found.reads {
                    reads.note(crate::reads::Read::WholeArchive {
                        given: w.clone(),
                        path: p.clone(),
                    });
                }
                if let Some(lib) = l.add_library(p) {
                    l.load_whole(lib);
                }
            }
            // (link.exe's LNK1356, the name with `.lib` if it has no
            // extension.)
            None => {
                l.errors.push(Diagnostic::error(
                    Code::WHOLE_ARCHIVE_NOT_FOUND,
                    format!(
                        "/WHOLEARCHIVE names `{}', which isn't among the libraries",
                        with_lib(&w)
                    ),
                ));
            }
        }
    }
    // An input that can't be read stops the link there (link.exe's errors
    // LNK1xxx are fatal).
    if end_at_fatal(&mut l.errors) {
        errors.append(&mut l.errors);
        return None;
    }
    times.push(("  inputs (objects read, added)", lap.elapsed()));
    times.push(("    of which: objects read", objects_read));
    lap = std::time::Instant::now();
    if let Some(refused) =
        crate::hot_patch::refused(&l.config).or_else(|| crate::loading::refused_exports(&l.config))
    {
        errors.append(&mut l.errors);
        errors.push(refused);
        return None;
    }
    // (A WDM driver is a native image, whatever it defines.)
    if l.config.driver.is_some_and(|d| d.wdm) {
        let native = crate::config::Subsystem::Native;
        l.config.subsystem.get_or_insert(native);
    }
    // The entry point and the /INCLUDEs are wanted before the libraries
    // are searched.
    let mut mains = Mains::named(&l, false);
    let mut entry_name = match entry_point(&mut l, mains) {
        Ok(name) => name,
        Err(e) => {
            l.errors.push(e);
            errors.append(&mut l.errors);
            return None;
        }
    };
    let mut entry = entry_name
        .clone()
        .map(|n| l.intern(Box::leak(n.into_bytes().into_boxed_slice())));
    l.want_named(entry);

    times.push(("  libraries' indexes", lap.elapsed()));
    lap = std::time::Instant::now();
    l.search_libraries();
    // (Nothing the objects name says what starts the program: what the
    // libraries' members name may. A DLL's is for Windows then.)
    if l.config.subsystem.is_none() && !l.config.dll && mains.subsystem().is_none() {
        mains = Mains::named(&l, true);
        // (Never an error: only a subsystem that's given has one.)
        let found = entry_point(&mut l, mains).unwrap_or_default();
        if entry_name.is_none()
            && let Some(name) = found
        {
            let g = l.intern(Box::leak(name.clone().into_bytes().into_boxed_slice()));
            entry_name = Some(name);
            entry = Some(g);
            l.want_for_command_line(g);
            l.command_line_wants.push(g);
            l.search_libraries();
        }
    }
    let no_code_generation = l.stand_ins.is_empty() && l.config.ltcg;
    if !l.stand_ins.is_empty() && !end_at_fatal(&mut l.errors) {
        times.push(("  library search (before code generation)", lap.elapsed()));
        lap = std::time::Instant::now();
        // (Matched first: what only it refers to is generated. One that is
        // ambiguous is said after, as without code generation.)
        if let Some(Ok(Some(matched))) = entry.map(|g| l.match_entry(g)) {
            entry = Some(matched);
        }
        if !l.ends_before_code(entry) {
            l.generate_code(entry);
        }
        times.push(("  code generation, and the search after it", lap.elapsed()));
        lap = std::time::Instant::now();
    }
    // A member that can't be read (corrupt, or a thin library's file gone)
    // stops the link there, as an input does: link.exe's LNK1xxx are fatal,
    // so no LNK2019 follows for what it would have defined.
    if end_at_fatal(&mut l.errors) {
        errors.append(&mut l.errors);
        return None;
    }
    match entry.map_or(Ok(None), |g| l.match_entry(g)) {
        Ok(None) => {}
        Ok(matched) => entry = matched,
        Err(mut ambiguous) => {
            l.errors.append(&mut ambiguous);
            errors.append(&mut l.errors);
            return None;
        }
    }
    l.drop_late_exports();
    for &name in SYNTHETIC {
        if let Some(g) = l.names.get(&l.config.symbol(name)[..])
            && l.globals[g as usize].def == Def::Undefined
        {
            // (With /GUARD's kinds, the flags, and the tables the layout
            // builds.)
            let guard = GuardSymbol::of(name).filter(|symbol| {
                l.config.guard_tables() || (l.config.guarded() && *symbol == GuardSymbol::Flags)
            });
            l.globals[g as usize].def =
                Def::Synthetic(guard.map_or(Synthetic::Zero, Synthetic::Guard));
        }
    }
    // __guard_flags without /GUARD: "instrumented" (0x100) if an
    // object was compiled for it, as link.exe sets it.
    if !l.config.guarded()
        && let Some(g) = l.names.get(&l.config.symbol(b"__guard_flags")[..])
        && l.globals[g as usize].def == Def::Synthetic(Synthetic::Zero)
        && crate::resolve::instrumented(&l.config, &l.files)
    {
        l.globals[g as usize].def = Def::Synthetic(Synthetic::Instrumented);
    }
    times.push(("  library search", lap.elapsed()));
    times.push(("    of which: indexes", l.t_index));
    times.push(("    of which: members parsed", l.t_members));
    if l.config.time {
        crate::tell(&format!(
            "turbonop-link:     library members: {} parsed, {} loaded; {} libraries, {} walks ({} skipped), {} names looked up",
            PARSED.load(std::sync::atomic::Ordering::Relaxed),
            l.libraries.iter().map(|b| b.loaded.len()).sum::<usize>(),
            l.libraries.len(),
            l.walks,
            l.walks_skipped,
            l.walk_lookups
        ));
    }
    times.push(("  (all files' symbols added)", l.t_add));

    // `__imp_x` still undefined while `x` is defined: link.exe points it
    // at `x` (a pointer it adds), with a warning (LNK4217 if a function
    // refers to it, LNK4286 if not). (An `x` that is a weak external no
    // one else refers to takes its default for this.)
    let undefined = |l: &Linker| {
        globals_where(&l.globals, |_, g| {
            g.def == Def::Undefined && g.referenced_by != NONE
        })
    };
    let mut still_undefined = undefined(&l);
    let mut wanted_weak = false;
    for &g in &still_undefined {
        let global = &l.globals[g as usize];
        let by = global.referenced_by;
        if let Some(x) = global.name.strip_prefix(b"__imp_")
            && let Some(t) = l.names.get(x)
        {
            let t = &mut l.globals[t as usize];
            if t.def == Def::Undefined && t.weak.is_some() && t.referenced_by == NONE {
                t.referenced_by = by;
                wanted_weak = true;
            }
        }
    }
    if wanted_weak {
        l.resolve_aliases();
        still_undefined = undefined(&l);
    }
    for g in still_undefined {
        let global = &l.globals[g as usize];
        let Some(x) = global.name.strip_prefix(b"__imp_") else {
            continue;
        };
        let Some(t) = l.names.get(x) else {
            continue;
        };
        // (Through aliases, to what defines it.)
        let d = definition(&l.globals, t);
        if matches!(l.globals[d as usize].def, Def::Undefined | Def::Alias(_)) {
            continue;
        }
        let by = global.referenced_by;
        l.globals[g as usize].def = Def::LocalImport(t);
        let definer = match l.globals[d as usize].def {
            Def::Section { file, .. } | Def::Common { file, .. } => {
                l.files.get(file as usize).map(|f| shown_name(&f.name))
            }
            _ => None,
        };
        let user_name = l
            .files
            .get(by as usize)
            .map(|f| f.name.clone())
            .unwrap_or_default();
        let user = shown_name(&user_name);
        let x = String::from_utf8_lossy(x).into_owned();
        let defined = definer.map_or_else(String::new, |d| format!(" defined in '{d}'"));
        let warning = match referring_function(&l, by, g) {
            Some(f) => Diagnostic::warning(
                Code::LOCAL_SYMBOL_IMPORTED_IN_FUNCTION,
                format!(
                    "'{x}'{defined} is in this image, yet '{user}' imports it, in function '{f}'"
                ),
            ),
            None => Diagnostic::warning(
                Code::LOCAL_SYMBOL_IMPORTED,
                format!("'{x}'{defined} is in this image, yet imported by '{user}'"),
            ),
        };
        // (About the link, as link.exe says it; not in an incremental
        // link, whose imports go through its table anyway.)
        if !l.config.link_exe_incremental() {
            l.errors.push(warning);
        }
    }

    // A /DELAYLOAD DLL nothing imports from: link.exe's warning (by the
    // name an import is delay-loaded by: its archive member's).
    for dll in &l.config.delay_load {
        let imported = l.files.iter().any(|f| match &f.kind {
            FileKind::Import { import, .. } => {
                let by = match f.library.and_then(|_| member_name(&f.name)) {
                    Some(member) => member.as_bytes(),
                    None => import.dll,
                };
                by.eq_ignore_ascii_case(dll.as_bytes())
            }
            FileKind::Object { .. } => false,
        });
        if !imported {
            l.errors.push(Diagnostic::warning(
                Code::DELAY_LOAD_UNUSED,
                format!("/DELAYLOAD:{dll} has no effect: nothing is imported from {dll}"),
            ));
        }
    }

    // (A file of another machine ends the link there, as link.exe's.)
    if l.errors.iter().any(|e| e.code == Some(Code::OTHER_MACHINE)) {
        errors.append(&mut l.errors);
        return None;
    }
    // link.exe's exports pass, after the inputs are loaded: the command
    // line's exports' messages, then each object's directives', to the
    // first fatal one (which ends the link); then, once no export's
    // symbol is unresolved (below), LNK4216 for an export named for the
    // entry point.
    for e in std::mem::take(&mut l.config.unsaid.exports) {
        let fatal = e.is_fatal();
        l.errors.push(e);
        if fatal {
            errors.append(&mut l.errors);
            return None;
        }
    }
    let mut no_subsystem = None;
    let exported_entry = entry_name
        .as_ref()
        .filter(|entry| l.config.exports.iter().any(|e| e.name == **entry));
    // Without /SUBSYSTEM, link.exe's inference: what the link names
    // (main or wmain: the console; WinMain or wWinMain: Windows), then a
    // DLL's (Windows, entry point or not); an EXE's can't be inferred.
    if l.config.subsystem.is_none() {
        let windows_dll = (l.config.dll).then_some(crate::config::Subsystem::Windows);
        l.config.subsystem = mains.subsystem().or(windows_dll);
        // (Without /ENTRY, it's the entry point that isn't known.)
        if l.config.subsystem.is_none() {
            no_subsystem = Some(if l.config.entry == Entry::Inferred {
                no_entry_point()
            } else {
                Diagnostic::error(
                    Code::UNKNOWN_SUBSYSTEM,
                    "can't tell the subsystem: give /SUBSYSTEM",
                )
            });
        }
    }

    // What is still undefined, an alias of something undefined included: a
    // weak external is said besides its default, and an /ALTERNATENAME's
    // source instead of its target (unless something refers to that too).
    l.end_alias_cycles();
    let mut forced = l.forced;
    let mut unresolved = Vec::new();
    // (Where each export came from, by its symbol: an option's or the
    // .def file's, unresolved, ends the link before the objects' symbols
    // are said (about the link, or the .def file; LNK1120 about the import
    // library), as link.exe builds its exports first; a directive's is
    // about the export object, `<out>.exp`.)
    #[derive(Clone, Copy, PartialEq)]
    enum ExportFrom {
        Options,
        Def,
        Directive,
    }
    let output = crate::output_paths::output_path(&l.config);
    // (The .def file as given, as link.exe names it.)
    let def_name = l.config.def.as_ref().map(|d| d.display().to_string());
    // (The .def file's and the options' exports said first, one line for
    // each export whose symbol is undefined, by the exports' names, as
    // link.exe, even with /FORCE.)
    let mut export_from: Map<&[u8], ExportFrom> = Map::default();
    let mut early: Vec<(&str, Diagnostic)> = Vec::new();
    let mut late: Vec<&str> = Vec::new();
    let options_end = l.config.def_file.exports + l.config.found.option_exports;
    for (k, e) in l.config.exports.iter().enumerate() {
        let target = crate::exports::given(e);
        // (A decorated name, `f@4`, `?f@@YAXXZ`, unresolved, is about the
        // export object, as a directive's: `late`, below.)
        let from = if k < l.config.def_file.exports {
            ExportFrom::Def
        } else if k < options_end {
            ExportFrom::Options
        } else {
            ExportFrom::Directive
        };
        // (Not the name of one found as another: if an object refers to that
        // too, it's the object's.)
        if e.symbol.as_deref().is_none_or(|s| s == target) {
            export_from.entry(target.as_bytes()).or_insert(from);
        }
        if from == ExportFrom::Directive {
            continue;
        }
        // (A forwarder was only looked up: nothing defines its name here.)
        let forwarded = crate::exports::forwarded_symbol(e);
        // (By the symbol it was found as, if any: x86's `_f` for `f`.)
        let symbol = forwarded.unwrap_or(crate::exports::target(e));
        let undefined = l.exports.is_missing(k)
            || forwarded.is_none()
                && l.names
                    .get(symbol.as_bytes())
                    .is_none_or(|g| ends_undefined(&l.globals, &l.globals[g as usize]));
        // (A name with an `@` (decorated, as link.exe takes it) is left to
        // the export object, which refers to it: said with the objects'
        // unresolved symbols, below.)
        // (Only these does /FORCE:UNRESOLVED let through, as link.exe:
        // exported with no address.)
        if undefined && crate::exports::decorated(symbol) {
            late.push(symbol);
            continue;
        }
        if undefined {
            let error = Diagnostic::error(
                Code::UNDEFINED_SYMBOL,
                format!("undefined symbol {}", shown_symbol(symbol)),
            );
            early.push((
                &e.name,
                match (&def_name, from) {
                    (Some(d), ExportFrom::Def) => error.about(d),
                    _ => error,
                },
            ));
        }
    }
    early.sort_by(|a, b| a.0.cmp(b.0));
    let mut early: Vec<Diagnostic> = early.into_iter().map(|(_, e)| e).collect();
    let exp_name = output
        .as_ref()
        .and_then(|o| o.file_stem())
        .map(|s| format!("{}.exp", s.to_string_lossy()));
    let reported = globals_where(&l.globals, |_, g| {
        g.referenced_by != NONE && !g.optional && !g.alias_only && ends_undefined(&l.globals, g)
    });
    // (An entry point that's undefined ends the link whatever /FORCE says,
    // as link.exe has it: no image could start.)
    if entry.is_some_and(|entry| reported.contains(&entry)) {
        l.config.force_unresolved = false;
    }
    // (Each other object that refers to an unresolved symbol, in the
    // objects' order: LNK2001 about it, after the symbol's first line, as
    // link.exe's. Found in one pass, only when something is unresolved.)
    // (What the command line wants first, in its order: each object that
    // refers to it LNK2001, or the link if none does; then the rest.)
    let wanted: Set<u32> = l.command_line_wants.iter().copied().collect();
    let is_reported: Set<u32> = reported.iter().copied().collect();
    let mut order: Vec<u32> = (l.command_line_wants.iter().copied())
        .filter(|g| is_reported.contains(g))
        .chain(reported.iter().copied().filter(|g| !wanted.contains(g)))
        .collect();
    // (An entry point no option names is said last.)
    if l.config.entry == Entry::Inferred
        && let Some(at) = order.iter().position(|&g| Some(g) == entry)
    {
        order[at..].rotate_left(1);
    }
    // (Each symbol's hint, after its lines.)
    let hints = hints::Hints::of(
        &l,
        (reported.iter().map(|&g| l.globals[g as usize].name))
            .chain(late.iter().map(|symbol| symbol.as_bytes())),
    );
    let mut hint_lines = 0;
    let mut also: Map<u32, Vec<u32>> = Map::default();
    // (Those lines: LNK1120 counts symbols.)
    let mut also_lines = 0;
    if !reported.is_empty() {
        for (k, f) in l.files.iter().enumerate() {
            if let FileKind::Object { globals, .. } = &f.kind {
                for &i in globals {
                    if is_reported.contains(&i)
                        && (wanted.contains(&i)
                            || l.globals[i as usize].referenced_by != crate::n32(k))
                    {
                        let files = also.entry(i).or_default();
                        if files.last() != Some(&crate::n32(k)) {
                            files.push(crate::n32(k));
                        }
                    }
                }
            }
        }
    }
    for i in order {
        let g = &l.globals[i as usize];
        let symbol = shown_symbol(&String::from_utf8_lossy(g.name));
        // LNK2019 if a function refers to it (named as link.exe names
        // it), LNK2001 if not; about the file that refers to it, or
        // the link (an /INCLUDE, the entry point).
        // (Never with `/GL` objects whose code wasn't generated.)
        let by = l.stand_ins.is_empty().then_some(g.referenced_by);
        let (code, message) = match by.and_then(|by| referring_function(&l, by, i)) {
            Some(f) => (
                Code::UNDEFINED_SYMBOL_IN_FUNCTION,
                format!("undefined symbol {symbol}, used by function {f}"),
            ),
            None => (Code::UNDEFINED_SYMBOL, format!("undefined symbol {symbol}")),
        };
        // (With /FORCE, reported and linked to the image base, as
        // link.exe does: not fatal.)
        forced |= l.config.force_unresolved;
        let mut e = Diagnostic::error(code, message).forced_if(l.config.force_unresolved);
        let mut hint = |unresolved: &mut Vec<Diagnostic>| {
            let hint = hints.lines(g.name);
            hint_lines += hint.len();
            unresolved.extend(hint);
        };
        match export_from.get(g.name).copied() {
            // (Said above.)
            Some(ExportFrom::Options | ExportFrom::Def)
                if !l.config.force_unresolved || late.iter().any(|s| s.as_bytes() == g.name) =>
            {
                continue;
            }
            Some(ExportFrom::Directive) => {
                e.source.clone_from(&exp_name);
                unresolved.push(e);
                hint(&mut unresolved);
                continue;
            }
            _ => {}
        }
        let lnk2001 = || {
            let message = format!("undefined symbol {symbol}");
            if l.config.force_unresolved {
                Diagnostic::warning(Code::UNDEFINED_SYMBOL, message)
            } else {
                Diagnostic::error(Code::UNDEFINED_SYMBOL, message)
            }
        };
        let referrers = also.get(&i).map_or(&[][..], Vec::as_slice);
        if wanted.contains(&i) {
            // (What the command line wants: each object's line, or, if
            // none refers to it, the object's whose directive wants it,
            // or the link's.)
            if g.name.starts_with(PRECOMPILED_HEADER) {
                unresolved.push(precompiled_not_linked(&l, g.name));
            } else if referrers.is_empty() {
                unresolved.push(match l.files.get(g.referenced_by as usize) {
                    Some(object) => lnk2001().about(&object.name),
                    None => lnk2001(),
                });
            } else {
                for &k in referrers {
                    unresolved.push(lnk2001().about(&l.files[k as usize].name));
                }
                also_lines += referrers.len() - 1;
            }
            hint(&mut unresolved);
            continue;
        }
        if let Some(f) = l.files.get(g.referenced_by as usize)
            && match &f.kind {
                FileKind::Object { globals, .. } => globals.contains(&i),
                FileKind::Import { .. } => true,
            }
        {
            e = e.about(&f.name);
        }
        unresolved.push(e);
        for &k in referrers {
            unresolved.push(lnk2001().about(&l.files[k as usize].name));
            also_lines += 1;
        }
        hint(&mut unresolved);
    }
    // (The exports' first, alone: the link ends there.)
    if !early.is_empty() {
        let library = l
            .config
            .implib
            .clone()
            .or_else(|| output.as_ref().map(|o| o.with_extension("lib")));
        let n = early.len();
        errors.append(&mut l.errors);
        errors.append(&mut early);
        let e = Diagnostic::error(Code::UNDEFINED_SYMBOLS, format!("{n} undefined symbols"));
        errors.push(e.about_maybe(library.map(|p| p.display().to_string())));
        return None;
    }
    // (Fatal: the link goes no further, as link.exe's.)
    if let Some(error) = no_subsystem {
        l.errors.push(error);
        errors.append(&mut l.errors);
        return None;
    }
    if let Some(entry) = exported_entry {
        l.errors.push(Diagnostic::warning(
            Code::ENTRY_POINT_EXPORTED,
            format!("the entry point is exported too: {entry}"),
        ));
    }
    // An x86 DLL's entry point that isn't `__stdcall` of three arguments
    // (`_f@12`): LNK4086, about the image, before any unresolved symbol.
    if l.config.target_machine().is_x86()
        && l.config.is_entered_as_a_dll()
        && let Some(g) = entry
        && !ends_undefined(&l.globals, &l.globals[g as usize])
    {
        let name = l.globals[g as usize].name;
        if !name.ends_with(b"@12") {
            let mut w = Diagnostic::warning(
                Code::ENTRY_POINT_NOT_STDCALL,
                format!(
                    "the entry point '{}' should be __stdcall and take three arguments, as a DLL's does; loading the image may fail",
                    String::from_utf8_lossy(name)
                ),
            );
            w.source = output.as_ref().map(|p| p.display().to_string());
            l.errors.push(w);
        }
    }
    // An ordinal given twice ends the link as the export table is built,
    // LNK1121 about the .def file if there is one, else the link's.
    if let Some(ordinal) = crate::exports::repeated_ordinal(&l.config.exports) {
        errors.append(&mut l.errors);
        let mut e = Diagnostic::error(
            Code::ORDINAL_TWICE,
            format!("two exports have ordinal {ordinal}"),
        );
        e.source.clone_from(&def_name);
        errors.push(e);
        return None;
    }
    // (The import library is written here, its line said here: before
    // the unresolved symbols' lines.)
    let creating_library_at = l.errors.len();
    if l.config.subsystem == Some(crate::config::Subsystem::Native) && l.config.driver.is_none() {
        let said = win32_imports(&l.files);
        l.errors.extend(said);
    }
    // The export object's references, after the objects' (as link.exe
    // loads it after them), by name: each about it, by its file's name,
    // with link.exe's hint of what is defined and could be meant.
    late.sort_unstable();
    late.dedup();
    let exp_file = l
        .config
        .implib
        .clone()
        .or_else(|| output.as_ref().map(|o| o.with_extension("lib")))
        .and_then(|p| {
            p.file_stem()
                .map(|s| format!("{}.exp", s.to_string_lossy()))
        });
    for symbol in late {
        let message = format!("undefined symbol {}", shown_symbol(symbol));
        let mut e = if l.config.force_unresolved {
            forced = true;
            Diagnostic::warning(Code::UNDEFINED_SYMBOL, message)
        } else {
            Diagnostic::error(Code::UNDEFINED_SYMBOL, message)
        };
        e.source.clone_from(&exp_file);
        unresolved.push(e);
        let hint = hints.lines(symbol.as_bytes());
        hint_lines += hint.len();
        unresolved.extend(hint);
    }
    let unresolved_count = unresolved.len() - also_lines - hint_lines;
    l.errors.append(&mut unresolved);
    // A default library that is disallowed: LNK4098, about the object that
    // says so if it came first, else the link's.
    for d in &l.disallowed {
        if !l.default_libs_seen.contains(&d.stem) {
            continue;
        }
        // (The library as the default library was named: 'MSVCRT'.)
        let named = match l.default_lib_names.get(&d.stem) {
            Some(named) if !d.named_after => named,
            _ => &d.given,
        };
        let warning = Diagnostic::warning(
            Code::DEFAULT_LIBRARY_CLASH,
            format!(
                "default library '{named}' clashes with another C runtime in the link; /NODEFAULTLIB can leave one out"
            ),
        );
        l.errors.push(if d.named_after {
            warning.about(&d.by)
        } else {
            warning
        });
    }
    // A library whose members are of another machine: LNK4272, after the
    // unresolved symbols, which it may be why of, as link.exe says it. (The
    // library was searched, its members of that machine passed over: only one
    // that gave the link nothing is said, told by its first symbol's member.
    // A machine link.exe doesn't know ends the link there.)
    if unresolved_count > 0 {
        let target = l.config.machine.unwrap_or(crate::config::Machine::X64);
        let gave: Set<u32> = l.files.iter().filter_map(|f| f.library).collect();
        for (k, library) in l.libraries.iter().enumerate() {
            if library.unread.is_some() || gave.contains(&crate::n32(k)) {
                continue;
            }
            let Some(m) = library_machine(library).filter(|&m| !target.searches(m)) else {
                continue;
            };
            // (ARM64EC's is known, though no image is made for it.)
            let known = crate::config::Machine::of_coff(m).is_some()
                || m == turbonop_coff::Machine::ARM64EC;
            if !known {
                l.errors.push(Diagnostic::error(
                    Code::BAD_MACHINE,
                    format!("a library for machine 0x{:X}, which isn't known", m.0),
                ));
                errors.append(&mut l.errors);
                return None;
            }
            let warning = Diagnostic::warning(
                Code::LIBRARY_FOR_OTHER_MACHINE,
                format!(
                    "a library for {}, in a link for {}",
                    crate::config::machine_name(m),
                    crate::config::machine_name(target.coff())
                ),
            );
            (l.errors).push(warning.about_as_given(&library.path.display().to_string()));
        }
    }
    // Mismatches end the link (LNK1319), unless unresolved symbols end it
    // first (LNK1120, as link.exe reports it: the LNK1319 only with
    // /FORCE:UNRESOLVED).
    // (The link's own summaries are about its output, as link.exe names
    // them: `a.exe : fatal error LNK1120: 2 undefined symbols`.)
    let output = crate::output_paths::output_path(&l.config).map(|p| p.display().to_string());
    // (As the command line names it: `out\x.exe`, its directory too.)
    let about_output = |mut e: Diagnostic| {
        e.source.clone_from(&output);
        e
    };
    if l.mismatches > 0 && (l.config.force_unresolved || unresolved_count == 0) {
        l.errors.push(about_output(Diagnostic::error(
            Code::MISMATCHES,
            format!(
                "{} disagreements between objects (/FAILIFMISMATCH)",
                l.mismatches
            ),
        )));
    }
    if unresolved_count > 0 && !l.config.force_unresolved {
        l.errors.push(about_output(Diagnostic::error(
            Code::UNDEFINED_SYMBOLS,
            format!("{unresolved_count} undefined symbols"),
        )));
    }
    // (Not after LNK1120: link.exe stops at that.)
    let ended_unresolved = unresolved_count > 0 && !l.config.force_unresolved;
    if !ended_unresolved
        && l.errors
            .iter()
            .chain(errors.iter())
            .any(|e| e.code == Some(Code::DUPLICATE_SYMBOL) && e.is_error())
    {
        l.errors.push(about_output(Diagnostic::error(
            Code::DUPLICATE_SYMBOLS,
            "no image made, because of the duplicate symbols above",
        )));
    }
    // (Only when the image is still made: no error ends the link.)
    if forced
        && !l
            .errors
            .iter()
            .chain(errors.iter())
            .any(Diagnostic::is_error)
    {
        l.errors.push(about_output(Diagnostic::warning(
            Code::FORCED_IMAGE,
            "the image is made in spite of the errors, as /FORCE asks; it may not work",
        )));
    }
    let creating_library_at = errors.len() + creating_library_at;
    errors.append(&mut l.errors);
    // (No file is left by a link that fails: not the import library that
    // link.exe writes for one that ends at its unresolved symbols.)
    if errors.iter().any(Diagnostic::is_error) {
        return None;
    }
    if !l.stand_ins.is_empty() {
        // (Skipped for an undefined symbol or another error, which ended the
        // link above: never an image without that code.)
        errors.push(Diagnostic::error(
            Code::INTERNAL_ERROR,
            "internal error: the /GL objects' code wasn't generated",
        ));
        return None;
    }
    if no_code_generation {
        // (link.exe's note, on its output, once the symbols are resolved.)
        crate::say("LINK : /LTCG isn't needed: no object was compiled with /GL");
    }
    // (A directive's `/BASE:@file`: the command line's was read before.)
    if !crate::base_address::read_file(&mut l.config, errors) {
        return None;
    }
    let library_order = l
        .search_order()
        .into_iter()
        .filter_map(|searched| match searched {
            Searched::Library(lib) => Some(crate::n32(lib)),
            Searched::Unopened(_) => None,
        })
        .collect();
    let library_paths = l.libraries.iter().map(|lib| lib.path.clone()).collect();
    let library_found_by = l
        .libraries
        .iter_mut()
        .map(|lib| std::mem::take(&mut lib.found_by))
        .collect();
    Some(Resolved {
        library_paths,
        library_found_by,
        ltcg: l.generated,
        ltcg_objects: std::mem::take(&mut l.ltcg_objects),
        ltcg_join: l.ltcg_join,
        export_object_at: l.export_object_at,
        ltcg_origins: std::mem::take(&mut l.ltcg_origins),
        ltcg_address_taken: std::mem::take(&mut l.ltcg_address_taken),
        library_order,
        creating_library_at,
        files: l.files,
        globals: l.globals,
        commons: l.commons,
        names: l.names,
        entry,
        config: crate::config::Settled::new(l.config),
        log: l.log,
        resources: l.resources,
        times,
        header_hashes: l
            .warm
            .as_ref()
            .map(crate::warm::Warm::headers)
            .unwrap_or_default(),
    })
}
