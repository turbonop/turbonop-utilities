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
mod linker_symbols;
mod local_imports;
mod names;
mod prefetch;
mod resolved;
mod search;
mod summary;
mod undefined_exports;
mod unresolved;
mod wanted;

use crate::config::{Config, Subsystem};
use crate::diagnostic::{Code, Diagnostic};
use crate::index::{FileId, GlobalId, List, SectionId, SymbolId};
pub use code_generation::{GeneratedCode, LTCG_FILE, Ltcg, LtcgView};
use driver::win32_imports;
pub use file::{File, FileKind, Files, GlObject, IdataPiece, dll_stem, sections_kept};
pub(crate) use global::definition;
pub use global::{Def, Global, Globals, Referrer, Synthetic};
pub use guard::{GuardSymbol, instrumented};
pub use input::LoadedKind;
pub(crate) use input::find_input;
pub use library::member_ordinals;
use library::{Disallowed, Library, Searched, Unopened};
pub(crate) use library::{library_directories, member_bytes};
pub use names::{shown_symbol, undecorated};
use prefetch::PARSED;
pub use resolved::Resolved;
pub(crate) use resolved::Walked;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use turbonop_hash::{Map, Set};

/// The end of a function override's name (`f_$fo$`): one nothing defines is
/// the image's base (see [`Linker::intern_hashed`]).
const FUNCTION_OVERRIDE_SUFFIX: &[u8] = b"_$fo$";

/// How many threads touch a PDB's inputs' debug records as they load
/// ([`crate::warm`]). More contend in the kernel for page faults, with
/// resolution's own: chrome.dll took 246 s of CPU with 8, 240 with 4, 234
/// with 2, 242 with 1.
const WARMING_THREADS: usize = 2;

/// A link, as its symbols are resolved.
#[derive(Default)]
struct Linker {
    config: Config,
    /// [`Resolved::commons`].
    commons: Vec<GlobalId>,
    /// The exports' names, as objects' directives add exports.
    directives: crate::directives::Directives,
    /// What the command line wants: the `/INCLUDE`s, in order, then the
    /// entry point (link.exe reports these first when unresolved).
    command_line_wants: Vec<GlobalId>,
    /// How far the search for the exports' symbols is.
    exports: wanted::ExportSearch,
    /// Each section name's (before any `$`) attribute sets so far, for
    /// LNK4078.
    section_attributes: Map<Vec<u8>, Vec<u32>>,
    files: List<FileId, File>,
    globals: Globals,
    names: crate::global_names::GlobalNames,
    /// Each global's name's hash ([`turbonop_hash::name_hash`]), by
    /// global: for the libraries' indexes.
    hashes: List<GlobalId, u32>,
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
    lib_directories: Vec<PathBuf>,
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
    pending: Vec<GlobalId>,
    /// The `.res` files, in order: their names and contents.
    resources: Vec<(String, &'static [u8])>,
    /// Link-time code generation, until the code is generated.
    ltcg: Option<Box<dyn Ltcg>>,
    /// The `/GL` objects' stand-ins (their files), in the order they were
    /// opened.
    stand_ins: Vec<FileId>,
    /// Whether code was generated for `/GL` objects.
    generated: bool,
    /// The `/GL` objects there were, where each was.
    ltcg_objects: Vec<GlObject>,
    /// Where the generated object joined the link (see [`Resolved`]).
    ltcg_join: u32,
    /// Where the export object would be among the files (see [`Resolved`]).
    export_object_at: u32,
    /// The generated object's symbols' objects (see [`Resolved`]).
    ltcg_origins: List<SymbolId, Option<u32>>,
    /// The generated object's address-taken sections (see [`Resolved`]).
    ltcg_address_taken: List<SectionId, bool>,
    /// The time spent waiting for libraries' indexes (for `/TIME+`).
    index_time: std::time::Duration,
    /// The time spent parsing libraries' members, or waiting for them.
    member_time: std::time::Duration,
    /// How many walks of a library there were (for `/TIME+`).
    walks: usize,
    /// How many walks were skipped, as they would have found nothing new.
    walks_skipped: usize,
    /// How many names the walks looked up.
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
    /// The time spent adding files' symbols (for `/TIME+`).
    adding_time: std::time::Duration,
}

impl Linker {
    /// The global named `name`, made if there is none.
    fn intern(&mut self, name: &'static [u8]) -> GlobalId {
        self.intern_hashed(name, turbonop_hash::name_hash(name))
    }

    /// [`Linker::intern`] for the symbol C name `name` is on the target
    /// machine (x86's decorated: `___ImageBase`).
    fn intern_symbol(&mut self, name: &[u8]) -> GlobalId {
        let symbol = self.config.symbol(name);
        match self.names.get(&symbol[..]) {
            Some(g) => g,
            None => self.intern(Box::leak(symbol.into_boxed_slice())),
        }
    }

    /// [`Linker::intern`] for a name made here.
    fn intern_owned(&mut self, name: String) -> GlobalId {
        self.intern(Box::leak(name.into_bytes().into_boxed_slice()))
    }

    /// [`Linker::intern`], of a name whose hash is `hash` (worked out
    /// ahead, as its object was read).
    fn intern_hashed(&mut self, name: &'static [u8], hash: u32) -> GlobalId {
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
        let def = if name.ends_with(FUNCTION_OVERRIDE_SUFFIX) {
            Def::Synthetic(Synthetic::ImageBase)
        } else {
            Def::Undefined
        };
        self.globals.push(Global {
            name,
            def,
            weak: None,
            referenced_by: Referrer::NONE,
            optional: false,
            alternate: false,
            alias_only: false,
            follows_leader: false,
        });
        self.pending.push(g);
        g
    }
}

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
    // (A PDB's: its objects' type and symbol records touched as they load,
    // while resolution leaves most processors idle.)
    let has_pdb = config.debug != crate::config::Debug::None;
    let mut l = Linker {
        config,
        ltcg,
        warm: has_pdb.then(|| crate::warm::Warm::start(WARMING_THREADS)),
        lib_directories: library_directories(),
        errors: std::mem::take(errors),
        ..Linker::default()
    };
    let end = l.run();
    *errors = std::mem::take(&mut l.errors);
    Some(l.resolved(end.ok()?))
}

/// What ends a link as its symbols are resolved: why is among its errors.
struct Ended;

/// What a step of the resolution finds, if the link goes on after it.
type Step<T = ()> = Result<T, Ended>;

/// What the steps found that [`Resolved`] has.
struct End {
    entry: Option<GlobalId>,
    creating_library_at: usize,
    times: Vec<(&'static str, Duration)>,
}

/// The steps' times.
struct Laps {
    times: Vec<(&'static str, Duration)>,
    /// When the step now running began.
    step: Instant,
}

impl Laps {
    /// Ends a step, `name`.
    fn lap(&mut self, name: &'static str) {
        let now = Instant::now();
        self.times.push((name, now - self.step));
        self.step = now;
    }
}

impl Linker {
    /// The link's symbols resolved: the steps, in order.
    fn run(&mut self) -> Step<End> {
        let mut laps = Laps {
            times: Vec::new(),
            step: Instant::now(),
        };
        // The command line's inputs: objects are read in parallel, then added
        // in order; libraries are searched later, in their order.
        let read = self.read_inputs();
        let objects_read = laps.step.elapsed();
        self.reserve_names(&read);
        self.settle_machine(&read)?;
        self.name_linker_symbols();
        // The command line's default libraries, searched before those the
        // objects name.
        for lib in self.config.default_libs.clone() {
            self.add_default_lib(&lib);
        }
        self.name_command_line_wants();
        let options_whole_archive = self.config.whole_archive.len();
        self.add_inputs(read);
        self.load_whole_archives(options_whole_archive);
        // An input that can't be read stops the link there (link.exe's errors
        // LNK1xxx are fatal).
        self.stop_at_fatal()?;
        laps.lap("  inputs (objects read, added)");
        laps.times
            .push(("    of which: objects read", objects_read));
        self.stop_at(crate::hot_patch::refused(&self.config))?;
        self.stop_at(crate::loading::refused_exports(&self.config))?;

        // The entry point and the /INCLUDEs are wanted before the libraries
        // are searched.
        let mut start = self.find_start()?;
        self.want_named(start.entry);
        laps.lap("  libraries' indexes");
        self.search_libraries();
        self.find_start_in_members(&mut start);
        let no_code_generation = self.stand_ins.is_empty() && self.config.ltcg;
        if !self.stand_ins.is_empty() {
            self.stop_at_fatal()?;
            laps.lap("  library search (before code generation)");
            self.generate_code_from(&mut start);
            laps.lap("  code generation, and the search after it");
        }
        // A member that can't be read (corrupt, or a thin library's file gone)
        // stops the link there, as an input does: link.exe's LNK1xxx are fatal,
        // so no LNK2019 follows for what it would have defined.
        self.stop_at_fatal()?;
        self.settle_entry(&mut start)?;
        self.drop_late_exports();
        self.define_linker_symbols();
        laps.lap("  library search");
        laps.times.extend([
            ("    of which: indexes", self.index_time),
            ("    of which: members parsed", self.member_time),
            ("  (all files' symbols added)", self.adding_time),
        ]);
        if self.config.time {
            self.tell_of_members();
        }

        self.import_local_symbols();
        self.say_unused_delay_loads();
        // (A file of another machine ends the link there, as link.exe's.)
        if (self.errors.iter()).any(|e| e.code == Some(Code::OTHER_MACHINE)) {
            return Err(Ended);
        }
        self.say_exports()?;
        self.end_alias_cycles();
        let decorated = self.stop_at_undefined_exports()?;
        self.infer_subsystem(start.mains)?;
        self.say_entry_point(&start);
        self.stop_at_repeated_ordinal()?;
        // (The import library is written here, its line said here: before
        // the unresolved symbols' lines.)
        let creating_library_at = self.errors.len();
        if self.config.subsystem == Some(Subsystem::Native) && self.config.driver.is_none() {
            self.errors.extend(win32_imports(&self.files));
        }
        let unresolved = self.say_unresolved(start.entry, &decorated);
        self.say_default_library_clashes();
        if unresolved > 0 {
            self.say_libraries_for_other_machines()?;
        }
        self.say_summary(unresolved);
        // (No file is left by a link that fails: not the import library that
        // link.exe writes for one that ends at its unresolved symbols.)
        if self.errors.iter().any(Diagnostic::is_error) {
            return Err(Ended);
        }
        // (Skipped for an undefined symbol or another error, which ended the
        // link above: never an image without that code.)
        if !self.stand_ins.is_empty() {
            self.stop_at(Some(Diagnostic::error(
                Code::INTERNAL_ERROR,
                "internal error: the /GL objects' code wasn't generated",
            )))?;
        }
        if no_code_generation {
            // (link.exe's note, on its output, once the symbols are resolved.)
            crate::say("LINK : /LTCG isn't needed: no object was compiled with /GL");
        }
        // (A directive's `/BASE:@file`: the command line's was read before.)
        if !crate::base_address::read_file(&mut self.config, &mut self.errors) {
            return Err(Ended);
        }
        Ok(End {
            entry: start.entry,
            creating_library_at,
            times: laps.times,
        })
    }

    /// Ends the link if `why` says something.
    fn stop_at(&mut self, why: Option<Diagnostic>) -> Step {
        match why {
            Some(why) => {
                self.errors.push(why);
                Err(Ended)
            }
            None => Ok(()),
        }
    }

    /// Ends the link if an error so far is fatal (link.exe's LNK1xxx):
    /// nothing after the first of them is said.
    fn stop_at_fatal(&mut self) -> Step {
        match self.errors.iter().position(Diagnostic::is_fatal) {
            Some(at) => {
                self.errors.truncate(at + 1);
                Err(Ended)
            }
            None => Ok(()),
        }
    }

    /// `/TIME+`: how much the search of the libraries did.
    fn tell_of_members(&self) {
        crate::tell(&format!(
            "turbonop-link:     library members: {} parsed, {} loaded; {} libraries, {} walks ({} skipped), {} names looked up",
            PARSED.load(std::sync::atomic::Ordering::Relaxed),
            self.libraries.iter().map(|b| b.loaded.len()).sum::<usize>(),
            self.libraries.len(),
            self.walks,
            self.walks_skipped,
            self.walk_lookups
        ));
    }

    /// The link, resolved.
    fn resolved(mut self, end: End) -> Resolved {
        let library_order = self
            .search_order()
            .into_iter()
            .filter_map(|searched| match searched {
                Searched::Library(lib) => Some(crate::n32(lib)),
                Searched::Unopened(_) => None,
            })
            .collect();
        let library_paths = self.libraries.iter().map(|lib| lib.path.clone()).collect();
        let library_found_by = self
            .libraries
            .iter_mut()
            .map(|lib| std::mem::take(&mut lib.found_by))
            .collect();
        Resolved {
            library_paths,
            library_found_by,
            ltcg: self.generated,
            ltcg_objects: std::mem::take(&mut self.ltcg_objects),
            ltcg_join: self.ltcg_join,
            export_object_at: self.export_object_at,
            ltcg_origins: std::mem::take(&mut self.ltcg_origins),
            ltcg_address_taken: std::mem::take(&mut self.ltcg_address_taken),
            library_order,
            creating_library_at: end.creating_library_at,
            files: self.files,
            globals: self.globals,
            commons: self.commons,
            names: self.names,
            entry: end.entry,
            config: crate::config::Settled::new(self.config),
            log: self.log,
            resources: self.resources,
            times: end.times,
            header_hashes: self
                .warm
                .as_ref()
                .map(crate::warm::Warm::headers)
                .unwrap_or_default(),
        }
    }
}
