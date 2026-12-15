//! Adding a file to the link: its directives, its sections, its symbols.

use super::Linker;
use super::code_generation::LTCG_FILE;
use super::file::{File, FileKind, IdataPiece, dll_stem};
use super::global::Def;
use super::global::Referrer;
use super::input::LoadedKind;
use super::library::{Disallowed, file_machine, lib_stem};
use crate::config::OptionProblem;
use crate::diagnostic::{Code, Diagnostic, member_name, shown_name};
use crate::object::{Object, SymbolKind};
use turbonop_coff::import_names;
use turbonop_coff_object::import_object::ImportType;

/// Whether a file may join a `/KERNEL` image without a word: `@feat.00`
/// doesn't say it was compiled without `/kernel` (an object of no compiler
/// that knows the option says nothing).
fn is_for_kernel(kind: &LoadedKind) -> bool {
    use turbonop_coff::object_features::{KERNEL, KNOWS_KERNEL};
    let feat_00 = match kind {
        LoadedKind::Object(object) => object.feat_00,
        LoadedKind::Import(_) => None,
        LoadedKind::Il { data, .. } => turbonop_coff_object::ltcg::LtcgObject::parse(data)
            .ok()
            .and_then(|object| object.feat_00()),
    };
    feat_00.is_none_or(|f| f & (KNOWS_KERNEL | KERNEL) != KNOWS_KERNEL)
}

/// How many of an object's names [`GlobalNames::warm`] touches at a time
/// (in the cache, still, when they're looked up).
///
/// [`GlobalNames::warm`]: crate::global_names::GlobalNames::warm
const WARM_RUN: usize = 128;

impl Linker {
    /// Adds the loaded file, its symbols resolved against those before it.
    pub fn add(&mut self, name: String, kind: LoadedKind) {
        // The target machine: `/MACHINE`, or the first file's. A file of
        // another: an object, LNK1112 (fatal); a library's member, skipped
        // without a word, as link.exe does (LNK4272 is only said of a library
        // that gave the link nothing).
        let machine = match &kind {
            LoadedKind::Object(o) => Some(o.machine),
            LoadedKind::Import(i) => Some(i.machine),
            // (Its header's: the machine it was compiled for.)
            LoadedKind::Il { data, .. } => file_machine(data),
        }
        .filter(|&m| m != turbonop_coff::Machine::UNKNOWN);
        if let Some(m) = machine {
            match self.config.machine {
                // (Set once it's opened: the back end is told of the first
                // one's that it isn't known yet.)
                None if matches!(kind, LoadedKind::Il { .. }) => {}
                None if m == turbonop_coff::Machine::ARM64EC => self.errors.push(
                    Diagnostic::error(
                        Code::NEEDS_ARM64EC,
                        "this object needs /MACHINE:ARM64EC or /MACHINE:ARM64X",
                    )
                    .about(&name),
                ),
                None => match crate::config::Machine::of_coff(m) {
                    Some(machine) => self.config.machine = Some(machine),
                    None => self.errors.push(
                        Diagnostic::error(
                            None,
                            format!(
                                "objects of machine type '{}' are not supported yet",
                                crate::config::machine_name(m)
                            ),
                        )
                        .about(&name),
                    ),
                },
                Some(t) if !t.takes(m) => {
                    if self.loading_from.is_some() {
                        self.loading_member = None;
                        return;
                    }
                    self.errors.push(
                        Diagnostic::error(
                            Code::OTHER_MACHINE,
                            format!(
                                "an object for {}, in a link for {}",
                                crate::config::machine_name(m),
                                crate::config::machine_name(t.coff())
                            ),
                        )
                        .about_as_given(&name),
                    );
                    return;
                }
                Some(_) => {}
            }
        }
        // (Its /GL objects were checked: not what was generated for them.)
        if self.config.kernel && name != LTCG_FILE && !is_for_kernel(&kind) {
            self.errors.push(
                Diagnostic::warning(
                    Code::NOT_FOR_KERNEL,
                    "not compiled with /kernel, so the image may not work in kernel mode",
                )
                .about(&name),
            );
        }
        let start = std::time::Instant::now();
        if let (Some(w), LoadedKind::Object(o)) = (&self.warm, &kind) {
            for s in o
                .sections
                .iter()
                .filter(|s| matches!(s.name(o), b".debug$T" | b".debug$P" | b".debug$S"))
            {
                w.touch(s.data(o));
                // (A symbols section's relocations, too: its records are
                // relocated as the PDB is made.)
                if s.name(o) == b".debug$S" {
                    w.touch_relocations(s.relocations(o));
                }
                if s.name(o) == b".debug$P" {
                    w.hash_header(s.data(o));
                }
            }
        }
        self.add_file(name, kind);
        // (A member's place among its library's members of its name is
        // only the incremental state's: finding it reads every member's
        // header, pages all through a large library.)
        let ordinal = self
            .loading_from
            .zip(self.loading_member)
            .filter(|_| self.config.incremental_layout())
            .map(|(lib, member)| {
                let l = &mut self.libraries[lib as usize];
                let archive = &l.archive;
                l.ordinals
                    .get_or_insert_with(|| crate::resolve::member_ordinals(archive))
                    .get(&member)
                    .copied()
                    .unwrap_or(0)
            });
        if let Some(f) = self.files.last_mut() {
            f.library = self.loading_from;
            f.member = self.loading_member.take();
            f.member_ordinal = ordinal;
        }
        self.adding_time += start.elapsed();
    }

    /// Sections of one name (before any `$`) with other attributes: LNK4078
    /// for each new set of attributes after a name's first, about the
    /// object it first comes in (as it loads, after its directives'
    /// messages), with its section's characteristics, as link.exe 14.52's.
    /// (Alignment and the COMDAT, info and remove flags don't count.)
    fn section_attributes_said(&mut self, object: &Object, name: &str) {
        // (Each name and attributes once, found as the object was read: an
        // object has thousands of sections, of a few names.)
        for &(base, attributes, characteristics) in &object.section_kinds {
            let known = match self.section_attributes.get_mut(base) {
                Some(k) => k,
                None => self.section_attributes.entry(base.to_vec()).or_default(),
            };
            if known.contains(&attributes) {
                continue;
            }
            let first = known.is_empty();
            known.push(attributes);
            if !first {
                self.errors.push(
                    Diagnostic::warning(
                        Code::SECTION_ATTRIBUTES_DIFFER,
                        format!(
                            "another section '{}', with attributes of its own ({:08X})",
                            String::from_utf8_lossy(base),
                            characteristics
                        ),
                    )
                    .about(name),
                );
            }
        }
    }

    /// Adds file `name`: an object's directives, then its symbols; an
    /// import's; a `/GL` object's stand-in.
    pub fn add_file(&mut self, name: String, kind: LoadedKind) {
        let place = self.files.next_place();
        match kind {
            LoadedKind::Object(mut object) => {
                let hashes = std::mem::take(&mut object.hashes);
                let mut external = 0;
                let mut globals = object.symbols.filled(None);
                let mut kept = object.sections.filled(true);
                // Directives first: they name libraries and alternate
                // names (the order of the objects is kept).
                let mut diags = Vec::new();
                let before = self.config.default_libs.len();
                let includes_before = self.config.includes.len();
                let mismatch_before = self.config.fail_if_mismatch.len();
                let disallow_before = self.config.disallow_libs.len();
                let exports_before = self.config.exports.len();
                let export_messages_before = self.config.unsaid.exports.len();
                let merges_before = self.config.merges.len();
                self.directives
                    .apply(&mut self.config, &object.directives, &mut diags);
                // (Its `/SUBSYSTEM`'s version too low: LNK4010, the default
                // assumed, whatever else is wrong.)
                if let Some(m) = self.config.settle_subsystem_version() {
                    self.errors
                        .push(Diagnostic::warning(Code::BAD_SUBSYSTEM_VERSION, m));
                }
                for merge in &mut self.config.merges[merges_before..] {
                    merge.by = Some(name.clone());
                }
                // (Its exports' messages are about it.)
                for e in &mut self.config.unsaid.exports[export_messages_before..] {
                    *e = std::mem::take(e).about(&name);
                }
                // (x86's directives name exports by their symbols, as the
                // compiler writes them: `_f`, `_g@4`.)
                if self.config.target_machine().is_x86() {
                    for e in &mut self.config.exports[exports_before..] {
                        e.as_symbol = true;
                    }
                }
                // /DISALLOWLIB: a default library the link uses anyway is
                // LNK4098 (named for this file if the library comes later).
                for lib in &self.config.disallow_libs[disallow_before..] {
                    let stem = lib_stem(lib);
                    if !self.disallowed.iter().any(|d| d.stem == stem) {
                        self.disallowed.push(Disallowed {
                            stem,
                            given: lib.clone(),
                            by: name.clone(),
                            named_after: false,
                        });
                    }
                }
                // /FAILIFMISMATCH: the first value a key is given (in the
                // order the files load) is what the others must match;
                // each one that doesn't is LNK2038, named for its file.
                for (key, value) in &self.config.fail_if_mismatch[mismatch_before..] {
                    match self.mismatch_keys.get(key) {
                        None => {
                            self.mismatch_keys
                                .insert(key.clone(), (value.clone(), name.clone()));
                        }
                        Some((first, by)) if first != value => {
                            self.errors.push(
                                Diagnostic::error(
                                    Code::MISMATCH,
                                    format!(
                                        "'{key}' is '{value}' here, but '{first}' in {}",
                                        shown_name(by)
                                    ),
                                )
                                .about(&name),
                            );
                            self.mismatches += 1;
                        }
                        Some(_) => {}
                    }
                }
                let new_includes = self.config.includes.split_off(includes_before);
                // (A directive's: about its object; link.exe's fatal ones
                // fatal, LNK1117 a value it can't read; link.exe stops at
                // the first of those.)
                for d in diags {
                    let e = match d {
                        OptionProblem::Bad(m) => Diagnostic::warning(Code::BAD_DIRECTIVE, m),
                        OptionProblem::Missing(_) | OptionProblem::Said(_) => match d.message() {
                            Some(e) => e,
                            None => continue,
                        },
                        OptionProblem::NotYet(o) => Diagnostic::warning(
                            None,
                            format!("'{o}' is not supported yet, skipped"),
                        ),
                        OptionProblem::Unknown(_) | OptionProblem::Ignored(_) => continue,
                    };
                    let fatal = e.is_error();
                    self.errors.push(e.about(&name));
                    if fatal {
                        break;
                    }
                }
                self.section_attributes_said(&object, &name);
                // (Taken while added, not copied: adding reads none.)
                let libs = std::mem::take(&mut self.config.default_libs);
                for lib in &libs[before..] {
                    self.add_default_lib(lib);
                }
                self.config.default_libs = libs;
                let mut idata = None;
                for (i, s) in object.symbols.enumerate() {
                    if !s.is_external() {
                        continue;
                    }
                    let symbol_name = s.name(&object);
                    // (An import library's descriptor objects' names start
                    // `__` or 0x7F: other names aren't compared.)
                    if let SymbolKind::Defined { .. } = s.kind
                        && matches!(
                            symbol_name.first().copied(),
                            Some(b'_' | import_names::NULL_THUNK_FIRST)
                        )
                    {
                        if let Some(x) = symbol_name.strip_prefix(import_names::DESCRIPTOR_PREFIX) {
                            idata = Some(IdataPiece::Descriptor(x.to_vec()));
                        } else if symbol_name == import_names::NULL_DESCRIPTOR {
                            idata = Some(IdataPiece::NullDescriptor);
                        } else if let Some(x) = symbol_name
                            .strip_prefix(&[import_names::NULL_THUNK_FIRST][..])
                            .and_then(|n| n.strip_suffix(import_names::NULL_THUNK_SUFFIX))
                        {
                            idata = Some(IdataPiece::NullThunk(x.to_vec()));
                        }
                    }
                    // (What the next names' lookups read, ahead: see
                    // `GlobalNames::warm`.)
                    if external % WARM_RUN == 0
                        && let Some(run) = hashes.get(external..)
                    {
                        let globals = &self.globals;
                        self.names.warm(&run[..run.len().min(WARM_RUN)], |g| {
                            u64::from(globals[g].referenced_by.is_some())
                        });
                    }
                    let hash = hashes
                        .get(external)
                        .copied()
                        .unwrap_or_else(|| turbonop_hash::name_hash(symbol_name));
                    external += 1;
                    let g = self.intern_hashed(symbol_name, hash);
                    globals[i] = Some(g);
                    self.define(g, place, &object, i, &mut kept, &name);
                }
                // An object's /INCLUDEs are wanted as the command line's are
                // (and are roots of /OPT:REF's mark); after its symbols, as
                // link.exe adds them to the names still wanted (libucrt's
                // _file.obj's __acrt_stdio_initializer is searched for after
                // its __pioinfo).
                for include in &new_includes {
                    let g = self.intern(Box::leak(include.clone().into_bytes().into_boxed_slice()));
                    if self.globals[g].referenced_by.is_none() {
                        self.globals[g].referenced_by = Referrer::file(place);
                    }
                    self.globals[g].alias_only = false;
                }
                self.config.includes.extend(new_includes);
                self.files.push(File {
                    name,
                    idata,
                    library: None,
                    member: None,
                    member_ordinal: None,
                    kind: FileKind::Object {
                        object,
                        globals,
                        kept,
                    },
                });
            }
            LoadedKind::Il { data, path } => self.add_il(name, data, path),
            LoadedKind::Import(import) => {
                let mut imp = import_names::ADDRESS_PREFIX.to_vec();
                imp.extend_from_slice(import.symbol);
                let address = self.intern(Box::leak(imp.into_boxed_slice()));
                self.define_import(address, Def::ImportAddress(place), &name);
                let thunk = (import.kind == ImportType::Code).then(|| {
                    let t = self.intern(import.symbol);
                    self.define_import(t, Def::ImportThunk(place), &name);
                    t
                });
                // /DELAYLOAD names the archive member an import came from
                // (link.exe's rule: a member named z.dll of DLL x.dll is
                // delay-loaded by /DELAYLOAD:z.dll, not x.dll); an import
                // not from a library, by its DLL.
                let delay = match self.loading_from.and_then(|_| member_name(&name)) {
                    Some(member) => self.config.is_delay_loaded(member.as_bytes()),
                    None => self.config.is_delay_loaded(import.dll),
                };
                if delay {
                    // A delay-loaded import wants no import descriptor, but
                    // the helper that loads its DLL (from delayimp.lib), as
                    // link.exe asks for it once the first one loads.
                    if !self.delay_helper_wanted {
                        self.delay_helper_wanted = true;
                        let h = self.intern(self.config.target_machine().delay_load_helper());
                        let global = &mut self.globals[h];
                        if global.referenced_by.is_none() {
                            global.referenced_by = Referrer::file(place);
                        }
                    }
                } else {
                    // An import wants its DLL's import descriptor (from its
                    // library), as link.exe's do: where that loads orders
                    // the import directory and the DLLs' names.
                    let descriptor =
                        [import_names::DESCRIPTOR_PREFIX, dll_stem(import.dll)].concat();
                    let d = self.intern(Box::leak(descriptor.into_boxed_slice()));
                    let global = &mut self.globals[d];
                    global.optional = true;
                    if global.referenced_by.is_none() {
                        global.referenced_by = Referrer::file(place);
                    }
                }
                self.files.push(File {
                    name,
                    idata: None,
                    library: None,
                    member: None,
                    member_ordinal: None,
                    kind: FileKind::Import {
                        import,
                        address,
                        thunk,
                        delay,
                    },
                });
            }
        }
    }
}
