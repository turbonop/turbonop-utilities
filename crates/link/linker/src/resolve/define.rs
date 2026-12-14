//! A symbol's definitions: the first one, another, and which COMDAT is kept.

use super::Linker;
use super::code_generation::LTCG_FILE;
use super::file::{File, FileKind, parents_kept};
use super::global::{COMMAND_LINE, Def};
use super::names::shown_symbol;
use crate::diagnostic::{Code, Diagnostic, shown_name};
use crate::object::{Choice, ComdatCopy, Object, Selection, SymbolKind};

impl Linker {
    /// Defines global `g` as an import: over a common and an alias, as
    /// link.exe does; a duplicate where something else defines it.
    pub fn define_import(&mut self, g: u32, def: Def, file: &str) {
        let global = &mut self.globals[g as usize];
        match global.def {
            Def::Undefined
            | Def::Dropped
            | Def::Synthetic(_)
            | Def::Common { .. }
            | Def::Alias(_) => global.def = def,
            _ => self.duplicate(g, file),
        }
    }

    /// Resolves symbol `i` of `object` (file `place`), global `g`.
    // (The object's parts it needs are passed apart: `object` is being
    // added, not yet one of `self`'s files.)
    pub fn define(
        &mut self,
        g: u32,
        place: u32,
        object: &Object,
        i: usize,
        kept: &mut [bool],
        file_name: &str,
    ) {
        let s = &object.symbols[i];
        let global = &mut self.globals[g as usize];
        // (No file, or only the command line.)
        if global.referenced_by >= COMMAND_LINE {
            global.referenced_by = place;
        }
        global.alias_only = false;
        match s.kind {
            SymbolKind::Undefined => {}
            SymbolKind::Weak { default, search } => {
                // The first weak external of the name, but a regular one
                // over an anti-dependency (`IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY`,
                // 4), as link.exe takes them.
                let replaces = match global.weak {
                    None => true,
                    Some((_, _, old)) => old == 4 && search != 4,
                };
                if replaces {
                    global.weak = Some((place, default, search));
                }
            }
            SymbolKind::Common(size) => match global.def {
                Def::Undefined | Def::Dropped | Def::Synthetic(_) => {
                    global.def = Def::Common { file: place, size };
                    self.commons.push(g);
                }
                // (The first file's still, its place in .bss that file's.)
                Def::Common { file, size: old } if size > old => {
                    global.def = Def::Common { file, size };
                }
                _ => {}
            },
            SymbolKind::Absolute(v) => match global.def {
                Def::Undefined
                | Def::Dropped
                | Def::Synthetic(_)
                | Def::Common { .. }
                | Def::Alias(_) => {
                    global.def = Def::Absolute(u64::from(v));
                }
                Def::Absolute(old) if old == u64::from(v) => {}
                _ => self.duplicate(g, file_name),
            },
            SymbolKind::Defined { section, value } => {
                let comdat = object.sections[section as usize].comdat;
                let leader = object.comdat_leaders[section as usize] == crate::n32(i);
                let follows_leader = comdat.is_some() && !leader;
                // (A section associated with one dropped is dropped too. Its
                // symbols, and the others of a COMDAT dropped, are still
                // definitions, as link.exe takes them: the image's base.)
                if follows_leader && !parents_kept(object, kept, section) {
                    kept[section as usize] = false;
                }
                let new = Def::Section {
                    file: place,
                    section,
                    value,
                };
                match global.def {
                    Def::Undefined
                    | Def::Dropped
                    | Def::Synthetic(_)
                    | Def::Common { .. }
                    | Def::Alias(_) => {
                        global.def = new;
                        global.follows_leader = follows_leader;
                    }
                    Def::Section {
                        file,
                        section: other,
                        ..
                    } => {
                        let defined_follows = global.follows_leader;
                        let defined = self.section_of(file, other);
                        let defined =
                            defined.and_then(|s| s.comdat.map(|c| (c, s.checksum, s.size)));
                        match (comdat, defined) {
                            (
                                Some(selection),
                                Some((defined_selection, defined_checksum, other_size)),
                            ) => {
                                let crate::object::Section { checksum, size, .. } =
                                    object.sections[section as usize];
                                // The code generated for /GL objects replaces
                                // a native object's copy of its COMDATs,
                                // unless that copy is a "largest" one at
                                // least as large (as link.exe keeps the
                                // generated copy of what it rooted for a
                                // native copy that came first: llvm-min-
                                // tblgen's _Xlen_string and its kind, of
                                // Process.cpp's object; but the CRT's
                                // exception vtable, larger in llvm-min-tblgen
                                // and the same size in a C++ program's).
                                let generated = file_name == LTCG_FILE
                                    && self
                                        .files
                                        .get(file as usize)
                                        .is_some_and(|f| f.name != LTCG_FILE);
                                if generated && follows_leader {
                                    // (With its section, as that was chosen.)
                                    if kept[section as usize] {
                                        self.globals[g as usize].def = new;
                                        self.globals[g as usize].follows_leader = true;
                                    }
                                    return;
                                }
                                if generated
                                    && !(selection == Selection::Largest && other_size >= size)
                                {
                                    self.discard(file, other);
                                    self.globals[g as usize].def = new;
                                    self.globals[g as usize].follows_leader = false;
                                    return;
                                }
                                if defined_follows {
                                    self.duplicate(g, file_name);
                                    return;
                                }
                                // (Another symbol of a COMDAT, where the name
                                // leads one: the first stays, as link.exe has
                                // it.)
                                if !leader {
                                    return;
                                }
                                let first = ComdatCopy {
                                    selection: defined_selection,
                                    checksum: defined_checksum,
                                    size: other_size,
                                };
                                match first.choose(ComdatCopy {
                                    selection,
                                    checksum,
                                    size,
                                }) {
                                    Choice::First => kept[section as usize] = false,
                                    Choice::Later => {
                                        self.discard(file, other);
                                        self.globals[g as usize].def = new;
                                    }
                                    Choice::Duplicate => {
                                        self.duplicate(g, file_name);
                                        kept[section as usize] = false;
                                    }
                                    Choice::Invalid => self.errors.push(
                                        Diagnostic::error(
                                            Code::UNKNOWN_SELECTION,
                                            format!(
                                                "unknown kind of COMDAT: section {:#x}",
                                                section + 1
                                            ),
                                        )
                                        .about(file_name),
                                    ),
                                }
                            }
                            _ => self.duplicate(g, file_name),
                        }
                    }
                    _ => self.duplicate(g, file_name),
                }
            }
            SymbolKind::Local { .. } | SymbolKind::Aux | SymbolKind::Other => {}
        }
    }

    fn section_of(&self, file: u32, section: u32) -> Option<&crate::object::Section> {
        match &self.files.get(file as usize)?.kind {
            FileKind::Object { object, .. } => object.sections.get(section as usize),
            FileKind::Import { .. } => None,
        }
    }

    /// Drops section `section` of file `file`, and the sections associated
    /// with it: another copy of it is kept.
    fn discard(&mut self, file: u32, section: u32) {
        let Some(File {
            kind: FileKind::Object { object, kept, .. },
            ..
        }) = self.files.get_mut(file as usize)
        else {
            return;
        };
        // (Each associated section comes after its parent: LNK1243.)
        kept[section as usize] = false;
        for (s, other) in object.sections.iter().enumerate().skip(section as usize) {
            if let Some(Selection::Associative(parent)) = other.comdat
                && parent >= section
                && !kept[parent as usize]
            {
                kept[s] = false;
            }
        }
    }

    fn duplicate(&mut self, g: u32, file: &str) {
        // (link.exe has stopped at a fatal error.)
        if self.errors.last().is_some_and(Diagnostic::is_fatal) {
            return;
        }
        let name = shown_symbol(&String::from_utf8_lossy(self.globals[g as usize].name));
        let first = match self.globals[g as usize].def {
            Def::Section { file, .. }
            | Def::Common { file, .. }
            | Def::ImportAddress(file)
            | Def::ImportThunk(file) => self.files.get(file as usize).map(|f| shown_name(&f.name)),
            _ => None,
        };
        let message = match first {
            Some(f) => format!("{name} is also defined in {f}"),
            None => format!("{name} defined more than once"),
        };
        // (With /FORCE:MULTIPLE, link.exe's warning; the image is made,
        // LNK4088 says.)
        if self.config.force_multiple {
            self.forced = true;
            self.errors.push(
                Diagnostic::warning(
                    Code::DUPLICATE_IGNORED,
                    format!("{message}; the first definition is used"),
                )
                .about(file),
            );
            return;
        }
        self.errors
            .push(Diagnostic::error(Code::DUPLICATE_SYMBOL, message).about(file));
    }
}
