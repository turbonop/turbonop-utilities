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
//! The back end's code-generation switches are `-GA` or `-GD`, and
//! `-ThrowingNew`. There is no incremental LTCG, and no PGO.

mod lists;

use crate::coff_records::{SECTION_HEADER, Section, Strings};
use crate::diagnostic::{Code, Diagnostic};
use crate::index::{FileId, List, Place, SectionId};
use crate::object::scn;
use std::path::{Path, PathBuf};

use turbonop_c2::{Backend, Events, IlObject, Public, PublicKind, Token};
use turbonop_coff::raw::{BigObjHeader, NAME_SIZE, SectionAuxiliary, SymbolEx};
use turbonop_coff::{ComdatSelection, StorageClass};
use turbonop_core::as_bytes;
use turbonop_hash::Map;

use crate::config::Config;
use crate::resolve::{GeneratedCode, Ltcg, LtcgView};
use lists::lists;

/// Where the back end is: `/TURBONOP:c2=<path>`, else `c2.dll` beside the
/// `link.exe` (or `cl.exe`) found on `PATH`.
pub fn find_backend(config: &Config) -> Option<PathBuf> {
    if let Some(path) = &config.turbonop.c2 {
        return Some(path.clone());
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
    let mut switches: Vec<&str> = (config.back_end_switches.iter())
        .map(String::as_str)
        .collect();
    if config.gc_sections() {
        switches.push("-optref");
    }
    if config.guard_cf || config.guard_ehcont {
        switches.push("-guardcompat4");
    }
    if config.debug != crate::config::Debug::None {
        switches.push("-msilDebug");
    }
    switches
}

/// A `/GL` object the back end opened, as the link has it.
struct Opened {
    /// Its file in the link (its stand-in's).
    place: FileId,
    /// Its publics and directives.
    object: IlObject,
    /// Its definitions (indices into its publics), in its stand-in's order:
    /// section `i + 1` (0-based) is definition `i`'s.
    definitions: Vec<usize>,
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

/// `bytes`, kept for the rest of the link (as the link's inputs are).
fn leak(bytes: Vec<u8>) -> &'static [u8] {
    Box::leak(bytes.into_boxed_slice())
}

impl Ltcg for Host {
    fn open(
        &mut self,
        config: &Config,
        place: FileId,
        path: &Path,
        offset: u64,
        data: &'static [u8],
    ) -> Result<&'static [u8], String> {
        if self.backend.is_none() {
            let c2 = find_backend(config).ok_or(
                "link-time code generation needs the compiler's back end, c2.dll: not found (give /TURBONOP:c2=<path>, or run from a Visual C++ developer prompt)",
            )?;
            let events = Events {
                // (As it comes, as link.exe shows it.)
                message: crate::say,
                fatal: end_of_the_link,
            };
            let backend = Backend::load(&c2, &init_switches(config), events);
            self.backend = Some(backend.map_err(|e| e.to_string())?);
        }
        let backend = self.backend.as_mut().ok_or("no back end")?;
        let too_big = || format!("{}: too big for the back end", path.display());
        let offset = u32::try_from(offset).map_err(|_| too_big())?;
        let size = u32::try_from(data.len()).map_err(|_| too_big())?;
        // (link.exe gives the machine once it knows it: after the link's
        // first file, or with /MACHINE.)
        let machine_known = place != FileId::new(0) || config.machine.is_some();
        let object = backend
            .open(path, offset, size, machine_known)
            .map_err(|e| e.to_string())?;
        let definitions = (0..object.publics.len())
            .filter(|&i| is_definition(object.publics[i].kind))
            .collect();
        let bytes = leak(stand_in(&object).ok_or_else(too_big)?);
        self.opened.push(Opened {
            place,
            object,
            definitions,
        });
        Ok(bytes)
    }

    fn generate(&mut self, link: &LtcgView<'_>) -> Result<GeneratedCode, Vec<Diagnostic>> {
        let failed = |m: String| vec![Diagnostic::error(Code::CODE_GENERATION_FAILED, m)];
        let lists = lists(&self.opened, link);
        let backend = self
            .backend
            .as_mut()
            .ok_or_else(|| failed("no back end".into()))?;
        // (-ThrowingNew when a loaded object asked for it, as the CRT's
        // operator new does with its /THROWINGNEW directive: then a
        // program's `new` never returns null.)
        let mut switches: Vec<&str> = vec![if link.config.dll { "-GD" } else { "-GA" }];
        if link.config.throwing_new {
            switches.push("-ThrowingNew");
        }
        // (Said where link.exe says it, on the link's output; with
        // /LTCG:STATUS too: its progress meter isn't drawn.)
        crate::say("Compiling the /GL objects");
        let error = |e: turbonop_c2::Error| failed(e.to_string());
        let mut generated = backend.generate(&switches, &lists).map_err(error)?;
        crate::say("Compiled the /GL objects");
        if let Some(path) = &link.config.turbonop.ltcg_keep_raw {
            // (The generated object as the back end gives it, before its
            // sections are put in link.exe's order: for study.)
            let _ = std::fs::write(path, generated.to_coff().map_err(error)?);
        }
        generated.put_in_link_order();
        let coff = generated.to_coff().map_err(error)?;
        if let Some(path) = &link.config.turbonop.ltcg_keep {
            // (The generated object, kept for study.)
            let _ = std::fs::write(path, &coff);
        }
        let mut address_taken = List::from(vec![false; generated.sections.len()]);
        for &number in &generated.address_taken {
            let section = number.checked_sub(1).map(SectionId::from_raw);
            if let Some(taken) = section.and_then(|s| address_taken.get_mut(s)) {
                *taken = true;
            }
        }
        let place: Map<Token, FileId> = self
            .opened
            .iter()
            .map(|opened| (opened.object.token, opened.place))
            .collect();
        let places = generated
            .files()
            .map(|token| place.get(&token).copied())
            .collect();
        Ok(GeneratedCode {
            coff: leak(coff),
            places,
            address_taken,
        })
    }
}

/// The back end said an error that ends the link: it ends here, as
/// link.exe's does.
fn end_of_the_link() -> ! {
    let error = Diagnostic::error(Code::CODE_GENERATION_FAILED, "no code was generated");
    crate::say(&error.line());
    std::process::exit(error.exit_code())
}

/// Whether a public of kind `kind` is a definition its stand-in has: an
/// external definition or data.
fn is_definition(kind: PublicKind) -> bool {
    matches!(kind, PublicKind::Definition | PublicKind::Data)
}

/// The name of each definition's section in a stand-in: code's, as the
/// compiler names it. (The sections are empty.)
const STAND_IN_SECTION: &[u8; NAME_SIZE] = b".text$mn";

/// The alignment of each definition's section in a stand-in: a function's
/// on x64, as the compiler gives it.
const STAND_IN_ALIGNMENT: u32 = 16;

/// A COFF object standing in for a `/GL` object during the first
/// resolution: its directives, each definition in a section of its own (a
/// COMDAT as the IL's is), each reference undefined. (A `/bigobj` object's
/// form, whose section numbers are 32 bits: one object's definitions can be
/// more than 16 bits number.) `None` if it would be larger than 4 GB.
pub fn stand_in(object: &IlObject) -> Option<Vec<u8>> {
    let definitions: Vec<&Public> = object
        .publics
        .iter()
        .filter(|public| is_definition(public.kind))
        .collect();
    let references: Vec<&Public> = object
        .publics
        .iter()
        .filter(|public| public.kind == PublicKind::Reference)
        .collect();
    let section_count = 1 + definitions.len();
    let mut strings = Strings::new();
    let mut symbols: Vec<u8> = Vec::new();
    let push_symbol = |name: [u8; NAME_SIZE],
                       section: usize,
                       class: StorageClass,
                       auxiliary_count: u8,
                       out: &mut Vec<u8>| {
        out.extend_from_slice(as_bytes(&SymbolEx {
            name,
            value: 0.into(),
            section_number: i32::try_from(section).unwrap_or(i32::MAX).into(),
            kind: 0.into(),
            storage_class: class.0,
            number_of_aux_symbols: auxiliary_count,
        }));
    };
    // The directives' section, then one per definition (its section symbol
    // and its definition).
    let mut headers = Vec::new();
    let headers_size = size_of::<BigObjHeader>() + SECTION_HEADER * section_count;
    let header =
        |name: &[u8; NAME_SIZE], size: u32, at: u32, characteristics: u32, out: &mut Vec<u8>| {
            Section {
                name: *name,
                size,
                at,
                relocations_at: 0,
                relocations: 0,
                characteristics,
            }
            .write(out);
        };
    header(
        b".drectve",
        u32::try_from(object.directives.len()).ok()?,
        u32::try_from(headers_size).ok()?,
        scn::LNK_INFO | scn::LNK_REMOVE | scn::aligned(1),
        &mut headers,
    );
    for (index, definition) in definitions.iter().enumerate() {
        // (Numbered from 1, after the directives' section.)
        let section = index + 2;
        let characteristics = if definition.comdat.is_some() {
            scn::CODE | scn::LNK_COMDAT | scn::aligned(STAND_IN_ALIGNMENT)
        } else {
            scn::CODE | scn::aligned(STAND_IN_ALIGNMENT)
        };
        header(STAND_IN_SECTION, 0, 0, characteristics, &mut headers);
        if let Some(selection) = definition.comdat {
            push_symbol(
                strings.name(STAND_IN_SECTION),
                section,
                StorageClass::STATIC,
                1,
                &mut symbols,
            );
            // (No selection, or an associative section's, which names
            // another section that the stand-in hasn't: any copy.)
            let selection = match selection {
                ComdatSelection(0) | ComdatSelection::ASSOCIATIVE => ComdatSelection::ANY,
                other => other,
            };
            symbols.extend_from_slice(as_bytes(&SectionAuxiliary {
                length: 0.into(),
                number_of_relocations: 0.into(),
                number_of_linenumbers: 0.into(),
                checksum: 0.into(),
                number: 0.into(),
                selection: selection.0,
                reserved: 0,
                high_number: 0.into(),
                unused: [0; 2],
            }));
        }
        push_symbol(
            strings.name(&definition.name),
            section,
            StorageClass::EXTERNAL,
            0,
            &mut symbols,
        );
    }
    for reference in &references {
        push_symbol(
            strings.name(&reference.name),
            0,
            StorageClass::EXTERNAL,
            0,
            &mut symbols,
        );
    }
    let strings = strings.finish()?;
    let symbols_at = headers_size + object.directives.len();
    let mut file = Vec::with_capacity(symbols_at + symbols.len() + strings.len());
    file.extend_from_slice(as_bytes(&BigObjHeader {
        sig1: turbonop_coff::ANONYMOUS_SIG1.into(),
        sig2: turbonop_coff::ANONYMOUS_SIG2.into(),
        version: turbonop_coff::BIGOBJ_VERSION.into(),
        machine: turbonop_coff::Machine::AMD64.0.into(),
        time_date_stamp: 0.into(),
        class_id: turbonop_coff::BIGOBJ_CLASS_ID,
        size_of_data: 0.into(),
        flags: 0.into(),
        meta_data_size: 0.into(),
        meta_data_offset: 0.into(),
        number_of_sections: u32::try_from(section_count).ok()?.into(),
        pointer_to_symbol_table: u32::try_from(symbols_at).ok()?.into(),
        number_of_symbols: u32::try_from(symbols.len() / size_of::<SymbolEx>())
            .ok()?
            .into(),
    }));
    file.extend_from_slice(&headers);
    file.extend_from_slice(&object.directives);
    file.extend_from_slice(&symbols);
    file.extend_from_slice(&strings);
    Some(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::{Object, SymbolKind};
    use turbonop_c2::Handle;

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
            handle: Handle::NONE,
            comdat,
            references: Vec::new(),
            size: 0,
            default: None,
        };
        // (More than 16 bits number: 65,535.)
        for n in [3usize, 40_000, 70_000] {
            let mut publics = vec![public("reference".to_owned(), PublicKind::Reference, None)];
            publics.extend((0..n).map(|i| {
                // (Any; and associative, whose other section isn't here.)
                let comdat = (i % 2 == 1).then_some(if i % 4 == 1 {
                    ComdatSelection::ANY
                } else {
                    ComdatSelection::ASSOCIATIVE
                });
                public(format!("definition{i}"), PublicKind::Definition, comdat)
            }));
            let bytes = leak(
                stand_in(&IlObject {
                    publics,
                    directives: b"/INCLUDE:x".to_vec(),
                    token: Token::NONE,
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
                        assert_eq!(section.index(), 1 + next);
                        let comdat = object.sections[section].comdat;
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
