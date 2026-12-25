//! The names a report shows, with those the linker knows them by.

use std::collections::{HashMap, HashSet};

use serde::Serialize;
use turbonop_program::maps::{Counting, Files};
use turbonop_program_model::linkage::LinkageNames;
use turbonop_size::rangemap::Label;
use turbonop_size::sources::Source;

use super::{Images, Noted, Reader};
use crate::{Error, Session};

/// Each symbol whose shown name isn't its mangled one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MangledNames {
    /// Them, a name once.
    pub names: Vec<MangledName>,
}

/// A symbol's two names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MangledName {
    /// As the `symbols` source shows it: demangled, shortened.
    pub name: String,
    /// As the linker knows it (the first symbol's of the name).
    pub mangled: String,
}

/// The mangled names of an image's symbols. For ELF, Mach-O, and
/// WebAssembly, the `symbols` and `rawsymbols` sources' labels where they
/// start together; for a PE image, what the linker calls what is at each
/// function's or datum's address ([`LinkageNames`]).
///
/// # Errors
///
/// If the image or its debug information can't be read, or `session` was
/// cancelled.
pub fn mangled_names(session: &Session, images: &Images<'_>) -> Result<Noted<MangledNames>, Error> {
    session.check()?;
    let path = images.image.image;
    let mut notes = Vec::new();
    let mut names: Vec<MangledName> = Vec::new();
    let data = turbonop_member::open(path).map_err(turbonop_program::Error::io(path))?;
    if data.starts_with(b"MZ") {
        let opened = session.open(path, images.image.debug)?;
        let program = opened.program()?;
        let symbols = program.symbols()?;
        let linkage = LinkageNames::read(&program.image, &program.debug);
        let mangled = linkage.of(symbols);
        // (An exception table's name says what it is of: no name of its own.)
        let own = symbols
            .iter()
            .filter(|s| !s.folded && s.kind.prefix().is_none());
        for s in own {
            if let Some(mangled) = mangled.get(&s.addr).filter(|m| **m != s.name) {
                names.push(MangledName {
                    name: s.name.clone(),
                    mangled: (*mangled).to_string(),
                });
            }
        }
    } else {
        // (The names of what a strip would remove too.)
        let whole = Images {
            counting: Counting::default(),
            ..*images
        };
        let mut reader = Reader::new(session, &whole);
        let sources = [Source::Symbols.into(), Source::RawSymbols.into()];
        let files = Files {
            map: None,
            ..images.image
        };
        let maps = reader.maps(&files, &sources)?;
        notes = reader.notes;
        if let [(_, shown), (_, raw)] = &maps.sources[..] {
            let mut at: HashMap<u64, Label> = HashMap::new();
            for e in shown.vm.iter() {
                at.entry(e.start).or_insert(e.label);
            }
            for e in raw.vm.iter() {
                let Some(&label) = at.get(&e.start) else {
                    continue;
                };
                let (name, mangled) = (maps.labels.name(label), maps.labels.name(e.label));
                if name != mangled && !mangled.starts_with('[') {
                    names.push(MangledName {
                        name: name.to_string(),
                        mangled: mangled.to_string(),
                    });
                }
            }
        }
    }
    let mut seen = HashSet::new();
    names.retain(|n| seen.insert(n.name.clone()));
    Ok(Noted {
        answer: MangledNames { names },
        notes,
    })
}
