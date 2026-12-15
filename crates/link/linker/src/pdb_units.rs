//! What each of a PDB's objects' modules is made of.
//!
//! Most are one of the link's files. The object generated for `/GL` objects
//! is several: link.exe gives each `/GL` object a module of its own, with its
//! functions and its debug information (the back end writes each one's types,
//! source files and strings in sections of its own), where the generated code
//! joined the link; and what is no one object's (the data, which the back end
//! puts together) the module `* CIL *`, after every object's.

use crate::index::{FileId, List, Place, SectionId, SymbolId, UnitId};
use crate::object::{Object, Section, SymbolKind};
use crate::resolve::{File, FileKind, GlObject, LTCG_FILE, Resolved};

/// One module's object, or a part of the generated object's.
pub struct Unit<'a> {
    /// The link's file it is, or is a part of.
    pub file: &'a File,
    /// That file's place in the link ([`Resolved::files`]), or among those
    /// of a patch.
    pub place: FileId,
    part: Part<'a>,
}

/// How much of its file a unit is.
enum Part<'a> {
    /// All of it.
    Whole,
    /// A `/GL` object's: these sections of the generated object, in order.
    Of(&'a GlObject, Vec<SectionId>),
    /// The generated object's sections no one `/GL` object gave.
    Shared(Vec<SectionId>),
}

impl<'a> Unit<'a> {
    /// All of `file`, the link's file `place`.
    pub fn whole(place: FileId, file: &'a File) -> Self {
        Self {
            file,
            place,
            part: Part::Whole,
        }
    }

    /// Its object's name in the link: what messages name it by, and its
    /// module is named for.
    pub fn name(&self) -> &'a str {
        match self.part {
            Part::Of(object, _) => &object.name,
            Part::Whole | Part::Shared(_) => &self.file.name,
        }
    }

    /// Whether its object is a library's member.
    pub fn is_member(&self) -> bool {
        match self.part {
            Part::Of(object, _) => object.library.is_some(),
            Part::Whole | Part::Shared(_) => self.file.library.is_some(),
        }
    }

    /// Its module's name and object name; `None` for an import, which has no
    /// module of its own.
    pub fn module_key(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        match (&self.part, &self.file.kind) {
            (_, FileKind::Import { .. }) => None,
            (Part::Shared(_), _) => Some((b"* CIL *".to_vec(), Vec::new())),
            (Part::Whole | Part::Of(..), _) => Some(crate::paths::module_key(self.name())),
        }
    }

    /// Its sections, by their places in `object` (its file's), in order.
    pub fn sections<'o>(&'o self, object: &'o Object) -> impl Iterator<Item = SectionId> + 'o {
        let some = match &self.part {
            Part::Whole => None,
            Part::Of(_, sections) | Part::Shared(sections) => Some(sections),
        };
        let count = some.map_or(object.sections.len(), Vec::len);
        (0..count).map(move |k| some.map_or(SectionId::new(k), |s| s[k]))
    }

    /// The first of its sections named `name`.
    pub fn section_named<'o>(&'o self, object: &'o Object, name: &[u8]) -> Option<&'o Section> {
        self.sections(object)
            .map(|s| &object.sections[s])
            .find(|s| s.name(object) == name)
    }
}

/// A link's units, in their modules' order.
pub struct Units<'a> {
    /// Each unit.
    pub list: List<UnitId, Unit<'a>>,
    /// How many come before the export object's module.
    pub before_exports: usize,
    /// For the generated object, if there is one: each of its sections'
    /// unit.
    pub of_generated: List<SectionId, UnitId>,
}

impl<'a> Units<'a> {
    /// `r`'s: its files in order, with the generated object's parts where it
    /// joined the link, and what they share last.
    pub fn of(r: &'a Resolved) -> Self {
        let mut units = Self {
            list: List::default(),
            before_exports: 0,
            of_generated: List::default(),
        };
        units.list.reserve(r.files.len() + r.ltcg_objects.len());
        let generated = (r.files.enumerate())
            .find(|(_, f)| f.name == LTCG_FILE)
            .and_then(|(g, f)| match &f.kind {
                FileKind::Object { object, .. } => Some((g, object)),
                FileKind::Import { .. } => None,
            });
        let (mut parts, mut shared) = (vec![Vec::new(); r.ltcg_objects.len()], Vec::new());
        let mut origins = List::default();
        if let Some((_, object)) = generated {
            origins = section_origins(object, &r.ltcg_origins);
            for (s, origin) in origins.enumerate() {
                origin
                    .and_then(|o| parts.get_mut(o as usize))
                    .unwrap_or(&mut shared)
                    .push(s);
            }
        }
        let count = r.files.len();
        let join = (r.ltcg_join as usize).min(count);
        let exports = (r.export_object_at as usize).min(count);
        let mut first_part = 0;
        for f in 0..=count {
            if f == exports {
                units.before_exports = units.list.len();
            }
            if let Some((g, _)) = generated
                && f == join
            {
                first_part = units.list.len();
                let objects = r.ltcg_objects.iter().zip(std::mem::take(&mut parts));
                for (object, sections) in objects {
                    units.list.push(Unit {
                        file: &r.files[g],
                        place: g,
                        part: Part::Of(object, sections),
                    });
                }
            }
            let f = FileId::new(f);
            if let Some(file) = r.files.get(f)
                && generated.is_none_or(|(g, _)| g != f)
            {
                units.list.push(Unit::whole(f, file));
            }
        }
        if let Some((g, _)) = generated {
            let last = units.list.push(Unit {
                file: &r.files[g],
                place: g,
                part: Part::Shared(shared),
            });
            units.of_generated = origins
                .into_iter()
                .map(|o| o.map_or(last, |o| UnitId::new(first_part + o as usize)))
                .collect();
        }
        units
    }
}

/// For each of the generated object's sections, the `/GL` object it came
/// from: its section symbol's (`origins`: each symbol record's).
fn section_origins(
    object: &Object,
    origins: &List<SymbolId, Option<u32>>,
) -> List<SectionId, Option<u32>> {
    let mut of = object.sections.filled(None);
    let mut seen = object.sections.filled(false);
    for (k, symbol) in object.symbols.enumerate() {
        let SymbolKind::Local { section, value: 0 } = symbol.kind else {
            continue;
        };
        let s = section;
        if symbol.aux == 0 || seen.get(s).copied().unwrap_or(true) {
            continue;
        }
        seen[s] = true;
        of[s] = origins.get(k).copied().flatten();
    }
    of
}
