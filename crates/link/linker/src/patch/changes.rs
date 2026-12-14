//! What changed since the last link: each input against its stamp, then its
//! contents; and whether a full link would still take the files the last
//! one took.

use super::last_link::{InputsNow, LastLink, LastReferences};
use super::objects::{ChangedObject, Changes, Member, key_of, read_object};
use super::removal::{Removal, removal};
use super::reshaped::{added_directives_known, compare, with_associates};
use super::walk::{NewImport, walk_the_same};
use super::{Declined, Laps};
use crate::identity::{ContentHash, NameHash, ObjectKey};
use crate::incremental::{
    LibraryLayout, ObjectReferences, Stamp, library_stamp, sections_hash, shape, stamp,
};
use crate::index::{List, SectionId};
use crate::object::{Object, Selection, SymbolKind};
use std::path::Path;

/// What changed.
pub(super) struct Found {
    /// The objects to patch in.
    pub objects: Vec<ChangedObject>,
    /// The objects whose files were written again, the same: their stamps
    /// now.
    pub same: Vec<(String, Option<Stamp>)>,
    /// The libraries that changed (by index), and their members that didn't
    /// (by key): their stamps now.
    pub libraries: Vec<(usize, Option<Stamp>)>,
    pub members_same: Vec<(ObjectKey, Option<Stamp>)>,
    /// The object no longer in the link, if there's one.
    pub removed: Option<RemovedObject>,
    /// What the library walk found, if it had to be run again.
    pub walk: Option<Walk>,
}

/// An object no longer in the link: the command line's, or a library's
/// member that the walk doesn't take now.
pub(super) struct RemovedObject {
    pub references: ObjectReferences,
    /// The names that went with it.
    pub names: Vec<NameHash>,
    /// The member's key, if it's one.
    pub member: Option<ObjectKey>,
}

/// What a library walk found: the files the last link took, but for an
/// object removed.
pub(super) struct Walk {
    /// The Rich header's entries a full link would have.
    pub rich: Vec<(u32, u32)>,
    /// Each library's layout: the names whose lookups loaded each member, as
    /// this walk found them, for the next patch.
    pub layouts: Vec<LibraryLayout>,
    /// The imports the image hasn't.
    pub new_imports: Vec<NewImport>,
}

impl Found {
    /// The imports to add.
    pub fn new_imports(&self) -> &[NewImport] {
        self.walk.as_ref().map_or(&[], |walk| &walk.new_imports)
    }
}

const NO_REFERENCES: &str = "no references of the last link";

/// What changed is found here, input by input.
struct Finding<'a> {
    last: &'a LastLink<'a>,
    found: Found,
    references: LastReferences,
    /// The names the object added defines.
    added_names: Vec<NameHash>,
    /// Whether what changed may change the library walk: the resolver itself
    /// then says, once every object is read.
    walk: bool,
    /// The names whose copy in the object removed was the image's, another
    /// object having one too: that object's key, the name.
    takeovers: Vec<(ObjectKey, NameHash)>,
}

/// Finds what changed, and the references as it has them now; why a patch can't follow, if it can't.
pub(super) fn find(
    last: &LastLink<'_>,
    laps: &mut Laps,
) -> Result<(Found, LastReferences), Declined> {
    let mut finding = Finding {
        last,
        found: Found {
            objects: Vec::new(),
            same: Vec::new(),
            libraries: Vec::new(),
            members_same: Vec::new(),
            removed: None,
            walk: None,
        },
        references: LastReferences::default(),
        added_names: Vec::new(),
        walk: false,
        takeovers: Vec::new(),
    };
    finding.object_added()?;
    finding.objects()?;
    laps.lap("inputs checked");
    finding.libraries()?;
    laps.lap("libraries checked");
    if let InputsNow::Removed(path) = &last.inputs {
        finding.object_removed(path)?;
    }
    if finding.walk {
        finding.walk_again()?;
        laps.lap("the library walk checked");
    }
    finding.successors()?;
    Ok((finding.found, finding.references))
}

/// The names that the members of `archive` are the first of, beside those of
/// the last link's library.
struct Renamed {
    /// Each member's, by its place.
    first: Vec<Vec<&'static [u8]>>,
    /// The members taken whose names changed, by place.
    taken: Vec<usize>,
}

/// A library's member that the last link took.
struct Taken {
    name: String,
    key: ObjectKey,
    ordinal: u32,
    data: &'static [u8],
    /// Its place among the members.
    at: usize,
}

impl Finding<'_> {
    /// The object added, read first: the other changed objects may refer to
    /// what it defines.
    fn object_added(&mut self) -> Result<(), Declined> {
        let Some(path) = self.last.inputs.added() else {
            return Ok(());
        };
        let object = read_object(path)?;
        added_directives_known(&object, &self.last.state)
            .map_err(|why| format!("{path}: {why}"))?;
        let key = key_of(path);
        let changes = self.reshaped(path, key, &object)?;
        self.found.objects.push(ChangedObject {
            path: path.clone(),
            key,
            member: None,
            object,
            changes,
        });
        Ok(())
    }

    /// The command line's objects whose files changed: by stamp, then by
    /// contents.
    fn objects(&mut self) -> Result<(), Declined> {
        let last = self.last;
        // (Each input's stamp read on every core: a file system's metadata
        // read for each, tens of thousands of them.)
        let stamps: Vec<Option<Stamp>> = turbonop_par::map(&last.state.inputs, 256, |(p, _)| {
            stamp(Path::new(p), last.started)
        });
        for ((path, was), now) in last.state.inputs.iter().zip(stamps) {
            if last.inputs.removed() == Some(path) || (was.is_some() && now == *was) {
                continue;
            }
            let object = read_object(path)?;
            let key = key_of(path);
            if contents_same(last, path, key, &object)? {
                self.found.same.push((path.clone(), now));
                continue;
            }
            let changes = self.changes(path, key, &object)?;
            self.found.objects.push(ChangedObject {
                path: path.clone(),
                key,
                member: None,
                object,
                changes,
            });
        }
        Ok(())
    }

    /// How `object`, whose contents changed, did.
    fn changes(
        &mut self,
        path: &str,
        key: ObjectKey,
        object: &Object,
    ) -> Result<Changes, Declined> {
        if self.last.shape(key) == Some(shape(object)) {
            Ok(Changes::default())
        } else {
            self.reshaped(path, key, object)
        }
    }

    /// How `object`, whose shape changed, did.
    fn reshaped(
        &mut self,
        path: &str,
        key: ObjectKey,
        object: &Object,
    ) -> Result<Changes, Declined> {
        let references = self.references.change(self.last);
        let references = references.ok_or_else(|| format!("{path}: its shape changed"))?;
        let now = compare(self.last, references, path, key, object, &self.added_names)?;
        self.walk |= now.walk;
        if self.last.inputs.added().is_some_and(|p| key_of(p) == key) {
            self.added_names = now.added_names;
        }
        Ok(now.changes)
    }

    /// The libraries that changed: the members the last link took read
    /// again, and those whose contents changed patched as the command line's
    /// objects are.
    fn libraries(&mut self) -> Result<(), Declined> {
        let last = self.last;
        // (Each library's stamp on many threads: a stat each of hundreds of
        // large files, 10.9 to 4.7 ms on clang's. The objects' stats, a few
        // microseconds each, gained nothing so.)
        let stamps = turbonop_par::map(&last.state.libraries, 4, |(p, _)| {
            stamp(Path::new(p), last.started)
        });
        for (i, ((path, was), now)) in last.state.libraries.iter().zip(stamps).enumerate() {
            if was.is_none() || now != *was {
                // (Never a thin library's: its members' files change without
                // it.)
                let now = now.and_then(|_| library_stamp(Path::new(path), last.started));
                self.library(i, path, now)?;
            }
        }
        Ok(())
    }

    /// Library `i`, at `path`, whose stamp is `now`. Only if its layout is
    /// the same (its members in order, and which of them each name is the
    /// first of): it resolves alike, its members taken in the same order.
    fn library(&mut self, i: usize, path: &str, now: Option<Stamp>) -> Result<(), Declined> {
        let last = self.last;
        // (A resource file has no layout.)
        let layout = last
            .state
            .layouts
            .get(i)
            .filter(|l| l.order != ContentHash::NONE);
        let layout = layout.ok_or_else(|| format!("{path} changed"))?;
        let data = crate::inputs::read(Path::new(path)).map_err(|e| format!("{path}: {e}"))?;
        let archive =
            turbonop_archive::Archive::parse(data).map_err(|e| format!("{path}: {e:?}"))?;
        let library = crate::n32(i);
        let (taken, renamed) = self.members(path, library, &archive, layout)?;
        // (Each one parsed and hashed, on every core.)
        let read = turbonop_par::map(&taken, 1, |m: &Taken| -> Result<_, Declined> {
            let name = &m.name;
            let object = Object::parse(m.data).map_err(|e| format!("{name}: {e:?}"))?;
            let same = contents_same(last, name, m.key, &object)?;
            Ok((!same).then_some(object))
        });
        for (member, object) in taken.into_iter().zip(read) {
            match object? {
                Some(object) => self.member(library, member, object, &archive, &renamed)?,
                None => self.found.members_same.push((member.key, now)),
            }
        }
        self.found.libraries.push((i, now));
        Ok(())
    }

    /// The members of `archive` (at `path`, the library `library`) that the
    /// last link took, if it would find them as it did in `layout`.
    fn members(
        &mut self,
        path: &str,
        library: u32,
        archive: &turbonop_archive::Archive<'static>,
        layout: &LibraryLayout,
    ) -> Result<(Vec<Taken>, Renamed), Declined> {
        let last = self.last;
        let now = crate::incremental::library_layout(archive);
        // (Its members in another order are the same layout, unless they
        // share names: their identities, and the state's keys, follow it.)
        if now.order != layout.order {
            return Err(format!("{path}: its members changed").into());
        }
        // (A member it had gone: if the last link didn't take it, no lookup
        // found it, and the walk is the same; else it's an object removed.
        // The resolver checks which, and the layouts are its.)
        let mut names = layout.names.iter();
        self.walk |= names.any(|&(identity, _)| now.names_of(identity).is_none());
        let mut renamed = Renamed {
            first: crate::incremental::first_names(archive),
            taken: Vec::new(),
        };
        let ordinals = crate::resolve::member_ordinals(archive);
        let mut taken = Vec::new();
        for (at, m) in archive.files().enumerate() {
            let name = format!("{path}({})", String::from_utf8_lossy(&m.name));
            let ordinal = ordinals.get(&m.header_offset).copied().unwrap_or(0);
            let key = crate::incremental::key_of(&name, Some(library), Some(ordinal));
            let was_taken = last.contents(key).is_some();
            let identity = crate::incremental::member_identity(&m.name, ordinal);
            // (Members whose names in the symbol table changed: one the last
            // link didn't take may name nothing the image has (else a link
            // might take it now); one it took may be the first of none the
            // image has that it didn't define (see `member`). And each name
            // whose lookup loaded a member the first of that member still:
            // each lookup finds what it found.)
            if layout.names_of(identity) != now.names_of(identity) {
                let first = &renamed.first[at];
                let found_elsewhere = first.iter().any(|n| {
                    let name = NameHash::of(&[n]);
                    let found = layout.found_by.binary_search_by_key(&name, |f| f.0);
                    found.is_ok_and(|f| layout.found_by[f].1 != identity)
                });
                if found_elsewhere {
                    return Err(format!(
                        "{name}: it's now the first of a name whose lookup loaded another member"
                    )
                    .into());
                }
                if was_taken {
                    renamed.taken.push(at);
                } else if first.iter().any(|n| last.symbols.place(n).is_some()) {
                    return Err(
                        format!("{name}: a member not taken names what the image has").into(),
                    );
                }
            }
            if was_taken {
                // (A thin library's member from its own file.)
                let data = crate::resolve::member_bytes(archive, path, &m)
                    .map_err(|e| format!("{name}: {}", e.message))?;
                taken.push(Taken {
                    name,
                    key,
                    ordinal,
                    data,
                    at,
                });
            }
        }
        Ok((taken, renamed))
    }

    /// A member of `archive` (the library `library`) whose contents changed.
    fn member(
        &mut self,
        library: u32,
        member: Taken,
        object: Object,
        archive: &turbonop_archive::Archive<'static>,
        renamed: &Renamed,
    ) -> Result<(), Declined> {
        let Taken {
            name,
            key,
            ordinal,
            at,
            ..
        } = member;
        // (Which of the PDB's modules is its, or which of its sections'
        // places, two members of one name don't say.)
        let named = archive.files().nth(at).map(|m| m.name);
        let alike = archive.files().filter(|m| Some(&m.name) == named.as_ref());
        if alike.count() > 1 {
            return Err(format!("{name}: changed, one of several members of its name").into());
        }
        let changes = self.changes(&name, key, &object)?;
        // (Its names in the symbol table changed: each one new to it a name
        // the image hasn't, which no other object defines. Its shape the
        // same, it defines what it did.)
        if renamed.taken.contains(&at)
            && let Some(before) = changes.defined_before.as_deref()
            && renamed.first[at].iter().any(|n| {
                before.binary_search(&NameHash::of(&[n])).is_err()
                    && self.last.symbols.place(n).is_some()
            })
        {
            return Err(format!("{name}: it's the first of a name the image has").into());
        }
        self.found.objects.push(ChangedObject {
            path: name,
            key,
            member: Some(Member { library, ordinal }),
            object,
            changes,
        });
        Ok(())
    }

    /// The command line's object at `path` removed: patched if nothing left
    /// refers to what it defined, nothing it alone pulled in from a library
    /// loses its reason to be there, and its sections are plain code or
    /// data, or pieces of initializer tables (their slots made null).
    fn object_removed(&mut self, path: &str) -> Result<(), Declined> {
        let objects = crate::n32(self.last.state.inputs.len());
        let references = self.references.change(self.last);
        let references = references.ok_or(NO_REFERENCES)?;
        let removal = removal(references, key_of(path), path, objects)?;
        self.removed(removal, None);
        // (Its imports, and the members it alone pulled in: the walk must be
        // the same without it.)
        self.walk = true;
        Ok(())
    }

    fn removed(&mut self, removal: Removal, member: Option<ObjectKey>) {
        self.takeovers = removal.takeovers;
        self.found.removed = Some(RemovedObject {
            references: removal.gone,
            names: removal.names_gone,
            member,
        });
    }

    /// Has the resolver itself say whether a full link takes the files the
    /// last one took. A library's member it no longer takes, the rest the
    /// same, is removed, as the command line's object is.
    fn walk_again(&mut self) -> Result<(), Declined> {
        let last = self.last;
        let references = self.references.get(last).ok_or(NO_REFERENCES)?;
        let mut objects: Vec<(u32, ObjectKey)> = references
            .objects
            .iter()
            .map(|o| (o.order, o.key))
            .collect();
        objects.sort_unstable();
        let objects: Vec<ObjectKey> = objects.into_iter().map(|o| o.1).collect();
        let dlls = super::image::import_dlls(last.image, &last.state)?;
        let (walked, new_imports, gone) = walk_the_same(last.config, &objects, &dlls)?;
        if let [key] = gone[..]
            && self.found.removed.is_none()
            && last.inputs.added().is_none()
        {
            let objects = crate::n32(last.state.inputs.len());
            let references = self.references.change(last);
            let references = references.ok_or(NO_REFERENCES)?;
            let removal = removal(references, key, "a library member no longer taken", objects)?;
            if removal.gone.order < objects {
                return Err("the walk no longer takes a command line's object".into());
            }
            self.removed(removal, Some(key));
        } else if !gone.is_empty() {
            let besides = match (&self.found.removed, last.inputs.added()) {
                (Some(_), _) => ", with an object removed",
                (None, Some(_)) => ", with an object added",
                (None, None) => "",
            };
            return Err(format!(
                "the library walk no longer takes members ({}{besides})",
                gone.len()
            )
            .into());
        }
        self.found.walk = Some(Walk {
            rich: crate::rich::entries(&walked, None),
            layouts: crate::incremental::library_layouts(&walked),
            new_imports,
        });
        Ok(())
    }

    /// The objects whose copies take over from the object removed: each read
    /// again, those copies' sections (and the associative ones with them)
    /// added, as a changed object's are; its kept bits, and the references',
    /// theirs now.
    fn successors(&mut self) -> Result<(), Declined> {
        let takeovers = std::mem::take(&mut self.takeovers);
        let mut successors: Vec<ObjectKey> = takeovers.iter().map(|t| t.0).collect();
        successors.sort_unstable();
        successors.dedup();
        for key in successors {
            if self.found.objects.iter().any(|r| r.key == key) {
                return Err("a removed object's copy would take over in a changed object".into());
            }
            let path = self.last.path_of(key);
            let path =
                path.ok_or("a removed object's copy would take over in an object unknown")?;
            let object = read_object(path)?;
            let names = takeovers.iter().filter(|t| t.0 == key).map(|t| t.1);
            let now_kept = sections_of_copies(path, &object, &names.collect::<Vec<_>>())?;
            let (added, kept) = self.keep(path, key, &object, &now_kept)?;
            self.found.objects.push(ChangedObject {
                path: path.to_owned(),
                key,
                member: None,
                object,
                changes: Changes {
                    added,
                    kept: Some(kept),
                    ..Changes::default()
                },
            });
        }
        Ok(())
    }

    /// Keeps the sections `now_kept` of `object` (`path`, its key `key`),
    /// which are as they were: those the last link didn't (by index), and
    /// each one's kept bit now.
    fn keep(
        &mut self,
        path: &str,
        key: ObjectKey,
        object: &Object,
        now_kept: &List<SectionId, bool>,
    ) -> Result<(Vec<SectionId>, Vec<u8>), Declined> {
        let references = self.references.change(self.last);
        let references = references.ok_or(NO_REFERENCES)?;
        let i = references.index_of(key);
        let i = i.ok_or_else(|| format!("{path}: not in the references"))?;
        let was = &mut references.objects[i];
        let (mut added, mut kept) = (Vec::new(), Vec::new());
        let sections = crate::incremental::section_identities(path, object);
        for ((s, id), &now) in sections.enumerate().zip(now_kept) {
            let j = was
                .sections
                .binary_search_by_key(id, |x| x.0)
                .map_err(|_| format!("{path}: changed since the last link"))?;
            let before = was.kept.get(j).copied().unwrap_or(true);
            if now && !before {
                added.push(s);
                if let Some(x) = was.kept.get_mut(j) {
                    *x = true;
                }
            }
            kept.push(u8::from(before || now));
        }
        Ok((added, kept))
    }
}

/// Whether `object` (`name`, its key `key`) is what the last link had.
fn contents_same(
    last: &LastLink<'_>,
    name: &str,
    key: ObjectKey,
    object: &Object,
) -> Result<bool, Declined> {
    let kept = last.kept(key);
    let kept = kept.ok_or_else(|| format!("{name}: not in the state"))?;
    let now = ContentHash::of(&[&sections_hash(object).to_le_bytes(), kept]);
    Ok(last.contents(key) == Some(now))
}

/// Which sections of `object` (`path`) are its copies of `names`, and those
/// associated with them; declines if one isn't a copy that may stand for
/// another's.
fn sections_of_copies(
    path: &str,
    object: &Object,
    names: &[NameHash],
) -> Result<List<SectionId, bool>, Declined> {
    let mut copies = object.sections.filled(false);
    for sym in &object.symbols {
        let SymbolKind::Defined { section, .. } = sym.kind else {
            continue;
        };
        let Some(sec) = object.sections.get(section) else {
            continue;
        };
        if !names.contains(&NameHash::of(&[sym.name(object)])) {
            continue;
        }
        if !matches!(
            sec.comdat,
            Some(Selection::Any | Selection::SameSize | Selection::ExactMatch)
        ) {
            return Err(format!(
                "{path}: its copy would take over, but it isn't an ANY, SAME_SIZE or EXACT_MATCH COMDAT"
            )
            .into());
        }
        copies[section] = true;
    }
    with_associates(object, &mut copies);
    Ok(copies)
}
