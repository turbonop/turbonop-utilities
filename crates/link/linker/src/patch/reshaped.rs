//! How an object whose shape changed differs from the last link's, and
//! whether a patch can follow.
//!
//! An object laid out as it was that refers to other names is patched if
//! every name it refers to is in the last image (resolved as it is), and no
//! name a library's member defines is referred to anew or no longer (a full
//! link would pull in its members, imports too, in another order). Under
//! `/OPT:REF` too: what a patch leaves unreferenced stays (as an incremental
//! link may keep it); what it refers to anew that the last link left out
//! isn't in the image, and declines (a pinned relink brings it back).

use super::Declined;
use super::image::import_dlls;
use super::last_link::LastLink;
use super::objects::{Changes, RemovedInitializer, key_of};
use super::walk::listed_by;
use crate::identity::{ContentHash, ContributionId, NameHash, ObjectKey};
use crate::incremental::{ObjectReferences, References, State, intersect};
use crate::index::{List, SectionId};
use crate::layout::Target;
use crate::object::{DefinedSymbols, Object, Selection, SymbolKind, scn};
use crate::options::LinkOption;
use std::path::Path;

/// A changed object of another shape than the last link's.
pub(super) struct Reshaped {
    pub changes: Changes,
    /// Whether its references may change the library walk: the members
    /// taken, their order, the DLLs' order.
    pub walk: bool,
    /// If it's the object added: the names it defines, its discarded
    /// COMDATs' aside. The other changed objects may refer to them, as they
    /// do in a full link.
    pub added_names: Vec<NameHash>,
}

/// A changed object, beside what the last link had of it.
struct Comparison<'a> {
    last: &'a LastLink<'a>,
    references: &'a References,
    /// Its entry in `references`, by index.
    at: usize,
    path: &'a str,
    object: &'a Object,
    /// Whether it's the object added.
    added: bool,
    /// Its sections' identities.
    sections: List<SectionId, ContributionId>,
    /// Those of them that a full link would discard, of the object added.
    losing: List<SectionId, bool>,
}

/// How `object` (`path`, its key `key`), whose shape changed, differs from
/// the last link's; why a patch can't follow, if it can't. `references` are
/// made as it has them now. `added_names`: the names the added object
/// defines, if there's one and it isn't this.
pub(super) fn compare(
    last: &LastLink<'_>,
    references: &mut References,
    path: &str,
    key: ObjectKey,
    object: &Object,
    added_names: &[NameHash],
) -> Result<Reshaped, Declined> {
    let added = last.inputs.added().is_some_and(|p| key_of(p) == key);
    if added && references.index_of(key).is_none() {
        add_entry(last, references, path, key, object);
    }
    let at = references
        .index_of(key)
        .ok_or_else(|| format!("{path}: its shape changed"))?;
    let comparison = Comparison {
        last,
        references,
        at,
        path,
        object,
        added,
        sections: crate::incremental::section_identities(path, object),
        losing: match added {
            true => losing_comdats(object, references, references.objects[at].order, &|name| {
                size_of(last, name)
            }),
            false => object.sections.filled(false),
        },
    };
    let was = comparison.was();
    let (rest, layouts) = crate::incremental::section_layouts(path, object);
    if was.layout != rest {
        return Err(format!("{path}: its layout changed").into());
    }
    let own_names = match added {
        true => comparison.names_defined(),
        false => Vec::new(),
    };
    let forms = crate::incremental::section_forms(path, object);
    let (removed, removed_initializers, shifted) = comparison.sections_gone(&layouts, &forms)?;
    comparison.defines_nothing_the_image_has()?;
    let defines = crate::incremental::definitions(object);
    let removed_names = comparison.names_gone(&defines)?;
    let added_sections = comparison.sections_added()?;
    let kept = comparison.kept();
    let names = crate::incremental::references(object);
    let mut walk = comparison.refers_to_imports_anew(match added {
        true => &own_names,
        false => added_names,
    })?;
    walk |= comparison.walk_may_differ(&names)?;

    // (Its references now.)
    let in_order = comparison.sections_of(&layouts);
    let now = ObjectReferences {
        key,
        order: was.order,
        layout: rest,
        kept: in_order
            .iter()
            .map(|s| s.is_none_or(|s| kept[s] != 0))
            .collect(),
        plain: in_order
            .iter()
            .map(|s| {
                s.is_some_and(|s| {
                    let sec = &object.sections[s];
                    crate::incremental::may_drop(sec.name(object), sec.characteristics)
                })
            })
            .collect(),
        initializers: in_order
            .iter()
            .map(|s| {
                s.map(|s| object.sections[s].name(object))
                    .filter(|name| crate::incremental::is_initializer_piece(name))
                    .map_or(NameHash::NONE, |name| NameHash::of(&[name]))
            })
            .collect(),
        sections: layouts,
        forms: forms.into_iter().map(|f| f.1).collect(),
        names,
        defines,
        weaks: crate::incremental::weak_names(object),
        comp_id: object.comp_id.unwrap_or(0),
        feat_00: object.feat_00.unwrap_or(u32::MAX),
    };
    let before = std::mem::replace(&mut references.objects[at], now);
    let reshaped = added || !added_sections.is_empty() || !removed.is_empty();
    Ok(Reshaped {
        changes: Changes {
            defined_before: Some(before.defines),
            added: added_sections,
            kept: reshaped.then(|| kept.into_iter().collect()),
            removed,
            removed_names,
            removed_initializers,
            shifted,
        },
        walk,
        added_names: own_names,
    })
}

/// Gives the object added an entry in `references`: as one that had nothing
/// before, after the command line's objects, before the libraries' members.
fn add_entry(
    last: &LastLink<'_>,
    references: &mut References,
    path: &str,
    key: ObjectKey,
    object: &Object,
) {
    let order = crate::n32(last.state.inputs.len());
    for o in &mut references.objects {
        if o.order >= order {
            o.order += 1;
        }
    }
    let at = references.objects.partition_point(|o| o.key < key);
    references.objects.insert(
        at,
        ObjectReferences {
            key,
            order,
            layout: crate::incremental::section_layouts(path, object).0,
            ..Default::default()
        },
    );
}

/// The size of the image's copy of `name`: its place's, the one its address
/// is in.
fn size_of(last: &LastLink<'_>, name: &[u8]) -> Option<u32> {
    let Target::Rva(at) = last.symbols.place(name)?.target else {
        return None;
    };
    let mut places = last.state.places.iter().map(|(_, p)| p);
    places
        .find(|p| p.rva <= at && at < p.rva + p.size.max(1))
        .map(|p| p.size)
}

impl Comparison<'_> {
    /// Its entry, as the last link had it.
    fn was(&self) -> &ObjectReferences {
        &self.references.objects[self.at]
    }

    /// Whether it's the section `s` that its symbol is defined in, and a full
    /// link would discard that.
    fn loses(&self, s: SectionId) -> bool {
        self.losing.get(s).copied().unwrap_or(false)
    }

    /// The names it defines, its discarded COMDATs' aside, sorted.
    fn names_defined(&self) -> Vec<NameHash> {
        let mut names: Vec<NameHash> = self
            .object
            .symbols
            .iter()
            .filter(|sym| match sym.kind {
                SymbolKind::Defined { section, .. } => {
                    !self.losing.get(section).copied().unwrap_or(true)
                }
                SymbolKind::Common(_) => true,
                _ => false,
            })
            .map(|sym| NameHash::of(&[sym.name(self.object)]))
            .collect();
        names.sort_unstable();
        names.dedup();
        names
    }

    /// Its sections removed, the pieces of initializer tables among them,
    /// and those whose symbols only moved within them: each of the others is
    /// as it was. (`layouts` and `forms`: its sections' now.) Removed ones
    /// are plain code or data, or pieces of initializer tables.
    #[allow(clippy::type_complexity)]
    fn sections_gone(
        &self,
        layouts: &[(ContributionId, ContentHash)],
        forms: &[(ContributionId, ContentHash)],
    ) -> Result<
        (
            Vec<ContributionId>,
            Vec<RemovedInitializer>,
            Vec<ContributionId>,
        ),
        Declined,
    > {
        let (path, was) = (self.path, self.was());
        let (mut removed, mut initializers, mut shifted) = (Vec::new(), Vec::new(), Vec::new());
        for (j, &(id, layout)) in was.sections.iter().enumerate() {
            match layouts.binary_search_by_key(&id, |x| x.0) {
                Ok(k) if layouts[k].1 == layout => {}
                Ok(k) if was.forms.get(j) == Some(&forms[k].1) => shifted.push(id),
                Ok(_) => {
                    let section = self.sections.enumerate().find(|&(_, &x)| x == id);
                    let name = section.map_or(&b"?"[..], |(s, _)| {
                        self.object.sections[s].name(self.object)
                    });
                    let name = String::from_utf8_lossy(name);
                    return Err(format!("{path}: a section's layout changed ({name})").into());
                }
                Err(_) if was.plain.get(j).copied().unwrap_or(false) => {
                    removed.push(id);
                    if let Some(&name) = was.initializers.get(j).filter(|&&n| n != NameHash::NONE) {
                        initializers.push(RemovedInitializer { section: id, name });
                    }
                }
                Err(_) => {
                    return Err(format!("{path}: a section removed (of a table)").into());
                }
            }
        }
        Ok((removed, initializers, shifted))
    }

    /// Declines if it defines a name anew that the last image has: another
    /// object's definition, or COMDAT copy, is in play.
    fn defines_nothing_the_image_has(&self) -> Result<(), Declined> {
        let object = self.object;
        for sym in &object.symbols {
            let place = match sym.kind {
                SymbolKind::Defined { section, .. } if self.loses(section) => continue,
                SymbolKind::Defined { section, .. } => {
                    let section = object.sections.get(section);
                    section.map_or("?".to_owned(), |s| {
                        format!("{} {:?}", String::from_utf8_lossy(s.name(object)), s.comdat)
                    })
                }
                SymbolKind::Common(_) => "common".to_owned(),
                _ => continue,
            };
            let name = sym.name(object);
            let defined = &self.was().defines;
            if defined.binary_search(&NameHash::of(&[name])).is_err()
                && self.last.symbols.place(name).is_some()
            {
                return Err(format!(
                    "{}: a name added that the last image defines ({}, in {place})",
                    self.path,
                    String::from_utf8_lossy(name),
                )
                .into());
            }
        }
        Ok(())
    }

    /// The names it no longer defines (`defines`: those it does now), which
    /// no other object refers to or defines.
    fn names_gone(&self, defines: &[NameHash]) -> Result<Vec<NameHash>, Declined> {
        let was = self.was().defines.iter().copied();
        let gone: Vec<NameHash> = was.filter(|n| defines.binary_search(n).is_err()).collect();
        let others = || {
            let objects = self.references.objects.iter().enumerate();
            objects.filter(|&(i, _)| i != self.at).map(|(_, o)| o)
        };
        for n in &gone {
            if others().any(|o| o.refers_to(n) || o.defines.binary_search(n).is_ok()) {
                return Err(format!(
                    "{}: a name removed that another object refers to or defines",
                    self.path
                )
                .into());
            }
        }
        Ok(gone)
    }

    /// Its sections added, by index: plain code (with its unwind data) or
    /// data, debug information, thread-local variables (placed in the TLS
    /// template's room), or pieces of initializer tables, whose names nothing
    /// in the last image defines. Of the object added, not the sections a
    /// link doesn't place: its directives (checked apart) and the like.
    fn sections_added(&self) -> Result<Vec<SectionId>, Declined> {
        let (object, path) = (self.object, self.path);
        let was = &self.was().sections;
        let added: Vec<SectionId> = (self.sections.places())
            .filter(|&s| {
                was.binary_search_by_key(&self.sections[s], |x| x.0)
                    .is_err()
            })
            .filter(|&s| !self.losing[s])
            .filter(|&s| {
                let unplaced = scn::LNK_REMOVE | scn::LNK_INFO;
                !(self.added && object.sections[s].characteristics & unplaced != 0)
            })
            .collect();
        let symbols = DefinedSymbols::of(object);
        for &s in &added {
            let sec = &object.sections[s];
            let name = sec.name(object);
            let shown = String::from_utf8_lossy(name);
            // (Not a piece of a table the image reads whole.)
            if !(crate::incremental::is_plain(name, sec.characteristics)
                || name == b".tls$"
                || crate::incremental::is_initializer_piece(name))
            {
                return Err(format!("{path}: a section added ({shown})").into());
            }
            for (symbol, _) in symbols.in_section(object, s) {
                let symbol = symbol.name(object);
                if self.last.symbols.place(symbol).is_some() {
                    return Err(format!(
                        "{path}: a name added that the last image defines ({}, in its added {shown})",
                        String::from_utf8_lossy(symbol),
                    )
                    .into());
                }
            }
        }
        Ok(added)
    }

    /// Its sections' kept bits now: as they were, and the added ones kept.
    fn kept(&self) -> List<SectionId, u8> {
        let was = self.was();
        self.sections
            .iter()
            .zip(&self.losing)
            .map(
                |(id, loses)| match was.sections.binary_search_by_key(id, |x| x.0) {
                    Ok(j) => u8::from(was.kept.get(j).copied().unwrap_or(true)),
                    Err(_) => u8::from(!loses),
                },
            )
            .collect()
    }

    /// Whether it refers to an import that the image hasn't: the walk, run
    /// again, finds its member, and it's added to its DLL's tables if the
    /// image imports from that. Declines if it's anything else the image
    /// hasn't, but `added_names`.
    fn refers_to_imports_anew(&self, added_names: &[NameHash]) -> Result<bool, Declined> {
        let mut imports = false;
        for sym in &self.object.symbols {
            if !matches!(sym.kind, SymbolKind::Undefined) {
                continue;
            }
            let name = sym.name(self.object);
            let id = NameHash::of(&[name]);
            let place = || self.last.symbols.place(name);
            if self.was().names.binary_search(&id).is_ok()
                || place().is_some_and(|x| x.target != Target::None)
                || added_names.binary_search(&id).is_ok()
            {
                continue;
            }
            if !name.starts_with(b"__imp_") {
                return Err(format!(
                    "{}: a reference to what the last image hadn't ({})",
                    self.path,
                    String::from_utf8_lossy(name)
                )
                .into());
            }
            imports = true;
        }
        Ok(imports)
    }

    /// Whether its references (`names`, now) may change the library walk,
    /// which the resolver itself is then to say.
    fn walk_may_differ(&self, names: &[NameHash]) -> Result<bool, Declined> {
        let Some((alone, imports)) = self.references.may_refer_to_if(self.at, names) else {
            return Ok(true);
        };
        let mut differs = !imports.is_empty() && self.imports_may_move(names, &imports)?;
        // (Names it newly refers to, whose member is pulled in earlier
        // anyway: each listed by one of the link's libraries only.)
        for sym in &self.object.symbols {
            let name = sym.name(self.object);
            if !alone.is_empty()
                && matches!(sym.kind, SymbolKind::Undefined)
                && alone.binary_search(&NameHash::of(&[name])).is_ok()
                && listed_by(&self.last.state.libraries, name)? != 1
            {
                differs = true;
            }
        }
        Ok(differs)
    }

    /// Whether the DLLs' order may change, which the loader loads them in,
    /// as `imports` (names of imports) are referred to anew or no longer.
    ///
    /// A DLL an earlier object imports from stays where it is. Of those this
    /// object is the first to import from, it must still import from each,
    /// none anew, and refer to them first in the order the image has them:
    /// whether the link orders them by its references or by its libraries',
    /// the same order. Their slots in a DLL's table may change order.
    fn imports_may_move(&self, names: &[NameHash], imports: &[NameHash]) -> Result<bool, Declined> {
        let dlls = import_dlls(self.last.image, &self.last.state)?;
        let order = self.was().order;
        let earlier = |dll: &[NameHash]| {
            let mut objects = self.references.objects.iter();
            objects.any(|o| o.order < order && intersect(&o.names, dll))
        };
        let mut may_move = false;
        for n in imports {
            if !dlls.iter().any(|d| d.binary_search(n).is_ok()) {
                return Err(format!(
                    "{}: it refers anew to an import the image hasn't",
                    self.path
                )
                .into());
            }
            // (An import it no longer refers to: the walk may not take it,
            // or take its DLL's first import later.)
            may_move |= !names.contains(n);
        }
        // (The DLLs it's the first to import from: by its names then, and
        // now.)
        let first = |names: &[NameHash]| -> Vec<usize> {
            (0..dlls.len())
                .filter(|&d| !earlier(&dlls[d]) && intersect(names, &dlls[d]))
                .collect()
        };
        let now = first(names);
        may_move |= first(&self.was().names) != now;
        let touched = |d: usize| imports.iter().any(|n| dlls[d].binary_search(n).is_ok());
        if now.iter().any(|&d| touched(d)) {
            // (Its first references to them, in its symbols' order.)
            let mut seen: Vec<usize> = Vec::new();
            for sym in &self.object.symbols {
                if !matches!(sym.kind, SymbolKind::Undefined) {
                    continue;
                }
                let id = NameHash::of(&[sym.name(self.object)]);
                let dll = now.iter().find(|&&d| dlls[d].binary_search(&id).is_ok());
                if let Some(&d) = dll.filter(|d| !seen.contains(d)) {
                    seen.push(d);
                }
            }
            may_move |= seen != now;
        }
        Ok(may_move)
    }

    /// Each of `layouts`' sections, by index.
    fn sections_of(&self, layouts: &[(ContributionId, ContentHash)]) -> Vec<Option<SectionId>> {
        let of: turbonop_hash::Map<ContributionId, SectionId> =
            (self.sections.enumerate().rev().map(|(s, &id)| (id, s))).collect();
        layouts.iter().map(|(id, _)| of.get(id).copied()).collect()
    }
}

/// Which of `object`'s sections (an object added to the link, its place in
/// it `order`) a full link would discard: a COMDAT whose selection lets any
/// copy stand, or the largest one and it's no larger than the image's
/// (`image_size`), whose name an object earlier on the command line defines
/// (its copy is seen first); and those associated with one discarded.
fn losing_comdats(
    object: &Object,
    references: &References,
    order: u32,
    image_size: &dyn Fn(&[u8]) -> Option<u32>,
) -> List<SectionId, bool> {
    let mut losing = object.sections.filled(false);
    for (k, sec) in object.sections.enumerate() {
        // (Others' checksums count too: a full link compares them.)
        let Some(selection @ (Selection::Any | Selection::Largest)) = sec.comdat else {
            continue;
        };
        let leader = object.comdat_leaders.get(k);
        let leader = leader.and_then(|&l| object.symbols.get(l?));
        let Some(leader) = leader.filter(|l| l.is_external()) else {
            continue;
        };
        let name = leader.name(object);
        // (The largest copy wins, the first of those that tie: this one if
        // it's larger than the image's.)
        if selection == Selection::Largest && image_size(name).is_none_or(|size| sec.size > size) {
            continue;
        }
        let id = NameHash::of(&[name]);
        losing[k] = references
            .objects
            .iter()
            .any(|o| o.order < order && o.defines.binary_search(&id).is_ok());
    }
    with_associates(object, &mut losing);
    losing
}

/// Marks the sections associated with those `marked`, theirs too.
pub(super) fn with_associates(object: &Object, marked: &mut List<SectionId, bool>) {
    loop {
        let mut more = false;
        for (k, sec) in object.sections.enumerate() {
            if let Some(Selection::Associative(parent)) = sec.comdat
                && !marked[k]
                && marked.get(parent).copied().unwrap_or(false)
            {
                marked[k] = true;
                more = true;
            }
        }
        if !more {
            return;
        }
    }
}

/// Whether an added object's directives are ones the link has already
/// followed: `/DEFAULTLIB`s of libraries it searched, and `/FAILIFMISMATCH`.
/// Another option (an export, an `/INCLUDE`, an alternate name...) or a
/// library it didn't search would change the link.
pub(super) fn added_directives_known(object: &Object, last: &State) -> Result<(), String> {
    let searched = |lib: &str| {
        let want = match Path::new(lib).extension() {
            Some(_) => lib.to_ascii_lowercase(),
            None => format!("{}.lib", lib.to_ascii_lowercase()),
        };
        last.libraries.iter().any(|(p, _)| {
            Path::new(p)
                .file_name()
                .is_some_and(|n| n.to_string_lossy().to_ascii_lowercase() == want)
        })
    };
    for d in &object.directives {
        match d {
            crate::args::Arg::Option { name, value, .. }
                if *name == LinkOption::DefaultLib && value.as_deref().is_some_and(searched) => {}
            crate::args::Arg::Option { name, .. } if *name == LinkOption::FailIfMismatch => {}
            other => return Err(format!("a directive the link hasn't followed ({other})")),
        }
    }
    Ok(())
}
