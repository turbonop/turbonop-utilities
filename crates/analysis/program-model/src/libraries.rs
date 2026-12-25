//! Which library each of a program's objects came from, and how that is
//! known.
//!
//! A PDB names each object's library, as a linker's map does. Elsewhere the
//! file itself may still say:
//!
//! - a Mach-O image's debug map names each object as the linker was given
//!   it, `libfoo.a(bar.o)` ([`from_debug_map`]);
//! - a Rust unit's debug information names its crate (read by
//!   `turbonop-size`, whose `crates` know them, and given to [`name`]).
//!
//! And archives given beside it can be compared with it
//! ([`crate::archives`]).
//!
//! Where nothing says it, that is what is said ([`Known::No`]): an object
//! whose library isn't known isn't one that came from none.

use turbonop_hash::Map as HashMap;
use turbonop_image::{AnyImage, Format};

use crate::range::Range;
use crate::{Compiland, Library, Model, NO_GROUP, Piece};

/// How it is known which library an object came from (or that it came from
/// none).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Known {
    /// It isn't.
    #[default]
    No,
    /// The linker says: in a PDB, its map, or a Mach-O image's debug map.
    Linker,
    /// The object's debug information names the Rust crate it is of.
    Crate,
    /// Its sources are in a package's directory, as Cargo keeps them: most
    /// likely the package's build script compiled them into its library.
    Sources,
    /// Its code and data are the same as a member's of an archive given with
    /// the image (see [`crate::archives`]).
    Contents,
    /// What a member of an archive given defines has the same names, but not
    /// the same bytes.
    Names,
    /// Members of several of the archives given are the same: its library's
    /// name is all of theirs (`a.a or b.a`).
    Several,
}

impl Known {
    /// Whether it is proven, not only likely.
    pub fn is_certain(self) -> bool {
        matches!(self, Known::Linker | Known::Crate)
    }

    /// How sure it is, in a word.
    pub fn certainty(self) -> &'static str {
        match self {
            Known::No => "not-known",
            Known::Linker | Known::Crate => "certain",
            Known::Sources | Known::Contents => "likely",
            Known::Names | Known::Several => "possible",
        }
    }

    /// Whether it is known at all.
    pub fn is_known(self) -> bool {
        self != Known::No
    }
}

/// What reports call the library of an object given to the linker by
/// itself.
pub const NO_LIBRARY: &str = "[no library]";
/// What reports call the library of an object whose library isn't known.
pub const NOT_KNOWN: &str = "[library not known]";

impl Model {
    /// The library of a compiland, as reports name it: [`NO_LIBRARY`], or
    /// [`NOT_KNOWN`], if it has no name.
    pub fn library_label(&self, compiland: u32) -> &str {
        let Some(c) = self.compilands.get(compiland as usize) else {
            return NOT_KNOWN;
        };
        match self.libraries.get(c.library as usize) {
            Some(l) if !l.name.is_empty() => &l.name,
            _ if c.library_known.is_known() => NO_LIBRARY,
            _ => NOT_KNOWN,
        }
    }

    /// How the library of each compiland with any bytes in the image is
    /// known.
    pub fn libraries_known(&self) -> Vec<Known> {
        let mut has = vec![false; self.compilands.len()];
        for p in &self.pieces {
            if let Some(h) = has.get_mut(p.compiland as usize) {
                *h = true;
            }
        }
        let all = self.compilands.iter().zip(has);
        all.filter(|(_, has)| *has)
            .map(|(c, _)| c.library_known)
            .collect()
    }
}

/// Names the libraries of the compilands of `model` that aren't known:
/// `of`, given a compiland's index, says its library's name, and how that is
/// known.
pub fn name(model: &mut Model, mut of: impl FnMut(usize) -> Option<(String, Known)>) {
    let mut index: HashMap<String, u32> = (0u32..)
        .zip(&model.libraries)
        .map(|(i, l)| (l.name.clone(), i))
        .collect();
    for (i, c) in model.compilands.iter_mut().enumerate() {
        if c.library_known.is_known() {
            continue;
        }
        let Some((name, known)) = of(i) else { continue };
        c.library_known = known;
        c.library = *index.entry(name).or_insert_with_key(|name| {
            model.libraries.push(Library { name: name.clone() });
            u32::try_from(model.libraries.len() - 1).unwrap_or(u32::MAX)
        });
    }
}

/// The archive of an object as a debug map (`libfoo.a(bar.o)`) names it, and
/// the object's own name.
fn archive_and_member(path: &[u8]) -> (Option<String>, String) {
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let member = path.strip_suffix(b")").and_then(|p| {
        let open = p.iter().rposition(|&b| b == b'(').filter(|&i| i > 0)?;
        Some((text(&p[..open]), text(&p[open + 1..])))
    });
    match member {
        Some((archive, member)) => (Some(archive), member),
        None => (None, text(path)),
    }
}

/// Names the libraries of `model`'s compilands as `image`'s debug map does,
/// if it has one (a Mach-O image's that isn't stripped of it, whether or not
/// its debug information was read from its objects): each compiland's is that
/// of the object whose functions and variables are at its addresses, if they
/// are all of one library. If `model` has no compilands (there is no debug
/// information), they are the debug map's objects, with the functions and
/// variables it gives them.
pub fn from_debug_map(image: &AnyImage<'_>, model: &mut Model) {
    let Some(macho) = image.macho_image() else {
        return;
    };
    let objects = macho.debug_map();
    if objects.is_empty() {
        return;
    }
    if model.compilands.is_empty() {
        objects_of_debug_map(image, &objects, model);
        return;
    }
    // What the map says is at each address.
    let mut there: Vec<(u64, u32)> = Vec::new();
    let mut archives: Vec<Option<String>> = Vec::with_capacity(objects.len());
    let mut index: HashMap<Option<String>, u32> = HashMap::default();
    for o in &objects {
        let next = u32::try_from(archives.len()).unwrap_or(u32::MAX);
        let archive = *index
            .entry(archive_and_member(o.path).0)
            .or_insert_with_key(|a| {
                archives.push(a.clone());
                next
            });
        there.extend(o.symbols.iter().map(|s| (s.address, archive)));
    }
    there.sort_unstable();
    // Each compiland's: none seen, one, or several (no answer).
    let mut found: Vec<Option<Result<u32, ()>>> = vec![None; model.compilands.len()];
    for p in &model.pieces {
        let Some(slot) = found.get_mut(p.compiland as usize) else {
            continue;
        };
        let first = there.partition_point(|t| t.0 < p.range.addr);
        for &(_, archive) in there[first..]
            .iter()
            .take_while(|t| t.0 - p.range.addr < p.range.len)
        {
            *slot = Some(match *slot {
                None => Ok(archive),
                Some(Ok(a)) if a == archive => Ok(a),
                Some(_) => Err(()),
            });
        }
    }
    name(model, |i| {
        let archive = found.get(i).copied()??.ok()?;
        let archive = archives.get(archive as usize)?.clone();
        Some((archive.unwrap_or_default(), Known::Linker))
    });
}

/// What is to be said of the libraries of an image of `format`, if the
/// linker's own word isn't what they rest on: how they are known, how many
/// of its objects' aren't, and what would say. `objects`: how each object's
/// is known (see [`Model::libraries_known`]).
pub fn note(objects: &[Known], format: Format) -> Option<String> {
    let count = |known| objects.iter().filter(|&&k| k == known).count();
    let (crates, sources, unknown) = (count(Known::Crate), count(Known::Sources), count(Known::No));
    let mut out: Vec<String> = Vec::new();
    if crates > 0 {
        out.push(
            "a Rust unit's library is the crate its debug information names (the program's own \
             crate too, whose objects are in no library)"
                .into(),
        );
    }
    if sources > 0 {
        out.push(format!(
            "{} most likely the package's its sources are in",
            match sources {
                1 => "one other unit's is".into(),
                n => format!("each of {n} other units' is"),
            }
        ));
    }
    for (known, how) in [
        (
            Known::Contents,
            "most likely the archive's given that has the same code and data in a member",
        ),
        (
            Known::Names,
            "possibly the archive's given that defines the same names in a member (their code or \
             data isn't the same: another version, or changed by the linker)",
        ),
        (
            Known::Several,
            "possibly any of the archives' given that are named (each has the same member)",
        ),
    ] {
        match count(known) {
            0 => {}
            1 => out.push(format!("one object's is {how}")),
            n => out.push(format!("each of {n} objects' is {how}")),
        }
    }
    if unknown == 0 && [Known::Contents, Known::Names, Known::Several].map(count) != [0; 3] {
        out.push("what isn't found in the archives given, no library is named for".into());
    }
    let all = objects.len();
    if unknown > 0 || all == 0 {
        let whose = match unknown {
            _ if unknown == all => "which library each object came from isn't known".to_string(),
            1 => format!("which library one of its {all} objects came from isn't known"),
            n => format!("which library {n} of its {all} objects came from isn't known"),
        };
        let says = match format {
            Format::Pe | Format::Coff => {
                "a PDB says, or the linker's map (link.exe's /MAP, given to size as --map)"
            }
            Format::Elf => {
                "the image doesn't say, but the linker's map does (-Wl,-Map=<file>, given to \
                 size as --map), and its archives may show it (--archive)"
            }
            Format::MachO if count(Known::Linker) > 0 => {
                "the image's debug map doesn't say, but the linker's map does \
                 (-Wl,-map,<file>, given to size as --map), and its archives may show it \
                 (--archive)"
            }
            Format::MachO => {
                "a debug map says, which this image has none of (strip removes it), or the \
                 linker's map (-Wl,-map,<file>, given to size as --map), and its archives may \
                 show it (--archive)"
            }
            Format::Wasm => {
                "the module doesn't say, but the linker's map does (-Wl,-Map=<file>, given to \
                 size as --map), and its archives may show it (--archive)"
            }
            // (A class's is its package, which its name says.)
            Format::Bytecode(_) => return None,
            // (Its modules are what it says.)
            Format::Bitcode => return None,
        };
        out.push(format!("{whose}: {says}"));
    }
    (!out.is_empty()).then(|| out.join("; "))
}

/// Makes the objects of a debug map `model`'s compilands, each with its
/// functions, and its variables (to the next symbol, or the end of their
/// section: the map doesn't say how large they are).
fn objects_of_debug_map(
    image: &AnyImage<'_>,
    objects: &[turbonop_macho_image::debugmap::DebugMapObject<'_>],
    model: &mut Model,
) {
    use turbonop_image::ImageView as _;
    let mut starts: Vec<u64> = image.symbols().iter().map(|s| s.address).collect();
    starts.extend(
        objects
            .iter()
            .flat_map(|o| o.symbols.iter().map(|s| s.address)),
    );
    starts.sort_unstable();
    starts.dedup();
    let mut archives = Vec::with_capacity(objects.len());
    for o in objects {
        let (archive, member) = archive_and_member(o.path);
        let compiland = u32::try_from(model.compilands.len()).unwrap_or(u32::MAX);
        model.compilands.push(Compiland {
            name: member,
            library: 0,
            library_known: Known::No,
        });
        archives.push(archive.unwrap_or_default());
        for s in &o.symbols {
            let i = model.sections.partition_point(|x| x.addr <= s.address);
            let Some(si) = i.checked_sub(1) else { continue };
            let section = &model.sections[si];
            let end = section.addr.saturating_add(section.size.vm);
            if s.address >= end {
                continue;
            }
            let next = starts.partition_point(|&a| a <= s.address);
            let next = starts.get(next).map_or(end, |&a| a.min(end));
            let size = s.size.unwrap_or(next - s.address).min(end - s.address);
            if size == 0 {
                continue;
            }
            let zero_fill = section
                .flags
                .contains(turbonop_image::SectionFlags::ZERO_FILL);
            model.pieces.push(Piece {
                range: Range::new(s.address, size, zero_fill),
                compiland,
                section: u32::try_from(si).unwrap_or(u32::MAX),
                group: NO_GROUP,
            });
        }
    }
    model
        .pieces
        .sort_by_key(|p| (p.range.addr, p.range.len, p.compiland));
    name(model, |i| Some((archives.get(i).cloned()?, Known::Linker)));
}

/// `modules`, the debug information's compilands, each with its library as
/// `model` has it where only the model says (what the debug information
/// doesn't, but the image does). A PE image's PDB says itself, and its model
/// has only the compilands that contribute.
pub fn with_libraries(
    mut modules: Vec<turbonop_debuginfo::Compiland>,
    model: &Model,
) -> Vec<turbonop_debuginfo::Compiland> {
    if modules.len() == model.compilands.len() {
        for (m, c) in modules.iter_mut().zip(&model.compilands) {
            if m.library.is_empty()
                && m.name == c.name
                && let Some(l) = model.libraries.get(c.library as usize)
            {
                m.library.clone_from(&l.name);
            }
        }
    }
    modules
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archives_and_their_members() {
        for (path, archive, member) in [
            ("/b/libfoo.a(bar.o)", Some("/b/libfoo.a"), "bar.o"),
            ("/b/main.o", None, "/b/main.o"),
            ("(odd).o", None, "(odd).o"),
            ("(odd)", None, "(odd)"),
            ("a(1)/lib.a(m.o)", Some("a(1)/lib.a"), "m.o"),
            ("", None, ""),
        ] {
            assert_eq!(
                archive_and_member(path.as_bytes()),
                (archive.map(str::to_string), member.to_string()),
                "{path}"
            );
        }
    }

    #[test]
    fn a_note_says_how_and_what_would_say() {
        use Known::{Crate, Linker, No, Sources};
        assert_eq!(note(&[Linker, Linker], Format::MachO), None);
        let says = |objects: &[Known], format| note(objects, format).unwrap();
        assert!(says(&[No, No], Format::Elf).starts_with("which library each object came from"));
        assert!(says(&[], Format::Wasm).contains("--map"));
        assert!(says(&[Linker, No], Format::MachO).starts_with("which library one of its 2"));
        assert!(!says(&[Linker, No], Format::MachO).contains("strip"));
        let rust = says(&[Crate, Sources, Crate], Format::Elf);
        assert!(
            rust.contains("the crate its debug information names"),
            "{rust}"
        );
        assert!(rust.contains("one other unit's is most likely"), "{rust}");
        assert!(!rust.contains("isn't known"), "{rust}");
    }

    /// Compilands of one library, of none, and of one not known.
    #[test]
    fn labels_say_what_is_not_known() {
        let compiland = |name: &str| Compiland {
            name: name.into(),
            library: 0,
            library_known: Known::No,
        };
        let mut model = Model {
            libraries: vec![Library {
                name: String::new(),
            }],
            compilands: vec![compiland("a"), compiland("b"), compiland("c")],
            ..Model::default()
        };
        name(&mut model, |i| match i {
            0 => Some(("lib.a".into(), Known::Linker)),
            1 => Some((String::new(), Known::Linker)),
            _ => None,
        });
        let labels: Vec<&str> = (0..4).map(|i| model.library_label(i)).collect();
        assert_eq!(labels, ["lib.a", NO_LIBRARY, NOT_KNOWN, NOT_KNOWN]);
        // (What is known already stays.)
        name(&mut model, |_| Some(("other".into(), Known::Crate)));
        assert_eq!(model.library_label(0), "lib.a");
        assert_eq!(model.library_label(2), "other");
    }
}
