//! Which static libraries (archives) a linked image's code and data are
//! from, by comparing them: for an image whose linker's map isn't there to
//! say it.
//!
//! What an archive's member defines is looked for in the image by its name,
//! as linked, and compared byte for byte, but for what relocations patch (and
//! what linkers change beside that: x86's instructions that load an address
//! from the global offset table). Where the image names nothing, functions
//! are looked for by their bytes alone, among those the image shows
//! ([`crate::inferred`]). A member's section found whole takes in what is
//! in it that has no name.
//!
//! Nothing found so is proved: the same object may have been given to the
//! linker by itself, or be in another archive. So a library is likely
//! ([`Known::Contents`]) if its bytes are the image's, and possible if only
//! names are ([`Known::Names`]: another version, or code its linker relaxed)
//! or several of the archives given have the same ([`Known::Several`]). What
//! any object may define alike (weak symbols, COMDATs) says nothing, and is
//! left as not known.
//!
//! # Evidence
//!
//! `turbonop-program`'s `archives` test (CI) compares what is found in
//! programs built by `tools/archives` (ELF, Mach-O, WebAssembly) with what
//! their linkers' maps say.

use std::ops::Range as Bytes;

use turbonop_core::Arch;
use turbonop_hash::Map as HashMap;
use turbonop_image::{AnyImage, ImageView, ReferenceKind, Section, SectionFlags, StaticLibrary};

use crate::libraries::Known;
use crate::range::Range;
use crate::{Compiland, Library, Model, NO_GROUP, Piece};

/// A static library an image may have been linked with.
#[derive(Clone, Copy, Debug)]
pub struct Archive<'a> {
    /// What it is called: its path, as it was given.
    pub name: &'a str,
    /// It.
    pub library: &'a StaticLibrary<'a>,
}

/// How many bytes, not patched, are to be the same for a function that
/// nothing names to be taken for a member's.
const NAMELESS: u64 = 32;
/// How many of a member's are to be the same, all in all, for it to be
/// likely, not only possible.
const LIKELY: u64 = 16;
/// How many of the bytes a function starts with it is looked for by.
const KEY: usize = 8;
/// How many places of one name, or of one start, are looked at.
const PLACES: usize = 256;

/// Names the libraries of `model`'s compilands that aren't known, by what is
/// in `image` of `archives`; and gives what no compiland has a piece of to
/// the member it is of, as a compiland.
pub fn name(model: &mut Model, image: &AnyImage<'_>, archives: &[Archive<'_>]) {
    let places = Places::of(model, image, archives);
    let mut found: Vec<Member> = Vec::new();
    for (i, archive) in archives.iter().enumerate() {
        // (Another machine's code is none of it.)
        if archive.library.arch() != image.arch() {
            continue;
        }
        let source = Origin::of(archive.library);
        let members = source.members();
        found.extend(
            turbonop_par::map(&members, 1, |m| source.find(i, m, image, &places))
                .into_iter()
                .flatten(),
        );
    }
    let labeled = settled(found, archives);
    apply(model, &labeled);
}

/// What an archive's member is found to be of the image.
#[derive(Clone, Debug)]
struct Member {
    archive: usize,
    /// Its position in the archive.
    index: usize,
    name: String,
    /// How many bytes, not patched, are the same.
    same: u64,
    /// By address.
    claims: Vec<Claim>,
}

/// A range of the image that is (or, by its name, may be) a member's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Claim {
    start: u64,
    len: u64,
}

/// Where the image has what archives may define.
struct Places<'a> {
    /// By name, as linked: address and size.
    named: HashMap<&'a [u8], Vec<(u64, u64)>>,
    /// The functions no symbol names, by the bytes they start with.
    nameless: HashMap<[u8; KEY], Vec<u64>>,
    /// Whether names may be demangled (a WebAssembly module's).
    demangled: bool,
}

impl<'a> Places<'a> {
    fn of(model: &Model, image: &AnyImage<'a>, archives: &[Archive<'_>]) -> Self {
        let mut named: HashMap<&'a [u8], Vec<(u64, u64)>> = HashMap::default();
        let mut covered: Vec<(u64, u64)> = Vec::new();
        for s in image.symbols() {
            let size = s.size.unwrap_or(0);
            covered.push((s.address, s.address.saturating_add(size)));
            let all = named.entry(s.name).or_default();
            if all.len() < PLACES && !all.iter().any(|p| p.0 == s.address) {
                all.push((s.address, size));
            }
        }
        let mut nameless: HashMap<[u8; KEY], Vec<u64>> = HashMap::default();
        if !archives.is_empty() {
            covered.retain(|r| r.0 < r.1);
            let wanted = crate::inferred::Wanted::All;
            for f in crate::inferred::functions(image, &model.sections, &covered, &[], wanted) {
                let start = image.bytes_at(f.start, KEY as u64);
                if let Some(key) = start.and_then(|b| <[u8; KEY]>::try_from(b).ok()) {
                    nameless.entry(key).or_default().push(f.start);
                }
            }
        }
        Self {
            named,
            nameless,
            demangled: image.wasm().is_some(),
        }
    }

    /// Where what the archives call `name` is.
    fn named(&self, name: &[u8]) -> &[(u64, u64)] {
        if let Some(found) = self.named.get(name) {
            return found;
        }
        if !self.demangled {
            return &[];
        }
        let shown = std::str::from_utf8(name).ok().and_then(|n| {
            turbonop_demangle::Demangler::new()
                .demangle(n, turbonop_demangle::msvc::flags::NO_PTR64)
        });
        let found = shown.and_then(|n| self.named.get(n.as_bytes()));
        found.map_or(&[], Vec::as_slice)
    }
}

/// What a member defines.
#[derive(Clone, Copy, Debug)]
struct Definition<'a> {
    address: u64,
    end: u64,
    name: &'a [u8],
    global: bool,
    weak: bool,
}

/// An archive, as what an image may have been linked from.
struct Origin<'a> {
    library: &'a StaticLibrary<'a>,
    /// What isn't compared, as relocations patch it, by address.
    patched: Vec<Bytes<u64>>,
    /// By address.
    definitions: Vec<Definition<'a>>,
}

impl<'a> Origin<'a> {
    fn of(library: &'a StaticLibrary<'a>) -> Self {
        let mut definitions: Vec<Definition<'a>> = library
            .symbols()
            .into_iter()
            .filter(|s| !s.name.is_empty())
            .map(|s| Definition {
                address: s.address,
                end: s.size.map_or(0, |n| s.address.saturating_add(n)),
                name: s.name,
                global: s.global,
                weak: s.weak,
            })
            .collect();
        definitions.sort_by_key(|d| d.address);
        // (Up to the next, where no size is recorded.)
        let mut next = u64::MAX;
        let mut here = u64::MAX;
        for d in definitions.iter_mut().rev() {
            if d.address != here {
                (next, here) = (here, d.address);
            }
            if d.end <= d.address {
                d.end = next;
            }
        }
        Self {
            library,
            patched: patched(library),
            definitions,
        }
    }

    /// The archive's members, each with its sections that are laid out.
    fn members(&self) -> Vec<(usize, Vec<Section<'a>>)> {
        let mut out: Vec<(usize, Vec<Section<'a>>)> = (0..self.library.members().len())
            .map(|i| (i, Vec::new()))
            .collect();
        for s in self.library.sections() {
            let loaded =
                s.vm_size > 0 && s.address != 0 && !s.flags.contains(SectionFlags::NOT_LOADED);
            if loaded
                && let Some(i) = self.library.member_at(s.address)
                && let Some((_, sections)) = out.get_mut(i)
            {
                sections.push(*s);
            }
        }
        out
    }

    /// How many bytes, but those relocations patch, `len` of the archive
    /// from `from` and of `image` from `at` have in common, if all are the
    /// same.
    fn same(&self, from: u64, len: u64, image: &AnyImage<'_>, at: u64) -> Option<u64> {
        let ours = self.library.bytes_at(from, len)?;
        let theirs = image.bytes_at(at, len)?;
        if ours.len() != theirs.len() {
            return None;
        }
        let first = self.patched.partition_point(|p| p.end <= from);
        let end = from.saturating_add(len);
        let (mut done, mut same) = (0usize, 0u64);
        let offset = |a: u64| usize::try_from(a.saturating_sub(from)).unwrap_or(usize::MAX);
        let all = ours.len();
        let patches = self.patched[first..].iter().take_while(|p| p.start < end);
        for (start, stop) in patches
            .map(|p| (offset(p.start).min(all), offset(p.end).min(all)))
            .chain([(all, all)])
        {
            if start > done {
                if ours[done..start] != theirs[done..start] {
                    return None;
                }
                same += (start - done) as u64;
            }
            done = done.max(stop);
        }
        Some(same)
    }

    /// What of `image` the member `m` is.
    fn find(
        &self,
        archive: usize,
        m: &(usize, Vec<Section<'a>>),
        image: &AnyImage<'_>,
        places: &Places<'_>,
    ) -> Option<Member> {
        let mut out = Member {
            archive,
            index: m.0,
            name: self.library.members().get(m.0)?.name().into_owned(),
            same: 0,
            claims: Vec::new(),
        };
        let (mut there, mut strong) = (0usize, 0usize);
        for s in &m.1 {
            let end = s.address.saturating_add(s.vm_size);
            let first = self.definitions.partition_point(|d| d.address < s.address);
            let definitions: Vec<Definition<'a>> = self.definitions[first..]
                .iter()
                .take_while(|d| d.address < end)
                .filter(|d| !d.weak)
                .map(|d| Definition {
                    end: d.end.min(end),
                    ..*d
                })
                .collect();
            strong += definitions.iter().filter(|d| d.global).count();
            there += definitions
                .iter()
                .filter(|d| d.global && !places.named(d.name).is_empty())
                .count();
            self.section(s, &definitions, image, places, &mut out);
        }
        // (Names that others use too, and little else, say nothing.)
        let is_it = out.same >= LIKELY || (there > 0 && there * 2 >= strong);
        out.claims.sort_unstable();
        out.claims.dedup();
        (is_it && !out.claims.is_empty()).then_some(out)
    }

    /// Adds what of `image` is of the section `s`, which has `definitions`.
    fn section(
        &self,
        s: &Section<'a>,
        definitions: &[Definition<'a>],
        image: &AnyImage<'_>,
        places: &Places<'_>,
        out: &mut Member,
    ) {
        if self.whole(s, definitions, image, places, out) {
            return;
        }
        for d in definitions {
            let len = d.end - d.address;
            let found = places.named(d.name);
            let same: Vec<(u64, u64)> = found
                .iter()
                .filter_map(|p| Some((p.0, self.same(d.address, len, image, p.0)?)))
                .collect();
            match (&*same, found) {
                (&[(start, same)], _) => {
                    out.same += same;
                    out.claims.push(Claim { start, len });
                }
                // (By its name alone, as large as the image has it.)
                ([], &[(start, size)]) if d.global && size > 0 => {
                    out.claims.push(Claim { start, len: size });
                }
                ([], []) => {
                    if let Some((start, same)) = self.nameless(d, image, places) {
                        out.same += same;
                        out.claims.push(Claim { start, len });
                    }
                }
                _ => {}
            }
        }
    }

    /// Adds where the whole section `s` is, if it is, by where what it
    /// defines is.
    fn whole(
        &self,
        s: &Section<'a>,
        definitions: &[Definition<'a>],
        image: &AnyImage<'_>,
        places: &Places<'_>,
        out: &mut Member,
    ) -> bool {
        let mut starts: Vec<u64> = Vec::new();
        for d in definitions {
            let from = |at: u64| at.checked_sub(d.address - s.address);
            starts.extend(places.named(d.name).iter().filter_map(|p| from(p.0)));
            if places.named(d.name).is_empty()
                && let Some((at, _)) = self.nameless(d, image, places)
            {
                starts.extend(from(at));
            }
        }
        starts.sort_unstable();
        // (How many definitions say so, and where.)
        let mut votes: Vec<(usize, u64)> = starts
            .chunk_by(|a, b| a == b)
            .map(|c| (c.len(), c[0]))
            .collect();
        votes.sort_unstable_by(|a, b| b.cmp(a));
        let zero = s.flags.contains(SectionFlags::ZERO_FILL);
        let mut found: Option<(usize, u64, u64)> = None;
        for &(count, start) in votes.iter().take(PLACES) {
            let same = if zero {
                // (No bytes: each is where the others say.)
                let nothing = image.bytes_at(start, 1).is_none();
                (nothing && count == definitions.len()).then_some(0)
            } else {
                self.same(s.address, s.vm_size, image, start)
            };
            match (same, found) {
                (Some(same), None) => found = Some((count, start, same)),
                // (As much says that it is elsewhere.)
                (Some(_), Some(f)) if f.0 == count => return false,
                _ => {}
            }
        }
        let Some((_, start, same)) = found else {
            return false;
        };
        out.same += same;
        out.claims.push(Claim {
            start,
            len: s.vm_size,
        });
        true
    }

    /// Where `d`, which no symbol of the image names, is: the one function
    /// with its bytes, and how many are compared.
    fn nameless(
        &self,
        d: &Definition<'_>,
        image: &AnyImage<'_>,
        places: &Places<'_>,
    ) -> Option<(u64, u64)> {
        let len = d.end - d.address;
        if places.nameless.is_empty() || len < NAMELESS {
            return None;
        }
        let first = self.patched.partition_point(|p| p.end <= d.address);
        let clear = d.address.saturating_add(KEY as u64);
        if self.patched.get(first).is_some_and(|p| p.start < clear) {
            return None;
        }
        let key = self.library.bytes_at(d.address, KEY as u64)?;
        let starts = places.nameless.get(<&[u8; KEY]>::try_from(key).ok()?)?;
        let mut found = starts.iter().filter_map(|&at| {
            let same = self.same(d.address, len, image, at)?;
            (same >= NAMELESS).then_some((at, same))
        });
        let one = found.next()?;
        found.next().is_none().then_some(one)
    }
}

/// What the relocations of `library`'s objects patch, and what linkers may
/// change beside it, by address.
fn patched(library: &StaticLibrary<'_>) -> Vec<Bytes<u64>> {
    let arch = library.arch();
    let x86 = matches!(arch, Arch::X64 | Arch::X86);
    // (An instruction, or two that are patched as one.)
    let instruction = match arch {
        Arch::RiscV32 | Arch::RiscV64 | Arch::PowerPc64 => 8,
        _ => 4,
    };
    let mut out: Vec<Bytes<u64>> = Vec::new();
    let references = library.placement().map_or(&[][..], |p| &p.references);
    for r in references {
        let (before, after) = match r.kind {
            // (`mov` through the global offset table made `lea`, and `call`.)
            ReferenceKind::Distance(n) if x86 => (3, u64::from(n)),
            ReferenceKind::Address(n) | ReferenceKind::Distance(n) => (0, u64::from(n)),
            // (The sequences that find thread-local data, made shorter.)
            ReferenceKind::ThreadLocal if x86 => (4, 12),
            _ => (0, instruction),
        };
        out.push(r.address.saturating_sub(before)..r.address.saturating_add(after));
    }
    for m in library.members() {
        let Some(module) = m.image.wasm() else {
            continue;
        };
        // (A WebAssembly object's placement has only what refers to
        // functions and data: types and globals are numbered anew too.)
        for (section, relocations) in module.relocations() {
            let sections = module.sections();
            if sections
                .get(section as usize)
                .is_none_or(|s| s.id != turbonop_wasm::SECTION_CODE)
            {
                continue;
            }
            for r in relocations {
                let name = turbonop_wasm::relocation_name(r.kind).unwrap_or_default();
                let width = match name {
                    n if n.ends_with("_I32") => 4,
                    n if n.ends_with("_I64") => 8,
                    n if n.ends_with("LEB64") => 10,
                    _ => 5,
                };
                let start = m.base.saturating_add(r.offset);
                out.push(start..start.saturating_add(width));
            }
        }
    }
    // (By both ends: those that overlap are one.)
    out.sort_unstable_by_key(|p| (p.start, p.end));
    let mut merged: Vec<Bytes<u64>> = Vec::with_capacity(out.len());
    for p in out {
        match merged.last_mut() {
            Some(last) if p.start <= last.end => last.end = last.end.max(p.end),
            _ => merged.push(p),
        }
    }
    merged
}

/// A member whose place in the image is settled.
struct Settled {
    library: String,
    known: Known,
    name: String,
    claims: Vec<Claim>,
}

/// `found`, each range one member's: the one with the most bytes the same.
/// Members of several archives that are alike are one, of any of them.
fn settled(mut found: Vec<Member>, archives: &[Archive<'_>]) -> Vec<Settled> {
    found.sort_by(|a, b| {
        (b.same, b.claims.len())
            .cmp(&(a.same, a.claims.len()))
            .then_with(|| a.claims.cmp(&b.claims))
            .then_with(|| (a.archive, a.index).cmp(&(b.archive, b.index)))
    });
    let mut taken: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
    let mut out: Vec<Settled> = Vec::new();
    for alike in found.chunk_by(|a, b| a.same == b.same && a.claims == b.claims) {
        let mut names: Vec<&str> = Vec::new();
        for m in alike {
            let name = archives[m.archive].name;
            if !names.contains(&name) {
                names.push(name);
            }
        }
        let known = match names.len() {
            1 if alike[0].same >= LIKELY => Known::Contents,
            1 => Known::Names,
            _ => Known::Several,
        };
        let mut claims = Vec::new();
        for &c in &alike[0].claims {
            let end = c.start.saturating_add(c.len);
            let before = taken.range(..end).next_back();
            if before.is_none_or(|(_, &stop)| stop <= c.start) {
                taken.insert(c.start, end);
                claims.push(c);
            }
        }
        if !claims.is_empty() {
            out.push(Settled {
                library: names.join(" or "),
                known,
                name: alike[0].name.clone(),
                claims,
            });
        }
    }
    out
}

/// Says in `model` whose the ranges of `members` are.
fn apply(model: &mut Model, members: &[Settled]) {
    // Every range claimed, by address, and by which member.
    let mut claims: Vec<(Claim, usize)> = Vec::new();
    for (i, m) in members.iter().enumerate() {
        claims.extend(m.claims.iter().map(|&c| (c, i)));
    }
    claims.sort_unstable();
    // How much of each compiland each member claims.
    let mut shared: HashMap<(u32, usize), u64> = HashMap::default();
    for p in &model.pieces {
        let first = claims.partition_point(|(c, _)| c.start.saturating_add(c.len) <= p.range.addr);
        let here = claims[first..].iter();
        for (c, member) in here.take_while(|(c, _)| c.start < p.range.end()) {
            let end = c.start.saturating_add(c.len).min(p.range.end());
            *shared.entry((p.compiland, *member)).or_default() += end - c.start.max(p.range.addr);
        }
    }
    let mut shared: Vec<((u32, usize), u64)> = shared.into_iter().collect();
    shared.sort_unstable_by_key(|&((compiland, member), n)| (compiland, u64::MAX - n, member));
    let mut of_compiland: HashMap<usize, usize> = HashMap::default();
    let mut compiland_of: HashMap<usize, u32> = HashMap::default();
    for all in shared.chunk_by(|a, b| a.0.0 == b.0.0) {
        let ((compiland, member), _) = all[0];
        let library = &members[member].library;
        // (Of several libraries, as a whole program compiled as one is: of
        // none that can be named.)
        if all
            .iter()
            .any(|((_, m), _)| members[*m].library != *library)
        {
            continue;
        }
        of_compiland.insert(compiland as usize, member);
        for ((_, m), _) in all {
            compiland_of.entry(*m).or_insert(compiland);
        }
    }
    crate::libraries::name(model, |i| {
        let m = &members[*of_compiland.get(&i)?];
        Some((m.library.clone(), m.known))
    });
    // What no compiland has a piece of.
    let mut covered: Vec<(u64, u64)> = Vec::new();
    for p in &model.pieces {
        let (start, end) = (p.range.addr, p.range.end());
        match covered.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => covered.push((start, end)),
        }
    }
    let mut index: HashMap<String, u32> = (0u32..)
        .zip(&model.libraries)
        .map(|(i, l)| (l.name.clone(), i))
        .collect();
    let mut pieces: Vec<Piece> = Vec::new();
    for (i, m) in members.iter().enumerate() {
        let mut free: Vec<Piece> = Vec::new();
        for c in &m.claims {
            uncovered(model, &covered, *c, &mut free);
        }
        if free.is_empty() {
            continue;
        }
        let compiland = *compiland_of.entry(i).or_insert_with(|| {
            let library = *index.entry(m.library.clone()).or_insert_with_key(|name| {
                model.libraries.push(Library { name: name.clone() });
                u32::try_from(model.libraries.len() - 1).unwrap_or(u32::MAX)
            });
            model.compilands.push(Compiland {
                name: m.name.clone(),
                library,
                library_known: m.known,
            });
            u32::try_from(model.compilands.len() - 1).unwrap_or(u32::MAX)
        });
        pieces.extend(free.into_iter().map(|p| Piece { compiland, ..p }));
    }
    if !pieces.is_empty() {
        model.pieces.append(&mut pieces);
        model
            .pieces
            .sort_by_key(|p| (p.range.addr, p.range.len, p.compiland));
    }
}

/// Adds the parts of `claim` that none of `covered` (by address, apart) is
/// over, each in its section.
fn uncovered(model: &Model, covered: &[(u64, u64)], claim: Claim, out: &mut Vec<Piece>) {
    let section = model.sections.partition_point(|s| s.addr <= claim.start);
    let Some(section) = section.checked_sub(1) else {
        return;
    };
    let s = &model.sections[section];
    let end = claim.start.saturating_add(claim.len);
    let end = end.min(s.addr.saturating_add(s.size.vm));
    let zero_fill = s.flags.contains(SectionFlags::ZERO_FILL);
    let mut at = claim.start;
    let mut add = |from: u64, to: u64| {
        if from < to {
            out.push(Piece {
                range: Range::new(from, to - from, zero_fill),
                compiland: 0,
                section: u32::try_from(section).unwrap_or(u32::MAX),
                group: NO_GROUP,
            });
        }
    };
    let first = covered.partition_point(|c| c.1 <= at);
    for &(start, stop) in covered[first..].iter().take_while(|c| c.0 < end) {
        add(at, start.min(end));
        at = at.max(stop);
    }
    add(at, end);
}
