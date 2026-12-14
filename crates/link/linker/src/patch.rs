//! The patch relink's writing: a changed object's sections relocated from
//! the last link's state alone — its sections' places, and the symbol table
//! of where every global was (`<output>.syms`) — without this link's
//! resolution or layout. (See the design, "What is left is the front
//! half".)

use crate::ilk::{Ilk, kind};
use crate::incremental::{Place, State, SymbolTable};
use crate::object::{Object, SymbolKind, scn};
use crate::write::{Relocator, Target};
use std::sync::Arc;
use turbonop_coff::relocation::amd64;

/// What a patch writes against: the last link's state and symbol table.
pub struct Patcher<'a> {
    pub last: &'a State,
    pub syms: &'a SymbolTable,
    relocator: Relocator,
    /// Each of the last image's sections' last contribution's address:
    /// after it, the image writer's gap is zeros, not `int3`.
    last_starts: Vec<u32>,
    /// What this patch moved: each moved contribution's new place, by its
    /// identity; each external symbol it defines' new address, by name.
    pub moved: turbonop_hash::Map<crate::incremental::Id, Place>,
    pub moved_symbols: turbonop_hash::Map<Vec<u8>, u32>,
    /// The sections that grew into their tails: each one's RVA and new
    /// virtual size.
    pub grown: Vec<(u32, u32)>,
    /// The external symbols added (by an added section), each one's
    /// publics' flags: in `moved_symbols` too, but new to the image.
    pub added_symbols: turbonop_hash::Map<Vec<u8>, u32>,
    /// The places of the sections removed (RVA, size), and the names they
    /// defined (each one's identity).
    pub removed: Vec<(u32, u32)>,
    pub removed_names: turbonop_hash::Set<crate::incremental::Id>,
    /// The DLLs' import lookup and address tables a patch adds entries to:
    /// each one's RVA, and how many entries it had and has now.
    pub import_tables: Vec<GrownTable>,
    /// The imports a patch adds.
    pub added_imports: Vec<AddedImport>,
    /// The Rich header's padding now, if a recount changed it (its key
    /// did): the PE header moved after it (see [`move_pe_header`]).
    pub rich_padding: std::cell::Cell<Option<u32>>,
}

/// State being saved on a thread of its own: waited for whatever becomes
/// of the patch, not left writing into an `.ilk` the full link after it has.
struct Saving<T>(Option<std::thread::JoinHandle<T>>);

impl<T: Send + 'static> Saving<T> {
    fn start(save: impl FnOnce() -> T + Send + 'static) -> Saving<T> {
        Saving(Some(std::thread::spawn(save)))
    }

    fn join(mut self) -> std::thread::Result<T> {
        self.0.take().expect("joined once").join()
    }
}

impl<T> Drop for Saving<T> {
    fn drop(&mut self) {
        if let Some(thread) = self.0.take() {
            let _ = thread.join();
        }
    }
}

/// A DLL's import lookup or address table that a patch adds entries to.
pub struct GrownTable {
    pub rva: u32,
    /// The DLL's address table's RVA (its own, or its lookup table's
    /// pair's).
    pub addresses: u32,
    /// Its entries before, and now (its terminator not among them).
    pub was: u32,
    pub now: u32,
}

impl<'a> Patcher<'a> {
    /// Notes a name new to the image, of a symbol of type `ty`.
    fn add_symbol(&mut self, name: &[u8], ty: u16) {
        self.added_symbols
            .insert(name.to_vec(), crate::pdb::public_flags(ty));
    }

    pub fn new(last: &'a State, syms: &'a SymbolTable) -> Patcher<'a> {
        let relocator = Relocator {
            base: syms.base,
            sections: last
                .sections
                .iter()
                .map(|s| (s.rva, s.virtual_size))
                .collect(),
            tls: syms.tls,
            // (Patches are x64's.)
            types: turbonop_coff::relocation::Types::Amd64,
            // (The strictest: what may be refused is a full link's to say.)
            fixed: false,
            large_addresses: true,
        };
        // (Each section's last contribution's start: the places' chunks'
        // on every core, then the greatest.)
        let n = last.sections.len();
        let all: Vec<usize> = (0..last.places.len()).collect();
        let parts = turbonop_par::map_chunks(&all, 1 << 16, |chunk| {
            let mut starts = vec![0u32; n];
            for p in chunk.iter().map(|&i| last.places.entry(i).1) {
                if p.size == 0 {
                    continue;
                }
                if let Some(i) = last
                    .sections
                    .iter()
                    .position(|s| p.rva >= s.rva && p.rva < s.rva + s.virtual_size.max(1))
                {
                    starts[i] = starts[i].max(p.rva);
                }
            }
            vec![starts]
        });
        let mut last_starts = vec![0u32; n];
        for part in parts {
            for (a, b) in last_starts.iter_mut().zip(part) {
                *a = (*a).max(b);
            }
        }
        Patcher {
            last,
            syms,
            relocator,
            last_starts,
            moved: turbonop_hash::Map::default(),
            moved_symbols: turbonop_hash::Map::default(),
            grown: Vec::new(),
            added_symbols: turbonop_hash::Map::default(),
            removed: Vec::new(),
            removed_names: turbonop_hash::Set::default(),
            import_tables: Vec::new(),
            added_imports: Vec::new(),
            rich_padding: std::cell::Cell::new(None),
        }
    }

    /// Grows the section at `rva` to `size` (what moved into its tail): its
    /// symbols' sections and offsets are reckoned by it.
    pub fn grow(&mut self, rva: u32, size: u32) {
        for s in &mut self.relocator.sections {
            if s.0 == rva {
                s.1 = s.1.max(size);
            }
        }
        self.grown.push((rva, size));
    }

    /// Where each of `object`'s sections was in the last image (the object
    /// named `name`), if it was there.
    pub fn places(&self, name: &str, object: &Object) -> Vec<Option<Place>> {
        crate::incremental::section_identities(name, object)
            .into_iter()
            .map(|id| {
                self.moved
                    .get(&id)
                    .copied()
                    .or_else(|| self.last.places.get(&id))
            })
            .collect()
    }

    /// Where symbol `i` of `object` is (its sections at `places`), and
    /// whether a reference to it goes through its stub (`through_stub`).
    pub(crate) fn target(
        &self,
        object: &Object,
        places: &[Option<Place>],
        i: u32,
        through_stub: bool,
    ) -> Target {
        let Some(sym) = object.symbols.get(i as usize) else {
            return Target::None;
        };
        if sym.is_external() {
            return match self.syms.place(sym.name(object)) {
                Some(p) if through_stub && p.stub.is_some() => {
                    Target::Rva(p.stub.unwrap_or_default())
                }
                Some(p) => match self.moved_symbols.get(sym.name(object)) {
                    Some(&rva) => Target::Rva(rva),
                    None => p.target,
                },
                // (Added by this patch: reached directly.)
                None => match self.moved_symbols.get(sym.name(object)) {
                    Some(&rva) => Target::Rva(rva),
                    // (A weak external nothing defines, its default: as a
                    // full link resolves it, unless it would search the
                    // libraries for it.)
                    None => match sym.kind {
                        SymbolKind::Weak { default, search } if search != 2 && default != i => {
                            self.target(object, places, default, through_stub)
                        }
                        _ => Target::None,
                    },
                },
            };
        }
        match sym.kind {
            SymbolKind::Local { section, value } => places
                .get(section as usize)
                .copied()
                .flatten()
                .map_or(Target::None, |p| Target::Rva(p.rva + value)),
            SymbolKind::Absolute(v) => Target::Absolute(u64::from(v)),
            _ => Target::None,
        }
    }

    /// Section `s` of `object` (its sections at `places`), relocated, into
    /// `out` (its place's bytes, as many as the section has); what went
    /// wrong, if anything (a target the last image hadn't).
    pub fn section(
        &self,
        object: &Object,
        places: &[Option<Place>],
        s: usize,
        out: &mut [u8],
    ) -> Result<(), String> {
        let sec = &object.sections[s];
        let place = places[s].ok_or("not in the last image")?;
        out.get_mut(..sec.data(object).len())
            .ok_or("larger than its place")?
            .copy_from_slice(sec.data(object));
        let discardable = sec.characteristics & scn::MEM_DISCARDABLE != 0;
        let through_stubs =
            self.syms.stubs.is_some() && crate::incremental::refers_through_stubs(sec.name(object));
        for rel in sec.relocations(object) {
            let kind = rel.kind.get();
            let stub = through_stubs && !matches!(kind, amd64::SECREL | amd64::SECTION);
            let target = self.target(object, places, rel.symbol_table_index.get(), stub);
            if discardable && target == Target::None {
                continue;
            }
            if self.relocator.refused(kind, target).is_some() {
                return Err("a relocation link.exe may refuse".to_owned());
            }
            self.relocator
                .relocate(
                    out,
                    rel.virtual_address.get() as usize,
                    kind,
                    target,
                    place.rva,
                )
                .map_err(|bad| format!("a relocation that can't be applied ({bad:?})"))?;
        }
        Ok(())
    }
}

impl Patcher<'_> {
    /// Where the last image's byte at `rva` is in its file.
    pub fn file_offset(&self, rva: u32) -> Option<usize> {
        let s = self
            .last
            .sections
            .iter()
            .find(|s| rva >= s.rva && rva < s.rva + s.raw_size.max(s.virtual_size))?;
        (rva - s.rva < s.raw_size).then(|| (s.file_offset + (rva - s.rva)) as usize)
    }

    /// What the image writer fills the rest of a contribution's place at
    /// `rva` with: `int3` in code, but after its section's last
    /// contribution, zeros.
    pub fn gap_fill(&self, rva: u32) -> u8 {
        let last_in_section = self
            .last
            .sections
            .iter()
            .position(|x| rva >= x.rva && rva < x.rva + x.virtual_size.max(1))
            .is_some_and(|i| self.last_starts[i] == rva);
        if self.is_code(rva) && !last_in_section {
            0xCC
        } else {
            0
        }
    }

    /// Whether the last image's section at `rva` is discardable (its base
    /// relocations aren't made).
    pub fn is_discardable(&self, rva: u32) -> bool {
        self.last
            .sections
            .iter()
            .find(|s| rva >= s.rva && rva < s.rva + s.virtual_size.max(1))
            .is_some_and(|s| s.characteristics & scn::MEM_DISCARDABLE != 0)
    }

    /// Whether the last image's section at `rva` is code (its gaps are
    /// `int3`, as the image writer fills them).
    pub fn is_code(&self, rva: u32) -> bool {
        self.last
            .sections
            .iter()
            .find(|s| rva >= s.rva && rva < s.rva + s.virtual_size.max(1))
            .is_some_and(|s| s.characteristics & scn::CNT_CODE != 0)
    }

    /// Writes into the last image (`image`) section `s` of `object` (its
    /// sections at `places`): its bytes relocated, and what's left of its
    /// place after them filled as the image writer fills gaps.
    pub fn write_section(
        &self,
        image: &mut [u8],
        object: &Object,
        places: &[Option<Place>],
        s: usize,
    ) -> Result<(), String> {
        let sec = &object.sections[s];
        let place = places[s].ok_or("not in the last image")?;
        if sec.data(object).is_empty() {
            return Ok(());
        }
        let at = self
            .file_offset(place.rva)
            .ok_or("its place isn't in the last image's file")?;
        let old = place.size.max(crate::n32(sec.data(object).len())) as usize;
        let dst = image
            .get_mut(at..at + old)
            .ok_or("its place is past the last image's end")?;
        self.section(object, places, s, &mut dst[..sec.data(object).len()])?;
        let fill = self.gap_fill(place.rva);
        dst[sec.data(object).len()..].fill(fill);
        Ok(())
    }
}

/// Writes into the last image's `.pdata` (`pdata`: its bytes, as large as
/// the section may be, sorted by function) the changed objects' entries
/// (`entries`): every old entry for a function in their code as it was
/// (`owned`: its places, RVA and size) left out, theirs put in, the table
/// sorted again (as long as it is now, the rest of the old one cleared).
/// How many entries it has now.
pub fn replace_pdata(
    pdata: &mut [u8],
    entries: &[[u8; 12]],
    owned: &[(u32, u32)],
) -> Result<usize, String> {
    let begin = |e: &[u8]| u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
    let table = pdata.as_chunks_mut::<12>().0;
    // (The table's entries: up to its first empty one.)
    let n = table
        .iter()
        .position(|t| begin(t) == 0)
        .unwrap_or(table.len());
    // (The places sorted, each entry found among them by search: a
    // changed object can have thousands, the table hundreds of thousands
    // of entries.)
    let mut places: Vec<(u32, u32)> = owned.to_vec();
    places.sort_unstable();
    let mine = |b: u32| {
        let i = places.partition_point(|&(at, _)| at <= b);
        i.checked_sub(1)
            .is_some_and(|i| b < places[i].0 + places[i].1.max(1))
    };
    // (The others' entries are in order already: the changed objects'
    // sorted and merged in, not the whole table sorted again.)
    let mut theirs: Vec<[u8; 12]> = entries.iter().filter(|e| begin(*e) != 0).copied().collect();
    theirs.sort_unstable_by_key(|e| begin(e));
    let mut now: Vec<[u8; 12]> = Vec::with_capacity(n + theirs.len());
    let mut next = theirs.iter().peekable();
    for t in table[..n].iter().filter(|t| !mine(begin(*t))) {
        while let Some(e) = next.next_if(|e| begin(*e) < begin(t)) {
            now.push(*e);
        }
        now.push(*t);
    }
    now.extend(next.copied());
    if now.windows(2).any(|w| begin(&w[0]) == begin(&w[1])) {
        return Err("two .pdata entries for one function".to_owned());
    }
    if now.len() > table.len() {
        return Err("the .pdata entries past their section".to_owned());
    }
    table[..now.len()].copy_from_slice(&now);
    for t in &mut table[now.len()..n.max(now.len())] {
        *t = [0; 12];
    }
    Ok(now.len())
}

/// Sets the last image's time stamps (`image`: its file) to `stamp`, as a
/// link writes them: the file header's and each debug directory entry's.
pub fn set_time_stamps(image: &mut [u8], stamp: u32) -> Option<()> {
    let u16_at = |b: &[u8], at: usize| -> Option<u16> {
        Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
    };
    let u32_at = |b: &[u8], at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
    };
    let pe = u32_at(image, 0x3C)? as usize;
    let sections = usize::from(u16_at(image, pe + 6)?);
    let optional = usize::from(u16_at(image, pe + 20)?);
    let opt = pe + 24;
    let is64 = u16_at(image, opt)? == 0x20B;
    let dirs = opt + if is64 { 112 } else { 96 };
    let table = opt + optional;
    // (Each section's address, size, and file offset.)
    let mut map = Vec::with_capacity(sections);
    for i in 0..sections {
        let h = table + 40 * i;
        map.push((
            u32_at(image, h + 12)?,
            u32_at(image, h + 16)?,
            u32_at(image, h + 20)?,
        ));
    }
    let file_offset = |rva: u32| -> Option<usize> {
        map.iter()
            .find(|&&(at, raw, _)| rva >= at && rva < at + raw)
            .map(|&(at, _, off)| (off + (rva - at)) as usize)
    };
    image
        .get_mut(pe + 8..pe + 12)?
        .copy_from_slice(&stamp.to_le_bytes());
    // (The debug directory: entry 6. The export directory's stamp is
    // link.exe's all ones, whatever the link's.)
    let dir = |image: &[u8], k: usize| -> Option<(u32, u32)> {
        Some((
            u32_at(image, dirs + 8 * k)?,
            u32_at(image, dirs + 8 * k + 4)?,
        ))
    };
    if let Some((rva, size)) = dir(image, 6).filter(|d| d.1 >= 28)
        && let Some(at) = file_offset(rva)
    {
        for k in 0..(size as usize / 28) {
            let e = at + 28 * k;
            image
                .get_mut(e + 4..e + 8)?
                .copy_from_slice(&stamp.to_le_bytes());
        }
    }
    Some(())
}

impl Patcher<'_> {
    /// Section `s` of `object` (its sections at `places`) with its
    /// relocations applied, as the image writer's `relocated` does for debug
    /// information: a SECREL in a thread-local's record, its offset in the
    /// TLS template; in any other, its offset in its section; a relocation
    /// to what the last image hadn't, its field as it was.
    pub fn relocated(&self, object: &Object, places: &[Option<Place>], s: usize) -> Vec<u8> {
        let sec = &object.sections[s];
        let mut out = sec.data(object).to_vec();
        let thread = if sec.name(object).starts_with(b".debug$S") {
            crate::write::Image::thread_records(sec.data(object))
        } else {
            Vec::new()
        };
        for rel in sec.relocations(object) {
            let at = rel.virtual_address.get() as usize;
            let target = self.target(object, places, rel.symbol_table_index.get(), false);
            if rel.kind.get() == amd64::SECREL
                && !thread.iter().any(|r| r.contains(&at))
                && let Target::Rva(rva) = target
                && let Some(field) = out.get_mut(at..at + 4)
            {
                let n = self.relocator.section_number(rva);
                let start = n
                    .checked_sub(1)
                    .and_then(|i| self.relocator.sections.get(usize::from(i)))
                    .map_or(0, |&(start, _)| start);
                let old = u32::from_le_bytes([field[0], field[1], field[2], field[3]]);
                field.copy_from_slice(&old.wrapping_add(rva - start).to_le_bytes());
                continue;
            }
            let _ = self
                .relocator
                .relocate(&mut out, at, rel.kind.get(), target, 0);
        }
        out
    }
}

/// How two updates of the PDB at `path` compare (each applied to a copy of
/// it): "the same", or which streams differ (their numbers, and where).
pub fn compare_updates(
    path: &std::path::Path,
    a: &turbonop_pdb_write::Updated,
    b: &turbonop_pdb_write::Updated,
) -> String {
    let Ok(old) = std::fs::read(path) else {
        return "the last PDB isn't there".to_owned();
    };
    let apply = |u: &turbonop_pdb_write::Updated| {
        let mut file = old.clone();
        if (file.len() as u64) < u.len {
            file.resize(usize::try_from(u.len).unwrap_or(usize::MAX), 0);
        }
        for w in &u.writes {
            let at = usize::try_from(w.offset).unwrap_or(usize::MAX);
            if let Some(dst) = file.get_mut(at..at + w.bytes.len()) {
                dst.copy_from_slice(&w.bytes);
            }
        }
        file
    };
    let (fa, fb) = (apply(a), apply(b));
    let (Ok(ma), Ok(mb)) = (turbonop_pdb::Msf::parse(&fa), turbonop_pdb::Msf::parse(&fb)) else {
        return "one isn't an MSF file".to_owned();
    };
    if ma.stream_count() != mb.stream_count() {
        return format!("{} streams, not {}", mb.stream_count(), ma.stream_count());
    }
    let mut differ = Vec::new();
    for i in 0..u32::try_from(ma.stream_count()).unwrap_or(0) {
        let (sa, sb) = (ma.stream(i).ok(), mb.stream(i).ok());
        let same = match (&sa, &sb) {
            (Some(x), Some(y)) => x[..] == y[..],
            (None, None) => true,
            _ => false,
        };
        if !same {
            let at = match (&sa, &sb) {
                (Some(x), Some(y)) => x
                    .iter()
                    .zip(y.iter())
                    .position(|(p, q)| p != q)
                    .unwrap_or(x.len().min(y.len())),
                _ => 0,
            };
            let near = |x: &Option<turbonop_pdb::StreamData<'_>>| {
                x.as_ref()
                    .and_then(|x| x.get(at..(at + 12).min(x.len())))
                    .map(|b| b.iter().map(|v| format!("{v:02x}")).collect::<String>())
                    .unwrap_or_default()
            };
            differ.push(format!(
                "stream {i} ({} | {} bytes, from {at:#x}: {} | {})",
                sa.as_ref().map_or(0, |x| x.len()),
                sb.as_ref().map_or(0, |x| x.len()),
                near(&sa),
                near(&sb)
            ));
        }
    }
    if differ.is_empty() {
        "the same".to_owned()
    } else {
        format!(
            "{} streams differ: {}",
            differ.len(),
            differ
                .iter()
                .take(6)
                .cloned()
                .collect::<Vec<_>>()
                .join("; ")
        )
    }
}

/// What a patch relink did (see [`relink`]).
pub struct Patched {
    /// How many objects it patched in.
    pub changed: usize,
    /// The PDB's warnings.
    pub warnings: Vec<crate::resolve::LinkError>,
}

/// An object on the command line, or a library's member, read for a
/// patch.
struct Read {
    /// Its name: its path, or `x.lib(member.obj)`.
    path: String,
    /// Its key in the state (see `incremental::object_key`); its library
    /// (by index) and its place among the library's members of its name,
    /// for a member.
    key: crate::incremental::Id,
    library: Option<u32>,
    ordinal: Option<u32>,
    object: Object,
    /// Its sections added since the last link (by index), and its kept
    /// bits by its sections now (if they're others than the state's).
    added: Vec<usize>,
    kept: Option<Vec<u8>>,
    /// Its sections removed (by identity), and the names they defined.
    removed: Vec<crate::incremental::Id>,
    removed_names: Vec<crate::incremental::Id>,
    /// Of those, the pieces of initializer tables: each one's identity and
    /// its name's id (see `ObjectReferences::initializers`).
    removed_initializers: Vec<(crate::incremental::Id, crate::incremental::Id)>,
    /// Its sections whose symbols moved within them (by identity).
    shifted: Vec<crate::incremental::Id>,
}

/// How a changed object's sections changed (see [`Read`]).
#[derive(Default)]
struct Changes {
    /// The names it defined before (when its shape changed: see
    /// `refers_anew`).
    defined_before: Option<Vec<crate::incremental::Id>>,
    added: Vec<usize>,
    kept: Option<Vec<u8>>,
    removed: Vec<crate::incremental::Id>,
    removed_names: Vec<crate::incremental::Id>,
    removed_initializers: Vec<(crate::incremental::Id, crate::incremental::Id)>,
    shifted: Vec<crate::incremental::Id>,
}

/// Reads the object at `path` (kept for the process: the patch's objects
/// are read as the link reads them).
fn read_object(path: &str) -> Result<Object, String> {
    let data: &'static [u8] = Box::leak(
        std::fs::read(path)
            .map_err(|e| format!("{path}: {e}"))?
            .into_boxed_slice(),
    );
    Object::parse(data).map_err(|e| format!("{path}: {e:?}"))
}

/// The member of library `library` named `name` (`library(member)`, as
/// its file is), the `ordinal`th of that name, parsed.
fn read_member(library: &str, name: &str, ordinal: u32) -> Result<Object, String> {
    let data = crate::inputs::read(std::path::Path::new(library))
        .map_err(|e| format!("{library}: {e}"))?;
    let archive =
        turbonop_archive::Archive::parse(data).map_err(|e| format!("{library}: {e:?}"))?;
    let ordinals = crate::incremental::member_ordinals(&archive);
    let m = archive
        .files()
        .find(|m| {
            format!("{library}({})", String::from_utf8_lossy(&m.name)) == name
                && ordinals.get(&m.header_offset).copied().unwrap_or(0) == ordinal
        })
        .ok_or_else(|| format!("{name}: not in its library"))?;
    let data = crate::resolve::member_bytes(&archive, library, &m)
        .map_err(|e| format!("{name}: {}", e.message))?;
    Object::parse(data).map_err(|e| format!("{name}: {e:?}"))
}

/// The image `out`'s imported DLLs (the import directory's, then the
/// delay-load one's), each its imports' names' ids (`__imp_X` and `X`, of
/// those imported by name), sorted; `last` its state (its sections' places
/// in the file).
fn import_dlls(
    out: &std::path::Path,
    last: &State,
) -> Result<Vec<Vec<crate::incremental::Id>>, String> {
    use crate::incremental::stable_id;
    let b = std::fs::read(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let bad = || "the last image's imports aren't read".to_owned();
    let u16_at = |at: usize| b.get(at..at + 2).map(|x| u16::from_le_bytes([x[0], x[1]]));
    let u32_at = |at: usize| {
        b.get(at..at + 4)
            .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
    };
    let u64_at = |at: usize| {
        b.get(at..at + 8)
            .map(|x| u64::from_le_bytes(x.try_into().unwrap_or([0; 8])))
    };
    // (An RVA's place in the file.)
    let at = |rva: u32| -> Option<usize> {
        let s = last
            .sections
            .iter()
            .find(|s| rva >= s.rva && rva < s.rva + s.raw_size.max(1))?;
        usize::try_from(rva - s.rva + s.file_offset).ok()
    };
    let cstr = |rva: u32| -> Option<&[u8]> {
        let o = at(rva)?;
        let rest = b.get(o..)?;
        Some(&rest[..rest.iter().position(|&c| c == 0)?])
    };
    let pe = u32_at(0x3C).ok_or_else(bad)? as usize;
    let opt = pe + 24;
    let is64 = u16_at(opt).ok_or_else(bad)? == 0x20B;
    let dirs = opt + if is64 { 112 } else { 96 };
    // (A lookup table's names, at `rva`.)
    let names = |rva: u32| -> Option<Vec<crate::incremental::Id>> {
        let mut out = Vec::new();
        let mut o = at(rva)?;
        loop {
            let (entry, by_ordinal) = if is64 {
                let e = u64_at(o)?;
                (e & 0x7FFF_FFFF, e >> 63 != 0)
            } else {
                let e = u64::from(u32_at(o)?);
                (e & 0x7FFF_FFFF, e >> 31 != 0)
            };
            if entry == 0 && !by_ordinal {
                break;
            }
            if !by_ordinal {
                let n = cstr(u32::try_from(entry).ok()? + 2)?;
                out.push(stable_id(&[n]));
                out.push(stable_id(&[&[&b"__imp_"[..], n].concat()]));
            }
            o += if is64 { 8 } else { 4 };
        }
        out.sort_unstable();
        Some(out)
    };
    let mut dlls = Vec::new();
    // (Import descriptors: 20 bytes, the lookup table's RVA first; delay
    // ones: 32, its at 16.)
    for (dir, size, lookup) in [(1usize, 20usize, 0usize), (13, 32, 16)] {
        let rva = u32_at(dirs + 8 * dir).ok_or_else(bad)?;
        if rva == 0 {
            continue;
        }
        let mut o = at(rva).ok_or_else(bad)?;
        loop {
            let table = u32_at(o + lookup).ok_or_else(bad)?;
            let name = u32_at(o + if dir == 1 { 12 } else { 4 }).ok_or_else(bad)?;
            if table == 0 && name == 0 {
                break;
            }
            dlls.push(names(table).ok_or_else(bad)?);
            o += size;
        }
    }
    Ok(dlls)
}

/// Whether a full link with `config` would take the files the last link
/// took, in its order, and import what the image imports, from its DLLs in
/// their order: the resolver itself run on the link's inputs, its loaded
/// objects (the command line's and the libraries' members) against the
/// references' (`objects`, the last link's keys in their order), its
/// imports against the image's DLLs (`dlls`: each one's names and their
/// `__imp_` names, sorted, in the image's order, the delay-loaded ones
/// last). Run only where a changed object's references change which
/// members a link might take, or the DLLs' order.
fn walk_the_same(
    config: &crate::config::Config,
    objects: &[crate::incremental::Id],
    dlls: &[Vec<crate::incremental::Id>],
) -> Result<
    (
        crate::resolve::Resolved,
        Vec<NewImport>,
        Vec<crate::incremental::Id>,
    ),
    String,
> {
    use crate::incremental::stable_id;
    use crate::resolve::FileKind;
    let mut errors = Vec::new();
    let r = crate::resolve::resolve(config.clone(), &mut errors)
        .ok_or("its inputs don't resolve as a link's")?;
    if errors.iter().any(|e| !e.warning) {
        return Err("its inputs don't resolve as a link's".to_owned());
    }
    let now: Vec<crate::incremental::Id> = r
        .files
        .iter()
        .filter(|f| matches!(f.kind, FileKind::Object { .. }))
        .map(crate::incremental::object_key)
        .collect();
    if now != objects {
        // (Which: members taken anew only, the others in their order; some
        // no longer taken; or the same in another order.)
        let gone = objects.iter().any(|o| !now.contains(o));
        let added = now.iter().any(|o| !objects.contains(o));
        let kept_in_order = now
            .iter()
            .filter(|o| objects.contains(o))
            .eq(objects.iter().filter(|o| now.contains(o)));
        if !(gone && !added && kept_in_order) {
            return Err(match (added, gone, kept_in_order) {
                (true, false, true) => "the library walk takes members anew",
                (_, true, _) => "the library walk no longer takes members",
                _ => "the library walk takes members in another order",
            }
            .to_owned());
        }
    }
    // (Those no longer taken, the rest in their order: the caller's to
    // remove.)
    let gone_members: Vec<crate::incremental::Id> = objects
        .iter()
        .filter(|o| !now.contains(o))
        .copied()
        .collect();
    // (Each DLL's imports, in the order the link first takes one of each:
    // the regular ones, then the delay-loaded ones.)
    let mut regular: Vec<(Vec<u8>, Vec<crate::incremental::Id>)> = Vec::new();
    let mut delayed: Vec<(Vec<u8>, Vec<crate::incremental::Id>)> = Vec::new();
    // (Each import, its DLL's place among the regular ones, its name, its
    // hint, its thunk's name (a function's), whether it's delay-loaded.)
    let mut imports: Vec<(NewImport, bool)> = Vec::new();
    for f in &r.files {
        let FileKind::Import {
            import,
            delay,
            thunk,
            ..
        } = &f.kind
        else {
            continue;
        };
        let list = if *delay { &mut delayed } else { &mut regular };
        let dll = import.dll.to_ascii_lowercase();
        let at = match list.iter().position(|d| d.0 == dll) {
            Some(at) => at,
            None => {
                list.push((dll, Vec::new()));
                list.len() - 1
            }
        };
        if let Some(n) = import.import_name() {
            list[at].1.push(stable_id(&[n]));
            list[at].1.push(stable_id(&[&[&b"__imp_"[..], n].concat()]));
            imports.push((
                NewImport {
                    dll: at,
                    library: crate::resolve::library_and_member(&f.name)
                        .map_or(&f.name[..], |(library, _)| library)
                        .to_owned(),
                    name: n.to_vec(),
                    hint: import.ordinal_or_hint,
                    thunk: thunk.map(|g| r.globals[g as usize].name.to_vec()),
                },
                *delay,
            ));
        }
    }
    let now: Vec<Vec<crate::incremental::Id>> = regular
        .into_iter()
        .chain(delayed)
        .map(|(_, mut names)| {
            names.sort_unstable();
            names.dedup();
            names
        })
        .collect();
    let mut was: Vec<Vec<crate::incremental::Id>> = dlls.to_vec();
    for d in &mut was {
        d.dedup();
    }
    // (The same DLLs, in their order, each with every import it had; the
    // regular ones' imports more, by name: added to their tables.)
    let other = || "its imports, or their DLLs' order, other than the image's".to_owned();
    if now.len() != was.len() {
        return Err(other());
    }
    let mut added: Vec<NewImport> = Vec::new();
    for (d, (n, w)) in now.iter().zip(&was).enumerate() {
        if w.iter().any(|x| n.binary_search(x).is_err()) {
            return Err(other());
        }
        if n.len() == w.len() {
            continue;
        }
        for (imp, delay) in &imports {
            if imp.dll != d || *delay || w.binary_search(&stable_id(&[&imp.name])).is_ok() {
                continue;
            }
            added.push(imp.clone());
        }
    }
    // (Each import added is a regular one, by name.)
    let counted: usize = now
        .iter()
        .zip(&was)
        .map(|(n, w)| (n.len() - w.len()) / 2)
        .sum();
    if counted != added.len() {
        return Err(other());
    }
    Ok((r, added, gone_members))
}

/// One of the image's regular import descriptors' tables (see
/// [`import_room`]): its lookup and address tables' RVAs, its entries,
/// and the slots each table has before the next thing (its terminator
/// among them).
struct ImportTables {
    /// The DLL's name, as the descriptor names it.
    name: Vec<u8>,
    lookup: u32,
    addresses: u32,
    entries: u32,
    slots: u32,
}

/// The image's room for imports a patch adds: each regular DLL's tables,
/// in the descriptors' order, and the free span after the hint/name
/// entries and DLL names (to the end of their section's file data), from
/// the image itself (the incremental layout leaves null slots after each
/// table and room after the names).
fn import_room(
    out: &std::path::Path,
    last: &State,
) -> Result<(Vec<ImportTables>, (u32, u32)), String> {
    let b = std::fs::read(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let bad = || "the last image's imports aren't read".to_owned();
    let u16_at = |at: usize| b.get(at..at + 2).map(|x| u16::from_le_bytes([x[0], x[1]]));
    let u32_at = |at: usize| {
        b.get(at..at + 4)
            .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
    };
    let u64_at = |at: usize| {
        b.get(at..at + 8)
            .map(|x| u64::from_le_bytes(x.try_into().unwrap_or([0; 8])))
    };
    let section_of = |rva: u32| {
        last.sections
            .iter()
            .find(|s| rva >= s.rva && rva < s.rva + s.raw_size.max(1))
    };
    let at = |rva: u32| -> Option<usize> {
        let s = section_of(rva)?;
        usize::try_from(rva - s.rva + s.file_offset).ok()
    };
    // (A string's end, its terminator and the even padding after it.)
    let string_end = |rva: u32| -> Option<u32> {
        let o = at(rva)?;
        let n = b.get(o..)?.iter().position(|&c| c == 0)?;
        Some((rva + crate::n32(n) + 2) & !1)
    };
    let pe = u32_at(0x3C).ok_or_else(bad)? as usize;
    let opt = pe + 24;
    if u16_at(opt).ok_or_else(bad)? != 0x20B {
        return Err("imports added to a 32-bit image".to_owned());
    }
    let dirs = opt + 112;
    let dir = u32_at(dirs + 8).ok_or_else(bad)?;
    let mut o = at(dir).ok_or_else(bad)?;
    let mut tables: Vec<ImportTables> = Vec::new();
    let mut names_start = u32::MAX;
    let mut names_end = 0u32;
    loop {
        let (lookup, name, addresses) = (
            u32_at(o).ok_or_else(bad)?,
            u32_at(o + 12).ok_or_else(bad)?,
            u32_at(o + 16).ok_or_else(bad)?,
        );
        if lookup == 0 && name == 0 {
            break;
        }
        names_start = names_start.min(name);
        names_end = names_end.max(string_end(name).ok_or_else(bad)?);
        let mut entries = 0u32;
        loop {
            let e = u64_at(at(lookup + 8 * entries).ok_or_else(bad)?).ok_or_else(bad)?;
            if e == 0 {
                break;
            }
            if e >> 63 == 0 {
                let hint = u32::try_from(e).map_err(|_| bad())?;
                names_start = names_start.min(hint);
                names_end = names_end.max(string_end(hint + 2).ok_or_else(bad)?);
            }
            entries += 1;
        }
        let dll = {
            let o = at(name).ok_or_else(bad)?;
            let n = b
                .get(o..)
                .and_then(|x| x.iter().position(|&c| c == 0))
                .ok_or_else(bad)?;
            b[o..o + n].to_vec()
        };
        tables.push(ImportTables {
            name: dll,
            lookup,
            addresses,
            entries,
            slots: 0,
        });
        o += 20;
    }
    // (Each table's slots: as far as the next table, or the names.)
    let mut starts: Vec<u32> = tables
        .iter()
        .flat_map(|t| [t.lookup, t.addresses])
        .chain([names_start])
        .collect();
    starts.sort_unstable();
    for t in &mut tables {
        let next = |x: u32| starts.iter().copied().find(|&s| s > x).unwrap_or(x);
        let slots = |x: u32| (next(x) - x) / 8;
        t.slots = slots(t.lookup).min(slots(t.addresses));
    }
    let s = section_of(names_start).ok_or_else(bad)?;
    Ok((tables, (names_end, s.rva + s.raw_size)))
}

/// An import a patch added, where it put it.
pub struct AddedImport {
    /// Its DLL's name, as its import descriptor has it.
    pub dll: Vec<u8>,
    /// The path of the library it's from.
    pub library: String,
    /// Its DLL's import address table's RVA, and its entry's index there
    /// (and in the lookup table).
    pub table: u32,
    pub entry: u32,
    /// Its hint/name entry: RVA and size.
    pub name: (u32, u32),
    /// Its thunk's name and RVA, if it has one.
    pub thunk: Option<(Vec<u8>, u32)>,
}

/// An import a patch adds to a DLL the image imports from (see
/// [`walk_the_same`]): the DLL's place among the image's import
/// descriptors, its library's path, the name it's imported by, its hint,
/// and its thunk's name (a function's: link.exe keeps a thunk for each one an incremental link
/// loads, called or not).
#[derive(Clone)]
struct NewImport {
    dll: usize,
    library: String,
    name: Vec<u8>,
    hint: u16,
    thunk: Option<Vec<u8>>,
}

/// How many of `libraries` (the state's: path and stamp) list `name` in
/// their symbol tables.
fn listed_by(
    libraries: &[(String, Option<crate::incremental::Stamp>)],
    name: &[u8],
) -> Result<usize, String> {
    let mut n = 0;
    for (p, _) in libraries {
        let data = crate::inputs::read(std::path::Path::new(p)).map_err(|e| format!("{p}: {e}"))?;
        // (A resource file is among them: not an archive, listing nothing.)
        let Ok(archive) = turbonop_archive::Archive::parse(data) else {
            continue;
        };
        if archive.symbols().iter().any(|s| s.name == name) {
            n += 1;
        }
    }
    Ok(n)
}

/// An object on the command line's key in the state (see
/// `incremental::object_key`): its path, no library, no member.
fn key_of(path: &str) -> crate::incremental::Id {
    crate::incremental::key_of(path, None, None)
}

/// How far the section at `rva` reaches before the next one starts (0 for
/// the last): what its header's virtual size is at least, in the
/// incremental layout.
pub(crate) fn span_to_next(sections: &[crate::incremental::SectionState], rva: u32) -> u32 {
    sections
        .iter()
        .map(|s| s.rva)
        .filter(|&r| r > rva)
        .min()
        .map_or(0, |next| next - rva)
}

/// The base relocations' sites (address and type) in the last image's
/// `.reloc` (`reloc`: its bytes).
fn reloc_sites(reloc: &[u8]) -> Vec<(u32, u16)> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 8 <= reloc.len() {
        let page = u32::from_le_bytes(reloc[at..at + 4].try_into().expect("4"));
        let size = u32::from_le_bytes(reloc[at + 4..at + 8].try_into().expect("4")) as usize;
        if size < 8 {
            break;
        }
        for e in reloc[at + 8..(at + size).min(reloc.len())]
            .as_chunks::<2>()
            .0
        {
            let v = u16::from_le_bytes(*e);
            if v >> 12 != 0 {
                out.push((page + u32::from(v & 0xFFF), v >> 12));
            }
        }
        at += size;
    }
    out
}

/// The base relocations in `reloc` (a `.reloc`'s bytes) that aren't of
/// type 0: each one's site and its entry's offset in `reloc`.
fn reloc_entries(reloc: &[u8]) -> Vec<(u32, usize)> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 8 <= reloc.len() {
        let page = u32::from_le_bytes(reloc[at..at + 4].try_into().expect("4"));
        let size = u32::from_le_bytes(reloc[at + 4..at + 8].try_into().expect("4")) as usize;
        if size < 8 {
            break;
        }
        let end = (at + size).min(reloc.len());
        let mut e = at + 8;
        while e + 2 <= end {
            let v = u16::from_le_bytes([reloc[e], reloc[e + 1]]);
            if v >> 12 != 0 {
                out.push((page + u32::from(v & 0xFFF), e));
            }
            e += 2;
        }
        at += size;
    }
    out
}

/// The base relocations of type 0 in `reloc` (a `.reloc`'s bytes): each
/// one's site and its entry's offset in `reloc`. In the incremental
/// layout's initializer tables' room, each pointer has one, for a patch to
/// make the pointer's (see `Layout::initializer_rooms`).
fn reloc_placeholders(reloc: &[u8]) -> Vec<(u32, usize)> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 8 <= reloc.len() {
        let page = u32::from_le_bytes(reloc[at..at + 4].try_into().expect("4"));
        let size = u32::from_le_bytes(reloc[at + 4..at + 8].try_into().expect("4")) as usize;
        if size < 8 {
            break;
        }
        let end = (at + size).min(reloc.len());
        let mut e = at + 8;
        while e + 2 <= end {
            let v = u16::from_le_bytes([reloc[e], reloc[e + 1]]);
            if v >> 12 == 0 {
                out.push((page + u32::from(v & 0xFFF), e));
            }
            e += 2;
        }
        at += size;
    }
    out
}

/// The writes that count `object`, added after the last link's objects, in
/// the Rich header and the VC_FEATURE record (see [`recounted`]), and
/// `imports` imports added (one recount: each reads the image as it was).
fn added_object_counts(
    image: &mut std::fs::File,
    patcher: &Patcher<'_>,
    object: &Object,
    imports: u32,
) -> Result<Vec<(usize, Vec<u8>)>, String> {
    // (The walk starts with the command line's last object: its compiler's
    // entry moves to the end, one more.)
    let edit = |entries: &mut Vec<(u32, u32)>, id: u32| -> Result<(), String> {
        if imports > 0 {
            entries
                .iter_mut()
                .find(|e| e.0 == crate::rich::IMPORT)
                .ok_or("the Rich header counts no imports")?
                .1 += imports;
        }
        let i = entries
            .iter()
            .position(|e| e.0 == id)
            .ok_or("its compiler not in the Rich header")?;
        let (_, count) = entries.remove(i);
        entries.push((id, count + 1));
        Ok(())
    };
    recounted(image, patcher, object.comp_id, object.feat_00, &edit, true)
}

/// What removing an object means (see [`removal_analysis`]): its
/// references (taken out of the link's), the names that go with it, and
/// the names whose copies another object's take over (that object's key,
/// the name).
struct Removal {
    gone: crate::incremental::ObjectReferences,
    names_gone: Vec<crate::incremental::Id>,
    takeovers: Vec<(crate::incremental::Id, crate::incremental::Id)>,
}

/// Whether a patch may remove the object `key` (`label` in messages), the
/// command line having `objects` objects: nothing left refers to what only
/// its copy gave the image (another command-line object's COMDAT copy may
/// take over), nothing it alone pulled in from a library loses its reason
/// to be there, and its sections are droppable. Its references are taken
/// out of `refs` (the later objects' orders one less).
fn removal_analysis(
    refs: &mut crate::incremental::References,
    key: crate::incremental::Id,
    label: &str,
    objects: u32,
) -> Result<Removal, String> {
    let p = label;
    let i = refs
        .index_of(key)
        .ok_or_else(|| format!("{p}: removed, but not in the references"))?;
    let gone = refs.objects.remove(i);
    // (Each name it defined: its copy the image's if no object before it
    // defines it too (the first copy stands). Then nothing may refer to
    // it; another object's copy, if any, takes over; else the name goes.)
    let mut names_gone: Vec<crate::incremental::Id> = Vec::new();
    let mut takeovers: Vec<(crate::incremental::Id, crate::incremental::Id)> = Vec::new();
    for n in &gone.defines {
        let earlier = refs
            .objects
            .iter()
            .any(|o| o.order < gone.order && o.defines.binary_search(n).is_ok());
        if earlier {
            continue;
        }
        // (Another object's copy, which the link discarded: the first of
        // them, in the walk's order, a full link's now.)
        let successor = refs
            .objects
            .iter()
            .filter(|o| o.defines.binary_search(n).is_ok())
            .min_by_key(|o| o.order);
        if let Some(s) = successor {
            if s.order >= objects {
                return Err(format!(
                    "{p}: removed, and a library member's copy of what it defined would take over"
                ));
            }
            takeovers.push((s.key, *n));
            continue;
        }
        if refs.objects.iter().any(|o| o.refers_to(n)) {
            return Err(format!(
                "{p}: removed, but what it defined is referred to elsewhere"
            ));
        }
        names_gone.push(*n);
    }
    for n in &gone.names {
        let a_members = refs
            .objects
            .iter()
            .any(|o| o.order >= objects && o.defines.binary_search(n).is_ok());
        if a_members
            && !refs
                .objects
                .iter()
                .any(|o| o.names.binary_search(n).is_ok())
        {
            return Err(format!(
                "{p}: removed, and a library member it alone referred to with it"
            ));
        }
    }
    if gone
        .kept
        .iter()
        .zip(&gone.plain)
        .any(|(&k, &plain)| k && !plain)
    {
        return Err(format!("{p}: removed, with a section of a table"));
    }
    for o in &mut refs.objects {
        if o.order > gone.order {
            o.order -= 1;
        }
    }
    // (Each name it gave as a weak external: the image's still if another
    // object defines it, or gives it too; else gone, if nothing refers to
    // it.)
    for n in &gone.weaks {
        if refs
            .objects
            .iter()
            .any(|o| o.defines.binary_search(n).is_ok() || o.weaks.binary_search(n).is_ok())
        {
            continue;
        }
        if refs
            .objects
            .iter()
            .any(|o| o.names.binary_search(n).is_ok())
        {
            return Err(format!(
                "{p}: removed, but a weak external it gave is referred to elsewhere"
            ));
        }
        names_gone.push(*n);
    }
    Ok(Removal {
        gone,
        names_gone,
        takeovers,
    })
}

/// An edit of the Rich header's entries (the linker's aside), given the
/// object's compiler.
type RichEdit<'a> = dyn Fn(&mut Vec<(u32, u32)>, u32) -> Result<(), String> + 'a;

/// The writes that recount the image's Rich header (its entries, but the
/// linker's last, through `edit`, given the object's compiler) and its
/// VC_FEATURE record (the object's counts `added`, or taken away),
/// as a full link counts them. Declines (an error) if the entries' padding
/// would change with the key (the PE header would move), or if the image
/// counts resources or exports (they come first in the walk).
fn recounted(
    image: &mut std::fs::File,
    patcher: &Patcher<'_>,
    comp_id: Option<u32>,
    feat_00: Option<u32>,
    edit: &RichEdit<'_>,
    added: bool,
) -> Result<Vec<(usize, Vec<u8>)>, String> {
    use crate::rich;
    use std::io::{Read as _, Seek, SeekFrom};
    let mut head = vec![0u8; 0x1000];
    image
        .seek(SeekFrom::Start(0))
        .and_then(|_| image.read_exact(&mut head))
        .map_err(|e| e.to_string())?;
    let u16_at = |b: &[u8], at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
    let u32_at = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().expect("4"));
    let pe = u32_at(&head, 0x3C) as usize;
    if pe < 0x80 + 0x18 || pe + 0x200 > head.len() {
        return Err("its Rich header isn't the link's".to_owned());
    }
    // (A `/STUB`'s: a full link counts it.)
    let dos = crate::write::dos_header();
    if head[..0x3C] != dos[..0x3C] || head[0x40..0x80] != dos[0x40..] {
        return Err("its stub isn't link.exe's".to_owned());
    }
    // (The Rich header: "Rich" and the key, after the entries.)
    let rich_at = (0x80..pe - 4)
        .step_by(4)
        .find(|&at| &head[at..at + 4] == b"Rich")
        .ok_or("no Rich header")?;
    let key = u32_at(&head, rich_at + 4);
    let mut entries: Vec<(u32, u32)> = (0x80 + 16..rich_at)
        .step_by(8)
        .map(|at| (u32_at(&head, at) ^ key, u32_at(&head, at + 4) ^ key))
        .collect();
    let padding_was = crate::n32((pe - rich_at - 8) / 8);
    if entries.iter().any(|e| {
        matches!(
            e.0,
            rich::CVTRES_COMP_ID | rich::EXPORT_COMP_ID | rich::RES_BESIDE_MANIFEST_COMP_ID
        )
    }) || entries.last().map(|e| e.0) != Some(rich::LINKER_COMP_ID)
    {
        return Err("its Rich header counts resources or exports".to_owned());
    }
    let id = comp_id.unwrap_or(0);
    let linker = entries.pop().ok_or("no Rich header")?;
    edit(&mut entries, id)?;
    entries.push(linker);
    let key_now = rich::key(&crate::write::dos_header(), &entries);
    let opt = pe + 24;
    let is64 = u16_at(&head, opt) == 0x20B;
    let sections = usize::from(u16_at(&head, pe + 6));
    let file_align = u32_at(&head, opt + 36);
    // (Other padding, as the key now has it: the PE header and the section
    // headers moved after it, if they still fit before the first section.)
    let padding_now = rich::padding(
        key_now,
        rich::STUB,
        entries.len(),
        sections,
        is64,
        file_align,
    );
    if padding_now != padding_was {
        let optional = usize::from(u16_at(&head, pe + 20));
        let end = rich_at + 8 + 8 * padding_now as usize + 24 + optional + 40 * sections;
        let first = patcher
            .last
            .sections
            .iter()
            .map(|s| s.file_offset as usize)
            .filter(|&o| o > 0)
            .min()
            .unwrap_or(0);
        if end > first {
            return Err("the Rich header's padding would change".to_owned());
        }
        patcher.rich_padding.set(Some(padding_now));
    }
    let mut rich_bytes = vec![0u8; rich_at + 8 - 0x80];
    rich::write(&mut rich_bytes, &entries, key_now);
    let mut out = vec![(0x80, rich_bytes)];
    // (The VC_FEATURE record: its five counts, the object's added.)
    let dirs = opt + if is64 { 112 } else { 96 };
    let (debug_rva, debug_size) = (u32_at(&head, dirs + 8 * 6), u32_at(&head, dirs + 8 * 6 + 4));
    if debug_size > 0 {
        let at = patcher
            .file_offset(debug_rva)
            .ok_or("the debug directory outside the file")?;
        let mut dir = vec![0u8; debug_size as usize];
        image
            .seek(SeekFrom::Start(at as u64))
            .and_then(|_| image.read_exact(&mut dir))
            .map_err(|e| e.to_string())?;
        for e in dir.as_chunks::<28>().0 {
            // (IMAGE_DEBUG_TYPE_VC_FEATURE: its size, its data's offset.)
            if u32_at(e, 12) == 12 && u32_at(e, 16) == 20 {
                let data_at = u32_at(e, 24);
                let mut data = [0u8; 20];
                image
                    .seek(SeekFrom::Start(u64::from(data_at)))
                    .and_then(|_| image.read_exact(&mut data))
                    .map_err(|e| e.to_string())?;
                let counts = crate::write::vc_feature_counts(comp_id, feat_00);
                for (k, n) in counts.iter().enumerate() {
                    let was = u32_at(&data, 4 * k);
                    let v = if added {
                        was.wrapping_add(*n)
                    } else {
                        was.wrapping_sub(*n)
                    };
                    data[4 * k..4 * k + 4].copy_from_slice(&v.to_le_bytes());
                }
                out.push((data_at as usize, data.to_vec()));
            }
        }
    }
    Ok(out)
}

/// The object `now` leaves out of the last link's command line, if that's
/// all that changed: one input fewer, one of the last link's objects, the
/// others in their order.
fn object_removed(last: &crate::incremental::State, now: &[String]) -> Option<String> {
    let was = &last.command_inputs;
    if was.len() != now.len() + 1 {
        return None;
    }
    let at = (0..was.len()).find(|&k| was.get(k) != now.get(k))?;
    if was[..at] != now[..at] || was[at + 1..] != now[at..] {
        return None;
    }
    let gone = &was[at];
    last.inputs
        .iter()
        .any(|x| &x.0 == gone)
        .then(|| gone.clone())
}

/// The object `now` adds to the last link's command line, if that's all
/// that changed: one input more, after every object the last link had, the
/// others in their order; and an object (a COFF object's machine, not an
/// archive's signature).
fn object_added(last: &crate::incremental::State, now: &[String]) -> Option<String> {
    let was = &last.command_inputs;
    if now.len() != was.len() + 1 {
        return None;
    }
    let at = (0..now.len()).find(|&k| was.get(k) != now.get(k))?;
    if now[..at] != was[..at] || now[at + 1..] != was[at..] {
        return None;
    }
    let added = &now[at];
    // (After the objects: none of the last link's objects after it.)
    if now[at + 1..]
        .iter()
        .any(|i| last.inputs.iter().any(|x| &x.0 == i))
    {
        return None;
    }
    let mut head = [0u8; 8];
    let mut f = std::fs::File::open(added).ok()?;
    std::io::Read::read_exact(&mut f, &mut head).ok()?;
    let machine = u16::from_le_bytes([head[0], head[1]]);
    // (x64's, or a big object's header: 0, 0xFFFF.)
    let object = machine == 0x8664 || (machine == 0 && head[2..4] == [0xFF, 0xFF]);
    (object
        && &head
            != b"!<arch>
")
    .then(|| added.clone())
}

/// Which of `object`'s sections (an object added to the link, its place in
/// it `order`) a full link would discard: a COMDAT whose selection lets any
/// copy stand (any, the same size, an exact match), or the largest one and
/// it's no larger than the image's (`image_size`), whose name an object
/// earlier on the command line defines (its copy is seen first); and those
/// associated with one discarded.
fn losing_comdats(
    object: &crate::object::Object,
    refs: &crate::incremental::References,
    order: u32,
    image_size: &dyn Fn(&[u8]) -> Option<u32>,
) -> Vec<bool> {
    use crate::object::Selection;
    let mut losing = vec![false; object.sections.len()];
    for (k, sec) in object.sections.iter().enumerate() {
        let Some(selection) = sec.comdat else {
            continue;
        };
        if !matches!(
            selection,
            // (Others' checksums count too: a full link compares them.)
            Selection::Any | Selection::Largest
        ) {
            continue;
        }
        let Some(leader) = object
            .comdat_leaders
            .get(k)
            .and_then(|&l| object.symbols.get(l as usize))
        else {
            continue;
        };
        if !leader.is_external() {
            continue;
        }
        let name = crate::incremental::stable_id(&[leader.name(object)]);
        // (The largest copy wins, the first of those that tie: this one if
        // it's larger than the image's.)
        if selection == Selection::Largest
            && image_size(leader.name(object)).is_none_or(|size| sec.size > size)
        {
            continue;
        }
        losing[k] = refs
            .objects
            .iter()
            .any(|o| o.order < order && o.defines.binary_search(&name).is_ok());
    }
    // (Associative ones: as their parents; a parent may be associative too.)
    for _ in 0..4 {
        for (k, sec) in object.sections.iter().enumerate() {
            if let Some(Selection::Associative(parent)) = sec.comdat
                && losing.get(parent as usize).copied().unwrap_or(false)
            {
                losing[k] = true;
            }
        }
    }
    losing
}

/// Whether an added object's directives are ones the link has already
/// followed: `/DEFAULTLIB`s of libraries it searched, and `/FAILIFMISMATCH`.
/// Another option (an export, an `/INCLUDE`, an alternate name...) or a
/// library it didn't search would change the link.
fn added_directives_known(
    object: &crate::object::Object,
    last: &crate::incremental::State,
) -> Result<(), String> {
    let searched = |lib: &str| {
        let want = if std::path::Path::new(lib).extension().is_some() {
            lib.to_ascii_lowercase()
        } else {
            format!("{}.lib", lib.to_ascii_lowercase())
        };
        last.libraries.iter().any(|(p, _)| {
            std::path::Path::new(p)
                .file_name()
                .is_some_and(|n| n.to_string_lossy().to_ascii_lowercase() == want)
        })
    };
    for d in &object.directives {
        match d {
            crate::args::Arg::Option { name, value, .. }
                if name.eq_ignore_ascii_case("defaultlib")
                    && value.as_deref().is_some_and(searched) => {}
            crate::args::Arg::Option { name, .. }
                if name.eq_ignore_ascii_case("failifmismatch") => {}
            other => return Err(format!("a directive the link hasn't followed ({other})")),
        }
    }
    Ok(())
}

/// How the command line's inputs changed from the last link's (`now`), as
/// a patch's fallback says: an object added or removed (each one alone, the
/// others in their order), a library's or another input's change, or their
/// order.
fn inputs_changed(last: &crate::incremental::State, now: &[String]) -> String {
    let was = &last.command_inputs;
    let removed: Vec<&String> = was.iter().filter(|i| !now.contains(i)).collect();
    let added: Vec<&String> = now.iter().filter(|i| !was.contains(i)).collect();
    let kept_was: Vec<&String> = was.iter().filter(|i| now.contains(i)).collect();
    let kept_now: Vec<&String> = now.iter().filter(|i| was.contains(i)).collect();
    if kept_was != kept_now {
        return "the command line's inputs in another order".to_owned();
    }
    // (An object of the last link's: one of its inputs on the command line,
    // not a library or a resource file.)
    let object = |i: &String| last.inputs.iter().any(|x| &x.0 == i);
    match (removed.as_slice(), added.as_slice()) {
        ([], [_]) => "the command line changed: an input added".to_owned(),
        ([r], []) if object(r) => "the command line changed: an object removed".to_owned(),
        _ => "the command line changed: its inputs".to_owned(),
    }
}

/// An initializer table's piece's (`.CRT$XCU`'s) table's markers' names:
/// its start's (`__xc_a`) and its end's (`__xc_z`).
fn initializer_markers(piece: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    // (The run-time checks': `__rtc_iaa` and `__rtc_izz`, `__rtc_taa` and
    // `__rtc_tzz`.)
    if let Some(rest) = piece.strip_prefix(b".rtc$") {
        let letter = rest.first()?.to_ascii_lowercase();
        if !matches!(letter, b'i' | b't') {
            return None;
        }
        return Some((
            [b"__rtc_", &[letter][..], b"aa"].concat(),
            [b"__rtc_", &[letter][..], b"zz"].concat(),
        ));
    }
    let letter = piece.get(6)?.to_ascii_lowercase();
    if !matches!(letter, b'c' | b'i' | b'p' | b't') {
        return None;
    }
    Some((
        vec![b'_', b'_', b'x', letter, b'_', b'a'],
        vec![b'_', b'_', b'x', letter, b'_', b'z'],
    ))
}

/// A patch relink: the changed objects on the command line linked alone,
/// against the last link's state and symbol table, into the last image
/// and PDB, in place. `Err`: why it can't (the link then links as it
/// would), before anything is written.
#[allow(clippy::too_many_lines)]
pub fn relink(
    config: &crate::config::Config,
    out: &std::path::Path,
    pdb_path: &std::path::Path,
    started: std::time::SystemTime,
) -> Result<Patched, String> {
    use crate::incremental::{
        object_key, save_globals, save_gsi, save_hashes, section_identities, sections_hash, shape,
        stable_id, stamp, stamp_of, types_hash,
    };
    use std::io::{Read as _, Seek, SeekFrom, Write};
    if config.map.is_some() {
        return Err("a map, which a patch doesn't write".to_owned());
    }
    let path_of = |p: &str| std::path::PathBuf::from(p);
    let mut lap_at = std::time::Instant::now();
    let mut lap = |what: &str| {
        if config.time_detail {
            crate::tell(&format!(
                "turbonop-link:   patch, {what}: {:.1} ms",
                lap_at.elapsed().as_secs_f64() * 1e3
            ));
        }
        lap_at = std::time::Instant::now();
    };
    // (The GSI's state read meanwhile: the PDB's step needs it.)
    let ilk = Arc::new(Ilk::open(&config.ilk_path(out)));
    let gsi_ahead = {
        let (p, side) = (pdb_path.to_path_buf(), ilk.side(kind::GSI));
        std::thread::spawn(move || crate::incremental::load_gsi_beside(&p, &side))
    };
    let (mut last, offsets) =
        crate::incremental::load_for_patch(&ilk.side(kind::STATE)).ok_or("no state")?;
    lap("state read");
    if last.command != config.command {
        return Err("the command line's options changed".to_owned());
    }
    // (An object added after the last link's objects, the command line
    // otherwise the same: patched as one whose sections are all added.)
    // (Or one of its objects removed, the others in their order.)
    let (added_object, removed_object): (Option<String>, Option<String>) =
        if last.command_inputs == config.inputs {
            (None, None)
        } else if let Some(a) = object_added(&last, &config.inputs) {
            (Some(a), None)
        } else if let Some(r) = object_removed(&last, &config.inputs) {
            (None, Some(r))
        } else {
            return Err(inputs_changed(&last, &config.inputs));
        };
    if config.repro {
        return Err("/Brepro, whose time stamp is the whole image's hash".to_owned());
    }
    if last.image.is_none() || stamp_of(out) != last.image {
        return Err("the image isn't the last link's".to_owned());
    }
    if !pdb_path.is_file() {
        return Err("no PDB".to_owned());
    }
    // (Every input one the state has: an object on the command line, or a
    // library, whose stamps it keeps. A `.res` file or a `.def` isn't.)
    if config.def.is_some() {
        return Err("a .def file".to_owned());
    }
    for i in &config.inputs {
        let lib = std::path::Path::new(i)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("lib"));
        if !lib
            && added_object.as_ref() != Some(i)
            && !last.inputs.iter().any(|x| x.0 == *i)
            && !last.libraries.iter().any(|x| x.0 == *i)
        {
            return Err(format!("{i}: an input the state doesn't have"));
        }
    }
    let syms = SymbolTable::open(&ilk.side(kind::SYMBOLS), last.link)
        .ok_or("no symbol table of the last link")?;
    // The changed objects: by stamp, then by contents.
    let kept_of = |last: &State, key| {
        last.kept
            .binary_search_by_key(&key, |k| k.0)
            .ok()
            .map(|i| last.kept[i].1.clone())
    };
    // An object laid out as it was that refers to other names: patched if
    // every name it refers to is in the last image (resolved as it is), and
    // no name a library's member defines is referred to anew or no longer
    // (a full link would pull in its members, imports too, in another
    // order). Under /OPT:REF too: what a patch leaves unreferenced stays
    // (as an incremental link may keep it); what it refers to anew that the
    // last link left out isn't in the image, and declines (a pinned relink
    // brings it back). Each one's references, for the side file.
    let mut referred: Option<Option<crate::incremental::References>> = None;
    // (Whether a changed object's references may change the library walk:
    // the members taken, their order, the DLLs' order. Checked by the
    // resolver itself, once every object is read: see `walk_the_same`.)
    let mut walk_check = false;
    let mut layouts_now: Option<Vec<crate::incremental::LibraryLayout>> = None;
    // (The Rich header's entries a full link would have, from the walk.)
    let mut rich_now: Option<Vec<(u32, u32)>> = None;
    // (The imports the walk adds: see `NewImport`.)
    let mut new_imports: Vec<NewImport> = Vec::new();
    let added_key = added_object.as_deref().map(key_of);
    // (The names the added object defines, its discarded COMDATs' aside:
    // the other changed objects may refer to them, as they do in a full
    // link. It's read first.)
    let mut added_defines: Vec<crate::incremental::Id> = Vec::new();
    #[allow(clippy::type_complexity)]
    let mut refers_anew = |object: &crate::object::Object,
                           key,
                           p: &str|
     -> Result<Changes, String> {
        let shape_changed = || format!("{p}: its shape changed");
        let refs = referred
            .get_or_insert_with(|| {
                crate::incremental::load_references(&ilk.side(kind::REFERENCES), last.link)
            })
            .as_mut()
            .ok_or_else(shape_changed)?;
        // (The object added: as one that had nothing before, after the
        // command line's objects, before the libraries' members.)
        if refs.index_of(key).is_none() && added_key == Some(key) {
            let after = crate::n32(last.inputs.len());
            for o in &mut refs.objects {
                if o.order >= after {
                    o.order += 1;
                }
            }
            let at = refs.objects.partition_point(|o| o.key < key);
            refs.objects.insert(
                at,
                crate::incremental::ObjectReferences {
                    key,
                    order: after,
                    layout: crate::incremental::section_layouts(p, object).0,
                    ..Default::default()
                },
            );
        }
        let i = refs.index_of(key).ok_or_else(shape_changed)?;
        // (The object added: its COMDATs a full link would discard, an
        // earlier object on the command line having a copy (it's after
        // them all, and before the libraries' members): not placed, their
        // names the image's copies'. Associative ones with their parents.)
        let losing: Vec<bool> = if added_key == Some(key) {
            // (The image's copy's size: its place's, the one its address is
            // in.)
            let image_size = |name: &[u8]| -> Option<u32> {
                let crate::write::Target::Rva(at) = syms.place(name)?.target else {
                    return None;
                };
                last.places
                    .iter()
                    .find(|(_, p)| p.rva <= at && at < p.rva + p.size.max(1))
                    .map(|(_, p)| p.size)
            };
            losing_comdats(object, refs, refs.objects[i].order, &image_size)
        } else {
            vec![false; object.sections.len()]
        };
        if added_key == Some(key) {
            added_defines = object
                .symbols
                .iter()
                .filter(|sym| match sym.kind {
                    crate::object::SymbolKind::Defined { section, .. } => {
                        !losing.get(section as usize).copied().unwrap_or(true)
                    }
                    crate::object::SymbolKind::Common(_) => true,
                    _ => false,
                })
                .map(|sym| stable_id(&[sym.name(object)]))
                .collect();
            added_defines.sort_unstable();
            added_defines.dedup();
        }
        // (Section by section: each one's as it was, none removed. Added
        // ones: plain code (with its unwind data) or data, or debug information,
        // whose names nothing in the last image defines.)
        let (rest, sections) = crate::incremental::section_layouts(p, object);
        let was = &refs.objects[i];
        if was.layout != rest {
            return Err(format!("{p}: its layout changed"));
        }
        // (Removed ones: plain code or data, whose names no other object
        // refers to or defines.)
        let mut removed: Vec<crate::incremental::Id> = Vec::new();
        let mut removed_initializers: Vec<(crate::incremental::Id, crate::incremental::Id)> =
            Vec::new();
        // (A section whose symbols only moved within it: shifted.)
        let forms = crate::incremental::section_forms(p, object);
        let mut shifted: Vec<crate::incremental::Id> = Vec::new();
        for (j, &(id, layout)) in was.sections.iter().enumerate() {
            match sections.binary_search_by_key(&id, |x| x.0) {
                Ok(k) if sections[k].1 == layout => {}
                Ok(k) if was.forms.get(j) == Some(&forms[k].1) => shifted.push(id),
                Ok(k) => {
                    let ids = crate::incremental::section_identities(p, object);
                    let name = ids
                        .iter()
                        .position(|&x| x == sections[k].0)
                        .map_or(&b"?"[..], |j| object.sections[j].name(object));
                    return Err(format!(
                        "{p}: a section's layout changed ({})",
                        String::from_utf8_lossy(name)
                    ));
                }
                Err(_) if was.plain.get(j).copied().unwrap_or(false) => {
                    removed.push(id);
                    if let Some(&name) = was.initializers.get(j).filter(|&&n| n != 0) {
                        removed_initializers.push((id, name));
                    }
                }
                Err(_) => return Err(format!("{p}: a section removed (of a table)")),
            }
        }
        let defines = crate::incremental::definitions(object);
        // (A name it defines anew: one the last image didn't have, else
        // another object's definition, or COMDAT copy, is in play.)
        for sym in &object.symbols {
            if let crate::object::SymbolKind::Defined { section, .. } = sym.kind
                && losing.get(section as usize).copied().unwrap_or(false)
            {
                continue;
            }
            if matches!(
                sym.kind,
                crate::object::SymbolKind::Defined { .. } | crate::object::SymbolKind::Common(_)
            ) && was
                .defines
                .binary_search(&stable_id(&[sym.name(object)]))
                .is_err()
                && syms.place(sym.name(object)).is_some()
            {
                return Err(format!(
                    "{p}: a name added that the last image defines ({}, in {})",
                    String::from_utf8_lossy(sym.name(object)),
                    match sym.kind {
                        crate::object::SymbolKind::Defined { section, .. } => object
                            .sections
                            .get(section as usize)
                            .map_or("?".to_owned(), |s| {
                                format!(
                                    "{} {:?}",
                                    String::from_utf8_lossy(s.name(object)),
                                    s.comdat
                                )
                            }),
                        _ => "common".to_owned(),
                    }
                ));
            }
        }
        let removed_names: Vec<crate::incremental::Id> = was
            .defines
            .iter()
            .filter(|n| defines.binary_search(n).is_err())
            .copied()
            .collect();
        for n in &removed_names {
            let elsewhere = refs
                .objects
                .iter()
                .enumerate()
                .any(|(j, o)| j != i && (o.refers_to(n) || o.defines.binary_search(n).is_ok()));
            if elsewhere {
                return Err(format!(
                    "{p}: a name removed that another object refers to or defines"
                ));
            }
        }
        let was = &refs.objects[i];
        let ids = crate::incremental::section_identities(p, object);
        // (The object added: not its sections the link doesn't place, its
        // directives (checked apart) and the like.)
        let unplaced = |k: usize| {
            added_key == Some(key)
                && object.sections[k].characteristics & (scn::LNK_REMOVE | scn::LNK_INFO) != 0
        };
        let added: Vec<usize> = (0..ids.len())
            .filter(|&k| was.sections.binary_search_by_key(&ids[k], |x| x.0).is_err())
            .filter(|&k| !losing[k] && !unplaced(k))
            .collect();
        for &k in &added {
            let sec = &object.sections[k];
            let name = String::from_utf8_lossy(sec.name(object));
            // (Plain code or data, or debug information: not a piece of a
            // table the image reads whole.)
            // (Or a thread-local variable: placed at the TLS template's end,
            // in its room.)
            // (Or a piece of an initializer table: in the place of the one of
            // its name it had, if it fits.)
            let kind = crate::incremental::is_plain(sec.name(object), sec.characteristics)
                || sec.name(object) == b".tls$"
                || crate::incremental::is_initializer_piece(sec.name(object));
            if !kind {
                return Err(format!("{p}: a section added ({name})"));
            }
            for sym in &object.symbols {
                if let crate::object::SymbolKind::Defined { section, .. } = sym.kind
                    && section as usize == k
                    && syms.place(sym.name(object)).is_some()
                {
                    return Err(format!(
                        "{p}: a name added that the last image defines ({}, in its added {})",
                        String::from_utf8_lossy(sym.name(object)),
                        String::from_utf8_lossy(sec.name(object))
                    ));
                }
            }
        }
        // (Its sections kept, by its sections now: as they were, the added
        // ones too.)
        let kept_now: Vec<u8> = ids
            .iter()
            .enumerate()
            .map(|(k, id)| {
                was.sections
                    .binary_search_by_key(id, |x| x.0)
                    .map_or(u8::from(!losing[k]), |j| {
                        u8::from(was.kept.get(j).copied().unwrap_or(true))
                    })
            })
            .collect();
        let names = crate::incremental::references(object);
        for sym in &object.symbols {
            if !matches!(sym.kind, crate::object::SymbolKind::Undefined) {
                continue;
            }
            let id = stable_id(&[sym.name(object)]);
            if refs.objects[i].names.binary_search(&id).is_err()
                && syms
                    .place(sym.name(object))
                    .is_none_or(|x| x.target == Target::None)
                && added_defines.binary_search(&id).is_err()
            {
                // (An import the image hasn't: the walk run again, which
                // finds its member; added to its DLL's tables if it's a
                // DLL the image imports from.)
                if sym.name(object).starts_with(b"__imp_") {
                    walk_check = true;
                    continue;
                }
                return Err(format!(
                    "{p}: a reference to what the last image hadn't ({})",
                    String::from_utf8_lossy(sym.name(object))
                ));
            }
        }
        let allowed = refs.may_refer_to_if(i, &names);
        // (Imports' names it refers to anew or no longer: the DLLs keep
        // their order, which the loader loads them in. A DLL an earlier
        // object imports from stays where it is. Of those this object is
        // the first to import from, it must still import from each, none
        // anew, and refer to them first in the order the image has them:
        // whether the link orders them by its references or by its
        // libraries', the same order. Their slots in a DLL's table may
        // change order.)
        if let Some((_, imports)) = allowed.as_ref().filter(|a| !a.1.is_empty()) {
            let dlls = import_dlls(out, &last)?;
            let me = refs.objects[i].order;
            let earlier = |d: &Vec<crate::incremental::Id>| {
                refs.objects
                    .iter()
                    .any(|o| o.order < me && crate::incremental::intersect(&o.names, d))
            };
            for n in imports {
                if !dlls.iter().any(|d| d.binary_search(n).is_ok()) {
                    return Err(format!("{p}: it refers anew to an import the image hasn't"));
                }
                // (An import it no longer refers to: the walk may not take
                // it, or take its DLL's first import later; checked.)
                if !names.contains(n) {
                    walk_check = true;
                }
            }
            // (Before: the DLLs it was the first to import from, by its
            // names then; now, by its names now.)
            let first_then: Vec<usize> = (0..dlls.len())
                .filter(|&d| {
                    !earlier(&dlls[d])
                        && crate::incremental::intersect(&refs.objects[i].names, &dlls[d])
                })
                .collect();
            let first_now: Vec<usize> = (0..dlls.len())
                .filter(|&d| !earlier(&dlls[d]) && crate::incremental::intersect(&names, &dlls[d]))
                .collect();
            let touched = |d: usize| imports.iter().any(|n| dlls[d].binary_search(n).is_ok());
            if first_then != first_now {
                walk_check = true;
            }
            if first_now.iter().any(|&d| touched(d)) {
                // (Its first references to them, in its symbols' order.)
                let mut seen: Vec<usize> = Vec::new();
                for sym in &object.symbols {
                    if !matches!(sym.kind, crate::object::SymbolKind::Undefined) {
                        continue;
                    }
                    let id = stable_id(&[sym.name(object)]);
                    if let Some(&d) = first_now
                        .iter()
                        .find(|&&d| dlls[d].binary_search(&id).is_ok())
                        && !seen.contains(&d)
                    {
                        seen.push(d);
                    }
                }
                if seen != first_now {
                    walk_check = true;
                }
            }
        }
        let alone = allowed.map(|a| a.0);
        // (Names it newly refers to, whose member is pulled in earlier
        // anyway: each listed by one of the link's libraries only.)
        if let Some(alone) = alone.as_ref().filter(|a| !a.is_empty()) {
            let wanted: Vec<&[u8]> = object
                .symbols
                .iter()
                .filter(|s| matches!(s.kind, crate::object::SymbolKind::Undefined))
                .map(|s| s.name(object))
                .filter(|n| alone.binary_search(&stable_id(&[n])).is_ok())
                .collect();
            for n in wanted {
                if listed_by(&last.libraries, n)? != 1 {
                    walk_check = true;
                }
            }
        }
        if alone.is_none() {
            walk_check = true;
        }
        let kept_sorted: Vec<bool> = sections
            .iter()
            .map(|(id, _)| {
                ids.iter()
                    .position(|x| x == id)
                    .is_none_or(|j| kept_now[j] != 0)
            })
            .collect();
        let plain: Vec<bool> = sections
            .iter()
            .map(|(id, _)| {
                ids.iter().position(|x| x == id).is_some_and(|j| {
                    let sec = &object.sections[j];
                    crate::incremental::may_drop(sec.name(object), sec.characteristics)
                })
            })
            .collect();
        let initializers: Vec<crate::incremental::Id> = sections
            .iter()
            .map(|(id, _)| {
                ids.iter()
                    .position(|x| x == id)
                    .map(|j| object.sections[j].name(object))
                    .filter(|n| crate::incremental::is_initializer_piece(n))
                    .map_or(0, |n| stable_id(&[n]))
            })
            .collect();
        let entry = &mut refs.objects[i];
        entry.comp_id = object.comp_id.unwrap_or(0);
        entry.feat_00 = object.feat_00.unwrap_or(u32::MAX);
        entry.names = names;
        entry.sections = sections;
        entry.kept = kept_sorted;
        entry.plain = plain;
        entry.initializers = initializers;
        let defined_before = std::mem::replace(&mut entry.defines, defines);
        entry.weaks = crate::incremental::weak_names(object);
        entry.forms = forms.into_iter().map(|f| f.1).collect();
        let reshaped = !added.is_empty() || !removed.is_empty() || added_key == Some(key);
        Ok(Changes {
            defined_before: Some(defined_before),
            added,
            kept: reshaped.then_some(kept_now),
            removed,
            removed_names,
            removed_initializers,
            shifted,
        })
    };
    let mut changed: Vec<Read> = Vec::new();
    let mut restamped: Vec<(String, Option<crate::incremental::Stamp>)> = Vec::new();
    if let Some(p) = &added_object {
        let object = read_object(p)?;
        added_directives_known(&object, &last).map_err(|why| format!("{p}: {why}"))?;
        let key = key_of(p);
        let changes = refers_anew(&object, key, p)?;
        changed.push(Read {
            path: p.clone(),
            key,
            library: None,
            ordinal: None,
            object,
            added: changes.added,
            kept: changes.kept,
            removed: changes.removed,
            removed_names: changes.removed_names,
            removed_initializers: changes.removed_initializers,
            shifted: changes.shifted,
        });
    }
    // (Each input's stamp read on every core: a file system's metadata
    // read for each, tens of thousands of them.)
    let stamps: Vec<Option<crate::incremental::Stamp>> =
        turbonop_par::map(&last.inputs, 256, |(p, _)| stamp(&path_of(p), started));
    for ((p, st), now) in last.inputs.iter().zip(stamps) {
        if removed_object.as_ref() == Some(p) {
            continue;
        }
        if st.is_some() && now == *st {
            continue;
        }
        let object = read_object(p)?;
        let key = key_of(p);
        let kept = kept_of(&last, key).ok_or_else(|| format!("{p}: not in the state"))?;
        let contents = stable_id(&[&sections_hash(&object).to_le_bytes(), &kept]);
        let was = last
            .objects
            .binary_search_by_key(&key, |o| o.0)
            .ok()
            .map(|i| last.objects[i].1);
        if was == Some(contents) {
            restamped.push((p.clone(), now));
            continue;
        }
        let form = last
            .shapes
            .binary_search_by_key(&key, |s| s.0)
            .ok()
            .map(|i| last.shapes[i].1);
        let changes = if form == Some(shape(&object)) {
            Changes::default()
        } else {
            refers_anew(&object, key, p)?
        };
        changed.push(Read {
            path: p.clone(),
            key,
            library: None,
            ordinal: None,
            object,
            added: changes.added,
            kept: changes.kept,
            removed: changes.removed,
            removed_names: changes.removed_names,
            removed_initializers: changes.removed_initializers,
            shifted: changes.shifted,
        });
    }
    lap("inputs checked");
    // Libraries changed: the members the last link took read again, and
    // those whose contents changed patched as the command line's objects
    // are. Only if the library's layout is the same (its members in
    // order, and which of them each name is the first of): it resolves
    // alike, its members taken in the same order.
    let mut libraries_now: Vec<(usize, Option<crate::incremental::Stamp>)> = Vec::new();
    // (The members the same: their stamps, the library's now.)
    let mut members_same: Vec<(crate::incremental::Id, Option<crate::incremental::Stamp>)> =
        Vec::new();
    // (Whether a changed library lost members: the walk checked.)
    let mut members_gone = false;
    // (Each library's stamp on many threads: a stat each of hundreds of
    // large files, 10.9 to 4.7 ms on clang's. The objects' stats, a few
    // microseconds each, gained nothing so.)
    let libraries_stamped =
        turbonop_par::map(&last.libraries, 4, |(p, _)| stamp(&path_of(p), started));
    for (i, ((p, st), now)) in last.libraries.iter().zip(libraries_stamped).enumerate() {
        if st.is_some() && now == *st {
            continue;
        }
        // (Never a thin library's: its members' files change without it.)
        let now = now.and_then(|_| crate::incremental::library_stamp(&path_of(p), started));
        // (A stamp not to be trusted, a library just written: its members
        // hashed, as an object's are. A resource file has no layout.)
        let Some(layout) = last.layouts.get(i).filter(|l| l.order != 0) else {
            return Err(format!("{p} changed"));
        };
        let data = crate::inputs::read(&path_of(p)).map_err(|e| format!("{p}: {e}"))?;
        let archive = turbonop_archive::Archive::parse(data).map_err(|e| format!("{p}: {e:?}"))?;
        let now_layout = crate::incremental::library_layout(&archive);
        // (Its members in another order are the same layout, unless they
        // share names: their identities, and the state's keys, follow it.)
        if now_layout.order != layout.order {
            return Err(format!("{p}: its members changed"));
        }
        // (A member it had gone: if the last link didn't take it, no lookup
        // found it, and the walk is the same; else it's an object removed.
        // The resolver checks which, and the layouts are its.)
        if layout
            .names
            .iter()
            .any(|&(identity, _)| now_layout.names_of(identity).is_none())
        {
            members_gone = true;
        }
        // (Members whose names in the symbol table changed: one the last
        // link didn't take may name nothing the image has (else a link might
        // take it now); one it took may be the first of none the image has
        // that it didn't define (see below). And each name whose lookup
        // loaded a member the first of that member still: each lookup finds
        // what it found.)
        let first = crate::incremental::first_names(&archive);
        let mut renamed: Vec<usize> = Vec::new();
        let ordinals = crate::incremental::member_ordinals(&archive);
        let lib = crate::n32(i);
        let mut members: Vec<(String, crate::incremental::Id, u32, &'static [u8], usize)> =
            Vec::new();
        for (at, m) in archive.files().enumerate() {
            let name = format!("{p}({})", String::from_utf8_lossy(&m.name));
            let ordinal = ordinals.get(&m.header_offset).copied().unwrap_or(0);
            let key = crate::incremental::key_of(&name, Some(lib), Some(ordinal));
            let taken = last.objects.binary_search_by_key(&key, |o| o.0).is_ok();
            let identity = crate::incremental::member_identity(&m.name, ordinal);
            if layout.names_of(identity) != now_layout.names_of(identity) {
                let found_elsewhere = first[at].iter().any(|n| {
                    let h = stable_id(&[n]);
                    layout
                        .found_by
                        .binary_search_by_key(&h, |f| f.0)
                        .is_ok_and(|f| layout.found_by[f].1 != identity)
                });
                if found_elsewhere {
                    return Err(format!(
                        "{name}: it's now the first of a name whose lookup loaded another member"
                    ));
                }
                if taken {
                    renamed.push(at);
                } else if first[at].iter().any(|n| syms.place(n).is_some()) {
                    return Err(format!(
                        "{name}: a member not taken names what the image has"
                    ));
                }
            }
            if taken {
                // (A thin library's member from its own file.)
                let data = crate::resolve::member_bytes(&archive, p, &m)
                    .map_err(|e| format!("{name}: {}", e.message))?;
                members.push((name, key, ordinal, data, at));
            }
        }
        // (Each one parsed and hashed, on every core.)
        let read: Vec<Result<Option<Object>, String>> =
            turbonop_par::map(&members, 1, |(name, key, _, data, _)| {
                let object = Object::parse(data).map_err(|e| format!("{name}: {e:?}"))?;
                let kept =
                    kept_of(&last, *key).ok_or_else(|| format!("{name}: not in the state"))?;
                let contents = stable_id(&[&sections_hash(&object).to_le_bytes(), &kept]);
                let was = last
                    .objects
                    .binary_search_by_key(key, |o| o.0)
                    .ok()
                    .map(|i| last.objects[i].1);
                Ok((was != Some(contents)).then_some(object))
            });
        for ((name, key, ordinal, _, at), r) in members.into_iter().zip(read) {
            let Some(object) = r? else {
                members_same.push((key, now));
                continue;
            };
            // (Which of the PDB's modules is its, or which of its sections'
            // places, two members of one name don't say.)
            let named = &archive.files().nth(at).map(|m| m.name);
            if archive
                .files()
                .filter(|m| Some(&m.name) == named.as_ref())
                .count()
                > 1
            {
                return Err(format!(
                    "{name}: changed, one of several members of its name"
                ));
            }
            let form = last
                .shapes
                .binary_search_by_key(&key, |s| s.0)
                .ok()
                .map(|i| last.shapes[i].1);
            let changes = if form == Some(shape(&object)) {
                Changes::default()
            } else {
                refers_anew(&object, key, &name)?
            };
            // (Its names in the symbol table changed: each one new to it a
            // name the image hasn't, which no other object defines. Its
            // shape the same, it defines what it did.)
            if renamed.contains(&at)
                && let Some(before) = changes.defined_before.as_deref()
                && first[at].iter().any(|n| {
                    before.binary_search(&stable_id(&[n])).is_err() && syms.place(n).is_some()
                })
            {
                return Err(format!("{name}: it's the first of a name the image has"));
            }
            changed.push(Read {
                path: name,
                key,
                library: Some(lib),
                ordinal: Some(ordinal),
                object,
                added: changes.added,
                kept: changes.kept,
                removed: changes.removed,
                removed_names: changes.removed_names,
                removed_initializers: changes.removed_initializers,
                shifted: changes.shifted,
            });
        }
        libraries_now.push((i, now));
    }
    lap("libraries checked");
    // The object removed: patched if nothing left refers to what it defined,
    // nothing it alone pulled in from a library loses its reason to be
    // there, and its sections are plain code or data, or pieces of
    // initializer tables (their slots made null). Its places given up below.
    let mut removed_names_gone: Vec<crate::incremental::Id> = Vec::new();
    // (Names whose copy in the removed object was the image's, another
    // object having one too: that object's key, the name.)
    let mut takeovers: Vec<(crate::incremental::Id, crate::incremental::Id)> = Vec::new();
    // (Whether the removal needs the walk checked: see below.)
    let mut removal_walk = false;
    // (Or a library member the walk no longer takes: its key; see below.)
    let mut removed_member: Option<crate::incremental::Id> = None;
    let mut removed: Option<crate::incremental::ObjectReferences> = match &removed_object {
        None => None,
        Some(p) => {
            let refs = referred
                .get_or_insert_with(|| {
                    crate::incremental::load_references(&ilk.side(kind::REFERENCES), last.link)
                })
                .as_mut()
                .ok_or("no references of the last link")?;
            let r = removal_analysis(refs, key_of(p), p, crate::n32(last.inputs.len()))?;
            removed_names_gone = r.names_gone;
            takeovers = r.takeovers;
            // (Its imports, and the members it alone pulled in: the walk run
            // again, which must be the same without it.)
            removal_walk = true;
            Some(r.gone)
        }
    };
    walk_check |= removal_walk;
    walk_check |= members_gone;
    if walk_check {
        let refs = referred
            .get_or_insert_with(|| {
                crate::incremental::load_references(&ilk.side(kind::REFERENCES), last.link)
            })
            .as_ref()
            .ok_or("no references of the last link")?;
        let mut objects: Vec<(u32, crate::incremental::Id)> =
            refs.objects.iter().map(|o| (o.order, o.key)).collect();
        objects.sort_unstable();
        let objects: Vec<crate::incremental::Id> = objects.into_iter().map(|o| o.1).collect();
        let dlls = import_dlls(out, &last)?;
        let (walked, imports, gone_members) = walk_the_same(config, &objects, &dlls)?;
        new_imports = imports;
        // (The Rich header as a full link would count it now.)
        rich_now = Some(crate::rich::entries(&walked, None));
        // (A library member the walk no longer takes, the rest the same:
        // removed, as the command line's object is.)
        if !gone_members.is_empty() {
            if gone_members.len() != 1 || removed.is_some() || added_object.is_some() {
                return Err(format!(
                    "the library walk no longer takes members ({}{})",
                    gone_members.len(),
                    if removed.is_some() {
                        ", with an object removed"
                    } else if added_object.is_some() {
                        ", with an object added"
                    } else {
                        ""
                    }
                ));
            }
            let objects_n = crate::n32(last.inputs.len());
            let refs = referred
                .as_mut()
                .and_then(Option::as_mut)
                .ok_or("no references of the last link")?;
            let key = gone_members[0];
            let r = removal_analysis(refs, key, "a library member no longer taken", objects_n)?;
            if r.gone.order < objects_n {
                return Err("the walk no longer takes a command line's object".to_owned());
            }
            removed_names_gone = r.names_gone;
            takeovers = r.takeovers;
            removed = Some(r.gone);
            removed_member = Some(key);
        }
        // (The names whose lookups loaded each member, as this walk found
        // them: the next patch's.)
        layouts_now = Some(crate::incremental::library_layouts(&walked));
        lap("the library walk checked");
    }
    // (The objects whose copies take over: each read again, those copies'
    // sections (and the associative ones with them) added, as a changed
    // object's are; its kept bits, and the references', theirs now.)
    let mut successors: Vec<crate::incremental::Id> = takeovers.iter().map(|t| t.0).collect();
    successors.sort_unstable();
    successors.dedup();
    for key in successors {
        let names: Vec<crate::incremental::Id> = takeovers
            .iter()
            .filter(|t| t.0 == key)
            .map(|t| t.1)
            .collect();
        if changed.iter().any(|r| r.key == key) {
            return Err("a removed object's copy would take over in a changed object".to_owned());
        }
        let path = last
            .inputs
            .iter()
            .map(|x| x.0.clone())
            .find(|x| key_of(x) == key)
            .ok_or("a removed object's copy would take over in an object unknown")?;
        let data = crate::inputs::read(&path_of(&path)).map_err(|e| format!("{path}: {e}"))?;
        let object = Object::parse(data).map_err(|e| format!("{path}: {e:?}"))?;
        let ids = crate::incremental::section_identities(&path, &object);
        // (The sections that define those names; then those associative to
        // them, transitively.)
        let mut keep = vec![false; object.sections.len()];
        for sym in &object.symbols {
            if let crate::object::SymbolKind::Defined { section, .. } = sym.kind
                && names.contains(&stable_id(&[sym.name(&object)]))
                && let Some(sec) = object.sections.get(section as usize)
            {
                match sec.comdat {
                    Some(
                        crate::object::Selection::Any
                        | crate::object::Selection::SameSize
                        | crate::object::Selection::ExactMatch,
                    ) => keep[section as usize] = true,
                    _ => {
                        return Err(format!(
                            "{path}: its copy would take over, but it isn't an ANY, SAME_SIZE or EXACT_MATCH COMDAT"
                        ));
                    }
                }
            }
        }
        loop {
            let mut more = false;
            for (k, sec) in object.sections.iter().enumerate() {
                if let Some(crate::object::Selection::Associative(parent)) = sec.comdat
                    && !keep[k]
                    && keep.get(parent as usize).copied().unwrap_or(false)
                {
                    keep[k] = true;
                    more = true;
                }
            }
            if !more {
                break;
            }
        }
        let refs = referred
            .as_mut()
            .and_then(Option::as_mut)
            .ok_or("no references of the last link")?;
        let i = refs
            .index_of(key)
            .ok_or_else(|| format!("{path}: not in the references"))?;
        let was = &mut refs.objects[i];
        let mut added: Vec<usize> = Vec::new();
        let mut kept_now: Vec<u8> = Vec::with_capacity(ids.len());
        for (k, id) in ids.iter().enumerate() {
            let j = was
                .sections
                .binary_search_by_key(id, |x| x.0)
                .map_err(|_| format!("{path}: changed since the last link"))?;
            let kept = was.kept.get(j).copied().unwrap_or(true);
            if keep[k] && !kept {
                added.push(k);
                if let Some(x) = was.kept.get_mut(j) {
                    *x = true;
                }
            }
            kept_now.push(u8::from(kept || keep[k]));
        }
        changed.push(Read {
            path,
            key,
            library: None,
            ordinal: None,
            object,
            added,
            kept: Some(kept_now),
            removed: Vec::new(),
            removed_names: Vec::new(),
            removed_initializers: Vec::new(),
            shifted: Vec::new(),
        });
    }
    let mut patcher = Patcher::new(&last, &syms);
    // (The imports the walk adds: each one's lookup and address entries in
    // its DLL's next null slots, its hint/name entry after the names;
    // `__imp_` its address entry, a public. Written with the rest.)
    let mut import_writes: Vec<(usize, Vec<u8>)> = Vec::new();
    // (Their thunks, placed with the added sections: each one's place among
    // the added imports, its name, its address entry.)
    let mut new_thunks: Vec<(usize, Vec<u8>, u32)> = Vec::new();
    if !new_imports.is_empty() {
        let (tables, (mut names_at, names_end)) = import_room(out, &last)?;
        let mut used: Vec<u32> = tables.iter().map(|t| t.entries).collect();
        for imp in &new_imports {
            let t = tables
                .get(imp.dll)
                .ok_or("an import added to a DLL the image hasn't")?;
            let k = used[imp.dll];
            if k + 2 > t.slots {
                return Err("no room in a DLL's import tables".to_owned());
            }
            let mut entry = imp.hint.to_le_bytes().to_vec();
            entry.extend_from_slice(&imp.name);
            entry.push(0);
            if entry.len() % 2 == 1 {
                entry.push(0);
            }
            let len = crate::n32(entry.len());
            if names_at + len > names_end {
                return Err("no room for an added import's name".to_owned());
            }
            let value = u64::from(names_at).to_le_bytes().to_vec();
            for table in [t.lookup, t.addresses] {
                let at = patcher
                    .file_offset(table + 8 * k)
                    .ok_or("an import table outside the image's file")?;
                import_writes.push((at, value.clone()));
            }
            let at = patcher
                .file_offset(names_at)
                .ok_or("the import names outside the image's file")?;
            import_writes.push((at, entry));
            let symbol = [&b"__imp_"[..], &imp.name].concat();
            patcher
                .moved_symbols
                .insert(symbol.clone(), t.addresses + 8 * k);
            patcher.added_symbols.insert(symbol, 0);
            if let Some(thunk) = &imp.thunk {
                let import = patcher.added_imports.len();
                new_thunks.push((import, thunk.clone(), t.addresses + 8 * k));
            }
            patcher.added_imports.push(AddedImport {
                dll: t.name.clone(),
                library: imp.library.clone(),
                table: t.addresses,
                entry: k,
                name: (names_at, len),
                thunk: None,
            });
            names_at += len;
            used[imp.dll] += 1;
        }
        for (t, &n) in tables.iter().zip(&used) {
            if n != t.entries {
                for table in [t.lookup, t.addresses] {
                    patcher.import_tables.push(GrownTable {
                        rva: table,
                        addresses: t.addresses,
                        was: t.entries,
                        now: n,
                    });
                }
                // (The address table's terminator, a public, after them.)
                let stem = t
                    .name
                    .iter()
                    .rposition(|&c| c == b'.')
                    .map_or(&t.name[..], |p| &t.name[..p]);
                patcher.moved_symbols.insert(
                    [&b"\x7f"[..], stem, b"_NULL_THUNK_DATA"].concat(),
                    t.addresses + 8 * n,
                );
            }
        }
    }
    lap("patcher");
    // Each changed section fits its room; its targets were in the image;
    // its base relocations are where they were.
    let reloc_section = last.sections.iter().find(|s| s.name == b".reloc");
    let mut image = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(out)
        .map_err(|e| format!("{}: {e}", out.display()))?;
    let reloc_bytes = match reloc_section {
        Some(r) => {
            let mut b = vec![0u8; r.virtual_size.min(r.raw_size) as usize];
            image
                .seek(SeekFrom::Start(u64::from(r.file_offset)))
                .and_then(|_| image.read_exact(&mut b))
                .map_err(|e| e.to_string())?;
            b
        }
        None => Vec::new(),
    };
    // (Sorted, to be searched by range: one changed object's hundreds of
    // sections each looked a million sites through.)
    let old_sites = {
        let mut v = reloc_sites(&reloc_bytes);
        v.sort_unstable();
        v
    };
    // The base relocations no longer at anything (in what was removed, or
    // in an initializer table's piece's freed slots): made entries the
    // loader skips.
    let mut dead_sites: Vec<u32> = Vec::new();
    // The places of initializer tables' pieces that shrank: their pieces
    // now in them, not filled as gaps.
    let mut reused: turbonop_hash::Set<u32> = turbonop_hash::Set::default();
    let sites_in = |from: u32, to: u32| -> &[(u32, u16)] {
        let lo = old_sites.partition_point(|&(a, _)| a < from);
        let hi = old_sites.partition_point(|&(a, _)| a < to);
        &old_sites[lo..hi.max(lo)]
    };
    // Grown past their room: moved to the tail of their section (what its
    // alignment leaves unused), where nothing outside the object reaches
    // them but through stubs. (See the design, "Moving a function in a
    // patch".)
    let head = image_head(&mut image, &last)?;
    let mut tails: Vec<u32> = last
        .sections
        .iter()
        .map(|s| s.rva + s.virtual_size)
        .collect();
    // (Each move: the old place, the new, its section's index.)
    let mut moves: Vec<(Place, Place, usize)> = Vec::new();
    // (The TLS template's room: after its last variable, before
    // `_tls_end`; and that variable, which gives its room up. A
    // thread-local variable grown or added goes there.)
    let tls_end = match syms.place(b"_tls_end").map(|p| p.target) {
        Some(crate::write::Target::Rva(r)) => Some(r),
        _ => None,
    };
    let mut tls_last: Option<(crate::incremental::Id, Place)> = None;
    let mut rooms_taken: Vec<(crate::incremental::Id, Place)> = Vec::new();
    // The place for a thread-local variable of `size` and `align` in the
    // template's room (`Err(())`: no room).
    let tls_room = |tls_last: &mut Option<(crate::incremental::Id, Place)>,
                    rooms_taken: &mut Vec<(crate::incremental::Id, Place)>,
                    id: crate::incremental::Id,
                    size: u32,
                    align: u32|
     -> Result<Place, ()> {
        let (Some(end), Some((lo, _))) = (tls_end, syms.tls) else {
            return Err(());
        };
        // (Aligned as the template is, at most: its directory says.)
        if align > 8 {
            return Err(());
        }
        let (prior_id, prior) = match *tls_last {
            Some(x) => x,
            None => last
                .places
                .iter()
                .filter(|(_, p)| p.rva >= lo && p.rva < end)
                .max_by_key(|(_, p)| p.rva + p.size)
                .ok_or(())?,
        };
        let at = crate::layout::align_up(prior.rva + prior.size, align);
        if at + size > end {
            return Err(());
        }
        let taken = Place {
            room: at - prior.rva - prior.size,
            ..prior
        };
        rooms_taken.retain(|x| x.0 != prior_id);
        rooms_taken.push((prior_id, taken));
        let place = Place {
            rva: at,
            size,
            room: end - at - size,
        };
        *tls_last = Some((id, place));
        Ok(place)
    };
    // (Each initializer table's room: after its last piece, before its end
    // marker, as the TLS template's; by the end marker's address, the
    // table's last place now. A piece a patch adds goes there; its
    // pointers' base relocations are there, of type 0, made the pointers'.)
    let mut table_last: turbonop_hash::Map<u32, (crate::incremental::Id, Place)> =
        turbonop_hash::Map::default();
    let mut table_room = |rooms_taken: &mut Vec<(crate::incremental::Id, Place)>,
                          piece: &[u8],
                          id: crate::incremental::Id,
                          size: u32|
     -> Option<Place> {
        let (a, z) = initializer_markers(piece)?;
        let rva = |name: &[u8]| match syms.place(name).map(|p| p.target) {
            Some(crate::write::Target::Rva(r)) => Some(r),
            _ => None,
        };
        let (lo, end) = (rva(&a)?, rva(&z)?);
        let (prior_id, prior) = match table_last.get(&end) {
            Some(&x) => x,
            None => last
                .places
                .iter()
                .filter(|(_, p)| p.rva >= lo && p.rva < end)
                .max_by_key(|(_, p)| p.rva + p.size)?,
        };
        let at = crate::layout::align_up(prior.rva + prior.size, 8);
        if at + size > prior.rva + prior.size + prior.room || at + size > end {
            return None;
        }
        rooms_taken.retain(|x| x.0 != prior_id);
        rooms_taken.push((
            prior_id,
            Place {
                room: at - prior.rva - prior.size,
                ..prior
            },
        ));
        let place = Place {
            rva: at,
            size,
            room: prior.rva + prior.size + prior.room - at - size,
        };
        table_last.insert(end, (id, place));
        Some(place)
    };
    // (The pieces put in a table's room: their sites' base relocations are
    // the room's, of type 0, to be made theirs.)
    let mut in_table_room: turbonop_hash::Set<u32> = turbonop_hash::Set::default();
    let mut flips: Vec<(u32, u16)> = Vec::new();
    // (An added section's base relocations: new entries, appended to
    // `.reloc`'s in its room.)
    let mut new_sites: Vec<(u32, u16)> = Vec::new();
    for r in &changed {
        let ids = section_identities(&r.path, &r.object);
        let places = patcher.places(&r.path, &r.object);
        for (s, sec) in r.object.sections.iter().enumerate() {
            let Some(p) = places[s] else { continue };
            // (In its place still, if it fits and the place has its
            // alignment: else moved.)
            let aligned = p.rva % section_alignment(sec.characteristics) == 0;
            if sec.size <= p.size + p.room && aligned {
                continue;
            }
            let grew = || {
                if aligned {
                    format!("{}: a section grew past its room", r.path)
                } else {
                    format!("{}: a section's alignment grew past its place", r.path)
                }
            };
            // (A thread-local variable: moved into the template's room.)
            if sec.name(&r.object) == b".tls$" && aligned {
                let new = tls_room(
                    &mut tls_last,
                    &mut rooms_taken,
                    ids[s],
                    sec.size,
                    section_alignment(sec.characteristics),
                )
                .map_err(|()| format!("{} (of a table, .tls$)", grew()))?;
                let i = last
                    .sections
                    .iter()
                    .position(|x| p.rva >= x.rva && p.rva < x.rva + x.virtual_size.max(1))
                    .ok_or_else(grew)?;
                patcher.moved.insert(ids[s], new);
                for sym in &r.object.symbols {
                    if let SymbolKind::Defined { section, value } = sym.kind
                        && section as usize == s
                    {
                        patcher
                            .moved_symbols
                            .insert(sym.name(&r.object).to_vec(), new.rva + value);
                        if syms.place(sym.name(&r.object)).is_none() {
                            patcher
                                .added_symbols
                                .insert(sym.name(&r.object).to_vec(), 0);
                        }
                    }
                }
                moves.push((p, new, i));
                continue;
            }
            // (An initializer table's piece: moved into its table's room,
            // its old slots made null, its base relocations the room's.)
            if crate::incremental::is_initializer_piece(sec.name(&r.object))
                && aligned
                && let Some(new) =
                    table_room(&mut rooms_taken, sec.name(&r.object), ids[s], sec.size)
            {
                let i = last
                    .sections
                    .iter()
                    .position(|x| p.rva >= x.rva && p.rva < x.rva + x.virtual_size.max(1))
                    .ok_or_else(grew)?;
                patcher.moved.insert(ids[s], new);
                in_table_room.insert(new.rva);
                moves.push((p, new, i));
                continue;
            }
            let why = if !crate::incremental::is_plain(sec.name(&r.object), sec.characteristics) {
                Some("of a table")
            } else if head.guarded || head.exports.0 != 0 {
                Some("the image has guard tables or exports")
            } else if head.entry >= p.rva && head.entry < p.rva + p.size.max(1) {
                Some("the entry point")
            } else if sec.characteristics & scn::CNT_UNINITIALIZED_DATA != 0 {
                Some("uninitialized")
            } else {
                None
            };
            if let Some(why) = why {
                return Err(format!(
                    "{} ({why}, {})",
                    grew(),
                    String::from_utf8_lossy(sec.name(&r.object))
                ));
            }
            let i = last
                .sections
                .iter()
                .position(|x| p.rva >= x.rva && p.rva < x.rva + x.virtual_size.max(1))
                .ok_or_else(grew)?;
            let x = &last.sections[i];
            let end = last
                .sections
                .get(i + 1)
                .map_or(x.rva + x.raw_size, |n| n.rva)
                .min(x.rva + x.raw_size);
            let at = crate::layout::align_up(tails[i], section_alignment(sec.characteristics));
            if at + sec.size > end {
                return Err(format!(
                    "{}: a section grew past its room and its section's tail ({})",
                    r.path,
                    String::from_utf8_lossy(&x.name)
                ));
            }
            tails[i] = at + sec.size;
            let new = Place {
                rva: at,
                size: sec.size,
                room: 0,
            };
            patcher.moved.insert(ids[s], new);
            for sym in &r.object.symbols {
                if let SymbolKind::Defined { section, value } = sym.kind
                    && section as usize == s
                {
                    patcher
                        .moved_symbols
                        .insert(sym.name(&r.object).to_vec(), at + value);
                    // (A name new to the image: added, as a shifted
                    // section's is.)
                    if syms.place(sym.name(&r.object)).is_none() {
                        patcher.add_symbol(sym.name(&r.object), sym.ty);
                    }
                }
            }
            moves.push((p, new, i));
        }
    }
    // (An import library or export object no longer there: a full link's to
    // write.)
    if head.exports.0 != 0 {
        let library = config
            .implib
            .clone()
            .unwrap_or_else(|| out.with_extension("lib"));
        if !config.no_implib && !library.is_file()
            || !config.no_exp && !crate::link::export_object_path(config, out).is_file()
        {
            return Err("the import library or export object isn't there".to_owned());
        }
    }
    // Added: placed in the tail of the section their kind's in (where the
    // object's others of their name are; `.pdata`'s, at the end of its
    // table).
    let mut added_places: Vec<(crate::incremental::Id, Place)> = Vec::new();
    for r in changed.iter().filter(|r| !r.added.is_empty()) {
        let ids = section_identities(&r.path, &r.object);
        let places = patcher.places(&r.path, &r.object);
        for &k in &r.added {
            let sec = &r.object.sections[k];
            if sec.characteristics & scn::MEM_DISCARDABLE != 0 {
                continue;
            }
            let name = String::from_utf8_lossy(sec.name(&r.object)).into_owned();
            let no_room = || format!("{}: no room for a section added ({name})", r.path);
            if sec.name(&r.object) == b".tls$" {
                let align = section_alignment(sec.characteristics);
                if align > 8 {
                    return Err(format!(
                        "{}: a thread-local variable aligned past 8",
                        r.path
                    ));
                }
                let place = tls_room(&mut tls_last, &mut rooms_taken, ids[k], sec.size, align)
                    .map_err(|()| no_room())?;
                let at = place.rva;
                patcher.moved.insert(ids[k], place);
                added_places.push((ids[k], place));
                for sym in &r.object.symbols {
                    if let SymbolKind::Defined { section, value } = sym.kind
                        && section as usize == k
                    {
                        patcher
                            .moved_symbols
                            .insert(sym.name(&r.object).to_vec(), at + value);
                        patcher
                            .added_symbols
                            .insert(sym.name(&r.object).to_vec(), 0);
                    }
                }
                continue;
            }
            if crate::incremental::is_initializer_piece(sec.name(&r.object)) {
                // (In the place of the piece of its name the object had:
                // its pointers first, as a full link's, the rest null.)
                // (Else in its table's room, after its last piece.)
                let name = stable_id(&[sec.name(&r.object)]);
                let place = match r
                    .removed_initializers
                    .iter()
                    .filter(|x| x.1 == name)
                    .find_map(|x| last.places.get(&x.0))
                    .filter(|p| p.size >= sec.size && !reused.contains(&p.rva))
                {
                    Some(place) => {
                        reused.insert(place.rva);
                        place
                    }
                    None => {
                        let place =
                            table_room(&mut rooms_taken, sec.name(&r.object), ids[k], sec.size)
                                .ok_or_else(|| {
                                    // (Why: its table's markers not in the image,
                                    // or its room full.)
                                    let markers = initializer_markers(sec.name(&r.object))
                                        .is_some_and(|(a, z)| {
                                            syms.place(&a).is_some() && syms.place(&z).is_some()
                                        });
                                    format!(
                                        "{} ({})",
                                        no_room(),
                                        if markers {
                                            "its table's room full"
                                        } else {
                                            "its table's markers not in the image"
                                        }
                                    )
                                })?;
                        in_table_room.insert(place.rva);
                        place
                    }
                };
                patcher.moved.insert(ids[k], place);
                added_places.push((ids[k], place));
                continue;
            }
            let i = if sec.name(&r.object).starts_with(b".pdata") {
                last.sections.iter().position(|x| x.name == b".pdata")
            } else {
                r.object
                    .sections
                    .iter()
                    .zip(&places)
                    .find(|(o, p)| o.name(&r.object) == sec.name(&r.object) && p.is_some())
                    .and_then(|(_, p)| {
                        let rva = p.map_or(0, |p| p.rva);
                        last.sections
                            .iter()
                            .position(|x| rva >= x.rva && rva < x.rva + x.virtual_size.max(1))
                    })
                    // (None of its name in the object: the section a link
                    // puts it in, `.text` for `.text$x`, `.rdata` for
                    // `.xdata`.)
                    .or_else(|| {
                        let out = crate::layout::output_section(sec.name(&r.object), config);
                        last.sections.iter().position(|x| x.name == out)
                    })
            }
            .ok_or_else(no_room)?;
            let x = &last.sections[i];
            // (Uninitialized data has no bytes in the file: up to the next
            // section. Else as far as the section's bytes in the file go.)
            let uninitialized = sec.characteristics & scn::CNT_UNINITIALIZED_DATA != 0;
            let next = last.sections.get(i + 1).map(|n| n.rva);
            let end = if uninitialized {
                next.unwrap_or(x.rva + x.virtual_size)
            } else {
                next.map_or(x.rva + x.raw_size, |n| n.min(x.rva + x.raw_size))
            };
            let at = crate::layout::align_up(tails[i], section_alignment(sec.characteristics));
            if at + sec.size > end || (!uninitialized && tails[i] > x.rva + x.raw_size) {
                return Err(no_room());
            }
            tails[i] = at + sec.size;
            let place = Place {
                rva: at,
                size: sec.size,
                room: 0,
            };
            patcher.moved.insert(ids[k], place);
            added_places.push((ids[k], place));
            for sym in &r.object.symbols {
                if let SymbolKind::Defined { section, value } = sym.kind
                    && section as usize == k
                {
                    patcher
                        .moved_symbols
                        .insert(sym.name(&r.object).to_vec(), at + value);
                    // (A name the image has: a copy taking over a removed
                    // object's, moved, not new.)
                    if syms.place(sym.name(&r.object)).is_none() {
                        patcher.add_symbol(sym.name(&r.object), sym.ty);
                    }
                }
            }
        }
    }
    // (What the image exports, read if a symbol shifted.)
    let mut exported: Option<turbonop_hash::Set<u32>> = None;
    // Shifted: their symbols where they are now; a function's stub pointed
    // at it, a datum only where no other object refers to it; one new to
    // the image, added (reached directly).
    for r in changed.iter().filter(|r| !r.shifted.is_empty()) {
        let ids = section_identities(&r.path, &r.object);
        let places = patcher.places(&r.path, &r.object);
        for id in &r.shifted {
            let Some(s) = ids.iter().position(|x| x == id) else {
                continue;
            };
            let Some(p) = places[s] else { continue };
            for sym in &r.object.symbols {
                let SymbolKind::Defined { section, value } = sym.kind else {
                    continue;
                };
                if section as usize != s || patcher.moved_symbols.contains_key(sym.name(&r.object))
                {
                    continue;
                }
                let now = p.rva + value;
                let Some(was) = syms.place(sym.name(&r.object)) else {
                    patcher
                        .moved_symbols
                        .insert(sym.name(&r.object).to_vec(), now);
                    patcher.add_symbol(sym.name(&r.object), sym.ty);
                    continue;
                };
                if was.target == Target::Rva(now) {
                    continue;
                }
                // (What the image has its address in, not its stub's.)
                if let Target::Rva(was) = was.target {
                    let name = || String::from_utf8_lossy(sym.name(&r.object)).into_owned();
                    if was == head.entry {
                        return Err(format!("{}: the entry point, {}, moved", r.path, name()));
                    }
                    if head.guarded {
                        return Err(format!(
                            "{}: {} moved, and the image has guard tables",
                            r.path,
                            name()
                        ));
                    }
                    if head.exports.0 != 0 {
                        let exported = match &exported {
                            Some(e) => e,
                            None => exported.insert(exported_addresses(&mut image, &last, &head)?),
                        };
                        if exported.contains(&was) {
                            return Err(format!("{}: {}, exported, moved", r.path, name()));
                        }
                    }
                }
                patcher
                    .moved_symbols
                    .insert(sym.name(&r.object).to_vec(), now);
            }
        }
    }
    // (The added object's weak externals nothing defines: their names at
    // their defaults' addresses, publics as a full link makes them.)
    for r in changed.iter().filter(|r| Some(r.key) == added_key) {
        let places = patcher.places(&r.path, &r.object);
        for (k, sym) in r.object.symbols.iter().enumerate() {
            let SymbolKind::Weak { default, .. } = sym.kind else {
                continue;
            };
            if syms.place(sym.name(&r.object)).is_some()
                || patcher.moved_symbols.contains_key(sym.name(&r.object))
            {
                continue;
            }
            let Target::Rva(at) = patcher.target(&r.object, &places, crate::n32(k), false) else {
                continue;
            };
            let default = r.object.symbols.get(default as usize);
            patcher
                .moved_symbols
                .insert(sym.name(&r.object).to_vec(), at);
            patcher.add_symbol(sym.name(&r.object), default.map_or(0, |d| d.ty));
        }
    }
    // (The other names of what moved, its weak externals' and
    // `/ALTERNATENAME`s', with it; and those the added object gives.)
    let mut added_aliases: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for r in changed.iter().filter(|r| Some(r.key) == added_key) {
        for sym in &r.object.symbols {
            if let SymbolKind::Weak { default, .. } = sym.kind
                && let Some(default) = r.object.symbols.get(default as usize)
                && patcher.added_symbols.contains_key(sym.name(&r.object))
            {
                added_aliases.push((
                    default.name(&r.object).to_vec(),
                    sym.name(&r.object).to_vec(),
                ));
            }
        }
    }
    if !patcher.moved_symbols.is_empty() {
        let moved: turbonop_hash::Map<crate::incremental::Id, (Option<Target>, u32)> = patcher
            .moved_symbols
            .iter()
            .map(|(name, &now)| {
                let was = syms.place(name).map(|p| p.target);
                (stable_id(&[name]), (was, now))
            })
            .collect();
        let of = moved.keys().copied().collect();
        for (target, alias) in crate::incremental::aliases_of(&ilk.side(kind::ALIASES), &of)
            .ok_or("no other names of the last link's globals")?
        {
            let (was, now) = moved[&target];
            // (Its own address the same as what it names: not given up
            // since, nor another's now.)
            if was.is_some()
                && syms.place(&alias).map(|p| p.target) == was
                && !patcher.moved_symbols.contains_key(&alias)
            {
                patcher.moved_symbols.insert(alias, now);
            }
        }
    }
    // (The added imports' thunks: in the tail of `.text`, packed, as a
    // full link packs them among the code; each one `jmp [its address
    // entry]`, its name a function's public.)
    if !new_thunks.is_empty() {
        let no_room = || "no room for an added import's thunk".to_owned();
        let i = last
            .sections
            .iter()
            .position(|x| x.name == b".text")
            .ok_or_else(no_room)?;
        let x = &last.sections[i];
        let end = last
            .sections
            .get(i + 1)
            .map_or(x.rva + x.raw_size, |n| n.rva.min(x.rva + x.raw_size));
        for (import, thunk, slot) in new_thunks {
            let at = tails[i];
            if at + 6 > end {
                return Err(no_room());
            }
            tails[i] = at + 6;
            let rel = slot.wrapping_sub(at + 6);
            let mut code = vec![0xFF, 0x25];
            code.extend_from_slice(&rel.to_le_bytes());
            let o = patcher.file_offset(at).ok_or_else(no_room)?;
            import_writes.push((o, code));
            patcher.moved_symbols.insert(thunk.clone(), at);
            patcher.added_symbols.insert(thunk.clone(), 2);
            patcher.added_imports[import].thunk = Some((thunk, at));
        }
    }
    // Removed: their places given up, their names gone.
    let mut removed_places: Vec<crate::incremental::Id> = Vec::new();
    // (The object removed: all its places, and the names only it gave.)
    if let Some(g) = &removed {
        for (id, _) in &g.sections {
            if let Some(p) = last.places.get(id) {
                patcher.removed.push((p.rva, p.size));
                removed_places.push(*id);
            }
        }
        patcher
            .removed_names
            .extend(removed_names_gone.iter().copied());
    }
    for r in &changed {
        for id in &r.removed {
            if let Some(p) = last.places.get(id) {
                patcher.removed.push((p.rva, p.size));
                removed_places.push(*id);
            }
        }
        patcher
            .removed_names
            .extend(r.removed_names.iter().copied());
    }
    for (i, x) in last.sections.iter().enumerate() {
        if tails[i] > x.rva + x.virtual_size {
            patcher.grow(x.rva, tails[i] - x.rva);
        }
    }
    let mut writes: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut entries: Vec<[u8; 12]> = Vec::new();
    for r in &changed {
        let places = patcher.places(&r.path, &r.object);
        for (s, sec) in r.object.sections.iter().enumerate() {
            let Some(p) = places[s] else { continue };
            if sec.size > p.size + p.room {
                return Err(format!("{}: a section grew past its room", r.path));
            }
            // (Moved: no base relocation where it was, or is.)
            let was = moves.iter().find(|m| m.1.rva == p.rva).map(|m| m.0);
            let discardable = sec.characteristics & scn::MEM_DISCARDABLE != 0;
            let mut sites = Vec::new();
            for rel in sec.relocations(&r.object) {
                let target =
                    patcher.target(&r.object, &places, rel.symbol_table_index.get(), false);
                if !discardable && target == Target::None {
                    return Err(format!(
                        "{}: a reference to what the last image hadn't ({}, from {})",
                        r.path,
                        r.object
                            .symbols
                            .get(rel.symbol_table_index.get() as usize)
                            .map_or(std::borrow::Cow::Borrowed("?"), |x| {
                                String::from_utf8_lossy(x.name(&r.object))
                            }),
                        String::from_utf8_lossy(sec.name(&r.object))
                    ));
                }
                let ty = match rel.kind.get() {
                    amd64::ADDR64 => 10,
                    amd64::ADDR32 => 3,
                    _ => continue,
                };
                if matches!(target, Target::Rva(_)) && !patcher.is_discardable(p.rva) {
                    sites.push((p.rva + rel.virtual_address.get(), ty));
                }
            }
            sites.sort_unstable();
            let end = p.rva + p.size.max(sec.size);
            let before = sites_in(p.rva, end);
            let had_sites = was.is_some_and(|w| !sites_in(w.rva, w.rva + w.size.max(1)).is_empty());
            // (A shrunk initializer table's piece, in its own place or the
            // one of its name it had: its sites the first of those it had,
            // the rest at its freed slots, now null.)
            let piece = crate::incremental::is_initializer_piece(sec.name(&r.object));
            let added = was.is_none() && added_places.iter().any(|x| x.1.rva == p.rva);
            if added && !piece && before.is_empty() && !in_table_room.contains(&p.rva) {
                new_sites.extend(sites.iter().copied());
            } else if in_table_room.contains(&p.rva) && before.is_empty() {
                // (Added to its table's room, or moved there: its pointers'
                // base relocations the room's; those where it was dead.)
                flips.extend(sites.iter().copied());
                if let Some(w) = was {
                    dead_sites.extend(sites_in(w.rva, w.rva + w.size).iter().map(|x| x.0));
                }
            } else if was.is_none()
                && piece
                && sites.len() > before.len()
                && sites.starts_with(before)
            {
                // (Grown in its place, into its table's room: the new
                // pointers' base relocations the room's.)
                flips.extend(sites[before.len()..].iter().copied());
            } else if was.is_none()
                && crate::incremental::is_initializer_piece(sec.name(&r.object))
                && sites.len() < before.len()
                && before.starts_with(&sites)
            {
                dead_sites.extend(before[sites.len()..].iter().map(|x| x.0));
            } else if sites != before || (was.is_some() && (had_sites || !sites.is_empty())) {
                return Err(format!(
                    "{}: its base relocations moved ({})",
                    r.path,
                    String::from_utf8_lossy(sec.name(&r.object))
                ));
            }
            if sec.name(&r.object).starts_with(b".pdata") {
                let mut buf = vec![0u8; sec.data(&r.object).len()];
                patcher.section(&r.object, &places, s, &mut buf)?;
                entries.extend(buf.as_chunks::<12>().0.iter().copied());
                continue;
            }
            if sec.data(&r.object).is_empty() {
                continue;
            }
            let at = patcher
                .file_offset(p.rva)
                .ok_or("a place outside the image's file")?;
            let mut buf = vec![0u8; p.size.max(sec.size) as usize];
            patcher.section(&r.object, &places, s, &mut buf[..sec.data(&r.object).len()])?;
            buf[sec.data(&r.object).len()..].fill(patcher.gap_fill(p.rva));
            writes.push((at, buf));
        }
    }
    // (A symbol placed again where it was hasn't moved: left out, so that
    // what follows from a move (the publics made again, other objects
    // relocated) isn't done for nothing. A changed object's sections,
    // patched in their room, are mostly where they were.)
    {
        let added = &patcher.added_symbols;
        patcher.moved_symbols.retain(|name, &mut rva| {
            added.contains_key(name)
                || syms
                    .place(name)
                    .is_none_or(|p| p.target != crate::write::Target::Rva(rva))
        });
    }
    // What other objects reach directly (a datum, or a function without a
    // stub) that moved: those objects' sections that refer to it relocated
    // again where they are (they're not changed themselves). Only the
    // command line's objects: a library member's reference declines.
    let directly: Vec<&Vec<u8>> = patcher
        .moved_symbols
        .keys()
        .filter(|n| !patcher.added_symbols.contains_key(*n))
        // (A DLL's `\x7f..._NULL_THUNK_DATA`, its address table's
        // terminator, moved by the imports added: a public only; the
        // import tables are the link's own, and no section refers to it.)
        .filter(|n| !(n.starts_with(b"\x7f") && n.ends_with(b"_NULL_THUNK_DATA")))
        .filter(|n| syms.place(n).is_some_and(|x| x.stub.is_none()))
        .collect();
    let mut dependents: Vec<String> = Vec::new();
    if !directly.is_empty() {
        let refs = match &referred {
            Some(Some(r)) => Some(r.clone()),
            _ => crate::incremental::load_references(&ilk.side(kind::REFERENCES), last.link),
        }
        .ok_or("what moved is reached directly, by objects unknown")?;
        let mine: Vec<crate::incremental::Id> = changed.iter().map(|r| r.key).collect();
        for n in directly {
            let id = stable_id(&[n]);
            for o in refs
                .objects
                .iter()
                .filter(|o| !mine.contains(&o.key) && o.refers_to(&id))
            {
                let path = last
                    .inputs
                    .iter()
                    .map(|x| &x.0)
                    .find(|x| key_of(x) == o.key)
                    .ok_or("what moved is reached directly by a library's member")?;
                if !dependents.contains(path) {
                    dependents.push(path.clone());
                }
            }
        }
    }
    for path in &dependents {
        let object = read_object(path)?;
        let places = patcher.places(path, &object);
        for (s, sec) in object.sections.iter().enumerate() {
            let Some(p) = places[s] else { continue };
            if sec.data(&object).is_empty()
                || sec.name(&object).starts_with(b".pdata")
                || sec.characteristics & scn::MEM_DISCARDABLE != 0
            {
                continue;
            }
            let refers = sec.relocations(&object).iter().any(|rel| {
                object
                    .symbols
                    .get(rel.symbol_table_index.get() as usize)
                    .is_some_and(|sym| {
                        sym.is_external() && patcher.moved_symbols.contains_key(sym.name(&object))
                    })
            });
            if !refers {
                continue;
            }
            let at = patcher
                .file_offset(p.rva)
                .ok_or("a place outside the image's file")?;
            let mut buf = vec![0u8; sec.data(&object).len()];
            patcher.section(&object, &places, s, &mut buf)?;
            writes.push((at, buf));
        }
    }
    // What moved or was removed: its old place filled as a gap; a moved
    // one's stubs pointed at it.
    // (But in `.pdata`: the table is written again, its removed
    // functions' entries left out, without gaps.)
    let pdata_range = last
        .sections
        .iter()
        .find(|x| x.name == b".pdata")
        .map_or((0, 0), |x| (x.rva, x.rva + x.raw_size));
    for &(rva, size) in &patcher.removed {
        if rva >= pdata_range.0 && rva < pdata_range.1 || reused.contains(&rva) {
            continue;
        }
        dead_sites.extend(sites_in(rva, rva + size).iter().map(|x| x.0));
        let at = patcher
            .file_offset(rva)
            .ok_or("a place outside the image's file")?;
        writes.push((at, vec![patcher.gap_fill(rva); size as usize]));
    }
    // (The base relocations of the pieces put in a table's room: the type
    // 0 entries there made theirs, each one once.)
    if !flips.is_empty() {
        let r = reloc_section.ok_or("base relocations without a .reloc")?;
        flips.sort_unstable();
        let mut free = reloc_placeholders(&reloc_bytes);
        free.sort_unstable();
        let mut used = 0usize;
        for &(rva, ty) in &flips {
            let i = free[used..].partition_point(|x| x.0 < rva) + used;
            let Some(&(at_rva, at)) = free.get(i).filter(|x| x.0 == rva) else {
                return Err(format!(
                    "a base relocation at {rva:#x} without its room's entry"
                ));
            };
            used = i + 1;
            let v = (ty << 12) | (at_rva & 0xFFF) as u16;
            writes.push((r.file_offset as usize + at, v.to_le_bytes().to_vec()));
        }
    }
    // (The object added: the Rich header's and the VC_FEATURE record's
    // counts with it, as a full link counts them; the imports added with
    // them, in the same recount.)
    let added_object = changed.iter().find(|r| Some(r.key) == added_key);
    if let Some(r) = added_object {
        let n = crate::n32(new_imports.len());
        writes.extend(added_object_counts(&mut image, &patcher, &r.object, n)?);
    }
    // (The imports added: their entries; and the Rich header counts them.
    // Their names, a library's members' now, in the references: an object
    // that no longer refers to one is checked as for the image's others.)
    if !new_imports.is_empty() {
        writes.append(&mut import_writes);
        if let Some(Some(r)) = referred.as_mut() {
            for imp in &new_imports {
                let imp_name = [&b"__imp_"[..], &imp.name].concat();
                let names = [
                    Some(&imp.name[..]),
                    Some(&imp_name[..]),
                    imp.thunk.as_deref(),
                ];
                for n in names.into_iter().flatten() {
                    let id = stable_id(&[n]);
                    if let Err(at) = r.members.binary_search(&id) {
                        r.members.insert(at, id);
                    }
                }
            }
        }
    }
    if !new_imports.is_empty() && added_object.is_none() && removed.is_none() {
        let n = crate::n32(new_imports.len());
        let edit = |entries: &mut Vec<(u32, u32)>, _: u32| -> Result<(), String> {
            let e = entries
                .iter_mut()
                .find(|e| e.0 == crate::rich::IMPORT)
                .ok_or("the Rich header counts no imports")?;
            e.1 += n;
            Ok(())
        };
        writes.extend(recounted(&mut image, &patcher, None, None, &edit, true)?);
    }
    if let Some(g) = &removed {
        let mut now = rich_now
            .clone()
            .ok_or("an object removed, but the walk not run")?;
        now.pop();
        let edit = |entries: &mut Vec<(u32, u32)>, _: u32| -> Result<(), String> {
            entries.clone_from(&now);
            Ok(())
        };
        let comp_id = (g.comp_id != 0).then_some(g.comp_id);
        let feat_00 = (g.feat_00 != u32::MAX).then_some(g.feat_00);
        writes.extend(recounted(
            &mut image, &patcher, comp_id, feat_00, &edit, false,
        )?);
    }
    // (The added sections' base relocations: blocks of their own after the
    // last ones, in `.reloc`'s room; the directory, and the section, that
    // much larger. The loader takes blocks in any order.)
    if !new_sites.is_empty() {
        let r = reloc_section.ok_or("base relocations without a .reloc")?;
        new_sites.sort_unstable();
        new_sites.dedup();
        let blocks = crate::write::base_relocation_blocks(&new_sites);
        let end = head.base_relocations.1;
        let now = end + crate::n32(blocks.len());
        if end != r.virtual_size || now > r.raw_size {
            return Err("no room for base relocations added".to_owned());
        }
        writes.push((r.file_offset as usize + end as usize, blocks));
        writes.push((head.base_relocations.0, now.to_le_bytes().to_vec()));
        patcher.grow(r.rva, now);
    }
    // (The dead base relocations: each entry made one of type 0, which the
    // loader skips, `.reloc` the size it was. Its offset kept: in an
    // initializer table's room, the entry a later patch's piece there makes
    // its pointer's.)
    if !dead_sites.is_empty() {
        let r = reloc_section.ok_or("base relocations without a .reloc")?;
        dead_sites.sort_unstable();
        dead_sites.dedup();
        for (rva, at) in reloc_entries(&reloc_bytes) {
            if dead_sites.binary_search(&rva).is_ok() {
                let v = (rva & 0xFFF) as u16;
                writes.push((r.file_offset as usize + at, v.to_le_bytes().to_vec()));
            }
        }
    }
    for &(old, _, _) in &moves {
        // (`.pdata`'s: the table is written again whole.)
        if old.rva >= pdata_range.0 && old.rva < pdata_range.1 {
            continue;
        }
        let at = patcher
            .file_offset(old.rva)
            .ok_or("a place outside the image's file")?;
        writes.push((at, vec![patcher.gap_fill(old.rva); old.size as usize]));
    }
    for (name, &rva) in &patcher.moved_symbols {
        if let Some(stub) = syms.place(name).and_then(|x| x.stub) {
            let at = patcher
                .file_offset(stub)
                .ok_or("a stub outside the image's file")?;
            let rel = rva.wrapping_sub(stub + 5);
            let mut b = vec![0xE9];
            b.extend_from_slice(&rel.to_le_bytes());
            writes.push((at, b));
        }
    }
    // (And the grown sections' headers: as far as the next section still,
    // if they were, as the image's sections leave no gap.)
    for &(rva, size) in &patcher.grown {
        if let Some(at) = head
            .section_headers
            .iter()
            .find(|h| h.1 == rva)
            .map(|h| h.0)
        {
            let size = size.max(span_to_next(&last.sections, rva));
            writes.push((at + 8, size.to_le_bytes().to_vec()));
        }
    }
    // (The changed objects' code as it was, and what was removed: their
    // functions' old `.pdata` entries left out.)
    let mut owned: Vec<(u32, u32)> = patcher.removed.clone();
    for r in &changed {
        let ids = section_identities(&r.path, &r.object);
        for (s, sec) in r.object.sections.iter().enumerate() {
            if sec.characteristics & scn::MEM_EXECUTE != 0
                && let Some(p) = last.places.get(&ids[s])
            {
                owned.push((p.rva, p.size));
            }
        }
    }
    lap("sections patched");
    // The precompiled headers' objects the changed ones need.
    let mut pch: Vec<Read> = Vec::new();
    for r in &changed {
        let Some(t) = r
            .object
            .sections
            .iter()
            .find(|s| s.name(&r.object) == b".debug$T")
        else {
            continue;
        };
        // (LF_PRECOMP first: start, count, signature, name.)
        let d = t.data(&r.object);
        if d.len() >= 20 && u16::from_le_bytes([d[6], d[7]]) == 0x1509 {
            let sig = u32::from_le_bytes([d[16], d[17], d[18], d[19]]);
            // (A precompiled header compiled again: its object is one of
            // the changed ones, its types theirs.)
            if changed
                .iter()
                .any(|x| crate::incremental::pch_signature(&x.object) == Some(sig))
            {
                continue;
            }
            let known = last
                .pch
                .iter()
                .find(|x| x.signature == sig)
                .ok_or("a precompiled header's object isn't known")?;
            let p = known.path.clone();
            if !pch.iter().any(|x| x.path == p) && !changed.iter().any(|x| x.path == p) {
                // (A library member read from its library: by its name and
                // its place among the members of that name.)
                let (object, key, library, ordinal) = match known.member {
                    None => (read_object(&p)?, key_of(&p), None, None),
                    Some((lib, ordinal)) => {
                        let (lib_path, _) = last
                            .libraries
                            .get(lib as usize)
                            .ok_or("a precompiled header's library isn't known")?;
                        (
                            read_member(lib_path, &p, ordinal)?,
                            crate::incremental::key_of(&p, Some(lib), Some(ordinal)),
                            Some(lib),
                            Some(ordinal),
                        )
                    }
                };
                pch.push(Read {
                    object,
                    key,
                    library,
                    ordinal,
                    path: p,
                    added: Vec::new(),
                    kept: None,
                    removed: Vec::new(),
                    removed_names: Vec::new(),
                    removed_initializers: Vec::new(),
                    shifted: Vec::new(),
                });
            }
        }
    }
    lap("precompiled headers' objects read");
    // The PDB: updated in place for the changed objects.
    let n_changed = changed.len();
    let files: Vec<crate::resolve::File> = changed
        .into_iter()
        .chain(pch)
        .map(|r| {
            let kept = r
                .kept
                .clone()
                .or_else(|| kept_of(&last, r.key))
                .unwrap_or_default()
                .into_iter()
                .map(|k| k != 0)
                .collect();
            crate::resolve::File {
                name: r.path,
                kind: crate::resolve::FileKind::Object {
                    object: r.object,
                    globals: Vec::new(),
                    kept,
                },
                idata: None,
                library: r.library,
                member: None,
                member_ordinal: r.ordinal,
            }
        })
        .collect();
    let refs: Vec<&crate::resolve::File> = files.iter().collect();
    let stamp_now = crate::write::timestamp(config);
    let machine = config
        .machine
        .unwrap_or(crate::config::Machine::X64)
        .coff()
        .0;
    // (The GSI's state, read meanwhile: waited for.)
    let gsi_read = gsi_ahead.join().ok().flatten();
    lap("the GSI's state waited for");
    let mut built = crate::pdb::build_patch(
        &refs,
        n_changed,
        &patcher,
        pdb_path,
        machine,
        stamp_now,
        config.time_detail,
        gsi_read,
        &ilk,
        removed_object.as_deref(),
        removed_member,
        &config.pdb_maps,
        &config.pdb_sources,
    )?;
    lap("PDB made");
    // (What moved, for the state and the symbol table: the patcher done.)
    let moved_places = std::mem::take(&mut patcher.moved);
    let grown = std::mem::take(&mut patcher.grown);
    let moved_names: Vec<(Vec<u8>, u32)> = patcher.moved_symbols.drain().collect();
    let gone: Vec<crate::incremental::Id> = patcher.removed_names.iter().copied().collect();
    // (Those new to the image: added to the symbol table.)
    let added_names: Vec<(Vec<u8>, u32)> = moved_names
        .iter()
        .filter(|(n, _)| patcher.added_symbols.contains_key(n))
        .cloned()
        .collect();
    let rich_padding = patcher.rich_padding.get();
    drop(patcher);
    let moved_entries = syms.moved_entries(
        &moved_names
            .iter()
            .map(|(n, r)| (n.as_slice(), *r))
            .collect::<Vec<_>>(),
    );
    let crate::pdb::PdbOut::Updated(u) = &built.written else {
        return Err("the PDB isn't an update".to_owned());
    };
    // (What the `.ilk` describes is written over from here.)
    ilk.begin().map_err(|e| e.to_string())?;
    // (The type servers' hashes and indices written meanwhile: the
    // `.ilk`'s once it's committed, after the PDB they're of is written.)
    let servers_saving = {
        let (servers, p, k) = (
            std::mem::take(&mut built.servers),
            ilk.side(kind::SERVERS),
            crate::incremental::PdbKey {
                guid: u.guid,
                age: u.age,
            },
        );
        Saving::start(move || {
            if servers.is_empty() {
                return Ok(false);
            }
            crate::incremental::save_server_hashes(&p, k, &servers).map(|()| true)
        })
    };
    // Written: the image's sections, `.pdata`, time stamps; the PDB; the
    // image's CodeView record; the side files; the state.
    for (at, bytes) in &writes {
        image
            .seek(SeekFrom::Start(*at as u64))
            .and_then(|_| image.write_all(bytes))
            .map_err(|e| e.to_string())?;
    }
    lap("the image's sections written");
    if let Some(p) = last.sections.iter().find(|s| s.name == b".pdata") {
        // (As large as it grew, entries added.)
        let size = grown
            .iter()
            .find(|g| g.0 == p.rva)
            .map_or(p.virtual_size, |g| g.1);
        let mut b = vec![0u8; size.min(p.raw_size) as usize];
        image
            .seek(SeekFrom::Start(u64::from(p.file_offset)))
            .and_then(|_| image.read_exact(&mut b))
            .map_err(|e| e.to_string())?;
        let count = replace_pdata(&mut b, &entries, &owned)?;
        // (And the exception directory, if entries were added or removed.)
        let table = crate::n32(12 * count);
        if table != head.exceptions.1 {
            image
                .seek(SeekFrom::Start(head.exceptions.0 as u64))
                .and_then(|_| image.write_all(&table.to_le_bytes()))
                .map_err(|e| e.to_string())?;
        }
        image
            .seek(SeekFrom::Start(u64::from(p.file_offset)))
            .and_then(|_| image.write_all(&b))
            .map_err(|e| e.to_string())?;
    }
    lap(".pdata written");
    crate::output::write_updates(pdb_path, u.len, &u.writes).map_err(|e| e.to_string())?;
    if config.time_detail {
        let bytes: usize = u.writes.iter().map(|w| w.bytes.len()).sum();
        crate::tell(&format!(
            "turbonop-link:   patch, the PDB's writes: {} of {bytes} bytes",
            u.writes.len()
        ));
    }
    crate::stripped::write(config, pdb_path).map_err(|e| e.message)?;
    lap("the PDB written");
    // (The GSI's state written meanwhile, once the PDB is: of its key.)
    let gsi_saving = {
        let (g, changes, p, k, from) = (
            built.gsi.clone(),
            built.gsi_changes.clone(),
            ilk.side(kind::GSI),
            crate::incremental::PdbKey {
                guid: u.guid,
                age: u.age,
            },
            built.last.map(|l| l.0),
        );
        Saving::start(move || match (g, changes, from) {
            (Some(g), Some((m, sh)), Some(from)) => {
                crate::incremental::save_gsi_changes(&p, from, k, &g, &m, &sh)
            }
            (Some(g), _, _) => save_gsi(&p, k, &g),
            _ => Ok(()),
        })
    };
    if let Some(padding) = rich_padding {
        move_pe_header(&mut image, padding)?;
    }
    patch_headers(&mut image, stamp_now, &u.guid, u.age)?;
    image.flush().map_err(|e| e.to_string())?;
    drop(image);
    lap("image and PDB written");
    let key = crate::incremental::PdbKey {
        guid: u.guid,
        age: u.age,
    };
    let saved =
        save_hashes(&ilk.side(kind::HASHES), key, &built.hashes, built.last).and_then(|()| {
            save_globals(
                &ilk.side(kind::GLOBALS),
                key,
                &built.module_globals,
                built.last.map(|(k, _)| k),
                built.kept_globals,
            )
        });
    // (The type servers' hashes and indices: of this PDB, now it's
    // written.)
    let saved = saved.and_then(|()| match servers_saving.join() {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(std::io::Error::other(
            "the type servers' hashes not written",
        )),
    });
    if let Err(e) = saved {
        crate::tell(&format!("turbonop-link: {}: {e}", pdb_path.display()));
    }
    lap("side files written");
    // The state: the changed objects' contents, stamps, types and places,
    // rewritten where they are in its file.
    // (The removed globals gone, and the moved globals' addresses, before
    // the state that relies on them.)
    let syms_side = ilk.side(kind::SYMBOLS);
    crate::incremental::write_gone(&syms_side, syms, &gone).map_err(|e| e.to_string())?;
    crate::incremental::write_moved(&syms_side, &moved_entries).map_err(|e| e.to_string())?;
    crate::incremental::add_syms(
        &syms_side,
        &added_names
            .iter()
            .map(|(n, r)| (n.as_slice(), *r))
            .collect::<Vec<_>>(),
    )
    .map_err(|e| e.to_string())?;
    let added_aliases: Vec<(&[u8], &[u8])> = added_aliases
        .iter()
        .map(|(target, alias)| (&target[..], &alias[..]))
        .collect();
    crate::incremental::add_aliases(&ilk.side(kind::ALIASES), &added_aliases)
        .map_err(|e| e.to_string())?;
    lap("symbol table updated");
    let mut records = crate::incremental::ChangedRecords::default();
    // (Places or kept bits added: the state written whole, not in place.)
    let mut whole = false;
    for file in files.iter().take(n_changed) {
        let crate::resolve::FileKind::Object {
            object,
            kept: kept_bits,
            ..
        } = &file.kind
        else {
            continue;
        };
        let key = object_key(file);
        let kept: Vec<u8> = kept_bits.iter().map(|&k| u8::from(k)).collect();
        // (The object added: its records made, each table's, to be filled
        // in as a changed one's are; the state written whole.)
        if added_key == Some(key) {
            fn insert<T>(
                v: &mut Vec<T>,
                key: crate::incremental::Id,
                of: impl Fn(&T) -> crate::incremental::Id,
                x: T,
            ) {
                let at = v.partition_point(|e| of(e) < key);
                v.insert(at, x);
            }
            insert(&mut last.kept, key, |k| k.0, (key, kept.clone()));
            insert(&mut last.objects, key, |o| o.0, (key, 0));
            insert(&mut last.types, key, |o| o.0, (key, 0));
            insert(
                &mut last.stamps,
                key,
                |o| o.0,
                (key, Default::default(), 0, 0),
            );
            insert(&mut last.shapes, key, |o| o.0, (key, 0));
            last.inputs.push((file.name.clone(), None));
            last.command_inputs.clone_from(&config.inputs);
            whole = true;
        }
        // (Its kept bits changed: the overlay's.)
        if let Ok(i) = last.kept.binary_search_by_key(&key, |k| k.0)
            && last.kept[i].1 != kept
        {
            last.kept[i].1.clone_from(&kept);
            if let Err(at) = last.kept_overlay.binary_search(&key) {
                last.kept_overlay.insert(at, key);
            }
        }
        // (A precompiled header compiled again: its signature now, for
        // the next patch's users.)
        if let Some(signature) = crate::incremental::pch_signature(object) {
            match last.pch.iter_mut().find(|p| p.path == file.name) {
                Some(p) if p.signature == signature => {}
                Some(p) => {
                    p.signature = signature;
                    whole = true;
                }
                None => {
                    last.pch.push(crate::incremental::PchObject {
                        signature,
                        path: file.name.clone(),
                        member: file.library.zip(file.member_ordinal),
                    });
                    whole = true;
                }
            }
        }
        let sections = sections_hash(object);
        if let Ok(i) = last.objects.binary_search_by_key(&key, |o| o.0) {
            last.objects[i].1 = stable_id(&[&sections.to_le_bytes(), &kept]);
            records.objects.push(i);
        }
        if let Ok(i) = last.types.binary_search_by_key(&key, |o| o.0) {
            last.types[i].1 = types_hash(object);
            records.types.push(i);
        }
        // (A member's: its library's now.)
        let now = match file.library {
            Some(l) => libraries_now
                .iter()
                .find(|x| x.0 == l as usize)
                .and_then(|x| x.1),
            None => stamp(&path_of(&file.name), started),
        };
        // (In place: a stamp not to be trusted, all zeros, which no file's
        // is; an object with none gets none, and is hashed next time.)
        let form = shape(object);
        if let Ok(i) = last.stamps.binary_search_by_key(&key, |x| x.0) {
            last.stamps[i].1 = now.unwrap_or_default();
            last.stamps[i].2 = sections;
            last.stamps[i].3 = form;
            records.stamps.push(i);
        }
        if let Ok(i) = last.shapes.binary_search_by_key(&key, |x| x.0)
            && last.shapes[i].1 != form
        {
            last.shapes[i].1 = form;
            records.shapes.push(i);
        }
        restamped.push((file.name.clone(), now));
        let ids = section_identities(&file.name, object);
        for (s, sec) in object.sections.iter().enumerate() {
            if last.places.index_of(ids[s]).is_none()
                && let Some(&new) = moved_places.get(&ids[s])
            {
                // (A place added: the overlay's. Or one the state's file
                // has, removed by an earlier patch, back: written where it
                // is, as a moved one's.)
                last.places.insert(ids[s], new);
                if let Some(i) = last.places.index_of(ids[s])
                    && last.places.in_file(i)
                {
                    records.places.push(i);
                }
                continue;
            }
            if let Some(i) = last.places.index_of(ids[s])
                && let Some(&new) = moved_places.get(&ids[s])
            {
                records.places.push(i);
                last.places.set(ids[s], new);
                continue;
            }
            if let Some(i) = last.places.index_of(ids[s])
                && let Some(p) = last.places.get(&ids[s])
                && p.size != sec.size
            {
                records.places.push(i);
                let room = (p.size + p.room).saturating_sub(sec.size);
                last.places.set(
                    ids[s],
                    Place {
                        rva: p.rva,
                        size: sec.size,
                        room,
                    },
                );
            }
        }
    }
    // (Places removed: the overlay's.)
    for id in &removed_places {
        last.places.remove(*id);
    }
    // (The library walk run again: its layouts, the state's.)
    if let Some(layouts) = layouts_now.take() {
        last.layouts = layouts;
        whole = true;
    }
    // (A library member removed: its records gone.)
    if let Some(key) = removed_member {
        last.objects.retain(|o| o.0 != key);
        last.types.retain(|o| o.0 != key);
        last.stamps.retain(|o| o.0 != key);
        last.shapes.retain(|o| o.0 != key);
        last.kept.retain(|o| o.0 != key);
        whole = true;
    }
    // (The object removed: its records gone, the state written whole.)
    if let Some(p) = &removed_object {
        let key = key_of(p);
        last.objects.retain(|o| o.0 != key);
        last.types.retain(|o| o.0 != key);
        last.stamps.retain(|o| o.0 != key);
        last.shapes.retain(|o| o.0 != key);
        last.kept.retain(|o| o.0 != key);
        last.inputs.retain(|x| &x.0 != p);
        last.command_inputs.clone_from(&config.inputs);
        whole = true;
    }
    // (The TLS template's and initializer tables' last contribution's room,
    // given up to those added: unless this patch moved that contribution,
    // the last itself grown, its old place left behind.)
    for (id, p) in rooms_taken {
        if moved_places.contains_key(&id) {
            continue;
        }
        if let Some(i) = last.places.index_of(id) {
            last.places.set(id, p);
            records.places.push(i);
        }
    }
    for (p, st) in restamped {
        if let Some(i) = last.inputs.iter().position(|x| x.0 == p) {
            last.inputs[i].1 = st;
            records.inputs.push(i);
        }
    }
    for (i, st) in libraries_now {
        last.libraries[i].1 = st;
        records.libraries.push(i);
    }
    for (key, st) in members_same {
        if let Ok(i) = last.stamps.binary_search_by_key(&key, |x| x.0) {
            last.stamps[i].1 = st.unwrap_or_default();
            records.stamps.push(i);
        }
    }
    for (rva, size) in grown {
        if let Some(i) = last.sections.iter().position(|x| x.rva == rva) {
            last.sections[i].virtual_size = size;
            records.sections.push(i);
        }
    }
    lap("state's records made");
    // (The changed references, before the state that relies on them.)
    if let Some(Some(r)) = &referred {
        crate::incremental::save_references(&ilk.side(kind::REFERENCES), r)
            .map_err(|e| e.to_string())?;
    }
    last.image = stamp_of(out);
    let state = ilk.side(kind::STATE);
    let overlay_side = ilk.side(kind::OVERLAY);
    // (What only the overlay holds: written apart, the state's records in
    // place; unless the overlay grew past an eighth of the state (16 MB at
    // least), when the state is written whole, the overlay folded in.)
    let overlay = (!whole).then(|| crate::incremental::encode_overlay(&last));
    let limit = (state.size().unwrap_or(0) / 8).max(16 << 20);
    if overlay.as_ref().is_some_and(|o| o.len() as u64 > limit) {
        whole = true;
    }
    if whole {
        lap(&format!("references saved (state whole: {whole})"));
        crate::incremental::read_stubs(&state, &mut last, &offsets).map_err(|e| e.to_string())?;
        lap("stubs read");
        let encoded = crate::incremental::encode(&last);
        lap(&format!("state encoded ({} MB)", encoded.len() >> 20));
        state.write(&encoded).map_err(|e| e.to_string())?;
        overlay_side.remove();
    } else {
        crate::incremental::update_records(&state, &last, &offsets, &records)
            .map_err(|e| e.to_string())?;
        let overlay = overlay.unwrap_or_default();
        // (Nothing in it: none.)
        if overlay.len() <= 8 + 16 + 4 + 3 * 4 {
            overlay_side.remove();
        } else {
            overlay_side.write(&overlay).map_err(|e| e.to_string())?;
        }
        lap(&format!("overlay written ({} KB)", overlay.len() >> 10));
    }
    lap("state written (the GSI's still being)");
    if let Ok(Err(e)) = gsi_saving.join() {
        crate::tell(&format!("turbonop-link: {}: {e}", pdb_path.display()));
    }
    lap("the GSI's state written");
    // (All of it the `.ilk`'s at once: its new directory, then its
    // superblock.)
    ilk.commit().map_err(|e| e.to_string())?;
    lap("the .ilk committed");
    Ok(Patched {
        changed: n_changed,
        warnings: built.warnings,
    })
}

/// Sets the image's (`image`: its file) time stamps to `stamp` (as
/// [`set_time_stamps`]), and its CodeView record's PDB GUID and age.
fn patch_headers(
    image: &mut std::fs::File,
    stamp: u32,
    guid: &[u8; 16],
    age: u32,
) -> Result<(), String> {
    use std::io::{Read as _, Seek, SeekFrom, Write};
    let e = |e: std::io::Error| e.to_string();
    let mut head = vec![0u8; 0x1000];
    image.seek(SeekFrom::Start(0)).map_err(e)?;
    let n = image.read(&mut head).map_err(e)?;
    head.truncate(n);
    let u32_at = |b: &[u8], at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
    };
    let u16_at = |b: &[u8], at: usize| -> Option<u16> {
        Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
    };
    let bad = || "the image's headers aren't readable".to_owned();
    let pe = u32_at(&head, 0x3C).ok_or_else(bad)? as usize;
    let sections = usize::from(u16_at(&head, pe + 6).ok_or_else(bad)?);
    let optional = usize::from(u16_at(&head, pe + 20).ok_or_else(bad)?);
    let opt = pe + 24;
    let is64 = u16_at(&head, opt).ok_or_else(bad)? == 0x20B;
    let dirs = opt + if is64 { 112 } else { 96 };
    let table = opt + optional;
    head.get_mut(pe + 8..pe + 12)
        .ok_or_else(bad)?
        .copy_from_slice(&stamp.to_le_bytes());
    let file_offset = |rva: u32| -> Option<u64> {
        (0..sections).find_map(|i| {
            let h = table + 40 * i;
            let (at, raw, off) = (
                u32_at(&head, h + 12)?,
                u32_at(&head, h + 16)?,
                u32_at(&head, h + 20)?,
            );
            (rva >= at && rva < at + raw).then(|| u64::from(off + (rva - at)))
        })
    };
    let (dir_rva, dir_size) = (
        u32_at(&head, dirs + 48).ok_or_else(bad)?,
        u32_at(&head, dirs + 52).ok_or_else(bad)?,
    );
    let dir_at = file_offset(dir_rva);
    image.seek(SeekFrom::Start(0)).map_err(e)?;
    image.write_all(&head).map_err(e)?;
    // The debug directory's entries: each one's stamp; the CodeView
    // record's GUID and age.
    if let Some(at) = dir_at {
        let mut dir = vec![0u8; dir_size as usize];
        image.seek(SeekFrom::Start(at)).map_err(e)?;
        image.read_exact(&mut dir).map_err(e)?;
        let mut codeview = None;
        for k in 0..dir.len() / 28 {
            let entry = &mut dir[28 * k..28 * (k + 1)];
            entry[4..8].copy_from_slice(&stamp.to_le_bytes());
            if u32::from_le_bytes(entry[12..16].try_into().expect("4")) == 2 {
                codeview = Some(u64::from(u32::from_le_bytes(
                    entry[24..28].try_into().expect("4"),
                )));
            }
        }
        image.seek(SeekFrom::Start(at)).map_err(e)?;
        image.write_all(&dir).map_err(e)?;
        if let Some(cv) = codeview {
            // ("RSDS", the GUID, the age.)
            let mut rec = Vec::with_capacity(20);
            rec.extend_from_slice(guid);
            rec.extend_from_slice(&age.to_le_bytes());
            image.seek(SeekFrom::Start(cv + 4)).map_err(e)?;
            image.write_all(&rec).map_err(e)?;
        }
    }
    Ok(())
}

/// What a patch needs of the last image's headers.
/// Moves the PE header, the optional header and the section headers to
/// follow the Rich header and `padding` empty entries (as a full link
/// places them, the padding following the key), the bytes they leave
/// zero, and `e_lfanew` to them. Nothing in the image refers to where they
/// are but `e_lfanew`; the headers' size is the same.
fn move_pe_header(image: &mut std::fs::File, padding: u32) -> Result<(), String> {
    use std::io::{Read as _, Seek, SeekFrom, Write as _};
    let mut head = vec![0u8; 0x1000];
    image
        .seek(SeekFrom::Start(0))
        .and_then(|_| image.read_exact(&mut head))
        .map_err(|e| e.to_string())?;
    let u16_at = |b: &[u8], at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
    let u32_at = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().expect("4"));
    let pe = u32_at(&head, 0x3C) as usize;
    let rich_at = (0x80..pe - 4)
        .step_by(4)
        .find(|&at| &head[at..at + 4] == b"Rich")
        .ok_or("no Rich header")?;
    let sections = usize::from(u16_at(&head, pe + 6));
    let optional = usize::from(u16_at(&head, pe + 20));
    let len = 24 + optional + 40 * sections;
    let now = rich_at + 8 + 8 * padding as usize;
    if pe + len > head.len() || now + len > head.len() {
        return Err("the PE header past the first page".to_owned());
    }
    let block = head[pe..pe + len].to_vec();
    let start = pe.min(now);
    let end = (pe + len).max(now + len);
    head[start..end].fill(0);
    head[now..now + len].copy_from_slice(&block);
    head[0x3C..0x40].copy_from_slice(&crate::n32(now).to_le_bytes());
    image
        .seek(SeekFrom::Start(0x3C))
        .and_then(|_| image.write_all(&head[0x3C..0x40]))
        .and_then(|_| image.seek(SeekFrom::Start(start as u64)))
        .and_then(|_| image.write_all(&head[start..end]))
        .map_err(|e| e.to_string())
}

struct ImageHead {
    /// Its entry point's RVA.
    entry: u32,
    /// Its export directory's RVA and size (0s if it has none), and whether
    /// it has control flow guard's tables: lists of functions' addresses,
    /// not through stubs.
    exports: (u32, u32),
    guarded: bool,
    /// Each section header's offset in the file, and its section's RVA.
    section_headers: Vec<(usize, u32)>,
    /// The exception directory's size's offset in the file, and its size.
    exceptions: (usize, u32),
    /// The base relocation directory's, likewise.
    base_relocations: (usize, u32),
}

/// The last image's (`image`'s, whose first section is `last`'s first)
/// headers, read.
fn image_head(image: &mut std::fs::File, last: &State) -> Result<ImageHead, String> {
    use std::io::{Read as _, Seek, SeekFrom};
    let len = last
        .sections
        .first()
        .map_or(0x400, |s| s.file_offset as usize);
    let mut b = vec![0u8; len.min(1 << 20)];
    image
        .seek(SeekFrom::Start(0))
        .and_then(|_| image.read_exact(&mut b))
        .map_err(|e| e.to_string())?;
    let u16_at = |at: usize| b.get(at..at + 2).map(|x| u16::from_le_bytes([x[0], x[1]]));
    let u32_at = |at: usize| {
        b.get(at..at + 4)
            .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
    };
    let bad = || "the last image's headers aren't read".to_owned();
    let pe = u32_at(0x3C).ok_or_else(bad)? as usize;
    let count = usize::from(u16_at(pe + 6).ok_or_else(bad)?);
    let optional = usize::from(u16_at(pe + 20).ok_or_else(bad)?);
    let opt = pe + 24;
    let is64 = u16_at(opt).ok_or_else(bad)? == 0x20B;
    let dirs = opt + if is64 { 112 } else { 96 };
    let dir_size = |k: usize| u32_at(dirs + 8 * k + 4).unwrap_or(0);
    let table = opt + optional;
    Ok(ImageHead {
        entry: u32_at(opt + 16).ok_or_else(bad)?,
        exports: match dir_size(0) {
            0 => (0, 0),
            size => (u32_at(dirs).ok_or_else(bad)?, size),
        },
        guarded: u16_at(opt + 70).ok_or_else(bad)? & 0x4000 != 0,
        exceptions: (dirs + 8 * 3 + 4, dir_size(3)),
        base_relocations: (dirs + 8 * 5 + 4, dir_size(5)),
        section_headers: (0..count)
            .map(|k| {
                let at = table + 40 * k;
                u32_at(at + 12).map(|rva| (at, rva)).ok_or_else(bad)
            })
            .collect::<Result<_, _>>()?,
    })
}

/// The addresses the last image (`image`'s, its state `last`) exports (a
/// forwarder's too: the place of its name).
fn exported_addresses(
    image: &mut std::fs::File,
    last: &State,
    head: &ImageHead,
) -> Result<turbonop_hash::Set<u32>, String> {
    use std::io::{Read as _, Seek, SeekFrom};
    let mut read = |rva: u32, size: usize| -> Result<Vec<u8>, String> {
        let at = last
            .sections
            .iter()
            .find(|s| rva >= s.rva && rva - s.rva < s.raw_size)
            .map(|s| u64::from(s.file_offset) + u64::from(rva - s.rva))
            .ok_or("the last image's exports aren't read")?;
        let mut b = vec![0u8; size];
        image
            .seek(SeekFrom::Start(at))
            .and_then(|_| image.read_exact(&mut b))
            .map_err(|e| e.to_string())?;
        Ok(b)
    };
    let word = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    // (The export directory: how many addresses, and where they are.)
    let directory = read(head.exports.0, 40)?;
    let count = word(&directory[20..]) as usize;
    if count > 0xFFFF {
        return Err("the last image's exports aren't read".to_owned());
    }
    let addresses = read(word(&directory[28..]), 4 * count)?;
    Ok(addresses
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&a| u32::from_le_bytes(a))
        .collect())
}

/// A section's alignment, by its characteristics (16 if they say none).
fn section_alignment(characteristics: u32) -> u32 {
    match (characteristics >> 20) & 0xF {
        0 => 16,
        n => 1 << (n - 1),
    }
}
