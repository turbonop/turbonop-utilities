//! The PDB of a lowered image: rewritten for the new layout, with a new
//! FIXUP stream and a new identity (docs/raising-images.md, "The PDB").

use alloc::vec::Vec;

use turbonop_pdb::fixup::Fixup;
use turbonop_pdb_write::moved::{self, AddressMap, MapError, MovedImage, Stretch};
use turbonop_pe_image::{ImageFile, debug_type, directory, model};

use super::Lowered;

/// The image's address map: where each address of the image lowered as
/// raised (`original`: the image the PDB describes) is in `lowered`. Each
/// piece of `original` is cut at its labels, and each stretch between two
/// goes where its first label went: so code moved in pieces within a piece
/// is mapped piece by piece. A sorted table whose entries moved is mapped
/// entry by entry, and the base relocations' table, made again whole, as
/// one stretch from the old to the new.
///
/// # Errors
///
/// Two stretches overlap in the original image: two pieces did.
pub fn address_map(original: &Lowered, lowered: &Lowered) -> Result<AddressMap, MapError> {
    let place = |l: &Lowered, label: turbonop_isa::Label| -> Option<(u32, u32)> {
        let k = l.labels.binary_search_by_key(&label, |p| p.label).ok()?;
        let p = l.labels[k];
        Some((p.piece, l.rvas.get(p.piece as usize)? + p.offset))
    };
    // Each original piece's labels inside it, by offset.
    let mut by_piece: Vec<Vec<(u32, turbonop_isa::Label)>> =
        alloc::vec![Vec::new(); original.rvas.len()];
    for p in &original.labels {
        if let Some(v) = by_piece.get_mut(p.piece as usize)
            && p.offset < original.sizes[p.piece as usize]
        {
            v.push((p.offset, p.label));
        }
    }
    let mut stretches = Vec::new();
    for (k, mut anchors) in by_piece.into_iter().enumerate() {
        let (start, size) = (original.rvas[k], original.sizes[k]);
        anchors.sort_unstable();
        anchors.dedup_by_key(|a| a.0);
        for (i, &(offset, label)) in anchors.iter().enumerate() {
            let next = anchors.get(i + 1).map_or(size, |a| a.0);
            let Some((piece, new)) = place(lowered, label) else {
                continue;
            };
            // A sorted table whose entries moved: entry by entry.
            if offset == 0
                && next == size
                && let Some(s) = lowered.sorted.iter().find(|s| s.piece == piece)
            {
                for (e, &to) in s.order.iter().enumerate() {
                    let e = u32::try_from(e).unwrap_or(u32::MAX);
                    stretches.push(Stretch {
                        old: start + e * s.stride,
                        new: new + to * s.stride,
                        old_len: s.stride,
                        new_len: s.stride,
                    });
                }
                let whole = u32::try_from(s.order.len()).unwrap_or(0) * s.stride;
                if whole < size {
                    stretches.push(Stretch {
                        old: start + whole,
                        new: new + whole,
                        old_len: size - whole,
                        new_len: size - whole,
                    });
                }
                continue;
            }
            stretches.push(Stretch {
                old: start + offset,
                new,
                old_len: next - offset,
                new_len: next - offset,
            });
        }
    }
    // ARM64's rooms for thunks: each one after its piece, where the piece
    // went. (The two images' pieces are the same pieces.)
    if original.rvas.len() == lowered.rvas.len() {
        for k in 0..original.rvas.len() {
            let (old, new) = (
                original.rooms.get(k).copied().unwrap_or(0),
                lowered.rooms.get(k).copied().unwrap_or(0),
            );
            if old != 0 && new != 0 {
                stretches.push(Stretch {
                    old: original.rvas[k] + original.sizes[k],
                    new: lowered.rvas[k] + lowered.sizes[k],
                    old_len: old,
                    new_len: new,
                });
            }
        }
    }
    // The base relocations.
    let relocations = |image: &[u8]| -> Option<(u32, u32)> {
        let file = ImageFile::parse(image).ok()?;
        let d = file.data_directory(directory::BASERELOC)?;
        (d.virtual_address.get() != 0).then(|| (d.virtual_address.get(), d.size.get()))
    };
    if let (Some(old), Some(new)) = (relocations(&original.image), relocations(&lowered.image)) {
        stretches.push(Stretch {
            old: old.0,
            new: new.0,
            old_len: old.1,
            new_len: new.1,
        });
    }
    AddressMap::new(stretches)
}

/// How a new FIXUP stream was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FixupCounts {
    /// The records of the old stream, each at its moved site, its type and
    /// target its reference's.
    pub kept: usize,
    /// The records added: relocations in code that no old record moved to
    /// (code a transform made).
    pub added: usize,
    /// The old records whose site is gone (code a transform removed).
    pub dropped: usize,
    /// ARM64: the records of thunks lowering made (each thunk's `ADRP`
    /// and `ADD`) that no old record moved to: lowering places the thunks,
    /// and a linker may list none of its own.
    pub thunks_added: usize,
    /// ARM64: the old thunks' records (their sites in a room for thunks)
    /// whose moved site holds no reference: the thunk went elsewhere, or
    /// isn't needed any more.
    pub thunks_dropped: usize,
}

/// Why a new FIXUP stream couldn't be made: a record whose moved site
/// holds a reference of another type, or to another place than the
/// record's moved target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FixupError {
    /// The old record.
    pub old: Fixup,
    /// The relocation at its moved site.
    pub found: super::Relocation,
    /// Where its target moved.
    pub target: u32,
}

impl core::fmt::Display for FixupError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "the FIXUP record at {:#x} (type {:#x}, to {:#x}) moved to {:#x}, where a reference of type {:#x} goes to {:#x}, not {:#x}",
            self.old.site,
            self.old.kind,
            self.old.target,
            self.found.site,
            self.found.kind,
            self.found.target,
            self.target
        )
    }
}

/// The FIXUP stream of `lowered`, from its references: each record of the
/// old stream (`old`, of the image the map is from) at its moved site, if
/// a reference is there, with that reference's type and target, in the
/// old stream's order and with its flags; then a record for each
/// relocation in code that no old record moved to, by site, with its
/// target's flags. (A reference in data that no record moved to is one of
/// the format's tables', which FIXUP doesn't list.) The old thunks' records
/// that find nothing, and the new thunks' that nothing found, are counted
/// apart: lowering places thunks anew.
///
/// # Errors
///
/// A record's moved site holds a reference of another type, or one whose
/// target isn't the record's moved target.
pub fn fixups(
    old: &[Fixup],
    map: &AddressMap,
    original: &Lowered,
    lowered: &Lowered,
) -> Result<(Vec<Fixup>, FixupCounts), FixupError> {
    let relocations = &lowered.relocations;
    // The old image's rooms for thunks.
    let rooms = rooms(original);
    let in_room = |site: u32| {
        let k = rooms.partition_point(|&(start, _)| start <= site);
        k > 0 && site < rooms[k - 1].0 + rooms[k - 1].1
    };
    // Whether the new thunks are listed: if the old ones were (link.exe
    // lists them; turbonop-link doesn't), or there were none.
    let list_thunks = thunks(original).next().is_none() || old.iter().any(|f| in_room(f.site));
    let mut used = alloc::vec![false; relocations.len()];
    let mut out = Vec::with_capacity(old.len());
    let mut counts = FixupCounts::default();
    // Each record's moved site and target, and the first relocation
    // there, on every core.
    let found: Vec<(u32, u32, usize)> = turbonop_par::map(old, 4096, |f| {
        let site = map.point(f.site);
        (
            site,
            map.point(f.target),
            relocations.partition_point(|r| r.site < site),
        )
    });
    for (f, &(site, target, k)) in old.iter().zip(&found) {
        let Some(i) = (k..relocations.len())
            .take_while(|&i| relocations[i].site == site)
            .find(|&i| !used[i])
        else {
            if in_room(f.site) {
                counts.thunks_dropped += 1;
            } else {
                counts.dropped += 1;
            }
            continue;
        };
        let r = relocations[i];
        // (An old thunk's record whose room now holds another thunk, or
        // another of its instructions: lowering placed the thunks anew.)
        if in_room(f.site) && (r.kind != f.kind || r.target != target) {
            counts.thunks_dropped += 1;
            continue;
        }
        // (A branch's to a thunk, or an old branch's that went to one:
        // lowering placed the thunks.)
        if r.kind != f.kind || (r.target != target && !r.thunk && !in_room(f.target)) {
            return Err(FixupError {
                old: *f,
                found: r,
                target,
            });
        }
        used[i] = true;
        out.push(Fixup {
            kind: r.kind,
            flags: f.flags,
            site: r.site,
            // (A branch through a thunk: to the thunk, if the old record
            // was to one; else, as a linker that lists no thunks says it,
            // to the thunk's target.)
            target: if r.target != target && !in_room(f.target) {
                target
            } else {
                r.target
            },
        });
        counts.kept += 1;
    }
    for (r, _) in relocations
        .iter()
        .zip(&used)
        .filter(|(r, u)| r.in_code && !**u)
    {
        // (A thunk's own instruction, not a branch to one.)
        if r.thunk
            && matches!(
                r.kind,
                turbonop_coff::relocation::arm64::PAGEBASE_REL21
                    | turbonop_coff::relocation::arm64::PAGEOFFSET_12A
            )
        {
            if !list_thunks {
                continue;
            }
            counts.thunks_added += 1;
        } else {
            counts.added += 1;
        }
        out.push(Fixup {
            kind: r.kind,
            flags: r.flags,
            site: r.site,
            target: r.target,
        });
    }
    Ok((out, counts))
}

/// A lowered image's rooms for thunks (ARM64's): each one's RVA and size,
/// sorted.
fn rooms(lowered: &Lowered) -> Vec<(u32, u32)> {
    let mut rooms: Vec<(u32, u32)> = lowered
        .rooms
        .iter()
        .enumerate()
        .filter(|&(_, &room)| room != 0)
        .filter_map(|(k, &room)| Some((lowered.rvas.get(k)? + lowered.sizes.get(k)?, room)))
        .collect();
    rooms.sort_unstable();
    rooms
}

/// A lowered image's thunks (ARM64's range-extension thunks): each one's
/// RVA, size, and target's RVA, by RVA.
fn thunks(lowered: &Lowered) -> impl Iterator<Item = (u32, u16, u32)> + '_ {
    lowered
        .relocations
        .iter()
        .filter(|r| r.thunk && r.kind == turbonop_coff::relocation::arm64::PAGEBASE_REL21)
        .map(|r| (r.site, 12, r.target))
}

/// Where an image's CodeView entry (`RSDS`) holds its PDB's GUID and age:
/// their file offset.
fn codeview_entry(image: &[u8]) -> Option<usize> {
    let file = ImageFile::parse(image).ok()?;
    let d = file.data_directory(directory::DEBUG)?;
    let (start, size) = (d.virtual_address.get(), d.size.get());
    if start == 0 {
        return None;
    }
    let table = file.bytes_at_rva(turbonop_core::Rva(start), size).ok()?;
    for entry in table.as_chunks::<28>().0 {
        let word = |at: usize| {
            u32::from_le_bytes([entry[at], entry[at + 1], entry[at + 2], entry[at + 3]])
        };
        if word(12) != debug_type::CODEVIEW {
            continue;
        }
        let at = word(24) as usize;
        if image.get(at..at + 4)? == b"RSDS" && image.len() >= at + 24 {
            return Some(at + 4);
        }
    }
    None
}

/// Gives `image` a new identity for its PDB, and returns its GUID (`None`
/// if the image has no CodeView entry), with age 1, written into its
/// CodeView entry; then its checksum made again, if it has one.
///
/// - **A `/Brepro` image** (one with a repro debug entry) gets link.exe's
///   (and turbonop-link's): the SHA-256 of the image with its time stamps
///   (the file header's, each debug directory entry's, the export
///   directory's) and its CodeView entry's GUID and age all ones, and the
///   repro entry's data and the checksum zeros; the hash goes in the repro
///   entry, its last 4 bytes in every time stamp, and its first 16 are the
///   GUID. So an image lowered unchanged keeps its identity, and one
///   lowered changed has the identity a link of the same image would.
/// - **Any other** gets a GUID made from its bytes (its CodeView entry's
///   GUID and age, and its checksum, zeroed first), so that the same image
///   gets the same GUID.
pub fn identify(image: &mut [u8]) -> Option<[u8; 16]> {
    let at = codeview_entry(image)?;
    let checksum = model::Image::parse(image)
        .ok()
        .filter(|m| m.headers.check_sum != 0)
        .map(|m| m.checksum_offset());
    let guid = match repro(image) {
        Some(r) => {
            use sha2::Digest;
            let mut normal = image.to_vec();
            for &s in &r.stamps {
                normal[s..s + 4].fill(0xFF);
            }
            normal[at..at + 20].fill(0xFF);
            normal[r.entry..r.entry + 36].fill(0);
            if let Some(c) = checksum {
                normal[c..c + 4].fill(0);
            }
            let hash: [u8; 32] = sha2::Sha256::digest(&normal).into();
            image[r.entry + 4..r.entry + 36].copy_from_slice(&hash);
            for &s in &r.stamps {
                image[s..s + 4].copy_from_slice(&hash[28..32]);
            }
            let mut guid = [0u8; 16];
            guid.copy_from_slice(&hash[..16]);
            guid
        }
        None => {
            image[at..at + 20].fill(0);
            if let Some(c) = checksum {
                image[c..c + 4].fill(0);
            }
            turbonop_pdb_write::content_guid(image)
        }
    };
    image[at..at + 16].copy_from_slice(&guid);
    image[at + 16..at + 20].copy_from_slice(&1u32.to_le_bytes());
    if let Some(c) = checksum {
        let sum = model::checksum(image, c);
        image[c..c + 4].copy_from_slice(&sum.to_le_bytes());
    }
    Some(guid)
}

/// Where a `/Brepro` image's identity is: its repro entry's data (36
/// bytes: the hash's length, then the hash), and its time stamps' file
/// offsets.
struct Repro {
    entry: usize,
    stamps: Vec<usize>,
}

/// An image's repro entry and time stamps, if it has a repro entry whose
/// data is a 32-byte hash.
fn repro(image: &[u8]) -> Option<Repro> {
    let file = ImageFile::parse(image).ok()?;
    let d = file.data_directory(directory::DEBUG)?;
    let (start, size) = (d.virtual_address.get(), d.size.get());
    if start == 0 {
        return None;
    }
    let table = file.bytes_at_rva(turbonop_core::Rva(start), size).ok()?;
    let table_at = usize::try_from(file.rva_to_offset(turbonop_core::Rva(start))?).ok()?;
    let pe = usize::try_from(u32::from_le_bytes(image.get(0x3C..0x40)?.try_into().ok()?)).ok()?;
    let mut stamps = alloc::vec![pe + 8];
    let mut entry = None;
    for (i, e) in table.as_chunks::<28>().0.iter().enumerate() {
        stamps.push(table_at + 28 * i + 4);
        let word = |at: usize| u32::from_le_bytes([e[at], e[at + 1], e[at + 2], e[at + 3]]);
        if word(12) == debug_type::REPRO && word(16) == 36 {
            let at = word(24) as usize;
            if image.get(at..at + 4)? == 32u32.to_le_bytes() && image.len() >= at + 36 {
                entry = Some(at);
            }
        }
    }
    if let Some(e) = file.data_directory(directory::EXPORT)
        && e.virtual_address.get() != 0
    {
        let at = file.rva_to_offset(turbonop_core::Rva(e.virtual_address.get()))?;
        stamps.push(usize::try_from(at).ok()? + 4);
    }
    if stamps.iter().any(|&s| s + 4 > image.len()) {
        return None;
    }
    Some(Repro {
        entry: entry?,
        stamps,
    })
}

/// A lowered image and its PDB, rewritten for it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WithPdb {
    /// The image, its CodeView entry naming the new PDB.
    pub image: Vec<u8>,
    /// The PDB.
    pub pdb: Vec<u8>,
    /// The GUID: a new one (age 1), or, for an image lowered unchanged,
    /// its own (its age kept too).
    pub guid: [u8; 16],
    /// The address map the PDB was rewritten over.
    pub map: AddressMap,
    /// How the FIXUP stream was made.
    pub fixups: FixupCounts,
    /// What the rewrite did.
    pub rewritten: moved::Rewritten,
}

/// Why a lowered image's PDB couldn't be made.
#[derive(Debug)]
pub enum PdbError {
    /// The address map: two stretches overlap.
    Map(MapError),
    /// The new FIXUP stream.
    Fixup(FixupError),
    /// The image has no CodeView entry to name a new PDB.
    NoCodeView,
    /// The lowered image's section headers don't read.
    Image,
    /// The rewrite.
    Rewrite(moved::RewriteError),
}

impl core::fmt::Display for PdbError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PdbError::Map(e) => write!(f, "the address map: {e}"),
            PdbError::Fixup(e) => write!(f, "{e}"),
            PdbError::NoCodeView => write!(f, "the image has no CodeView debug entry"),
            PdbError::Image => write!(f, "the lowered image's section headers don't read"),
            PdbError::Rewrite(e) => write!(f, "{e}"),
        }
    }
}

/// `lowered` and its PDB: `pdb` (the PDB of `original`, the module lowered
/// as raised, with `fixups` its FIXUP stream's records) rewritten for the
/// new layout ([`moved::rewrite`]), with a new FIXUP stream ([`fixups`]),
/// and a new GUID, age 1, which the image's CodeView entry names too
/// ([`identify`]). An image lowered unchanged (`lowered`'s bytes are
/// `original`'s) keeps its GUID and age.
///
/// # Errors
///
/// [`PdbError`].
pub fn with_pdb(
    original: &Lowered,
    lowered: &Lowered,
    pdb: &[u8],
    fixups: &[Fixup],
) -> Result<WithPdb, PdbError> {
    with_pdb_functions(original, lowered, pdb, Some(fixups), &[])
}

/// [`with_pdb`], with the maps of the functions whose code moved in
/// pieces (by old RVA, sorted: [`LoweredFunctions::procedures`](super::LoweredFunctions::procedures)),
/// which their procedures and lines are rebuilt over. With no `fixups`
/// (an image raised in tier B, from a PDB without a FIXUP stream), the
/// rewritten PDB has none either.
///
/// # Errors
///
/// [`PdbError`].
pub fn with_pdb_functions(
    original: &Lowered,
    lowered: &Lowered,
    pdb: &[u8],
    fixups: Option<&[Fixup]>,
    functions: &[(u32, turbonop_codeview::rebuild::CodeMap)],
) -> Result<WithPdb, PdbError> {
    let map = address_map(original, lowered).map_err(PdbError::Map)?;
    // Each piece, where it went whole: its contribution's new place. (The
    // two images' pieces, if they are the same pieces: as many, each
    // where the map takes its start.)
    let pieces: Vec<usize> = if original.rvas.len() == lowered.rvas.len() {
        (0..original.rvas.len())
            .filter(|&k| map.point(original.rvas[k]) == lowered.rvas[k])
            .collect()
    } else {
        Vec::new()
    };
    let mut contributions: Vec<Stretch> = pieces
        .iter()
        .map(|&k| Stretch {
            old: original.rvas[k],
            new: lowered.rvas[k],
            old_len: original.sizes[k],
            new_len: lowered.sizes[k],
        })
        .collect();
    contributions.sort_unstable();
    let changed = changed_pieces(original, lowered, &pieces);
    let (records, counts) = match fixups {
        Some(fixups) => {
            let (records, counts) =
                self::fixups(fixups, &map, original, lowered).map_err(PdbError::Fixup)?;
            (Some(records), counts)
        }
        None => (None, FixupCounts::default()),
    };
    let mut image = lowered.image.clone();
    // (An image lowered unchanged keeps its identity, its age too.)
    let (guid, age) = if lowered.image == original.image {
        let at = codeview_entry(&image).ok_or(PdbError::NoCodeView)?;
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&image[at..at + 16]);
        let age = u32::from_le_bytes([
            image[at + 16],
            image[at + 17],
            image[at + 18],
            image[at + 19],
        ]);
        (guid, age)
    } else {
        (identify(&mut image).ok_or(PdbError::NoCodeView)?, 1)
    };
    let headers = model::Image::parse(&image).map_err(|_| PdbError::Image)?;
    let section_headers = image
        .get(headers.section_table_offset()..headers.headers_end())
        .ok_or(PdbError::Image)?;
    // ARM64's thunks, placed anew (if either image has a room for them).
    let (old_rooms, new_rooms) = (rooms(original), rooms(lowered));
    let new_thunks: Vec<(u32, u16, u32)> = thunks(lowered).collect();
    let thunks = (!old_rooms.is_empty() || !new_rooms.is_empty()).then_some(moved::Thunks {
        old_rooms: &old_rooms,
        rooms: &new_rooms,
        thunks: &new_thunks,
    });
    let mut rewritten = moved::rewrite(
        pdb,
        &MovedImage {
            map: &map,
            section_headers,
            guid,
            age,
            fixups: records.as_deref(),
            functions,
            contributions: &contributions,
            changed: &changed,
            thunks,
        },
    )
    .map_err(PdbError::Rewrite)?;
    Ok(WithPdb {
        pdb: core::mem::take(&mut rewritten.pdb),
        image,
        guid,
        map,
        fixups: counts,
        rewritten,
    })
}

/// The old RVAs (sorted) of the pieces whose object bytes changed, as
/// far as the image tells: their bytes but for the fields a linker
/// relocates, or those fields' addends. (The CRCs of them its
/// contribution has no longer hold.)
fn changed_pieces(original: &Lowered, lowered: &Lowered, pieces: &[usize]) -> Vec<u32> {
    let (Some(old), Some(new)) = (Unrelocated::new(original), Unrelocated::new(lowered)) else {
        return Vec::new();
    };
    let mut out: Vec<u32> = pieces
        .iter()
        .copied()
        .filter(|&k| {
            original.sizes[k] != lowered.sizes[k]
                || old.piece(original.rvas[k], original.sizes[k])
                    != new.piece(lowered.rvas[k], lowered.sizes[k])
        })
        .map(|k| original.rvas[k])
        .collect();
    out.sort_unstable();
    out
}

/// A lowered image's pieces as an object holds them, as far as the image
/// tells: each relocated field zero, and its addend apart.
struct Unrelocated<'a> {
    lowered: &'a Lowered,
    file: ImageFile<'a>,
    base: u64,
    machine: turbonop_coff::Machine,
}

/// A piece's bytes, each relocated field zero; and each field's offset,
/// relocation type, and addend (if its type says how to find it).
type UnrelocatedPiece = (Vec<u8>, Vec<(u32, u16, Option<i64>)>);

impl<'a> Unrelocated<'a> {
    fn new(lowered: &'a Lowered) -> Option<Self> {
        let file = ImageFile::parse(&lowered.image).ok()?;
        Some(Self {
            lowered,
            base: file.optional_header().image_base().0,
            machine: file.machine(),
            file,
        })
    }

    /// The piece of `size` bytes at `rva` (none past the file's data).
    fn piece(&self, rva: u32, size: u32) -> UnrelocatedPiece {
        use turbonop_coff::relocation::{amd64, arm64, i386};
        let section = self.file.sections().iter().find(|s| {
            let va = s.virtual_address.get();
            va <= rva && rva < va.saturating_add(s.virtual_size.get().max(s.size_of_raw_data.get()))
        });
        let mut bytes = match section {
            Some(section) => {
                let offset = rva - section.virtual_address.get();
                let held = section
                    .size_of_raw_data
                    .get()
                    .saturating_sub(offset)
                    .min(size);
                let start = section.pointer_to_raw_data.get().saturating_add(offset) as usize;
                self.lowered
                    .image
                    .get(start..start + held as usize)
                    .unwrap_or_default()
                    .to_vec()
            }
            None => Vec::new(),
        };
        let x64 = self.machine == turbonop_coff::Machine::AMD64;
        let arm64 = self.machine == turbonop_coff::Machine::ARM64;
        let x86 = self.machine == turbonop_coff::Machine::I386;
        let end = rva.saturating_add(size);
        let relocations = &self.lowered.relocations;
        let first = relocations.partition_point(|r| r.site < rva);
        let mut fields = Vec::new();
        for r in relocations[first..].iter().take_while(|r| r.site < end) {
            let at = (r.site - rva) as usize;
            let wide = (x64 && r.kind == amd64::ADDR64) || (arm64 && r.kind == arm64::ADDR64);
            let width = if wide { 8 } else { 4 };
            let held = bytes.len();
            let Some(field) = bytes.get_mut(at..(at + width).min(held)) else {
                continue;
            };
            let value = match field.len() {
                8 => i64::from_le_bytes(field.try_into().unwrap_or_default()),
                4 => i64::from(u32::from_le_bytes(field.try_into().unwrap_or_default())),
                _ => 0,
            };
            let target = i64::from(r.target);
            let base = i64::from_le_bytes(self.base.to_le_bytes());
            // (What the object's field held: the value, less what the
            // linker added; 32 bits of it, but for an address's 64.)
            let added = match r.kind {
                _ if wide => Some(base.wrapping_add(target)),
                k if (x64 && k == amd64::ADDR32) || (arm64 && k == arm64::ADDR32) => {
                    Some(base.wrapping_add(target))
                }
                k if (x64 && k == amd64::ADDR32NB) || (arm64 && k == arm64::ADDR32NB) => {
                    Some(target)
                }
                k if x86 && k == i386::DIR32 => Some(base.wrapping_add(target)),
                k if x86 && k == i386::DIR32NB => Some(target),
                k if x86 && k == i386::REL32 => Some(target - i64::from(r.site) - 4),
                k if x64 && (amd64::REL32..=amd64::REL32_5).contains(&k) => {
                    Some(target - i64::from(r.site) - 4 - i64::from(k - amd64::REL32))
                }
                _ => None,
            };
            let addend = added.map(|a| {
                let held = value.wrapping_sub(a);
                if wide {
                    held
                } else {
                    // (Its low 32 bits, signed.)
                    let low: [u8; 4] = held.to_le_bytes()[..4].try_into().unwrap_or_default();
                    i64::from(i32::from_le_bytes(low))
                }
            });
            field.fill(0);
            fields.push((r.site - rva, r.kind, addend));
        }
        (bytes, fields)
    }
}
