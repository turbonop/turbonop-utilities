//! The last image's base relocations (`.reloc`), and what a patch does to
//! them: those no longer at anything made entries the loader skips, those in
//! an initializer table's room made its new pointers', and new ones added
//! after the others.

use super::image::LastImage;
use super::patcher::Grown;
use super::{Declined, Write};
use crate::address::Rva;
use crate::incremental::SectionState;
use turbonop_hash::Set;

/// The type of an entry the loader skips: `IMAGE_REL_BASED_ABSOLUTE`'s.
const SKIPPED: u16 = 0;

pub(super) struct BaseRelocations<'a> {
    section: Option<&'a SectionState>,
    bytes: Vec<u8>,
    /// Each one's address and type, sorted, to be searched by range: an
    /// object's hundreds of sections each looked a million sites through.
    sites: Vec<(Rva, u16)>,
    /// The addresses of those no longer at anything: in what was removed, or
    /// in an initializer table's piece's freed slots.
    dead: Vec<Rva>,
    /// Those of pieces put in their initializer table's room: the room's
    /// entries, skipped until now, made theirs.
    in_rooms: Vec<(Rva, u16)>,
    /// The added sections': new entries.
    added: Vec<(Rva, u16)>,
}

/// A section a patch writes, as its base relocations are concerned.
pub(super) struct Written<'a> {
    /// Its addresses' in the image now, sorted: what they had.
    pub sites: &'a [(Rva, u16)],
    /// Where it is now: from its address, to the end of its place.
    pub place: (Rva, Rva),
    /// Where it was, if it moved.
    pub moved_from: Option<(Rva, Rva)>,
    /// Whether the patch added it.
    pub added: bool,
    /// Whether it's a piece of an initializer table, and whether it's in its
    /// table's room.
    pub initializer: bool,
    pub in_room: bool,
}

impl<'a> BaseRelocations<'a> {
    pub fn read(
        sections: &'a [SectionState],
        image: &mut LastImage,
    ) -> Result<BaseRelocations<'a>, Declined> {
        let section = sections.iter().find(|s| s.name == b".reloc");
        let bytes = match section {
            Some(s) => image.read(
                u64::from(s.file_offset),
                s.virtual_size.min(s.raw_size) as usize,
            )?,
            None => Vec::new(),
        };
        let mut sites = Vec::new();
        for_each(&bytes, |site, ty, _| {
            if ty != SKIPPED {
                sites.push((site, ty));
            }
        });
        sites.sort_unstable();
        Ok(BaseRelocations {
            section,
            bytes,
            sites,
            dead: Vec::new(),
            in_rooms: Vec::new(),
            added: Vec::new(),
        })
    }

    /// The last image's in a range of addresses.
    fn between(&self, (from, to): (Rva, Rva)) -> &[(Rva, u16)] {
        let start = self.sites.partition_point(|&(at, _)| at < from);
        let end = self.sites.partition_point(|&(at, _)| at < to);
        &self.sites[start..end.max(start)]
    }

    /// What was in a range of addresses is gone.
    pub fn gone(&mut self, range: (Rva, Rva)) {
        let sites: Vec<Rva> = self.between(range).iter().map(|x| x.0).collect();
        self.dead.extend(sites);
    }

    /// A section written has its base relocations where they were, or where
    /// they can be put. Whether it does.
    pub fn follow(&mut self, written: &Written<'_>) -> bool {
        let &Written {
            sites,
            place,
            moved_from,
            ..
        } = written;
        let before = self.between(place);
        // (Added to its table's room, or moved there: its pointers' base
        // relocations the room's; those where it was dead.)
        if written.in_room && before.is_empty() {
            self.in_rooms.extend_from_slice(sites);
            if let Some(was) = moved_from {
                self.gone(was);
            }
            return true;
        }
        if written.added && !written.initializer && before.is_empty() {
            self.added.extend_from_slice(sites);
            return true;
        }
        // (An initializer table's piece, in its own place or the one of its
        // name it had. Grown in its place, into its table's room: the new
        // pointers' base relocations the room's. Shrunk: its sites the first
        // of those it had, the rest at its freed slots, now null.)
        if written.initializer && moved_from.is_none() {
            if let Some(more) = sites.strip_prefix(before) {
                self.in_rooms.extend_from_slice(more);
                return true;
            }
            if let Some(fewer) = before.strip_prefix(sites) {
                let fewer: Vec<Rva> = fewer.iter().map(|x| x.0).collect();
                self.dead.extend(fewer);
                return true;
            }
        }
        // (Moved: no base relocation where it was, or is.)
        let none_moved = moved_from.is_none_or(|(from, to)| {
            sites.is_empty() && self.between((from, to.max(from + 1))).is_empty()
        });
        sites == before && none_moved
    }

    /// What to write, the image's directory's size (`size_at`: its place in
    /// the file, and what it says) too; and the section's size now, if it
    /// grew.
    pub fn writes(
        mut self,
        (size_at, size): (usize, u32),
    ) -> Result<(Vec<Write>, Option<Grown>), Declined> {
        let mut writes = Vec::new();
        if self.dead.is_empty() && self.in_rooms.is_empty() && self.added.is_empty() {
            return Ok((writes, None));
        }
        let section = self.section.ok_or("base relocations without a .reloc")?;
        let start = section.file_offset as usize;
        let entry =
            |at: usize, site: Rva, ty: u16| (start + at, entry(site, ty).to_le_bytes().to_vec());
        if !self.in_rooms.is_empty() {
            self.in_rooms.sort_unstable();
            let mut free = Vec::new();
            for_each(&self.bytes, |site, ty, at| {
                if ty == SKIPPED {
                    free.push((site, at));
                }
            });
            free.sort_unstable();
            // (Each one once.)
            let mut used = 0;
            for &(site, ty) in &self.in_rooms {
                let i = free[used..].partition_point(|x| x.0 < site) + used;
                let Some(&(_, at)) = free.get(i).filter(|x| x.0 == site) else {
                    return Err(
                        format!("a base relocation at {site:#x} without its room's entry").into(),
                    );
                };
                used = i + 1;
                writes.push(entry(at, site, ty));
            }
        }
        // (The added sections': blocks of their own after the last ones, in
        // `.reloc`'s room; the directory, and the section, that much larger.
        // The loader takes blocks in any order.)
        let mut grown = None;
        if !self.added.is_empty() {
            self.added.sort_unstable();
            self.added.dedup();
            let blocks = crate::write::base_relocation_blocks(&self.added);
            let now = u64::from(size) + blocks.len() as u64;
            if size != section.virtual_size || now > u64::from(section.raw_size) {
                return Err("no room for base relocations added".into());
            }
            let now = size + crate::n32(blocks.len());
            writes.push((start + size as usize, blocks));
            writes.push((size_at, now.to_le_bytes().to_vec()));
            grown = Some((section.rva, now));
        }
        // (The dead ones: `.reloc` the size it was. Each one's offset kept:
        // in an initializer table's room, the entry a later patch's piece
        // there makes its pointer's.)
        if !self.dead.is_empty() {
            let dead: Set<Rva> = self.dead.iter().copied().collect();
            for_each(&self.bytes, |site, ty, at| {
                if ty != SKIPPED && dead.contains(&site) {
                    writes.push(entry(at, site, SKIPPED));
                }
            });
        }
        Ok((writes, grown))
    }
}

/// An entry of `.reloc`, for the address `site`.
fn entry(site: Rva, ty: u16) -> u16 {
    (ty << 12) | (site.raw() & 0xFFF) as u16
}

/// Calls `f` with each entry of `reloc` (a `.reloc`'s bytes): the address
/// it's for, its type, and where it is in `reloc`. In the incremental
/// layout's initializer tables' room, each pointer has one that's skipped,
/// for a patch to make the pointer's (see `Layout::initializer_rooms`).
fn for_each(reloc: &[u8], mut f: impl FnMut(Rva, u16, usize)) {
    const HEADER: usize = 8;
    let u32_at = |at: usize| crate::image_headers::u32_at(reloc, at);
    let mut at = 0;
    while let (Some(page), Some(size)) = (u32_at(at), u32_at(at + 4)) {
        let size = size as usize;
        if size < HEADER {
            break;
        }
        let end = at.saturating_add(size).min(reloc.len());
        let entries = reloc[at + HEADER..end].as_chunks::<2>().0;
        for (i, e) in entries.iter().enumerate() {
            let e = u16::from_le_bytes(*e);
            f(
                Rva::new(page).wrapping_add(u32::from(e & 0xFFF)),
                e >> 12,
                at + HEADER + 2 * i,
            );
        }
        at = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR64: u16 = 10;

    fn site(at: u32, ty: u16) -> (Rva, u16) {
        (Rva::new(at), ty)
    }

    fn range(from: u32, to: u32) -> (Rva, Rva) {
        (Rva::new(from), Rva::new(to))
    }

    fn section(size: u32, raw_size: u32) -> SectionState {
        SectionState {
            name: b".reloc".to_vec(),
            characteristics: 0,
            rva: Rva::new(0x9000),
            virtual_size: size,
            file_offset: 0x400,
            raw_size,
        }
    }

    /// `sites` made a `.reloc` with `raw_size` bytes in the file.
    fn relocations<'a>(sites: &[(Rva, u16)], section: &'a mut SectionState) -> BaseRelocations<'a> {
        let bytes = crate::write::base_relocation_blocks(sites);
        section.virtual_size = crate::n32(bytes.len());
        let sites = sites.iter().filter(|s| s.1 != SKIPPED);
        BaseRelocations {
            section: Some(section),
            bytes,
            sites: sites.copied().collect(),
            dead: Vec::new(),
            in_rooms: Vec::new(),
            added: Vec::new(),
        }
    }

    fn written(sites: &[(Rva, u16)], place: (Rva, Rva)) -> Written<'_> {
        Written {
            sites,
            place,
            moved_from: None,
            added: false,
            initializer: false,
            in_room: false,
        }
    }

    #[test]
    fn entries_are_found_where_they_are() {
        let sites = [
            site(0x1008, DIR64),
            site(0x1010, SKIPPED),
            site(0x2FF8, DIR64),
        ];
        let mut found = Vec::new();
        for_each(
            &crate::write::base_relocation_blocks(&sites),
            |site, ty, at| {
                found.push((site.raw(), ty, at));
            },
        );
        // (Each block's an even number of entries.)
        assert_eq!(
            found,
            [
                (0x1008, DIR64, 8),
                (0x1010, SKIPPED, 10),
                (0x2FF8, DIR64, 20),
                (0x2000, SKIPPED, 22)
            ]
        );
        for_each(&[0, 0x10, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 1], |_, _, _| {
            panic!("an entry cut short")
        });
        for_each(&[0; 16], |_, _, _| panic!("a block without a header"));
    }

    #[test]
    fn a_section_in_its_place_keeps_its_relocations() {
        let mut s = section(0, 0x200);
        let mut r = relocations(&[site(0x1008, DIR64), site(0x1020, DIR64)], &mut s);
        assert!(r.follow(&written(&[site(0x1008, DIR64)], range(0x1000, 0x1010))));
        assert!(!r.follow(&written(&[site(0x1000, DIR64)], range(0x1000, 0x1010))));
        assert!(!r.follow(&written(&[], range(0x1000, 0x1010))));
        let (writes, grown) = r.writes((0x180, 0)).unwrap();
        assert!(writes.is_empty() && grown.is_none());
    }

    #[test]
    fn a_moved_section_with_relocations_declines() {
        let mut s = section(0, 0x200);
        let mut r = relocations(&[site(0x1008, DIR64)], &mut s);
        let moved = |from| Written {
            moved_from: Some(from),
            ..written(&[], range(0x1800, 0x1810))
        };
        assert!(!r.follow(&moved(range(0x1000, 0x1010))));
        assert!(r.follow(&moved(range(0x1010, 0x1020))));
    }

    #[test]
    fn an_added_sections_relocations_follow_the_others() {
        let mut s = section(0, 0x200);
        let mut r = relocations(&[site(0x1008, DIR64)], &mut s);
        let size = r.section.unwrap().virtual_size;
        assert!(r.follow(&Written {
            added: true,
            ..written(&[site(0x1800, DIR64)], range(0x1800, 0x1810))
        }));
        let (writes, grown) = r.writes((0x180, size)).unwrap();
        let blocks = crate::write::base_relocation_blocks(&[site(0x1800, DIR64)]);
        let now = size + crate::n32(blocks.len());
        assert_eq!(grown, Some((Rva::new(0x9000), now)));
        assert_eq!(
            writes,
            [
                (0x400 + size as usize, blocks),
                (0x180, now.to_le_bytes().to_vec())
            ]
        );
    }

    #[test]
    fn relocations_added_past_the_sections_end_decline() {
        let mut s = section(0, 12);
        let mut r = relocations(&[site(0x1008, DIR64)], &mut s);
        let size = r.section.unwrap().virtual_size;
        assert!(r.follow(&Written {
            added: true,
            ..written(&[site(0x1800, DIR64)], range(0x1800, 0x1810))
        }));
        assert!(r.writes((0x180, size)).is_err());
    }

    /// Its table's room has an entry for each pointer, skipped until one is
    /// there; one given up is skipped again.
    #[test]
    fn an_initializers_relocation_is_its_rooms() {
        let room = [
            site(0x1000, DIR64),
            site(0x1008, DIR64),
            site(0x1010, SKIPPED),
        ];
        let piece = |sites, place| Written {
            initializer: true,
            ..written(sites, place)
        };
        // (Grown into the room.)
        let mut s = section(0, 0x200);
        let mut r = relocations(&room, &mut s);
        let grown = [site(0x1008, DIR64), site(0x1010, DIR64)];
        assert!(r.follow(&piece(&grown, range(0x1008, 0x1018))));
        let (writes, _) = r.writes((0x180, 0)).unwrap();
        assert_eq!(writes, [(0x400 + 12, vec![0x10, 0xA0])]);
        // (Shrunk.)
        let mut s = section(0, 0x200);
        let mut r = relocations(&room, &mut s);
        let shrunk = [site(0x1000, DIR64)];
        assert!(r.follow(&piece(&shrunk, range(0x1000, 0x1010))));
        let (writes, _) = r.writes((0x180, 0)).unwrap();
        assert_eq!(writes, [(0x400 + 10, vec![0x08, 0x00])]);
        // (Where there is no entry for it.)
        let mut s = section(0, 0x200);
        let mut r = relocations(&room, &mut s);
        assert!(r.follow(&Written {
            in_room: true,
            ..piece(&[site(0x1018, DIR64)], range(0x1018, 0x1020))
        }));
        assert!(r.writes((0x180, 0)).is_err());
    }
}
