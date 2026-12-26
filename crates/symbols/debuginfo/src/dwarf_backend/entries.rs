//! The units and their entries as they are, for who reads all that they
//! say (a comparison of two images' debug information): each unit opened
//! with its bases set, wherever its DWARF is (the image, a debug file, a
//! `.dwo` or `.dwp`, a debug map's objects), and what a reference, a
//! range, or an address in it means.

use turbonop_dwarf::macros::Macros;
use turbonop_dwarf::{Abbrevs, Attr, Die, LineProgram, Unit, UnitSection};

use super::{DwarfInfo, Kind, TypeRef, locate, to_ref};

/// Which unit: where it is among [`DwarfInfo::units`].
pub type UnitNumber = usize;

/// Code, as (address, size).
pub type CodeRanges = Vec<(u64, u64)>;

/// A unit, and what goes with it.
#[derive(Clone, Copy, Debug)]
pub struct UnitSummary {
    /// Which unit it is.
    pub number: UnitNumber,
    /// How many bytes its entries take.
    pub size: u64,
    /// Whether it is a split unit, in a file of its own.
    pub split: bool,
    /// Its compiland, for a compile unit, and for a skeleton and its split
    /// unit, whose it is alike.
    pub compiland: Option<u32>,
}

impl DwarfInfo<'_> {
    /// Its units, in order.
    pub fn units(&self) -> Vec<UnitSummary> {
        self.index()
            .units
            .iter()
            .enumerate()
            .map(|(number, m)| UnitSummary {
                number,
                size: m.end.saturating_sub(m.offset),
                split: m.split,
                compiland: m.compiland,
            })
            .collect()
    }

    /// A unit, its bases set, its location lists there to be read, and its
    /// abbreviations.
    pub fn open_unit(&self, number: UnitNumber) -> Option<(Unit<'_>, &Abbrevs)> {
        let unit = self.index().units.get(number)?;
        self.unit_with(unit, &[Kind::Loc, Kind::Loclists])
    }

    /// The entry at `offset` of `u`'s section.
    pub fn entry(&self, u: &Unit<'_>, offset: u64) -> TypeRef {
        to_ref(u.source, u.section, offset)
    }

    /// The unit an entry is in, and its offset in the unit's section.
    pub fn unit_holding(&self, entry: TypeRef) -> Option<(UnitNumber, u64)> {
        Some((self.unit_index_of(entry)?, locate(entry)?.2))
    }

    /// The entry a reference leads to (a type unit's type, by its
    /// signature).
    pub fn entry_referred_to(&self, u: &Unit<'_>, attr: &Attr<'_>) -> Option<TypeRef> {
        self.reference(u, attr)
    }

    /// An entry's code, as (address, size): as the image has it, and as
    /// `u` says it (the same, but for a PE image's DWARF, whose addresses
    /// are virtual, and a debug map's object's). None of the first if the
    /// linker discarded it.
    pub fn code(&self, u: &Unit<'_>, d: &Die<'_>) -> (CodeRanges, CodeRanges) {
        let said = self.ranges_said(u, d);
        (self.ranges_in_image(u, said.clone()), said)
    }

    /// Where code at `address`, as `u` says it, is in the image.
    pub fn code_address(&self, u: &Unit<'_>, address: u64) -> Option<u64> {
        self.image_addr(u.source, address)
    }

    /// Where data at `address`, as `u` says it, is in the image.
    pub fn data_address(&self, u: &Unit<'_>, address: u64) -> Option<u64> {
        self.image_data_addr(u.source, address)
    }

    /// Whether `u` is an object file's, of a debug map: its code starts at
    /// 0, which is then no discarded code's address.
    pub fn in_object(&self, u: &Unit<'_>) -> bool {
        self.is_object(u.source)
    }

    /// The entry at `offset` of the file's own `.debug_info`, which its
    /// indexes are of.
    pub fn own_entry(&self, offset: u64) -> TypeRef {
        to_ref(0, UnitSection::Info, offset)
    }

    /// The unit whose header is at `offset` of the file's own
    /// `.debug_info`, as its indexes name units. (The first is at 0, where
    /// no entry can be.)
    pub fn own_unit_at(&self, offset: u64) -> Option<UnitNumber> {
        let units = &self.index().units;
        units
            .binary_search_by_key(&(0, UnitSection::Info, offset), |m| {
                (m.file, m.section, m.offset)
            })
            .ok()
    }

    /// The macros at `offset` of `.debug_macro` of `u`'s file; of its
    /// `.debug_macinfo`, if `macinfo`.
    pub fn macros_at(&self, u: &Unit<'_>, offset: u64, macinfo: bool) -> Option<Macros<'_>> {
        let s = self.sections_of(u.source, &[Kind::Macro, Kind::Macinfo]);
        if macinfo {
            Macros::of_macinfo(&s, offset)
        } else {
            Macros::new(&s, offset, u.str_offsets_base)
        }
    }

    /// The line program at `offset` of `u`'s file, without its rows.
    pub fn line_header_at(&self, u: &Unit<'_>, offset: u64) -> Option<LineProgram<'_>> {
        let s = self.sections_of(u.source, &[Kind::Line]);
        turbonop_dwarf::line_header(&s, offset, u.address_size)
    }

    /// The line program at `offset` of `u`'s file.
    pub fn lines_at(&self, u: &Unit<'_>, offset: u64) -> Option<LineProgram<'_>> {
        let s = self.sections_of(u.source, &[Kind::Line]);
        self.line_program(&s, offset, u.address_size)
    }
}
