//! DIEs: reading them, in order or one alone, and their attributes.

use alloc::vec::Vec;

use crate::consts::*;
use crate::{Abbrev, Abbrevs, Reader, Unit, Value};

/// An attribute of a DIE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attr<'d> {
    pub name: u16,
    pub form: u16,
    pub value: Value<'d>,
}

/// A DIE, read: where it is, its tag, and its attributes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Die<'d> {
    /// Where it starts in its unit's section.
    pub offset: u64,
    pub tag: u16,
    /// Whether children follow it.
    pub children: bool,
    pub attrs: Vec<Attr<'d>>,
    /// Where what follows it starts: its first child, if it has children.
    pub next: u64,
}

impl<'d> Die<'d> {
    /// Its attribute `name`.
    pub fn attr(&self, name: u16) -> Option<&Attr<'d>> {
        self.attrs.iter().find(|a| a.name == name)
    }

    /// Whether it has the flag `name` set.
    pub fn flag(&self, name: u16) -> bool {
        self.attr(name)
            .is_some_and(|a| matches!(a.value, Value::Uint(v) if v != 0))
    }
}

/// At most this many children are read of one DIE.
const MAX_CHILDREN: usize = 1 << 20;

impl<'d> Unit<'d> {
    /// Whether `offset` (of the unit's section) is among the unit's DIEs.
    pub fn contains(&self, offset: u64) -> bool {
        offset >= self.dies && offset < self.end
    }

    fn reader_at(&self, offset: u64, depth: i64) -> Option<DieReader<'d>> {
        if !self.contains(offset) {
            return None;
        }
        Some(DieReader {
            r: Reader::new(self.data, usize::try_from(offset).ok()?, self.s.endian),
            depth,
            offset,
        })
    }

    /// The DIE at `offset` of the unit's section (which must be in the
    /// unit), read with the unit's `abbrevs`.
    pub fn entry(&self, abbrevs: &Abbrevs, offset: u64) -> Option<Die<'d>> {
        let mut r = self.reader_at(offset, 0)?;
        // (A null entry is no DIE.)
        if self.data.get(usize::try_from(offset).ok()?) == Some(&0) {
            return None;
        }
        let a = r.next(abbrevs)?;
        let mut attrs = Vec::new();
        r.attrs(self, a, &mut attrs)?;
        Some(Die {
            offset,
            tag: a.tag,
            children: a.children,
            attrs,
            next: r.position(),
        })
    }

    /// The direct children of `parent` (read with the unit's `abbrevs`),
    /// in order.
    pub fn children(&self, abbrevs: &Abbrevs, parent: &Die<'d>) -> Vec<Die<'d>> {
        let mut out = Vec::new();
        if !parent.children {
            return out;
        }
        let Some(mut r) = self.reader_at(parent.next, 1) else {
            return out;
        };
        let mut attrs = Vec::new();
        while out.len() < MAX_CHILDREN {
            r.skip_nulls();
            if r.depth < 1 || r.r.is_empty() {
                break;
            }
            let Some(a) = r.next(abbrevs) else { break };
            let offset = r.offset;
            if r.attrs(self, a, &mut attrs).is_none() {
                break;
            }
            out.push(Die {
                offset,
                tag: a.tag,
                children: a.children,
                attrs: attrs.clone(),
                next: r.position(),
            });
            if r.skip_children(self, abbrevs, a).is_none() {
                break;
            }
        }
        out
    }

    /// Where a reference attribute's DIE is, in the unit's section: the
    /// unit-relative forms are relative to the unit; `DW_FORM_ref_addr` is
    /// already section-relative. (`DW_FORM_ref_sig8` names a type unit by
    /// its signature, and references to supplementary files are in other
    /// files: neither is an offset here.)
    pub fn reference(&self, attr: &Attr<'d>) -> Option<u64> {
        let Value::Uint(v) = attr.value else {
            return None;
        };
        match attr.form {
            DW_FORM_REF1 | DW_FORM_REF2 | DW_FORM_REF4 | DW_FORM_REF8 | DW_FORM_REF_UDATA => {
                self.offset.checked_add(v)
            }
            DW_FORM_REF_ADDR => Some(v),
            _ => None,
        }
    }

    /// The type signature of a type unit (DWARF 5 `DW_UT_type`, or a
    /// DWARF 4 `.debug_types` unit), and where its type's DIE is.
    pub fn type_signature(&self) -> Option<(u64, u64)> {
        if self.unit_type != DW_UT_TYPE && self.unit_type != DW_UT_SPLIT_TYPE {
            return None;
        }
        // After the initial length, version, and (in DWARF 5) the unit
        // type and address size, or (DWARF 4) the abbreviation offset and
        // address size.
        let w: usize = if self.dwarf64 { 8 } else { 4 };
        let len = if self.dwarf64 { 12 } else { 4 };
        let at = usize::try_from(self.offset).ok()?
            + len
            + 2
            + if self.version >= 5 { 2 + w } else { w + 1 };
        let mut r = Reader::new(self.data, at, self.s.endian);
        let signature = r.uint(8)?;
        let type_offset = r.uint(w)?;
        Some((signature, self.offset.checked_add(type_offset)?))
    }
}

/// Reads a unit's DIEs in order, tracking their depth.
#[derive(Clone, Copy, Debug)]
pub struct DieReader<'d> {
    pub(crate) r: Reader<'d>,
    pub depth: i64,
    /// Where the DIE last returned by `next` starts.
    pub offset: u64,
}

impl<'d> DieReader<'d> {
    /// The next DIE's abbreviation, skipping null entries; `None` at the
    /// end of the unit or on an unknown code.
    pub fn next<'t>(&mut self, abbrevs: &'t Abbrevs) -> Option<&'t Abbrev> {
        self.skip_nulls();
        if self.r.is_empty() {
            return None;
        }
        self.offset = self.r.pos as u64;
        let code = self.r.uleb()?;
        let a = abbrevs.get(code)?;
        if a.children {
            self.depth += 1;
        }
        Some(a)
    }

    pub(crate) fn skip_nulls(&mut self) {
        while self.r.data.get(self.r.pos) == Some(&0) {
            self.r.pos += 1;
            self.depth -= 1;
        }
    }

    /// Where the reader is (the end of the DIE just read, once its
    /// attributes are).
    pub fn position(&self) -> u64 {
        self.r.pos as u64
    }

    /// Reads the DIE's attributes into `out`.
    pub fn attrs(
        &mut self,
        unit: &Unit<'d>,
        abbrev: &Abbrev,
        out: &mut Vec<Attr<'d>>,
    ) -> Option<()> {
        out.clear();
        for spec in &abbrev.attrs {
            let value = unit.read_value(&mut self.r, spec.form, spec.implicit)?;
            out.push(Attr {
                name: spec.name,
                form: spec.form,
                value,
            });
        }
        Some(())
    }

    /// Skips the children of the DIE just read (whose attributes have been
    /// read).
    pub fn skip_children(
        &mut self,
        unit: &Unit<'d>,
        abbrevs: &Abbrevs,
        abbrev: &Abbrev,
    ) -> Option<()> {
        self.skip_children_with(unit, abbrevs, abbrev, |_| {})
    }

    /// [`DieReader::skip_children`], giving `each` every skipped DIE's
    /// attributes.
    pub fn skip_children_with(
        &mut self,
        unit: &Unit<'d>,
        abbrevs: &Abbrevs,
        abbrev: &Abbrev,
        mut each: impl FnMut(&[Attr<'d>]),
    ) -> Option<()> {
        if !abbrev.children {
            return Some(());
        }
        let target = self.depth - 1;
        let mut scratch = Vec::new();
        self.skip_nulls();
        while self.depth > target {
            let Some(a) = self.next(abbrevs) else {
                return Some(());
            };
            self.attrs(unit, a, &mut scratch)?;
            each(&scratch);
            self.skip_nulls();
        }
        Some(())
    }
}
