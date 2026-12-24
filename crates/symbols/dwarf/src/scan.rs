//! Finding a unit's DIEs of some kind among all of them: those not wanted
//! are stepped over, their attributes unread. Most of a DIE has a size its
//! abbreviation says, worked out once for all the DIEs that use it.

use alloc::vec::Vec;
use core::ops::Range;

use super::{Abbrev, Abbrevs, Die, DieReader, Reader, Unit};
use crate::consts::*;

/// How to step over part of a DIE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Skip {
    /// So many bytes.
    Bytes(usize),
    /// A value of this form, whose size it says itself.
    Form(u16),
}

/// What to do with the DIEs of one abbreviation.
#[derive(Clone, Debug)]
struct Step {
    wanted: bool,
    /// Its attributes, among [`Scan::skips`].
    skips: Range<usize>,
}

/// The DIEs of a unit whose abbreviation is wanted, in order: as reading
/// every DIE gives them, up to the first that can't be read.
pub struct Scan<'a, 'd, W> {
    unit: &'a Unit<'d>,
    abbrevs: &'a Abbrevs,
    wanted: W,
    r: DieReader<'d>,
    /// What to do for each abbreviation, by its place in the table; empty if
    /// the unit is smaller than the table (which other units may share:
    /// working it out for each would take longer than reading them).
    steps: Vec<Step>,
    skips: Vec<Skip>,
}

impl<'d> Unit<'d> {
    /// The unit's DIEs whose abbreviation is `wanted` (see [`Scan`]).
    pub fn scan<'a, W: Fn(&Abbrev) -> bool>(
        &'a self,
        abbrevs: &'a Abbrevs,
        wanted: W,
    ) -> Scan<'a, 'd, W> {
        let mut skips = Vec::new();
        let mut steps = Vec::new();
        if self.end.saturating_sub(self.dies) >= abbrevs.len {
            for a in abbrevs.iter() {
                let start = skips.len();
                self.skips_into(a, &mut skips);
                steps.push(Step {
                    wanted: wanted(a),
                    skips: start..skips.len(),
                });
            }
        }
        Scan {
            unit: self,
            abbrevs,
            wanted,
            r: self.dies(),
            steps,
            skips,
        }
    }

    /// How to step over the attributes of `a`'s DIEs.
    fn skips_into(&self, a: &Abbrev, out: &mut Vec<Skip>) {
        let mut bytes = 0;
        for spec in &a.attrs {
            match self.fixed_size(spec.form) {
                Some(n) => bytes += n,
                None => {
                    if bytes > 0 {
                        out.push(Skip::Bytes(bytes));
                    }
                    bytes = 0;
                    out.push(Skip::Form(spec.form));
                }
            }
        }
        if bytes > 0 {
            out.push(Skip::Bytes(bytes));
        }
    }

    /// The size of every value of `form`, if they have one size.
    fn fixed_size(&self, form: u16) -> Option<usize> {
        let offset = if self.dwarf64 { 8 } else { 4 };
        Some(match form {
            DW_FORM_FLAG_PRESENT | DW_FORM_IMPLICIT_CONST => 0,
            DW_FORM_DATA1 | DW_FORM_FLAG | DW_FORM_REF1 | DW_FORM_STRX1 | DW_FORM_ADDRX1 => 1,
            DW_FORM_DATA2 | DW_FORM_REF2 | DW_FORM_STRX2 | DW_FORM_ADDRX2 => 2,
            DW_FORM_STRX3 | DW_FORM_ADDRX3 => 3,
            DW_FORM_DATA4 | DW_FORM_REF4 | DW_FORM_REF_SUP4 | DW_FORM_STRX4 | DW_FORM_ADDRX4 => 4,
            DW_FORM_DATA8 | DW_FORM_REF8 | DW_FORM_REF_SIG8 | DW_FORM_REF_SUP8 => 8,
            DW_FORM_DATA16 => 16,
            DW_FORM_ADDR => usize::from(self.address_size),
            DW_FORM_REF_ADDR if self.version <= 2 => usize::from(self.address_size),
            DW_FORM_REF_ADDR | DW_FORM_STRP | DW_FORM_LINE_STRP | DW_FORM_STRP_SUP
            | DW_FORM_GNU_STRP_ALT | DW_FORM_SEC_OFFSET | DW_FORM_GNU_REF_ALT => offset,
            _ => return None,
        })
    }

    fn skip(&self, r: &mut Reader<'d>, skip: Skip) -> Option<()> {
        match skip {
            Skip::Bytes(n) => r.bytes(n as u64).map(|_| ()),
            Skip::Form(form) => self.read_value(r, form, 0).map(|_| ()),
        }
    }
}

impl<'d, W: Fn(&Abbrev) -> bool> Iterator for Scan<'_, 'd, W> {
    type Item = Die<'d>;

    fn next(&mut self) -> Option<Die<'d>> {
        loop {
            self.r.skip_nulls();
            if self.r.r.is_empty() {
                return None;
            }
            let offset = self.r.position();
            let code = self.r.r.uleb()?;
            let (at, a) = self.abbrevs.place(code)?;
            let step = self.steps.get(at);
            if step.map_or_else(|| (self.wanted)(a), |s| s.wanted) {
                let mut attrs = Vec::with_capacity(a.attrs.len());
                let read = self.r.attrs(self.unit, a, &mut attrs);
                if read.is_none() {
                    self.r.r.pos = usize::MAX;
                    return None;
                }
                return Some(Die {
                    offset,
                    tag: a.tag,
                    children: a.children,
                    attrs,
                    next: self.r.position(),
                });
            }
            let skipped = match step {
                Some(s) => self.skips[s.skips.clone()]
                    .iter()
                    .try_for_each(|&s| self.unit.skip(&mut self.r.r, s)),
                None => a.attrs.iter().try_for_each(|spec| {
                    let one = match self.unit.fixed_size(spec.form) {
                        Some(n) => Skip::Bytes(n),
                        None => Skip::Form(spec.form),
                    };
                    self.unit.skip(&mut self.r.r, one)
                }),
            };
            if skipped.is_none() {
                self.r.r.pos = usize::MAX;
                return None;
            }
        }
    }
}
