//! Location lists and range lists, of every version.

use alloc::vec::Vec;

use crate::consts::*;
use crate::{Reader, Unit, Value};

impl<'d> Unit<'d> {
    /// The address of a location that is exactly one `DW_OP_addr` (or
    /// `DW_OP_addrx`) operation: a variable at a fixed address.
    pub fn location_address(&self, v: &Value<'d>) -> Option<u64> {
        let Value::Block(b) = *v else { return None };
        let mut r = Reader::new(b, 1, self.s.endian);
        let a = match *b.first()? {
            DW_OP_ADDR => r.uint(usize::from(self.address_size))?,
            DW_OP_ADDRX | DW_OP_GNU_ADDR_INDEX => self.indexed_address(r.uleb()?)?,
            _ => return None,
        };
        r.is_empty().then_some(a)
    }

    /// The operand of a location that is exactly one constant and
    /// `DW_OP_form_tls_address` (or GNU's operation of that meaning): a
    /// thread-local variable. In ELF, its offset in its module's thread-local
    /// storage; in Mach-O, its descriptor's address.
    pub fn location_thread_local(&self, v: &Value<'d>) -> Option<u64> {
        let Value::Block(b) = *v else { return None };
        let mut r = Reader::new(b, 1, self.s.endian);
        let operand = match *b.first()? {
            DW_OP_CONST4U => r.uint(4)?,
            DW_OP_CONST8U => r.uint(8)?,
            DW_OP_ADDR => r.uint(usize::from(self.address_size))?,
            DW_OP_CONSTX => self.indexed_address(r.uleb()?)?,
            _ => return None,
        };
        let last = r.u8()?;
        (matches!(last, DW_OP_FORM_TLS_ADDRESS | DW_OP_GNU_PUSH_TLS_ADDRESS) && r.is_empty())
            .then_some(operand)
    }

    /// The entries of a location list: `(start, end, expression)`, the
    /// addresses absolute. A default location (DWARF 5) covers every
    /// address. `offset` is of `.debug_loc` for DWARF 2-4 (where the
    /// unit's `DW_AT_low_pc` is the base), of `.debug_loclists` for DWARF 5.
    pub fn location_list(&self, offset: u64) -> Option<Vec<(u64, u64, &'d [u8])>> {
        if self.version >= 5 {
            return self.loclist(offset);
        }
        if self.split {
            return self.split_location_list(offset);
        }
        let mut r = Reader::new(self.s.loc, usize::try_from(offset).ok()?, self.s.endian);
        let n = usize::from(self.address_size);
        let mut base = self.low_pc;
        let mut out = Vec::new();
        loop {
            let (a, b) = (r.uint(n)?, r.uint(n)?);
            if a == 0 && b == 0 {
                break;
            }
            if a == self.max_address() {
                base = b;
                continue;
            }
            let len = r.uint(2)?;
            let expr = r.bytes(len)?;
            out.push((base.wrapping_add(a), base.wrapping_add(b), expr));
        }
        Some(out)
    }

    /// A location list of GNU's split DWARF 4 (`.debug_loc.dwo`, at
    /// `offset` of the unit's contribution): DWARF 5's first entry kinds,
    /// with indexed addresses, 4-byte lengths, and 2-byte expression
    /// lengths.
    fn split_location_list(&self, offset: u64) -> Option<Vec<(u64, u64, &'d [u8])>> {
        let at = self.loclists_base.checked_add(offset)?;
        let mut r = Reader::new(self.s.loc, usize::try_from(at).ok()?, self.s.endian);
        let mut base = self.low_pc;
        let mut out = Vec::new();
        let expr = |r: &mut Reader<'d>| {
            let len = r.uint(2)?;
            r.bytes(len)
        };
        loop {
            match r.u8()? {
                DW_LLE_END_OF_LIST => break,
                DW_LLE_BASE_ADDRESSX => base = self.indexed_address(r.uleb()?)?,
                DW_LLE_STARTX_ENDX => {
                    let s = self.indexed_address(r.uleb()?)?;
                    let e = self.indexed_address(r.uleb()?)?;
                    out.push((s, e, expr(&mut r)?));
                }
                DW_LLE_STARTX_LENGTH => {
                    let s = self.indexed_address(r.uleb()?)?;
                    let len = r.uint(4)?;
                    out.push((s, s.wrapping_add(len), expr(&mut r)?));
                }
                DW_LLE_OFFSET_PAIR => {
                    let s = r.uint(4)?.wrapping_add(base);
                    let e = r.uint(4)?.wrapping_add(base);
                    out.push((s, e, expr(&mut r)?));
                }
                _ => return None,
            }
        }
        Some(out)
    }

    /// The offset of the `.debug_loclists` list a `DW_FORM_loclistx`
    /// index names.
    pub fn loclist_offset(&self, index: u64) -> Option<u64> {
        let w: u64 = if self.dwarf64 { 8 } else { 4 };
        let at = self.loclists_base.checked_add(index.checked_mul(w)?)?;
        let off = Reader::new(self.s.loclists, usize::try_from(at).ok()?, self.s.endian)
            .uint(usize::try_from(w).ok()?)?;
        self.loclists_base.checked_add(off)
    }

    fn loclist(&self, offset: u64) -> Option<Vec<(u64, u64, &'d [u8])>> {
        let mut r = Reader::new(
            self.s.loclists,
            usize::try_from(offset).ok()?,
            self.s.endian,
        );
        let n = usize::from(self.address_size);
        let mut base = self.low_pc;
        let mut out = Vec::new();
        let expr = |r: &mut Reader<'d>| {
            let len = r.uleb()?;
            r.bytes(len)
        };
        loop {
            match r.u8()? {
                DW_LLE_END_OF_LIST => break,
                DW_LLE_BASE_ADDRESSX => base = self.indexed_address(r.uleb()?)?,
                DW_LLE_STARTX_ENDX => {
                    let s = self.indexed_address(r.uleb()?)?;
                    let e = self.indexed_address(r.uleb()?)?;
                    out.push((s, e, expr(&mut r)?));
                }
                DW_LLE_STARTX_LENGTH => {
                    let s = self.indexed_address(r.uleb()?)?;
                    let len = r.uleb()?;
                    out.push((s, s.wrapping_add(len), expr(&mut r)?));
                }
                DW_LLE_OFFSET_PAIR => {
                    let s = r.uleb()?.wrapping_add(base);
                    let e = r.uleb()?.wrapping_add(base);
                    out.push((s, e, expr(&mut r)?));
                }
                DW_LLE_DEFAULT_LOCATION => out.push((0, u64::MAX, expr(&mut r)?)),
                DW_LLE_BASE_ADDRESS => base = r.uint(n)?,
                DW_LLE_START_END => {
                    let s = r.uint(n)?;
                    let e = r.uint(n)?;
                    out.push((s, e, expr(&mut r)?));
                }
                DW_LLE_START_LENGTH => {
                    let s = r.uint(n)?;
                    let len = r.uleb()?;
                    out.push((s, s.wrapping_add(len), expr(&mut r)?));
                }
                // A view pair (GNU) names views, not addresses: skipped.
                DW_LLE_GNU_VIEW_PAIR => {
                    r.uleb()?;
                    r.uleb()?;
                }
                _ => return None,
            }
        }
        Some(out)
    }

    /// The bytes of the location list at `offset` of `.debug_loc` (DWARF
    /// 2-4): its extent, through the terminating entry.
    pub fn location_list_len(&self, offset: u64) -> Option<u64> {
        let start = usize::try_from(offset).ok()?;
        let mut r = Reader::new(self.s.loc, start, self.s.endian);
        let n = usize::from(self.address_size);
        loop {
            let (a, b) = (r.uint(n)?, r.uint(n)?);
            if a == 0 && b == 0 {
                break;
            }
            if a != self.max_address() {
                let len = r.uint(2)?;
                r.bytes(len)?;
            }
        }
        Some((r.pos - start) as u64)
    }

    /// The ranges of the `.debug_ranges` list at `offset` (DWARF 2-4),
    /// relative to `base` (the unit's `DW_AT_low_pc`) until a base
    /// address entry: `(start, size)` pairs, and the list's length.
    pub fn range_list(&self, offset: u64, base: u64) -> Option<(Vec<(u64, u64)>, u64)> {
        self.range_list_up_to(offset, base, usize::MAX)
    }

    /// [`Self::range_list`], read no further than its first `most` ranges.
    pub fn range_list_up_to(
        &self,
        offset: u64,
        base: u64,
        most: usize,
    ) -> Option<(Vec<(u64, u64)>, u64)> {
        let start = usize::try_from(offset).ok()?;
        let mut r = Reader::new(self.s.ranges, start, self.s.endian);
        let n = usize::from(self.address_size);
        let mut base = base;
        let mut out = Vec::new();
        while out.len() < most {
            let (a, b) = (r.uint(n)?, r.uint(n)?);
            if a == 0 && b == 0 {
                break;
            }
            if a == self.max_address() {
                base = b;
            } else if b >= a {
                out.push((base.wrapping_add(a), b - a));
            }
        }
        Some((out, (r.pos - start) as u64))
    }

    /// The offset of the `.debug_rnglists` list a `DW_FORM_rnglistx` index
    /// names.
    pub fn rnglist_offset(&self, index: u64) -> Option<u64> {
        let w: u64 = if self.dwarf64 { 8 } else { 4 };
        let at = self.rnglists_base.checked_add(index.checked_mul(w)?)?;
        let off = Reader::new(self.s.rnglists, usize::try_from(at).ok()?, self.s.endian)
            .uint(usize::try_from(w).ok()?)?;
        self.rnglists_base.checked_add(off)
    }

    /// The ranges of the `.debug_rnglists` list at `offset` (DWARF 5):
    /// `(start, size)` pairs, and the list's length.
    pub fn rnglist(&self, offset: u64) -> Option<(Vec<(u64, u64)>, u64)> {
        self.rnglist_up_to(offset, usize::MAX)
    }

    /// [`Self::rnglist`], read no further than its first `most` ranges.
    pub fn rnglist_up_to(&self, offset: u64, most: usize) -> Option<(Vec<(u64, u64)>, u64)> {
        let start = usize::try_from(offset).ok()?;
        let mut r = Reader::new(self.s.rnglists, start, self.s.endian);
        let n = usize::from(self.address_size);
        let mut base = self.low_pc;
        let mut out = Vec::new();
        while out.len() < most {
            match r.u8()? {
                DW_RLE_END_OF_LIST => break,
                DW_RLE_BASE_ADDRESSX => base = self.indexed_address(r.uleb()?)?,
                DW_RLE_STARTX_ENDX => {
                    let s = self.indexed_address(r.uleb()?)?;
                    let e = self.indexed_address(r.uleb()?)?;
                    out.push((s, e.wrapping_sub(s)));
                }
                DW_RLE_STARTX_LENGTH => {
                    let s = self.indexed_address(r.uleb()?)?;
                    out.push((s, r.uleb()?));
                }
                DW_RLE_OFFSET_PAIR => {
                    let s = r.uleb()?.wrapping_add(base);
                    let e = r.uleb()?.wrapping_add(base);
                    out.push((s, e.wrapping_sub(s)));
                }
                DW_RLE_BASE_ADDRESS => base = r.uint(n)?,
                DW_RLE_START_END => {
                    let s = r.uint(n)?;
                    let e = r.uint(n)?;
                    out.push((s, e.wrapping_sub(s)));
                }
                DW_RLE_START_LENGTH => {
                    let s = r.uint(n)?;
                    out.push((s, r.uleb()?));
                }
                _ => return None,
            }
        }
        Some((out, (r.pos - start) as u64))
    }
}
