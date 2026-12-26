//! Abbreviation tables (`.debug_abbrev`).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use turbonop_core::Endian;

use crate::Reader;
use crate::consts::*;

/// One attribute specification of an abbreviation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttrSpec {
    pub name: u16,
    pub form: u16,
    /// `DW_FORM_implicit_const`'s value.
    pub implicit: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Abbrev {
    pub code: u64,
    pub tag: u16,
    pub children: bool,
    pub attrs: Vec<AttrSpec>,
}

/// An abbreviation table, and the bytes it occupies.
#[derive(Clone, Debug, Default)]
pub struct Abbrevs {
    pub offset: u64,
    pub len: u64,
    by_code: BTreeMap<u64, usize>,
    list: Vec<Abbrev>,
}

impl Abbrevs {
    /// Reads the table at `offset` of `.debug_abbrev`.
    pub fn parse(data: &[u8], offset: u64, endian: Endian) -> Option<Self> {
        let mut r = Reader::new(data, usize::try_from(offset).ok()?, endian);
        let mut t = Self {
            offset,
            ..Self::default()
        };
        loop {
            let code = r.uleb()?;
            if code == 0 {
                break;
            }
            let tag = u16::try_from(r.uleb()?).ok()?;
            let children = match r.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            };
            let mut attrs = Vec::new();
            loop {
                let name = u16::try_from(r.uleb()?).ok()?;
                let form = u16::try_from(r.uleb()?).ok()?;
                if name == 0 && form == 0 {
                    break;
                }
                let implicit = if form == DW_FORM_IMPLICIT_CONST {
                    r.sleb()?
                } else {
                    0
                };
                attrs.push(AttrSpec {
                    name,
                    form,
                    implicit,
                });
            }
            if t.by_code.insert(code, t.list.len()).is_some() {
                return None;
            }
            t.list.push(Abbrev {
                code,
                tag,
                children,
                attrs,
            });
        }
        t.len = r.pos as u64 - offset;
        Some(t)
    }

    #[inline]
    pub fn get(&self, code: u64) -> Option<&Abbrev> {
        self.place(code).map(|(_, a)| a)
    }

    /// The abbreviation `code` names, and its place in the table.
    #[inline]
    pub(crate) fn place(&self, code: u64) -> Option<(usize, &Abbrev)> {
        // (Compilers number a table's abbreviations 1, 2, ... in order: the
        // code is then its place, without a search.)
        if let Some(i) = usize::try_from(code).ok().and_then(|c| c.checked_sub(1))
            && let Some(a) = self.list.get(i)
            && a.code == code
        {
            return Some((i, a));
        }
        self.by_code.get(&code).map(|&i| (i, &self.list[i]))
    }

    /// Its abbreviations, in the order the table lists them.
    pub fn iter(&self) -> impl Iterator<Item = &Abbrev> {
        self.list.iter()
    }
}
