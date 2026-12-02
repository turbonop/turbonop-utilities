//! Editing: removing sections and symbols, and putting the symbols in
//! another order, with every reference to them renumbered.
//!
//! The rules are the COFF and ELF models' (`turbonop-coff-object`'s and
//! `turbonop-elf-object`'s `edit`):
//!
//! - A removed section takes with it the symbols defined in it (debugger
//!   entries naming it too), its relocations, and its data-in-code entries
//!   and optimization hints.
//! - Something that stays never refers to something that goes: such an
//!   edit is refused ([`EditError`]), and the object is unchanged. A kept
//!   symbol defined in a removed section, a relocation naming a removed
//!   symbol or (a local one) a removed section, an indirect symbol naming a
//!   removed symbol: each is refused. (To keep a symbol of a removed
//!   section, make it undefined first.)
//!
//! References are renumbered where the model holds them: symbols' sections
//! (`n_sect`), relocations' symbols (`r_symbolnum` of an external
//! relocation) and sections (of a local one: section ordinals, from 1),
//! indirect symbols, and the dynamic symbol table's ranges. Segments keep
//! their places, emptied or not. What it can't see: the indirect symbol
//! table's entries of a removed symbol pointer or stub section, which stay
//! (the caller's), and the addresses the bytes hold (see
//! [`Object::assign_addresses`]).
//!
//! A structural edit forgets the layout and the string table the object
//! was read with (see [`Object::forget_layout`]).

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use turbonop_macho::{indirect_symbol, nlist};

use crate::{Object, Section, Symbol, SymbolClass, relocation};

/// A section's place in the object's sections, in file order (across its
/// segments); its ordinal (`n_sect`) is one more.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SectionId(pub u32);

impl SectionId {
    /// The number the format's symbols and relocations use: the section's
    /// ordinal, from 1.
    pub const fn number(self) -> u32 {
        self.0 + 1
    }

    /// The section of ordinal `number`, or `None` for 0 (`NO_SECT`,
    /// `R_ABS`).
    pub const fn from_number(number: u32) -> Option<Self> {
        match number {
            0 => None,
            n => Some(Self(n - 1)),
        }
    }

    /// The position as an index.
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// A symbol's index in the symbol table, as relocations name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SymbolId(pub u32);

impl SymbolId {
    /// The position as an index.
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Why an edit was refused: something that stays refers to something that
/// goes, or what was asked isn't there. The object is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditError {
    /// A symbol that stays is defined in a section that goes.
    SymbolInRemovedSection {
        /// The symbol.
        symbol: SymbolId,
        /// Its section.
        section: SectionId,
    },
    /// A relocation of a section that stays names a symbol that goes.
    SectionRefersToRemovedSymbol {
        /// The section.
        section: SectionId,
        /// The symbol.
        symbol: SymbolId,
    },
    /// A local relocation of a section that stays names a section that
    /// goes.
    SectionRefersToRemovedSection {
        /// The section.
        section: SectionId,
        /// The section it names.
        target: SectionId,
    },
    /// An entry of the indirect symbol table names a symbol that goes.
    IndirectSymbolRemoved {
        /// The entry's index.
        entry: u32,
        /// The symbol.
        symbol: SymbolId,
    },
    /// The order given isn't every symbol once.
    NotAnOrder,
    /// A section that isn't there ([`Object::cut`]).
    NoSuchSection {
        /// The section.
        section: SectionId,
    },
    /// A section's ranges overlap, or one runs past its end
    /// ([`Object::cut`]).
    BadRanges {
        /// The section.
        section: SectionId,
    },
}

impl fmt::Display for EditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EditError::SymbolInRemovedSection { symbol, section } => write!(
                f,
                "symbol {} is defined in section {}, which is removed",
                symbol.0,
                section.number()
            ),
            EditError::SectionRefersToRemovedSymbol { section, symbol } => write!(
                f,
                "section {} refers to symbol {}, which is removed",
                section.number(),
                symbol.0
            ),
            EditError::SectionRefersToRemovedSection { section, target } => write!(
                f,
                "section {} refers to section {}, which is removed",
                section.number(),
                target.number()
            ),
            EditError::IndirectSymbolRemoved { entry, symbol } => write!(
                f,
                "indirect symbol {entry} is symbol {}, which is removed",
                symbol.0
            ),
            EditError::NotAnOrder => f.write_str("not an order of the symbols"),
            EditError::NoSuchSection { section } => write!(f, "no section {}", section.number()),
            EditError::BadRanges { section } => write!(
                f,
                "section {}'s ranges overlap or pass its end",
                section.number()
            ),
        }
    }
}

impl core::error::Error for EditError {}

/// How an edit renumbered sections and symbols: where each one that stayed
/// went.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Renumbering {
    sections: Vec<Option<SectionId>>,
    symbols: Vec<Option<SymbolId>>,
}

impl Renumbering {
    /// Where section `old` went, or `None` if it was removed (or there was
    /// none).
    pub fn section(&self, old: SectionId) -> Option<SectionId> {
        self.sections.get(old.index()).copied().flatten()
    }

    /// Where symbol `old` went, or `None` if it was removed (or there was
    /// none).
    pub fn symbol(&self, old: SymbolId) -> Option<SymbolId> {
        self.symbols.get(old.index()).copied().flatten()
    }
}

/// Each old number's new one, `None` for those `keep` says go.
fn numbering<T: Copy>(keep: &[bool], make: impl Fn(u32) -> T) -> Vec<Option<T>> {
    let mut next = 0u32;
    keep.iter()
        .map(|&k| {
            k.then(|| {
                next += 1;
                make(next - 1)
            })
        })
        .collect()
}

/// Whether symbol `s` is defined in (or, a debugger entry, names) a
/// section, and which.
fn section_of(s: &Symbol<'_>) -> Option<SectionId> {
    (s.n_sect != nlist::NO_SECT && (s.in_section() || s.is_stab()))
        .then(|| SectionId(u32::from(s.n_sect) - 1))
}

/// Whether an indirect symbol table entry names a symbol (not
/// `INDIRECT_SYMBOL_LOCAL` or `INDIRECT_SYMBOL_ABS`).
fn names_symbol(entry: u32) -> bool {
    entry & (indirect_symbol::INDIRECT_SYMBOL_LOCAL | indirect_symbol::INDIRECT_SYMBOL_ABS) == 0
}

impl<'a> Object<'a> {
    /// The section `id`, if there is one.
    pub fn section(&self, id: SectionId) -> Option<&Section<'a>> {
        self.sections().nth(id.index())
    }

    /// The section `id`, mutably.
    pub fn section_mut(&mut self, id: SectionId) -> Option<&mut Section<'a>> {
        self.sections_mut().nth(id.index())
    }

    /// The symbol `id`, if there is one.
    pub fn symbol(&self, id: SymbolId) -> Option<&Symbol<'a>> {
        self.symbols.get(id.index())
    }

    /// Removes the sections for which `keep_section` is false and the
    /// symbols for which `keep_symbol` is false, renumbering the rest and
    /// every reference to them, and the dynamic symbol table's ranges (see
    /// the module's rules: a removed section's relocations and link-edit
    /// data go with it).
    ///
    /// Refused, with the object unchanged, if something that stays refers
    /// to something that goes.
    pub fn retain(
        &mut self,
        mut keep_section: impl FnMut(SectionId, &Section<'a>) -> bool,
        mut keep_symbol: impl FnMut(SymbolId, &Symbol<'a>) -> bool,
    ) -> Result<Renumbering, EditError> {
        let keep: Vec<bool> = self
            .sections()
            .enumerate()
            .map(|(i, s)| keep_section(SectionId(i as u32), s))
            .collect();
        let keep_symbols: Vec<bool> = self
            .symbols
            .iter()
            .enumerate()
            .map(|(i, s)| keep_symbol(SymbolId(i as u32), s))
            .collect();
        self.retain_as(&keep, &keep_symbols)
    }

    /// Removes the sections for which `remove` is true, with the symbols
    /// defined in them (see [`retain`](Self::retain)).
    pub fn remove_sections(
        &mut self,
        mut remove: impl FnMut(SectionId, &Section<'a>) -> bool,
    ) -> Result<Renumbering, EditError> {
        let keep: Vec<bool> = self
            .sections()
            .enumerate()
            .map(|(i, s)| !remove(SectionId(i as u32), s))
            .collect();
        let keep_symbols: Vec<bool> = self
            .symbols
            .iter()
            .map(|s| section_of(s).is_none_or(|t| keep.get(t.index()) != Some(&false)))
            .collect();
        self.retain_as(&keep, &keep_symbols)
    }

    /// Removes the symbols for which `remove` is true (see
    /// [`retain`](Self::retain)).
    pub fn remove_symbols(
        &mut self,
        mut remove: impl FnMut(SymbolId, &Symbol<'a>) -> bool,
    ) -> Result<Renumbering, EditError> {
        let keep = vec![true; self.section_count()];
        let keep_symbols: Vec<bool> = self
            .symbols
            .iter()
            .enumerate()
            .map(|(i, s)| !remove(SymbolId(i as u32), s))
            .collect();
        self.retain_as(&keep, &keep_symbols)
    }

    /// [`retain`](Self::retain), by each section's and symbol's verdict.
    fn retain_as(
        &mut self,
        keep: &[bool],
        keep_symbols: &[bool],
    ) -> Result<Renumbering, EditError> {
        let sections = numbering(keep, SectionId);
        let symbols = numbering(keep_symbols, SymbolId);
        self.check_references(keep, keep_symbols)?;
        let cputype = self.header.cputype;
        // The address ranges removed, for the link-edit data.
        let removed: Vec<(u64, u64)> = self
            .sections()
            .zip(keep)
            .filter(|(_, k)| !**k)
            .map(|(s, _)| (s.addr, s.addr.saturating_add(s.size())))
            .collect();
        let symbols_change = keep_symbols.iter().any(|k| !k);
        if !removed.is_empty() {
            let mut index = 0usize;
            for c in &mut self.commands {
                if let crate::Command::Segment(seg) = c {
                    let old = core::mem::take(&mut seg.sections);
                    for s in old {
                        let kept = keep[index];
                        index += 1;
                        if kept {
                            seg.sections.push(s);
                        }
                    }
                }
            }
        }
        let section_number = |ordinal: u32| -> u32 {
            SectionId::from_number(ordinal)
                .and_then(|id| sections.get(id.index()).copied().flatten())
                .map_or(0, SectionId::number)
        };
        for s in self.sections_mut() {
            for r in &mut s.relocations {
                if !removed.is_empty() && relocation::names_section(cputype, r) {
                    r.symbolnum = section_number(r.symbolnum);
                } else if symbols_change && r.value.is_none() && r.external {
                    r.symbolnum = symbols
                        .get(r.symbolnum as usize)
                        .copied()
                        .flatten()
                        .map_or(0, |id| id.0);
                }
            }
        }
        if symbols_change {
            let mut k = 0;
            self.symbols.retain(|_| {
                k += 1;
                keep_symbols[k - 1]
            });
            for i in &mut self.indirect_symbols {
                if names_symbol(*i) {
                    *i = symbols
                        .get(*i as usize)
                        .copied()
                        .flatten()
                        .map_or(indirect_symbol::INDIRECT_SYMBOL_LOCAL, |id| id.0);
                }
            }
        }
        if !removed.is_empty() {
            for sym in &mut self.symbols {
                if section_of(sym).is_some() {
                    sym.n_sect = u8::try_from(section_number(u32::from(sym.n_sect)))
                        .unwrap_or(nlist::NO_SECT);
                }
            }
            let gone = |a: u64| removed.iter().any(|&(lo, hi)| a >= lo && a < hi);
            self.edit_linkedit(|a| if gone(a) { None } else { Some(a) });
        }
        if symbols_change {
            self.update_dysymtab();
        }
        self.forget_layout();
        Ok(Renumbering { sections, symbols })
    }

    /// Checks that nothing kept refers to something removed.
    fn check_references(&self, keep: &[bool], keep_symbols: &[bool]) -> Result<(), EditError> {
        let cputype = self.header.cputype;
        let removed_symbol = |i: u32| keep_symbols.get(i as usize) == Some(&false);
        let removed_section = |id: SectionId| keep.get(id.index()) == Some(&false);
        for (i, s) in self.sections().enumerate() {
            if !keep[i] {
                continue;
            }
            let section = SectionId(i as u32);
            for r in &s.relocations {
                if r.value.is_none() && r.external && removed_symbol(r.symbolnum) {
                    return Err(EditError::SectionRefersToRemovedSymbol {
                        section,
                        symbol: SymbolId(r.symbolnum),
                    });
                }
                if relocation::names_section(cputype, r)
                    && let Some(target) = SectionId::from_number(r.symbolnum)
                    && removed_section(target)
                {
                    return Err(EditError::SectionRefersToRemovedSection { section, target });
                }
            }
        }
        for (i, s) in self.symbols.iter().enumerate() {
            if keep_symbols[i]
                && let Some(section) = section_of(s)
                && removed_section(section)
            {
                return Err(EditError::SymbolInRemovedSection {
                    symbol: SymbolId(i as u32),
                    section,
                });
            }
        }
        for (entry, &i) in self.indirect_symbols.iter().enumerate() {
            if names_symbol(i) && removed_symbol(i) {
                return Err(EditError::IndirectSymbolRemoved {
                    entry: entry as u32,
                    symbol: SymbolId(i),
                });
            }
        }
        Ok(())
    }

    /// Puts the symbols in `order` (each old symbol once), renumbering
    /// every reference to them and the dynamic symbol table's ranges.
    pub fn reorder_symbols(&mut self, order: &[SymbolId]) -> Result<Renumbering, EditError> {
        let mut map: Vec<Option<SymbolId>> = vec![None; self.symbols.len()];
        if order.len() != map.len() {
            return Err(EditError::NotAnOrder);
        }
        for (new, &old) in order.iter().enumerate() {
            match map.get_mut(old.index()) {
                Some(slot @ None) => *slot = Some(SymbolId(new as u32)),
                _ => return Err(EditError::NotAnOrder),
            }
        }
        let sections = (0..self.section_count() as u32)
            .map(|i| Some(SectionId(i)))
            .collect();
        if order.iter().enumerate().all(|(i, s)| s.index() == i) {
            self.update_dysymtab();
            return Ok(Renumbering {
                sections,
                symbols: map,
            });
        }
        let mut old: Vec<Option<Symbol<'a>>> = core::mem::take(&mut self.symbols)
            .into_iter()
            .map(Some)
            .collect();
        self.symbols = order
            .iter()
            .filter_map(|&o| old[o.index()].take())
            .collect();
        self.renumber_symbols(&map);
        self.update_dysymtab();
        self.forget_layout();
        Ok(Renumbering {
            sections,
            symbols: map,
        })
    }

    /// Puts the symbols in LLVM's order: the locals as they are, then the
    /// external definitions and then the undefined symbols, each sorted by
    /// name; renumbers every reference and the dynamic symbol table's
    /// ranges.
    pub fn sort_symbols(&mut self) -> Renumbering {
        let mut order: Vec<SymbolId> = (0..self.symbols.len() as u32).map(SymbolId).collect();
        let symbols = &self.symbols;
        order.sort_by(|&a, &b| {
            let (x, y) = (&symbols[a.index()], &symbols[b.index()]);
            x.class().cmp(&y.class()).then_with(|| {
                if x.class() == SymbolClass::Local {
                    a.cmp(&b)
                } else {
                    x.name.cmp(&y.name).then(a.cmp(&b))
                }
            })
        });
        self.reorder_symbols(&order)
            .expect("a sort is an order of the symbols")
    }

    /// Renumbers every reference to the symbols by `map` (each old index's
    /// new one, every reference's there): external relocations'
    /// `r_symbolnum` and indirect symbols.
    fn renumber_symbols(&mut self, map: &[Option<SymbolId>]) {
        let renumber = |i: u32| map.get(i as usize).copied().flatten();
        for s in self.sections_mut() {
            for r in &mut s.relocations {
                if r.value.is_none() && r.external {
                    r.symbolnum = renumber(r.symbolnum).map_or(0, |id| id.0);
                }
            }
        }
        for i in &mut self.indirect_symbols {
            if names_symbol(*i) {
                *i = renumber(*i).map_or(indirect_symbol::INDIRECT_SYMBOL_LOCAL, |id| id.0);
            }
        }
    }
}
