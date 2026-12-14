//! Editing: removing sections and symbols, and putting the symbols in
//! another order, with every reference to them renumbered.
//!
//! The rules are the COFF and Mach-O models' (`turbonop-coff-object`'s and
//! `turbonop-macho-object`'s `edit`):
//!
//! - A removed section takes with it the symbols defined in it, and its
//!   relocations (here, the relocation sections that apply to it), whatever
//!   the caller's choice for them.
//! - Something that stays never refers to something that goes: such an
//!   edit is refused ([`EditError`]), and the object is unchanged. A kept
//!   symbol defined in a removed section, a relocation or a group naming a
//!   removed symbol, a link or info naming a removed section, a section of
//!   a removed group: each is refused. (To keep a symbol of a removed
//!   section, make it undefined first.)
//! - A group loses its removed members.
//! - Section 0 and symbol 0 always stay.
//!
//! References are renumbered where the model holds them: section links and
//! infos (of `SHF_INFO_LINK` sections and relocation sections), groups'
//! members and signatures, symbols' sections, relocations' symbols, and
//! `e_shstrndx`. What it can't see: references inside bytes (`.debug_*`
//! sections name their sections only through relocations, which are
//! renumbered; `.llvm_addrsig` holds symbol indexes, which
//! [`Renumbering::symbol`] maps).
//!
//! A structural edit forgets the layout the object was read with (see
//! [`Object::forget_layout`]).

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use turbonop_elf::{SymbolBinding, section_flags, section_index};

use crate::{Data, Object, Relocation, Section, Symbol};

/// A section's index in [`Object::sections`], which is its section header
/// index (section 0 is the null section).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SectionId(pub u32);

impl SectionId {
    /// The number the format's symbols and links use: the section header
    /// index.
    pub const fn number(self) -> u32 {
        self.0
    }

    /// The section numbered `number`, or `None` for 0 (no section).
    pub const fn from_number(number: u32) -> Option<Self> {
        match number {
            0 => None,
            n => Some(Self(n)),
        }
    }

    /// The position as an index.
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// A symbol's index in the symbol table (symbol 0 is the null symbol), as
/// relocations name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SymbolId(pub u32);

impl SymbolId {
    /// The position as an index.
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Why an edit was refused: something that stays refers to something that
/// goes (or the order asked for isn't one). The object is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditError {
    /// A symbol that stays is defined in a section that goes.
    SymbolInRemovedSection {
        /// The symbol.
        symbol: SymbolId,
        /// Its section.
        section: SectionId,
    },
    /// A section that stays (a relocation section's entry, a group's
    /// signature) names a symbol that goes.
    SectionRefersToRemovedSymbol {
        /// The section.
        section: SectionId,
        /// The symbol.
        symbol: SymbolId,
    },
    /// A section that stays names, in its `sh_link` or `sh_info`, a section
    /// that goes.
    SectionRefersToRemovedSection {
        /// The section.
        section: SectionId,
        /// The section it names.
        target: SectionId,
    },
    /// A section that stays is a member of a group that goes.
    SectionInRemovedGroup {
        /// The section.
        section: SectionId,
        /// Its group.
        group: SectionId,
    },
    /// The order given isn't every symbol once (symbol 0 first).
    NotAnOrder,
}

impl fmt::Display for EditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EditError::SymbolInRemovedSection { symbol, section } => write!(
                f,
                "symbol {} is defined in section {}, which is removed",
                symbol.0, section.0
            ),
            EditError::SectionRefersToRemovedSymbol { section, symbol } => write!(
                f,
                "section {} refers to symbol {}, which is removed",
                section.0, symbol.0
            ),
            EditError::SectionRefersToRemovedSection { section, target } => write!(
                f,
                "section {} refers to section {}, which is removed",
                section.0, target.0
            ),
            EditError::SectionInRemovedGroup { section, group } => write!(
                f,
                "section {} is a member of group {}, which is removed",
                section.0, group.0
            ),
            EditError::NotAnOrder => f.write_str("not an order of the symbols"),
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

    /// The renumbering of nothing: every section and symbol where it was.
    fn identity(sections: usize, symbols: usize) -> Self {
        Self {
            sections: (0..sections as u32).map(|i| Some(SectionId(i))).collect(),
            symbols: (0..symbols as u32).map(|i| Some(SymbolId(i))).collect(),
        }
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

impl<'a> Object<'a> {
    /// The section `id`, if there is one.
    pub fn section(&self, id: SectionId) -> Option<&Section<'a>> {
        self.sections.get(id.index())
    }

    /// The section `id`, mutably.
    pub fn section_mut(&mut self, id: SectionId) -> Option<&mut Section<'a>> {
        self.sections.get_mut(id.index())
    }

    /// The symbol `id` of the symbol table, if there is one.
    pub fn symbol(&self, id: SymbolId) -> Option<&Symbol<'a>> {
        self.symbols().get(id.index())
    }

    /// Removes the sections for which `keep_section` is false and the
    /// symbols (of the symbol table) for which `keep_symbol` is false,
    /// renumbering the rest and every reference to them (see the module's
    /// rules: section 0 and symbol 0 stay, a removed section's relocation
    /// sections go with it). Sets the symbol table's `sh_info` (its first
    /// global) from the bindings.
    ///
    /// Refused, with the object unchanged, if something that stays refers
    /// to something that goes. (A symbol removed with its section, such as
    /// a section's own symbol, is no such reference.)
    pub fn retain(
        &mut self,
        mut keep_section: impl FnMut(SectionId, &Section<'a>) -> bool,
        mut keep_symbol: impl FnMut(SymbolId, &Symbol<'a>) -> bool,
    ) -> Result<Renumbering, EditError> {
        let keep: Vec<bool> = self
            .sections
            .iter()
            .enumerate()
            .map(|(i, s)| keep_section(SectionId(i as u32), s))
            .collect();
        let keep_symbols: Vec<bool> = self
            .symbols()
            .iter()
            .enumerate()
            .map(|(i, s)| keep_symbol(SymbolId(i as u32), s))
            .collect();
        self.retain_as(keep, keep_symbols)
    }

    /// Removes the sections for which `remove` is true, with the symbols
    /// defined in them and their relocation sections (see
    /// [`retain`](Self::retain)).
    pub fn remove_sections(
        &mut self,
        mut remove: impl FnMut(SectionId, &Section<'a>) -> bool,
    ) -> Result<Renumbering, EditError> {
        let mut keep: Vec<bool> = self
            .sections
            .iter()
            .enumerate()
            .map(|(i, s)| !remove(SectionId(i as u32), s))
            .collect();
        self.with_relocation_sections(&mut keep);
        let keep_symbols: Vec<bool> = self
            .symbols()
            .iter()
            .map(|s| !(s.in_section() && keep.get(s.shndx as usize) == Some(&false)))
            .collect();
        self.retain_as(keep, keep_symbols)
    }

    /// Removes the symbols of the symbol table for which `remove` is true
    /// (see [`retain`](Self::retain)).
    pub fn remove_symbols(
        &mut self,
        mut remove: impl FnMut(SymbolId, &Symbol<'a>) -> bool,
    ) -> Result<Renumbering, EditError> {
        let keep = vec![true; self.sections.len()];
        let keep_symbols: Vec<bool> = self
            .symbols()
            .iter()
            .enumerate()
            .map(|(i, s)| !remove(SymbolId(i as u32), s))
            .collect();
        self.retain_as(keep, keep_symbols)
    }

    /// Marks for removal the relocation sections of the sections `keep`
    /// removes.
    fn with_relocation_sections(&self, keep: &mut [bool]) {
        for (i, s) in self.sections.iter().enumerate() {
            if s.is_relocations() && s.info != 0 && keep.get(s.info as usize) == Some(&false) {
                keep[i] = false;
            }
        }
    }

    /// [`retain`](Self::retain), by each section's and symbol's verdict.
    fn retain_as(
        &mut self,
        mut keep: Vec<bool>,
        mut keep_symbols: Vec<bool>,
    ) -> Result<Renumbering, EditError> {
        if let Some(k) = keep.first_mut() {
            *k = true;
        }
        if let Some(k) = keep_symbols.first_mut() {
            *k = true;
        }
        self.with_relocation_sections(&mut keep);
        let symtab = self.symtab();
        let sections = numbering(&keep, SectionId);
        let symbols = numbering(&keep_symbols, SymbolId);
        self.check_references(&keep, &keep_symbols, symtab)?;
        // The relocations last: renumbered in place, and put back as they
        // were if one names a removed symbol.
        if let Some(t) = symtab
            && keep[t.index()]
        {
            self.renumber_relocations(t, &keep, &symbols)?;
        }

        // Nothing refused: the sections, then the symbols.
        let renumber = |i: u32| sections.get(i as usize).copied().flatten();
        let old = core::mem::take(&mut self.sections);
        self.sections.reserve(sections.iter().flatten().count());
        for (i, mut s) in old.into_iter().enumerate() {
            if !keep[i] {
                continue;
            }
            let of_symtab = symtab.is_some_and(|t| s.link == t.0);
            if s.link != 0 {
                s.link = renumber(s.link).map_or(0, |id| id.0);
            }
            let info_is_section = s.flags & section_flags::INFO_LINK != 0 || s.is_relocations();
            if info_is_section && s.info != 0 {
                s.info = renumber(s.info).map_or(0, |id| id.0);
            }
            match &mut s.data {
                Data::Group(g) => {
                    g.members = g.members.iter().filter_map(|&m| renumber(m.0)).collect();
                    if of_symtab && s.info != 0 {
                        // (Checked above: the signature stays.)
                        s.info = symbols
                            .get(s.info as usize)
                            .copied()
                            .flatten()
                            .map_or(0, |id| id.0);
                    }
                }
                Data::Symbols(syms) => {
                    if Some(SectionId(i as u32)) == symtab {
                        let mut k = 0;
                        syms.retain(|_| {
                            k += 1;
                            keep_symbols[k - 1]
                        });
                    }
                    for sym in syms.iter_mut() {
                        if sym.in_section() {
                            // (The symbol table's are checked above; another
                            // table's lose their removed sections.)
                            match renumber(sym.shndx) {
                                Some(id) => sym.set_section(id),
                                None => sym.set_special(section_index::UNDEF),
                            }
                        }
                    }
                }
                _ => {}
            }
            self.sections.push(s);
        }
        self.shstrndx = renumber(self.shstrndx).map_or(0, |id| id.0);
        if let Some(t) = symtab.and_then(|t| renumber(t.0)) {
            self.set_first_global(t);
        }
        self.original = None;
        Ok(Renumbering { sections, symbols })
    }

    /// Puts the symbols of the symbol table in `order` (each old symbol
    /// once, symbol 0 first), renumbering every reference to them, and sets
    /// the table's `sh_info` (its first global) from the bindings.
    pub fn reorder_symbols(&mut self, order: &[SymbolId]) -> Result<Renumbering, EditError> {
        let n = self.sections.len();
        let Some(t) = self.symtab() else {
            return if order.is_empty() {
                Ok(Renumbering::identity(n, 0))
            } else {
                Err(EditError::NotAnOrder)
            };
        };
        let count = self.symbols().len();
        let mut map: Vec<Option<SymbolId>> = vec![None; count];
        if order.len() != count || order.first().is_some_and(|s| s.0 != 0) {
            return Err(EditError::NotAnOrder);
        }
        for (new, &old) in order.iter().enumerate() {
            match map.get_mut(old.index()) {
                Some(slot @ None) => *slot = Some(SymbolId(new as u32)),
                _ => return Err(EditError::NotAnOrder),
            }
        }
        let mut renumbering = Renumbering::identity(n, 0);
        if order.iter().enumerate().all(|(i, s)| s.index() == i) {
            renumbering.symbols = map;
            return Ok(renumbering);
        }
        if let Data::Symbols(table) = &mut self.sections[t.index()].data {
            let mut slots: Vec<Option<Symbol<'a>>> =
                core::mem::take(table).into_iter().map(Some).collect();
            *table = order
                .iter()
                .filter_map(|&i| slots[i.index()].take())
                .collect();
        }
        self.renumber_symbols(t, &map);
        self.set_first_global(t);
        self.original = None;
        renumbering.symbols = map;
        Ok(renumbering)
    }

    /// Sets symbol table `t`'s `sh_info` from its symbols' bindings: the
    /// index of its first global (or its length).
    fn set_first_global(&mut self, t: SectionId) {
        let s = &mut self.sections[t.index()];
        if let Data::Symbols(symbols) = &s.data {
            let first_global = symbols
                .iter()
                .position(|s| s.bind() != SymbolBinding::LOCAL)
                .unwrap_or(symbols.len());
            s.info = u32::try_from(first_global).unwrap_or(u32::MAX);
        }
    }

    /// Checks that nothing kept refers to something removed, but the
    /// relocations (see [`renumber_relocations`](Self::renumber_relocations)).
    fn check_references(
        &self,
        keep: &[bool],
        keep_symbols: &[bool],
        symtab: Option<SectionId>,
    ) -> Result<(), EditError> {
        let removed = |i: u32| keep.get(i as usize) == Some(&false);
        for (i, s) in self.sections.iter().enumerate() {
            let section = SectionId(i as u32);
            match &s.data {
                Data::Group(g) if !keep[i] => {
                    if let Some(&m) = g.members.iter().find(|m| !removed(m.0)) {
                        return Err(EditError::SectionInRemovedGroup {
                            section: m,
                            group: section,
                        });
                    }
                }
                Data::Group(_)
                    if symtab.is_some_and(|t| s.link == t.0)
                        && keep_symbols.get(s.info as usize) == Some(&false) =>
                {
                    return Err(EditError::SectionRefersToRemovedSymbol {
                        section,
                        symbol: SymbolId(s.info),
                    });
                }
                _ => {}
            }
            if !keep[i] {
                continue;
            }
            let info_is_section = s.flags & section_flags::INFO_LINK != 0 || s.is_relocations();
            for target in [Some(s.link), info_is_section.then_some(s.info)]
                .into_iter()
                .flatten()
            {
                if target != 0 && removed(target) {
                    return Err(EditError::SectionRefersToRemovedSection {
                        section,
                        target: SectionId(target),
                    });
                }
            }
        }
        if let Some(t) = symtab
            && keep[t.index()]
        {
            for (i, s) in self.symbols().iter().enumerate() {
                if keep_symbols[i] && s.in_section() && removed(s.shndx) {
                    return Err(EditError::SymbolInRemovedSection {
                        symbol: SymbolId(i as u32),
                        section: SectionId(s.shndx),
                    });
                }
            }
        }
        Ok(())
    }

    /// Renumbers the symbols the kept relocation sections of symbol table
    /// `t` name by `symbols`; if one names a removed symbol, puts every
    /// entry back as it was and says which.
    fn renumber_relocations(
        &mut self,
        t: SectionId,
        keep: &[bool],
        symbols: &[Option<SymbolId>],
    ) -> Result<(), EditError> {
        let probe = self.probe();
        let renumber = |info: u64| -> Option<u64> {
            let mut r = Relocation {
                offset: 0,
                info,
                addend: 0,
            };
            let sym = probe.relocation_symbol(r);
            let new = symbols.get(sym.index()).copied().flatten()?;
            if new != sym {
                probe.set_relocation_symbol(&mut r, new);
            }
            Some(r.info)
        };
        // (Each section done: what it was, if borrowed, and how many of its
        // entries were changed.)
        let mut done: Vec<(usize, Option<crate::Relocations<'a>>, usize)> = Vec::new();
        let mut failed = None;
        for (i, s) in self.sections.iter_mut().enumerate() {
            if !keep[i] || s.link != t.0 {
                continue;
            }
            let Data::Relocations(rs) = &mut s.data else {
                continue;
            };
            let saved = rs.is_as_read().then(|| rs.clone());
            match rs.try_map_info(renumber) {
                Ok(()) => done.push((i, saved, rs.len())),
                Err((changed, at)) => {
                    let symbol = rs
                        .get(at)
                        .map_or(SymbolId(0), |r| probe.relocation_symbol(r));
                    done.push((i, saved, changed));
                    failed = Some((i, symbol));
                    break;
                }
            }
        }
        let Some((section, symbol)) = failed else {
            return Ok(());
        };
        // Put back: what was borrowed as it was, the rest by the inverse.
        let mut inverse: Vec<SymbolId> = vec![SymbolId(0); symbols.len()];
        for (old, new) in symbols.iter().enumerate() {
            if let Some(new) = new {
                inverse[new.index()] = SymbolId(old as u32);
            }
        }
        for (i, saved, k) in done {
            let Data::Relocations(rs) = &mut self.sections[i].data else {
                continue;
            };
            match saved {
                Some(was) => *rs = was,
                None => rs.map_info_prefix(k, |info| {
                    let mut r = Relocation {
                        offset: 0,
                        info,
                        addend: 0,
                    };
                    let sym = probe.relocation_symbol(r);
                    probe.set_relocation_symbol(&mut r, inverse[sym.index()]);
                    r.info
                }),
            }
        }
        Err(EditError::SectionRefersToRemovedSymbol {
            section: SectionId(section as u32),
            symbol,
        })
    }

    /// Renumbers every reference to the symbols of table `t` by `map` (each
    /// old index's new one, every reference's there).
    fn renumber_symbols(&mut self, t: SectionId, map: &[Option<SymbolId>]) {
        let renumber = |i: SymbolId| map.get(i.index()).copied().flatten().unwrap_or(SymbolId(0));
        let probe = self.probe();
        for s in &mut self.sections {
            if s.link != t.0 {
                continue;
            }
            match &mut s.data {
                Data::Relocations(rs) => rs.map_info(|info| {
                    let mut r = Relocation {
                        offset: 0,
                        info,
                        addend: 0,
                    };
                    let sym = probe.relocation_symbol(r);
                    probe.set_relocation_symbol(&mut r, renumber(sym));
                    r.info
                }),
                Data::Group(_) => s.info = renumber(SymbolId(s.info)).0,
                _ => {}
            }
        }
    }

    /// An object of this one's header and nothing else, which encodes and
    /// decodes `r_info` as this one does.
    fn probe(&self) -> Object<'static> {
        Object {
            header: self.header,
            sections: Vec::new(),
            shstrndx: 0,
            original: None,
        }
    }
}
