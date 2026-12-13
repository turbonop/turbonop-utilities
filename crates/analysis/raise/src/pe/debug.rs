//! What raising an image reads from its PDB.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use turbonop_codeview::symbols::Symbol;
use turbonop_pdb::Pdb;
use turbonop_pdb::fixup::Fixup;

/// What raising an image reads from its PDB: the FIXUP stream, the
/// section contributions, the modules' names, and the symbols.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Debug<'a> {
    /// The FIXUP stream's records, in the stream's order; `None` if the
    /// PDB has no FIXUP stream (the image wasn't linked with
    /// `/DEBUGTYPE:FIXUP`).
    pub fixups: Option<Vec<Fixup>>,
    /// The section contributions, in the DBI's order.
    pub contributions: Vec<Contribution>,
    /// Each module's name, by index.
    pub modules: Vec<Cow<'a, [u8]>>,
    /// The publics, then the globals' data, then each module's procedures
    /// and data.
    pub symbols: Vec<DebugSymbol<'a>>,
    /// The PDB's machine (the DBI's).
    pub machine: u16,
}

/// One section contribution: an object's section, as the linker placed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Contribution {
    /// Its output section, from 1.
    pub section: u16,
    /// Its offset there.
    pub offset: u32,
    /// Its size.
    pub size: u32,
    /// Its object section's characteristics.
    pub characteristics: u32,
    /// Its module, by index.
    pub module: u16,
}

/// A symbol of the PDB with an address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebugSymbol<'a> {
    /// Its name.
    pub name: Cow<'a, [u8]>,
    /// Its section, from 1 (0: an absolute value).
    pub section: u16,
    /// Its offset there.
    pub offset: u32,
    /// What it is.
    pub kind: DebugSymbolKind,
}

/// What a symbol of a PDB is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DebugSymbolKind {
    /// A public (`S_PUB32`).
    Public {
        /// Its flags (code, function, managed, MSIL).
        flags: u32,
    },
    /// A procedure (`S_GPROC32`, `S_LPROC32`).
    Procedure {
        /// Global, not local.
        global: bool,
    },
    /// Data (`S_GDATA32`, `S_LDATA32`, and their thread-local forms).
    Data {
        /// Global, not local.
        global: bool,
        /// Thread-local.
        thread: bool,
    },
}

impl<'a> Debug<'a> {
    /// Reads `pdb`: its FIXUP stream, contributions, modules, and symbols
    /// (each module's in parallel).
    ///
    /// # Errors
    ///
    /// The PDB's DBI stream, FIXUP stream, contributions, publics, or
    /// globals don't read.
    pub fn read(pdb: &'a Pdb<'_>) -> Result<Self, turbonop_core::Error> {
        let dbi = pdb.dbi()?;
        let fixups = pdb.fixups()?;
        let contributions = dbi
            .section_contribs()?
            .iter()
            .filter_map(|c| {
                Some(Contribution {
                    section: c.section.get(),
                    offset: u32::try_from(c.offset.get()).ok()?,
                    size: u32::try_from(c.size.get()).ok()?,
                    characteristics: c.characteristics.get(),
                    module: c.module_index.get(),
                })
            })
            .collect();
        let modules: Vec<Cow<'a, [u8]>> = dbi
            .modules()
            .iter()
            .map(|m| Cow::Owned(m.name.to_vec()))
            .collect();

        let mut symbols = Vec::new();
        let records = pdb.symbol_records();
        for at in pdb.publics()?.address_map() {
            if let Some(Ok(Symbol::Public {
                flags,
                offset,
                segment,
                name,
            })) = turbonop_pdb::gsi::symbol_at(records, at.get()).map(|r| r.parse())
            {
                symbols.push(DebugSymbol {
                    name: Cow::Borrowed(name),
                    section: segment,
                    offset,
                    kind: DebugSymbolKind::Public { flags },
                });
            }
        }
        for h in pdb.globals()?.records() {
            let Some(at) = u32::try_from(h.offset.get())
                .ok()
                .and_then(|o| o.checked_sub(1))
            else {
                continue;
            };
            if let Some(Ok(symbol)) = turbonop_pdb::gsi::symbol_at(records, at).map(|r| r.parse())
                && let Some(s) = addressed(symbol, Cow::Borrowed)
            {
                symbols.push(s);
            }
        }
        // Each module's procedures and data, in parallel.
        let per_module = turbonop_par::map_balanced(dbi.modules(), 2, |m| {
            let Ok(Some(stream)) = pdb.module_stream(m) else {
                return Vec::new();
            };
            stream
                .symbols()
                .filter_map(|r| addressed(r.parse().ok()?, |name| Cow::Owned(name.to_vec())))
                .collect::<Vec<_>>()
        });
        for s in per_module {
            symbols.extend(s);
        }
        Ok(Debug {
            fixups,
            contributions,
            modules,
            symbols,
            machine: dbi.machine(),
        })
    }
}

/// `symbol`, if it is a procedure or data with an address.
fn addressed<'a, 'r>(
    symbol: Symbol<'r>,
    name: impl Fn(&'r [u8]) -> Cow<'a, [u8]>,
) -> Option<DebugSymbol<'a>> {
    let (kind, section, offset, n) = match symbol {
        Symbol::Procedure {
            global,
            offset,
            segment,
            name,
            ..
        } => (DebugSymbolKind::Procedure { global }, segment, offset, name),
        Symbol::Data {
            global,
            thread,
            offset,
            segment,
            name,
            ..
        } => (
            DebugSymbolKind::Data { global, thread },
            segment,
            offset,
            name,
        ),
        _ => return None,
    };
    Some(DebugSymbol {
        name: name(n),
        section,
        offset,
        kind,
    })
}
