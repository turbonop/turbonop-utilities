//! What types own in an image: their code (member functions, and the
//! lambdas in them) and data (static members, vtables, RTTI).

use std::path::Path;
use std::sync::Arc;

use serde::Serialize;
use turbonop_debuginfo::DebugInfo;
use turbonop_debuginfo::layout::Layout;
use turbonop_program::classes::{self, Classes};
use turbonop_program::{Opened, cache};
use turbonop_program_model::symbols::SymbolKind;

use super::catalog::Catalog;
use super::names::short_name;
use crate::{Address, Error, Session};

/// What a type owns.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Owned {
    /// Bytes of code.
    pub code_size: u64,
    /// Bytes of data.
    pub data_size: u64,
    /// How many functions.
    pub function_count: usize,
    /// Its symbols, largest first.
    pub symbols: Vec<OwnedSymbol>,
    /// The methods it declares that have no code in the binary, by name:
    /// inlined wherever they are called, or never called and removed.
    pub absent: Vec<String>,
}

/// One symbol a type owns.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnedSymbol {
    /// Its name.
    pub name: String,
    /// Its kind (`Function`).
    pub kind: &'static str,
    /// Its address, relative to the image's start.
    pub rva: Address,
    /// Its bytes in the file.
    pub file: u64,
    /// Its bytes in memory.
    pub vm: u64,
    /// Whether the linker folded it into another (it has no bytes of its
    /// own).
    pub folded: bool,
    /// Whether it is code.
    pub is_code: bool,
}

/// What each type of a catalog owns, by its index there.
pub(super) struct AllOwned(pub(super) Vec<Option<Owned>>);

impl AllOwned {
    /// What `layout`, one of `all`, owns.
    pub(super) fn of(&self, classes: &Classes, all: &Catalog, layout: &Layout) -> Owned {
        let at = all.iter().position(|l| l.ty == layout.ty);
        let owned = at.and_then(|i| self.0.get(i)).and_then(Option::as_ref);
        let mut owned = owned.cloned().unwrap_or_default();
        owned.absent = absent_methods(classes, layout, &owned.symbols);
        owned
    }
}

/// An image's symbols, for what each type owns: found when first asked for.
pub(super) struct Code<'a> {
    /// None, for debug information without its image.
    opened: Option<&'a Opened>,
    files: Vec<&'a Path>,
}

impl<'a> Code<'a> {
    pub(super) fn new(opened: Option<&'a Opened>, files: Vec<&'a Path>) -> Self {
        Self { opened, files }
    }

    /// The classes `debug`, its debug information, defines.
    pub(super) fn classes(&self, session: &Session, debug: &DebugInfo<'_>) -> Arc<Classes> {
        classes::classes(debug, &self.files, session.slice()).unwrap_or_default()
    }

    /// What each type of `all` owns (made once per image, and kept as the
    /// catalog is).
    pub(super) fn get(&self, session: &Session, all: &Catalog) -> Result<Arc<AllOwned>, Error> {
        session.check()?;
        let opened = self.opened.ok_or_else(|| {
            Error::NotFound(
                "what types' code is needs the image, not its debug information alone".into(),
            )
        })?;
        Ok(cache::remember(
            &self.files,
            session.slice(),
            "type code",
            || {
                let program = opened.program()?;
                Ok::<_, turbonop_program::Error>(all_owned(program.symbols()?, all))
            },
        )?)
    }
}

/// What of `symbols` each type of `all` owns.
fn all_owned(symbols: &[turbonop_program_model::symbols::Symbol], all: &Catalog) -> AllOwned {
    // (As the symbols' names spell them.)
    let names: Vec<&str> = all.iter().map(Layout::recorded_name).collect();
    let mut owned: Vec<Option<Owned>> = vec![None; all.len()];
    for (t, o) in turbonop_program_model::members::by_type(symbols, &names) {
        let mut mine: Vec<OwnedSymbol> = o
            .symbols
            .iter()
            .filter_map(|&i| symbols.get(i as usize))
            .map(|s| OwnedSymbol {
                name: s.name.clone(),
                kind: s.kind.label(),
                rva: Address(s.addr),
                file: s.size.file,
                vm: s.size.vm,
                folded: s.folded,
                is_code: matches!(
                    s.kind,
                    SymbolKind::Function
                        | SymbolKind::PrimaryBlock
                        | SymbolKind::SeparatedBlock
                        | SymbolKind::Thunk
                ),
            })
            .collect();
        mine.sort_by(|a, b| {
            b.file
                .max(b.vm)
                .cmp(&a.file.max(a.vm))
                .then_with(|| a.name.cmp(&b.name))
        });
        if let Some(slot) = owned.get_mut(t as usize) {
            *slot = Some(Owned {
                code_size: o.code.file.max(o.code.vm),
                data_size: o.data.file.max(o.data.vm),
                function_count: o.functions,
                symbols: mine,
                absent: Vec::new(),
            });
        }
    }
    AllOwned(owned)
}

/// The methods `layout` declares that have no code among `present`.
fn absent_methods(classes: &Classes, layout: &Layout, present: &[OwnedSymbol]) -> Vec<String> {
    let Some(class) = classes.of_type(layout.ty, &layout.name) else {
        return Vec::new();
    };
    let present: std::collections::HashSet<&str> = present
        .iter()
        .filter(|s| s.is_code)
        .map(|s| short_name(&s.name))
        .collect();
    let mut absent: Vec<String> = class
        .methods
        .iter()
        .map(|m| m.name.clone())
        // (Not the compiler's own helpers, which MSVC declares as methods:
        // `__vecDelDtor`, `__local_vftable_ctor_closure`, ...)
        .filter(|n| !n.starts_with("__") && !present.contains(n.as_str()))
        .collect();
    absent.sort();
    absent.dedup();
    absent
}
