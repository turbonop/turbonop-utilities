//! Files of LLVM bitcode: their symbols, from what they say of themselves
//! ([`turbonop_debuginfo::bitcode_backend`]). Their model is made as any
//! file's is, from each part's module or compile unit.
//!
//! Sizes are what the IR takes in the file, not what machine code will.
//! Every byte is one symbol's:
//!
//! - a function's block, as the function;
//! - a variable's initial value, as the variable (or the string literal);
//! - an alias's record, as the alias, and that of what the module only
//!   declares, as that (or `[declaration] <its name>`, if another module of
//!   the file defines it);
//! - what else is only one function's, variable's, or alias's (its record,
//!   its name, its attachments), as `[metadata] <its name>`;
//! - and what is no one's by what it is: `[types]`.

use turbonop_debuginfo::bitcode_backend::{BitcodeInfo, Object, ObjectKind, Owner};

use crate::Size;
use crate::symbols::{Symbol, SymbolKind};

/// The symbols of a file of bitcode.
pub fn symbols(info: &BitcodeInfo<'_>) -> Vec<Symbol> {
    let contents = info.contents();
    let mut out: Vec<Symbol> = Vec::with_capacity(contents.parts.len());
    let open = contents
        .objects
        .iter()
        .filter(|o| o.is_defined && !o.is_local);
    let defined: std::collections::HashSet<&str> = open.map(|o| o.linkage_name.as_str()).collect();
    for p in &contents.parts {
        let object = |o: u32| &contents.objects[o as usize];
        let (kind, name) = match p.owner {
            Owner::Object(o) if object(o).is_defined => of(object(o)),
            Owner::Object(o) => {
                let o = object(o);
                let name = match defined.contains(o.linkage_name.as_str()) {
                    true => format!("[declaration] {}", o.name),
                    false => o.name.clone(),
                };
                (SymbolKind::Declaration, name)
            }
            Owner::Rest(o) => (
                SymbolKind::BitcodeMetadata,
                format!("[metadata] {}", of(object(o)).1),
            ),
            Owner::Table(t) => (SymbolKind::BitcodeTable, t.name().to_string()),
        };
        let file_static = match p.owner {
            Owner::Object(o) => kind == SymbolKind::Data && object(o).is_local,
            _ => false,
        };
        out.push(Symbol {
            addr: p.addr,
            size: Size::new(p.size, p.size),
            kind,
            folded: false,
            name,
            compiland: info.compiland(p.owner),
            file_static,
        });
    }
    out
}

/// What `o` is, and its name.
fn of(o: &Object) -> (SymbolKind, String) {
    let kind = match o.kind {
        ObjectKind::Function => SymbolKind::Function,
        ObjectKind::Variable => SymbolKind::Data,
        ObjectKind::Alias | ObjectKind::IFunc => SymbolKind::Alias,
    };
    match &o.text {
        Some(text) => (SymbolKind::String, crate::symbols::literal_name(text, 1)),
        None => (kind, o.name.clone()),
    }
}

/// The function that `name` names, of a file of bitcode: all of its name (as
/// its source has it, or as linkers do), or that without its parameters, or
/// just the end of it (`Circle::area`, `area`). One defined, if one is.
///
/// # Errors
///
/// If none has the name, or several do: which.
pub fn function_named<'i>(info: &'i BitcodeInfo<'_>, name: &str) -> Result<&'i Object, String> {
    let functions = info.contents().objects.iter();
    let functions = functions.filter(|o| o.kind == ObjectKind::Function);
    let bare = |o: &'i Object| match o.name.strip_suffix(')') {
        // (The parameters, not `operator()`'s name.)
        Some(_) => o.name.split_once('(').map_or(o.name.as_str(), |(n, _)| n),
        None => o.name.as_str(),
    };
    let is = [
        &(|o: &'i Object| o.name == name || o.linkage_name == name) as &dyn Fn(&'i Object) -> bool,
        &|o| bare(o) == name,
        &|o| {
            bare(o)
                .strip_suffix(name)
                .is_some_and(|n| n.ends_with("::"))
        },
    ];
    let mut found: Vec<&Object> = Vec::new();
    for is in is {
        found = functions.clone().filter(|o| is(o)).collect();
        if found.iter().any(|o| o.is_defined) {
            found.retain(|o| o.is_defined);
        }
        if !found.is_empty() {
            break;
        }
    }
    crate::bytecode::the_one(&found, "function", name, |o| o.name.as_str())
}
