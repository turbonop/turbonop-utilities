//! Files of Java's and Android's bytecode (class files, DEX files, JARs,
//! APKs, and the like): their symbols, from what they say of themselves
//! ([`turbonop_debuginfo::bytecode_backend`]). Their model is made as any
//! file's is, from each part's class and its package.
//!
//! Every byte is one symbol's:
//!
//! - a method's code, as the method (`a.b.C.name(int)`);
//! - a field's declaration, as the field (`a.b.C.name`);
//! - what else a class, method, or field has, as `[metadata] <its name>`;
//! - what an archive spends on a class's entry, or a file's, as `[ZIP] <name>`;
//! - and what is no class's by what it is: `[string data]`, a resource's
//!   path.

use turbonop_debuginfo::bytecode_backend::{
    BytecodeInfo, DEFAULT_PACKAGE, DEX_GROUP, Method, NATIVE_GROUP, Owner, RUNTIME_IMAGE_GROUP,
    ZIP_GROUP,
};

use crate::symbols::{Symbol, SymbolKind};
use crate::{Model, Size};

/// The symbols of a file of bytecode.
pub fn symbols(info: &BytecodeInfo<'_>) -> Vec<Symbol> {
    let contents = info.contents();
    let mut out: Vec<Symbol> = Vec::with_capacity(contents.parts.len());
    let mut before: Option<(Owner, bool)> = None;
    for p in &contents.parts {
        // (What is its owner's and side by side is one: the parts of a
        // class's declaration.)
        let of = Some((p.owner, p.is_zip));
        if let Some(last) = out
            .last_mut()
            .filter(|s| before == of && s.addr + s.size.file == p.addr)
        {
            last.size = Size::new(last.size.file + p.size, last.size.vm + p.size);
            continue;
        }
        before = of;
        let (kind, name) = match p.owner {
            Owner::Class(c) => {
                let name = &contents.classes[c as usize].name;
                (SymbolKind::BytecodeMetadata, format!("[metadata] {name}"))
            }
            Owner::Method(m) => {
                let name = &contents.methods[m as usize].name;
                (SymbolKind::BytecodeMetadata, format!("[metadata] {name}"))
            }
            Owner::Code(m) => (
                SymbolKind::Function,
                contents.methods[m as usize].name.clone(),
            ),
            Owner::Field(f) if is_declaration(info, f, p.addr) => {
                (SymbolKind::Data, contents.fields[f as usize].name.clone())
            }
            Owner::Field(f) => {
                let name = &contents.fields[f as usize].name;
                (SymbolKind::BytecodeMetadata, format!("[metadata] {name}"))
            }
            Owner::Other(o) => {
                let o = &contents.others[o as usize];
                let kind = match o.group {
                    DEX_GROUP | RUNTIME_IMAGE_GROUP => SymbolKind::BytecodeTable,
                    ZIP_GROUP => SymbolKind::ZipEntry,
                    NATIVE_GROUP => SymbolKind::NativeLibrary,
                    _ => SymbolKind::ArchiveFile,
                };
                (kind, o.name.clone())
            }
        };
        let (kind, name) = if p.is_zip {
            let bare = name.strip_prefix("[metadata] ").unwrap_or(&name);
            (SymbolKind::ZipEntry, format!("[ZIP] {bare}"))
        } else {
            (kind, name)
        };
        out.push(Symbol {
            addr: p.addr,
            size: Size::new(p.size, p.size),
            kind,
            folded: false,
            name,
            compiland: info.compiland(p.owner),
            file_static: false,
        });
    }
    out
}

fn is_declaration(info: &BytecodeInfo<'_>, field: u32, at: u64) -> bool {
    info.contents().fields[field as usize].addr == at
}

/// The package a compiland's symbols are in (`crates` for a file of
/// bytecode), if it is a class.
pub fn package_of(model: &Model, compiland: u32) -> Option<&str> {
    let c = model.compilands.get(compiland as usize)?;
    let library = &model.libraries.get(c.library as usize)?.name;
    (library == DEFAULT_PACKAGE || !library.starts_with('[')).then_some(library.as_str())
}

/// The method `name` names: all of its name (or without its parameters, or
/// just the end of that: `C.name`, `name`, if one method's is that).
///
/// # Errors
///
/// If none has the name, or several do: which.
pub fn method_named<'i>(info: &'i BytecodeInfo<'_>, name: &str) -> Result<&'i Method, String> {
    let all = &info.contents().methods;
    let answers = |whole: &str| {
        let bare = whole.split('(').next().unwrap_or(whole);
        bare == name
            || whole
                .strip_suffix(name)
                .or_else(|| bare.strip_suffix(name))
                .is_some_and(|before| before.ends_with(['.', '$']))
    };
    let mut found: Vec<&Method> = all.iter().filter(|m| m.name == name).collect();
    if found.is_empty() {
        found = all.iter().filter(|m| answers(&m.name)).collect();
    }
    the_one(&found, "method", name, |m| m.name.as_str())
}

/// The one of `found`, what `name` could be (each a `what`, named as
/// `name_of` says).
///
/// # Errors
///
/// If there is none, or several are: which.
pub(crate) fn the_one<'i, T>(
    found: &[&'i T],
    what: &str,
    name: &str,
    name_of: impl Fn(&T) -> &str,
) -> Result<&'i T, String> {
    /// The most named in a message.
    const NAMED: usize = 10;
    match found {
        [one] => Ok(one),
        [] => Err(format!("no {what} named {name}")),
        _ => {
            let names: Vec<&str> = found.iter().take(NAMED).map(|m| name_of(m)).collect();
            let more = found.len() - names.len();
            let more = if more > 0 {
                format!("; and {more} more")
            } else {
                String::new()
            };
            Err(format!(
                "{} {what}s are named {name}: {}{more}",
                found.len(),
                names.join("; ")
            ))
        }
    }
}
