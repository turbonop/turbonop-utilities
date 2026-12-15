//! Import libraries (`/IMPLIB`): what a DLL's link writes beside it, for
//! programs that use the DLL to link against. A Microsoft archive whose
//! members are the import descriptor (`__IMPORT_DESCRIPTOR_x`), the null
//! import descriptor, the null thunk (`\x7fx_NULL_THUNK_DATA`), and a
//! short import object for each export not `PRIVATE`; with both linker
//! members (symbol tables) and a long-names member. As link.exe 14.52
//! writes it (docs/link-exe/exports.md):
//!
//! - every member's date is -1, with or without `/Brepro`;
//! - each member's time stamp is the first 4 bytes of the SHA-256 of the
//!   member with its time stamp 0xFFFFFFFF, read little-endian, with the top
//!   two bits set;
//! - the three descriptor objects start with a `.debug$S` (`S_OBJNAME_ST`
//!   with the DLL's name, `S_COMPILE2_ST` for LINK) and an `@comp.id`;
//! - the import members are in the order of their names (bytes); the
//!   first linker member's symbols in the exports' order, each member's
//!   sorted;
//! - an export given an ordinal (`@n`) is imported by it, as `NONAME`'s.

use crate::config::Export;
use turbonop_archive::coff::{MemberSymbol, MemberSymbols, Style, Tool, WriteError};
use turbonop_coff::Machine;
use turbonop_moduledef::descriptors::{self, Descriptors, Stamp, set_stamp};
use turbonop_moduledef::library::Members;

/// One member (each is named for the DLL): its data, the symbols it
/// defines, and what the imports are ordered by (the imported name).
struct Member {
    data: Vec<u8>,
    symbols: Vec<Vec<u8>>,
    key: Vec<u8>,
}

/// The three descriptor objects of `dll`'s import library, as `lib.exe
/// /Brepro` makes them (link.exe's are the same): the import descriptor,
/// the null import descriptor, and the null thunk.
fn descriptors(dll: &str, machine: Machine) -> Vec<Member> {
    let descriptors = Descriptors {
        machine,
        dll: dll.as_bytes(),
        stem: descriptors::stem(dll.as_bytes()),
        tool: Tool::LibExe,
    };
    let objects = descriptors.all(Stamp::Brepro);
    let symbols = descriptors.symbols();
    objects
        .into_iter()
        .zip(symbols)
        .map(|(data, symbol)| Member {
            data,
            symbols: vec![symbol],
            key: Vec::new(),
        })
        .collect()
}

/// A short import object for `e` (exported by `dll` with ordinal
/// `e.ordinal` and hint `hint`), by ordinal if `by_ordinal`.
fn short_import(dll: &str, machine: Machine, e: &Export, hint: u16, by_ordinal: bool) -> Member {
    // By ordinal (NONAME, or an ordinal given), or by name: as it is, or
    // undecorated (x86's `_f`, `_f@4`; an undecorated name's match).
    let name_type = if e.noname || by_ordinal {
        0u16
    } else {
        crate::exports::name_type(e)
    };
    let ordinal_or_hint = if name_type == 0 {
        e.ordinal.unwrap_or(0)
    } else {
        hint
    };
    // (Code 0, data 1, a constant 2.)
    let kind: u16 = if e.constant {
        2
    } else if e.data {
        1
    } else {
        0
    };
    // The symbol programs refer to: the exported name, decorated as the
    // symbol it was found as.
    let symbol = crate::exports::import_symbol(e);
    let mut names = Vec::new();
    names.extend_from_slice(symbol.as_bytes());
    names.push(0);
    names.extend_from_slice(dll.as_bytes());
    names.push(0);
    if let Some(a) = &e.export_as {
        names.extend_from_slice(a.as_bytes());
        names.push(0);
    }
    let mut data = Vec::with_capacity(20 + names.len());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0xFFFFu16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&machine.0.to_le_bytes());
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&(crate::n32(names.len())).to_le_bytes());
    data.extend_from_slice(&ordinal_or_hint.to_le_bytes());
    data.extend_from_slice(&(kind | (name_type << 2)).to_le_bytes());
    data.extend_from_slice(&names);
    let mut symbols = vec![[b"__imp_".as_slice(), symbol.as_bytes()].concat()];
    if !e.data || e.constant {
        symbols.push(symbol.as_bytes().to_vec());
    }
    Member {
        data,
        symbols,
        key: symbol.into_bytes(),
    }
}

/// The import library for `dll`'s `exports` (from
/// [`crate::exports::finish`]; `hints[i]` is export `i`'s place in the
/// name table; `ordinals_given`, the exported names given an ordinal).
/// An error (LNK1189) if it has more members than it can number.
pub fn write(
    dll: &str,
    machine: Machine,
    exports: &[Export],
    hints: &[u16],
    ordinals_given: &turbonop_hash::Set<&str>,
) -> Result<Vec<u8>, crate::diagnostic::Diagnostic> {
    let mut members = descriptors(dll, machine);
    let imports: Vec<(&Export, u16)> = exports
        .iter()
        .zip(hints)
        .filter(|(e, _)| !e.private)
        .map(|(e, &h)| (e, h))
        .collect();
    if members.len() + imports.len() > usize::from(u16::MAX) {
        return Err(crate::exports::too_many());
    }
    // (A SHA-256 each: on every core, for a DLL of many exports.)
    let built = turbonop_par::map(&imports, 256, |&(e, h)| {
        let given = ordinals_given.contains(crate::exports::exported_name(e));
        let mut m = short_import(dll, machine, e, h, given);
        set_stamp(&mut m.data, 8, Stamp::Brepro);
        m
    });
    members.extend(built);
    archive(dll, machine, members)
}

/// A Microsoft archive of `members` (the three descriptors, then the
/// imports in the exports' order), as `lib.exe /Brepro` writes an import
/// library: the descriptors, then the imports by their names; the index
/// lists them in the exports' order. LNK1189 past 65,535 members.
fn archive(
    dll: &str,
    machine: Machine,
    members: Vec<Member>,
) -> Result<Vec<u8>, crate::diagnostic::Diagnostic> {
    // The members' order in the file: the descriptors, then the imports
    // by their names.
    let mut order: Vec<usize> = (0..members.len()).collect();
    if order.len() > 3 {
        order[3..].sort_by(|&a, &b| members[a].key.cmp(&members[b].key));
    }
    let mut listed = vec![0u32; members.len()];
    for (at, &i) in order.iter().enumerate() {
        listed[i] = crate::n32(at);
    }
    let mut symbols = Vec::with_capacity(members.len());
    let mut data: Vec<Option<Vec<u8>>> = Vec::with_capacity(members.len());
    for m in members {
        symbols.push(MemberSymbols {
            symbols: m.symbols.into_iter().map(MemberSymbol::defined).collect(),
            ec_symbols: Vec::new(),
        });
        data.push(Some(m.data));
    }
    let library = Members {
        dll: dll.as_bytes().to_vec(),
        data: order.iter().filter_map(|&i| data[i].take()).collect(),
        listed,
        holes: Vec::new(),
        machine,
    };
    library
        .write_with_symbols(symbols, Style::LibExeBrepro, Tool::LibExe)
        .map_err(|e| match e {
            WriteError::TooManyMembers { .. } => crate::exports::too_many(),
            e => crate::diagnostic::Diagnostic::error(
                crate::diagnostic::Code::IMAGE_TOO_LARGE,
                format!("the import library can't be written: {e}"),
            ),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use turbonop_archive::Archive;
    use turbonop_coff_object::import_object::{ImportObject, ImportType};

    #[test]
    fn more_members_than_it_numbers_are_refused() {
        let exports: Vec<Export> = (0..65_533)
            .map(|k| Export::parse(&format!("f{k}")).unwrap())
            .collect();
        let library = |n: usize| {
            write(
                "a.dll",
                Machine::AMD64,
                &exports[..n],
                &vec![0; n],
                &turbonop_hash::Set::default(),
            )
        };
        assert!(library(65_532).is_ok());
        assert_eq!(library(65_533).unwrap_err().number(), 1189);
    }

    #[test]
    fn readable_by_the_archive_reader() {
        let mut f = Export::parse("Func").unwrap();
        f.ordinal = Some(1);
        let mut d = Export::parse("Datum,DATA").unwrap();
        d.ordinal = Some(2);
        let mut p = Export::parse("Hidden,PRIVATE").unwrap();
        p.ordinal = Some(3);
        let lib = write(
            "a_long_library_name.dll",
            Machine::AMD64,
            &[f, d, p],
            &[0, 1, 2],
            &turbonop_hash::Set::default(),
        )
        .unwrap();
        let a = Archive::parse(&lib).unwrap();
        let mut names: Vec<String> = a
            .symbols()
            .iter()
            .map(|s| String::from_utf8_lossy(s.name).into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "Func",
                "__IMPORT_DESCRIPTOR_a_long_library_name",
                "__NULL_IMPORT_DESCRIPTOR",
                "__imp_Datum",
                "__imp_Func",
                "\x7fa_long_library_name_NULL_THUNK_DATA",
            ]
        );
        for s in a.symbols() {
            let m = a.member_at_offset(s.member).unwrap();
            assert_eq!(&*m.name, b"a_long_library_name.dll");
            if s.name == b"__imp_Func" {
                let i = ImportObject::parse(m.data).unwrap();
                assert_eq!(i.kind, ImportType::Code);
                assert_eq!(i.dll, b"a_long_library_name.dll");
                assert_eq!(i.import_name(), Some(&b"Func"[..]));
            }
            if s.name == b"__IMPORT_DESCRIPTOR_a_long_library_name" {
                let o = crate::object::Object::parse(Box::leak(m.data.to_vec().into_boxed_slice()))
                    .unwrap();
                assert_eq!(o.sections.len(), 3);
                assert_eq!(o.sections.as_slice()[1].relocations(&o).len(), 3);
            }
        }
    }
}
