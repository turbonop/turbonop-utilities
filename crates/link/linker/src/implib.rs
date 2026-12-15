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

use std::borrow::Cow;

use crate::config::Export;
use crate::diagnostic::{Code, Diagnostic};
use turbonop_archive::coff::symbols::import_symbols;
use turbonop_archive::coff::{MemberSymbol, MemberSymbols, Style, Tool, WriteError};
use turbonop_coff::Machine;
use turbonop_coff_object::import_object::{ImportNameType, ImportType};
use turbonop_moduledef::descriptors::{self, Descriptors, Stamp};
use turbonop_moduledef::imports::Import;
use turbonop_moduledef::library::Members;

/// How many descriptor objects an import library starts with: the import
/// descriptor, the null import descriptor, and the null thunk.
const DESCRIPTOR_COUNT: usize = 3;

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
/// `e.ordinal` and hint `hint`), by ordinal if `by_ordinal`; stamped as
/// `lib.exe /Brepro` stamps them.
fn short_import(
    dll: &str,
    machine: Machine,
    e: &Export,
    hint: u16,
    by_ordinal: bool,
) -> Result<Member, Diagnostic> {
    // By ordinal (NONAME, or an ordinal given), or by name: as it is, or
    // undecorated (x86's `_f`, `_f@4`; an undecorated name's match).
    let name_type = if e.noname || by_ordinal {
        ImportNameType::Ordinal
    } else {
        crate::exports::name_type(e)
    };
    let ordinal_or_hint = if name_type == ImportNameType::Ordinal {
        e.ordinal.unwrap_or(0)
    } else {
        hint
    };
    let kind = if e.constant {
        ImportType::Const
    } else if e.data {
        ImportType::Data
    } else {
        ImportType::Code
    };
    // The symbol programs refer to: the exported name, decorated as the
    // symbol it was found as.
    let symbol = crate::exports::import_symbol(e);
    let import = Import {
        symbol: Cow::Borrowed(symbol.as_bytes()),
        kind,
        name_type,
        ordinal_or_hint,
        export_name: e.export_as.as_deref().map(|a| Cow::Borrowed(a.as_bytes())),
    };
    let data = import
        .bytes(machine, dll.as_bytes(), Stamp::Brepro)
        .map_err(|error| {
            Diagnostic::error(
                Code::INTERNAL_ERROR,
                format!("the import of '{symbol}' can't be written: {error}"),
            )
        })?;
    let object = import.object(machine, dll.as_bytes(), 0);
    let listed = import_symbols(&object, Tool::LibExe, false).symbols;
    let symbols = listed.into_iter().map(|s| s.name.into_owned()).collect();
    Ok(Member {
        data,
        symbols,
        key: symbol.into_bytes(),
    })
}

/// The import library for `dll`'s `exports` (from
/// [`crate::exports::finish`]; `hints[i]` is export `i`'s place in the
/// name table; `ordinals_given`, the exported names given an ordinal;
/// `holes`, ascending, for each empty place in the index, how many of
/// `exports` come before it: see [`crate::config::Found::export_holes`]).
/// An error (LNK1189) if it has more members than it can number.
pub fn write(
    dll: &str,
    machine: Machine,
    exports: &[Export],
    hints: &[u16],
    ordinals_given: &turbonop_hash::Set<&str>,
    holes: &[usize],
) -> Result<Vec<u8>, Diagnostic> {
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
        short_import(dll, machine, e, h, given)
    });
    for m in built {
        members.push(m?);
    }
    archive(dll, machine, members, list_holes(exports, holes))
}

/// The places in the index's list (after the three descriptors) of the
/// empty places `holes` (how many of `exports` come before each,
/// ascending), as [`Members::holes`] inserts them, one after the other:
/// after the imports of the exports before each (not the `PRIVATE` ones,
/// which have none), and the empty places before it.
fn list_holes(exports: &[Export], holes: &[usize]) -> Vec<usize> {
    let mut imports_before = 0;
    let mut counted = 0;
    let mut list = Vec::with_capacity(holes.len());
    for (k, &before) in holes.iter().enumerate() {
        let before = before.min(exports.len()).max(counted);
        imports_before += exports
            .get(counted..before)
            .map_or(0, |e| e.iter().filter(|e| !e.private).count());
        counted = before;
        list.push(DESCRIPTOR_COUNT + imports_before + k);
    }
    list
}

/// A Microsoft archive of `members` (the three descriptors, then the
/// imports in the exports' order), as `lib.exe /Brepro` writes an import
/// library: the descriptors, then the imports by their names; the index
/// lists them in the exports' order, with empty places at `holes` (see
/// [`Members::holes`]). LNK1189 past 65,535 members.
fn archive(
    dll: &str,
    machine: Machine,
    members: Vec<Member>,
    holes: Vec<usize>,
) -> Result<Vec<u8>, Diagnostic> {
    // The members' order in the file: the descriptors, then the imports
    // by their names.
    let mut order: Vec<usize> = (0..members.len()).collect();
    if let Some(imports) = order.get_mut(DESCRIPTOR_COUNT..) {
        imports.sort_by(|&a, &b| members[a].key.cmp(&members[b].key));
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
        holes,
        machine,
    };
    library
        .write_with_symbols(symbols, Style::LibExeBrepro, Tool::LibExe)
        .map_err(|e| match e {
            WriteError::TooManyMembers { .. } => crate::exports::too_many(),
            e => Diagnostic::error(
                Code::IMAGE_TOO_LARGE,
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
                &[],
            )
        };
        assert!(library(65_532).is_ok());
        assert_eq!(library(65_533).unwrap_err().number(), 1189);
    }

    /// An object's export dropped as a given one's (x86's `/EXPORT:_f` as
    /// `.def`'s `f`) has an empty place in the index, after the exports
    /// before it, as link.exe 14.52's import library has (measured): `a`,
    /// `f` (`PRIVATE`, no member), `g`, with places after none, after `a`
    /// and `f` (twice), and after all three.
    #[test]
    fn dropped_exports_have_empty_places_in_the_index() {
        let mut exports: Vec<Export> = ["a", "f,PRIVATE", "g"]
            .iter()
            .map(|e| Export::parse(e).unwrap())
            .collect();
        for (k, e) in exports.iter_mut().enumerate() {
            e.ordinal = Some(u16::try_from(k + 1).unwrap());
        }
        let holes = [0, 2, 2, 3];
        assert_eq!(list_holes(&exports, &holes), [3, 5, 6, 8]);
        // (One past the exports, as when a late member's were dropped: at
        // the end.)
        assert_eq!(list_holes(&exports, &[9]), [5]);
        let lib = write(
            "a.dll",
            Machine::I386,
            &exports,
            &[0, 1, 2],
            &turbonop_hash::Set::default(),
            &holes,
        )
        .unwrap();
        let a = Archive::parse(&lib).unwrap();
        let (list, _) = a.second_linker_member().unwrap();
        let empty: Vec<usize> = (list.iter().enumerate())
            .filter(|&(_, &at)| at == 0)
            .map(|(k, _)| k)
            .collect();
        assert_eq!((list.len(), empty), (9, vec![3, 5, 6, 8]));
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
            &[],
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
