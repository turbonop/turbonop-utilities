//! The `.exp` file: the export object link.exe writes beside an import
//! library (and links into the image): a COFF object of two or three
//! sections, as link.exe 14.52 writes it:
//!
//! - `.edata`: the export directory as an object holds it, its addresses
//!   relocations (ADDR32NB) to the tables in it and to each export's
//!   symbol: the directory, the address table (`rgpv`), the name pointers
//!   (`rgszName`), the ordinals (`rgwOrd`), the DLL's name (`szName`), and
//!   each name (`$N` and its ordinal);
//! - `.debug$S`: CodeView symbols (`S_OBJNAME`, `S_COMPILE3` for LINK,
//!   `S_ENVBLOCK` with the directory and the linker's path, an `S_EXPORT`
//!   per export) and, with a `.def` file, its SHA-256 and its path;
//! - `.drectve`, with a `.def` file that says more than `EXPORTS`: its
//!   statements as options (` /DLL /OUT:<its name>`, no `/DLL` for `NAME`;
//!   ` /STACK:65536`), a UTF-8 byte order mark before them.
//!
//! The time stamps are 0xFFFFFFFF, as link.exe's. What can't be link.exe's
//! bytes: the linker's path in `S_ENVBLOCK` (turbonop-link's own).
//!
//! `.debug$S` and `@feat.00` are `turbonop-moduledef`'s, as `lib.exe`'s
//! export files have them. The rest stays here, apart from
//! `turbonop_moduledef::exp::ExportFile`, on purpose: this `.edata` is the
//! image's own export directory ([`Directory::write`], at 0), which must
//! be the one the image has, numbered as the link numbered its exports
//! (with the command line's and the objects' exports, the `.def` file's
//! dropped repeats, and forwarders found as symbols), where `ExportFile`
//! numbers a `.def` file's alone as `lib.exe` does and lays out ARM64EC's
//! thunks. (The records of `.debug$S` are cut to fit here, as the PDB's
//! are, before `turbonop-moduledef` writes them.)

use crate::address::Rva;
use crate::coff_records::{self, FILE_HEADER, RELOCATION, SECTION_HEADER, Strings};
use crate::config::Export;
use crate::exports::Directory;
use crate::link_exe;
use crate::object::scn;
use turbonop_coff::relocation::Types;
use turbonop_coff::{Machine, StorageClass};
use turbonop_moduledef::ExportKind;
use turbonop_moduledef::exp;

/// What the `.exp` needs besides the directory.
pub struct Inputs<'a> {
    /// The `.exp` file's path (its name goes in `S_OBJNAME` as written).
    pub path: &'a std::path::Path,
    /// The DLL's name (the directory's).
    pub dll_name: &'a str,
    /// What the `.def` file's statements ask for, as options
    /// ([`crate::exports::DefFile::directives`]): `.drectve`'s.
    pub directives: Option<&'a str>,
    /// The machine (and through it CodeView's).
    pub machine: turbonop_coff::Machine,
    /// The `.def` file and its contents, if the exports came from one.
    pub def: Option<(&'a std::path::Path, &'a [u8])>,
    /// The directory the link ran in, and the linker's path.
    pub cwd: &'a str,
    pub exe: &'a str,
    /// The exports given an ordinal (`@n`), by exported name.
    pub ordinals_given: &'a turbonop_hash::Set<&'a str>,
}

/// The `.exp` object for `dir`.
pub fn write(dir: &Directory, x: &Inputs<'_>) -> Vec<u8> {
    let exports = &dir.exports;
    let by_own_name = by_own_name(exports);
    let internal = |e: &Export| -> String { crate::exports::target(e).to_owned() };

    // .edata: the directory, at 0, with no addresses yet.
    let mut edata = vec![0u8; dir.size as usize];
    dir.write(&mut edata, Rva::ZERO, x.dll_name, u32::MAX, |_| Rva::ZERO);
    // The addresses the relocations fill are 0 in the object.
    let functions_at = 40u32;
    let names_at = functions_at + dir.functions * 4;
    for at in [12usize, 28, 32, 36] {
        edata[at..at + 4].fill(0);
    }
    let eat = |k: u32| functions_at as usize + 4 * k as usize;
    for slot in 0..dir.functions {
        edata[eat(slot)..eat(slot) + 4].fill(0);
    }
    for k in 0..dir.names.len() {
        let at = names_at as usize + 4 * k;
        edata[at..at + 4].fill(0);
    }

    // The symbols: @comp.id, @feat.00, the two sections', the tables', the
    // names', then each export's symbol, by the exports' names: what it
    // exports (undefined), or a forwarder's string (a static named for the
    // export, at the string).
    let statics = dir.symbols(x.dll_name);
    let forwarder_at = dir.forwarder_offsets(x.dll_name);
    let externals: Vec<(String, Option<u32>)> = by_own_name
        .iter()
        .map(|&i| match forwarder_at[i] {
            Some(at) => (crate::exports::import_symbol(&exports[i]), Some(at)),
            None => (internal(&exports[i]), None),
        })
        .collect();
    // Symbol indices: 0 @comp.id, 1 @feat.00, 2 .edata, 3 .debug$S, then
    // szName, rgpv, rgszName, rgwOrd (those there are: no export by name,
    // no rgszName or rgwOrd; no exports, no rgpv), the names, then the
    // externals.
    let local_names: Vec<&str> = ["szName", "rgpv", "rgszName", "rgwOrd"]
        .into_iter()
        .filter(|n| statics.iter().any(|(s, _)| s == n))
        .collect();
    // (`statics`: .edata, the tables, then the names, then the forwarders'
    // strings, which are among the externals here.)
    let tables = 1 + local_names.len();
    let names = &statics[tables..tables + dir.names.len()];
    let local_index =
        |n: &str| 4 + crate::n32(local_names.iter().position(|&x| x == n).unwrap_or(0));
    // (The names' places, by their symbols' names, `$N` and the ordinal.)
    let mut name_at: turbonop_hash::Map<&str, u32> = turbonop_hash::Map::default();
    for (k, (s, _)) in names.iter().enumerate() {
        name_at.entry(s).or_insert(crate::n32(k));
    }
    let name_symbol = |ordinal: u16| {
        let n = format!("$N{ordinal:05}");
        4 + crate::n32(local_names.len()) + name_at.get(n.as_str()).copied().unwrap_or(0)
    };
    let first_external = 4 + crate::n32(local_names.len() + names.len());

    // .edata's relocations: the directory's four addresses, then each export
    // (by name): its address, then its name's.
    let mut relocations: Vec<(u32, u32)> = local_names
        .iter()
        .map(|&n| {
            let at = match n {
                "szName" => 12,
                "rgpv" => 28,
                "rgszName" => 32,
                _ => 36,
            };
            (at, local_index(n))
        })
        .collect();
    // (As link.exe orders them: by export, by the exports' names, its slot
    // to its symbol, and if it has a name, the next name pointer (by the
    // table's order, sorted by exported name) to its string's symbol.)
    let mut k = 0usize;
    for (place, &i) in by_own_name.iter().enumerate() {
        let e = &exports[i];
        let slot = u32::from(e.ordinal.unwrap_or(dir.base) - dir.base);
        relocations.push((crate::n32(eat(slot)), first_external + crate::n32(place)));
        if !e.noname
            && let Some(&(_, j)) = dir.names.get(k)
        {
            relocations.push((
                names_at + 4 * crate::n32(k),
                name_symbol(exports[j].ordinal.unwrap_or(0)),
            ));
            k += 1;
        }
    }
    // (More than a section's header can count: a first one counts them all,
    // itself too.)
    const MOST: usize = 0xFFFF;
    let overflow = relocations.len() >= MOST;
    let relocation_count = relocations.len() + usize::from(overflow);

    // .debug$S.
    let debug = debug_information(dir, x).section();
    // .drectve.
    let drectve = x
        .directives
        .map(|d| [&[0xEF, 0xBB, 0xBF][..], d.as_bytes()].concat());
    let sections: usize = if drectve.is_some() { 3 } else { 2 };

    // The file: header, three section headers, .edata and its relocations
    // (on 2 bytes), .debug$S, .drectve, the symbols (on 4 bytes), the strings.
    let edata_at = FILE_HEADER + SECTION_HEADER * sections;
    let relocations_at = (edata_at + edata.len()).next_multiple_of(2);
    let debug_at = relocations_at + RELOCATION * relocation_count;
    let drectve_at = debug_at + debug.len();
    // (To an even length, the NUL after .drectve not counted in its size.)
    let symbols_at = drectve
        .as_ref()
        .map_or(drectve_at, |d| drectve_at + d.len().next_multiple_of(2));
    const STATIC: StorageClass = StorageClass::STATIC;
    let mut strings = Strings::new();
    let mut symbols: Vec<u8> = Vec::new();
    let mut symbol = |name: &str, value: u32, section: i16, class: StorageClass| {
        let name = strings.name(name.as_bytes());
        coff_records::symbol(&mut symbols, name, value, section, class);
    };
    symbol("@comp.id", link_exe::EXPORT_COMP_ID, -1, STATIC);
    symbol("@feat.00", exp::FEATURES, -1, STATIC);
    symbol(".edata", 0, 1, STATIC);
    symbol(".debug$S", 0, 2, STATIC);
    for &n in &local_names {
        let offset = statics.iter().find(|(s, _)| s == n).map_or(0, |&(_, o)| o);
        symbol(n, offset, 1, STATIC);
    }
    for (n, offset) in names {
        symbol(n, *offset, 1, STATIC);
    }
    for (n, forwarder) in &externals {
        match forwarder {
            Some(at) => symbol(n, *at, 1, STATIC),
            None => symbol(n, 0, 0, StorageClass::EXTERNAL),
        }
    }

    let mut out = Vec::new();
    let count = symbols.len() / coff_records::SYMBOL;
    coff_records::file_header(&mut out, x.machine, sections, u32::MAX, (symbols_at, count));
    coff_records::Section {
        name: *b".edata\0\0",
        size: crate::n32(edata.len()),
        at: crate::n32(edata_at),
        relocations_at: crate::n32(relocations_at),
        relocations: relocation_count,
        characteristics: scn::READ_ONLY_DATA | if overflow { scn::LNK_NRELOC_OVFL } else { 0 },
    }
    .write(&mut out);
    let mut section = |name: &[u8; 8], size: usize, at: usize, characteristics: u32| {
        coff_records::Section {
            name: *name,
            size: crate::n32(size),
            at: crate::n32(at),
            relocations_at: 0,
            relocations: 0,
            characteristics,
        }
        .write(&mut out);
    };
    section(
        b".debug$S",
        debug.len(),
        debug_at,
        scn::READ_ONLY_DATA | scn::MEM_DISCARDABLE | scn::aligned(1),
    );
    if let Some(d) = &drectve {
        section(b".drectve", d.len(), drectve_at, scn::LNK_INFO);
    }
    out.extend_from_slice(&edata);
    out.resize(relocations_at, 0);
    // (x64's for ARM64EC: its exports' tables are x64's.)
    let addr32nb = match x.machine {
        Machine::ARM64EC => Types::Amd64,
        machine => Types::of(machine).unwrap_or(Types::Amd64),
    }
    .addr32nb();
    if overflow {
        coff_records::relocation(&mut out, crate::n32(relocation_count), 0, 0);
    }
    for (at, symbol) in relocations {
        coff_records::relocation(&mut out, at, symbol, addr32nb);
    }
    out.extend_from_slice(&debug);
    if let Some(d) = &drectve {
        out.extend_from_slice(d);
    }
    out.resize(symbols_at, 0);
    out.extend_from_slice(&symbols);
    out.extend(strings.finish().unwrap_or_default());
    out
}

/// The exports by their names (what `EXPORTAS` exports as aside): the order
/// of the strings, of the exports' symbols, and of their `S_EXPORT`s.
fn by_own_name(exports: &[Export]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..exports.len()).collect();
    // (Decorated as their imports' symbols: x86's `@f@8` before `_a@4`.)
    order.sort_by_cached_key(|&i| crate::exports::import_symbol(&exports[i]));
    order
}

/// The export object's debug information, which is also what the PDB has
/// of it (its module's).
pub struct DebugInformation {
    /// Its symbol records: each one's kind and what follows it.
    pub symbols: Vec<(u16, Vec<u8>)>,
    /// The `.def` file's path and its checksum, if there is one.
    pub def: Option<(String, [u8; 32])>,
}

impl DebugInformation {
    /// The `.debug$S` section: the symbols subsection (each record cut to
    /// fit, as the PDB's), and with a `.def` file its checksum and its
    /// name.
    fn section(&self) -> Vec<u8> {
        let fitted: Vec<(u16, std::borrow::Cow<'_, [u8]>)> = self
            .symbols
            .iter()
            .map(|(kind, body)| (*kind, turbonop_pdb_write::module::fitting(body)))
            .collect();
        exp::debug_section(
            fitted.iter().map(|(kind, body)| (*kind, &**body)),
            self.def
                .as_ref()
                .map(|(path, hash)| (path.as_bytes(), hash)),
        )
    }
}

/// The debug information of the `.exp` object for `dir`: link.exe's
/// records ([`exp::symbol_records`]), each export's `S_EXPORT` by its
/// own name (not `EXPORTAS`'s), a forwarder's by its import's symbol.
pub fn debug_information(dir: &Directory, x: &Inputs<'_>) -> DebugInformation {
    let name = x.path.display().to_string();
    let head = exp::DebugHead {
        name: name.as_bytes(),
        processor: link_exe::codeview_cpu(x.machine),
        cwd: x.cwd.as_bytes(),
        exe: x.exe.as_bytes(),
    };
    let order = by_own_name(&dir.exports);
    let names: Vec<String> = order
        .iter()
        .map(|&i| {
            let e = &dir.exports[i];
            if dir.forwarders[i].is_some() {
                crate::exports::import_symbol(e)
            } else {
                crate::exports::target(e).to_owned()
            }
        })
        .collect();
    let exports = order.iter().zip(&names).map(|(&i, name)| {
        let e = &dir.exports[i];
        exp::ExportSymbol {
            ordinal: e.ordinal.unwrap_or(0),
            kind: if e.constant {
                ExportKind::Constant
            } else if e.data {
                ExportKind::Data
            } else {
                ExportKind::Code
            },
            private: e.private,
            noname: e.noname,
            ordinal_given: x.ordinals_given.contains(crate::exports::exported_name(e)),
            forwarder: dir.forwarders[i].is_some(),
            name: name.as_bytes(),
        }
    });
    let symbols = exp::symbol_records(&head, exports);
    let def = x
        .def
        .map(|(path, contents)| (path.display().to_string(), exp::def_hash(contents)));
    DebugInformation { symbols, def }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `.def` file's checksum, in the export object and the PDB, is
    /// its contents' SHA-256, or zeros for an empty file (link.exe 14.52's,
    /// measured; lib.exe's too).
    #[test]
    fn an_empty_def_files_checksum_is_zeros() {
        let directory = crate::exports::plan(Vec::new(), "a.dll", &[], &[]);
        let checksum = |contents: &[u8]| {
            let inputs = Inputs {
                path: std::path::Path::new("a.exp"),
                dll_name: "a.dll",
                directives: None,
                machine: Machine::AMD64,
                def: Some((std::path::Path::new("a.def"), contents)),
                cwd: "",
                exe: "",
                ordinals_given: &turbonop_hash::Set::default(),
            };
            debug_information(&directory, &inputs).def.unwrap().1
        };
        assert_eq!(checksum(b""), [0; 32]);
        assert_eq!(
            checksum(b"EXPORTS\n")[..4],
            [0x44, 0xEC, 0x68, 0x16],
            "SHA-256 of 'EXPORTS\\n'"
        );
    }
}
