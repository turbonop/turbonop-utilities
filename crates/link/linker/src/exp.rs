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

use crate::address::Rva;
use crate::coff_records::{self, FILE_HEADER, RELOCATION, SECTION_HEADER, Strings};
use crate::config::Export;
use crate::exports::Directory;
use crate::link_exe;
use crate::object::scn;
use turbonop_codeview::c13::CV_SIGNATURE_C13;
use turbonop_codeview::lines::{checksum_kind, subsection};
use turbonop_codeview::symbols::{COMPILE3_EXPORT_OBJECT, LANGUAGE_LINK, kind};
use turbonop_coff::relocation::Types;
use turbonop_coff::{Machine, StorageClass, object_features};

/// Its `@feat.00`: control flow guard's, and a bit every compiler's object
/// has.
const FEATURES: u32 = object_features::GUARD_CF | 0x10;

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
    symbol("@feat.00", FEATURES, -1, STATIC);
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
    /// The `.def` file's path and its contents' SHA-256, if there is one.
    pub def: Option<(String, [u8; 32])>,
}

impl DebugInformation {
    /// The `.debug$S` section: the symbols subsection, and with a `.def`
    /// file its checksum and its name.
    fn section(&self) -> Vec<u8> {
        let mut symbols = Vec::new();
        for (kind, body) in &self.symbols {
            let body = turbonop_pdb_write::module::fitting(body);
            symbols.extend_from_slice(&crate::n16(body.len() + 2).to_le_bytes());
            symbols.extend_from_slice(&kind.to_le_bytes());
            symbols.extend_from_slice(&body);
        }
        let mut out = CV_SIGNATURE_C13.to_le_bytes().to_vec();
        // (Each subsection on 4 bytes; nothing after the last.)
        let add = |out: &mut Vec<u8>, kind: u32, body: &[u8]| {
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&crate::n32(body.len()).to_le_bytes());
            out.extend_from_slice(body);
        };
        add(&mut out, subsection::DEBUG_S_SYMBOLS, &symbols);
        if let Some((path, hash)) = &self.def {
            // (The name's offset in the strings.)
            add(&mut out, subsection::DEBUG_S_FILECHKSMS, &checksum(1, hash));
            let mut b = vec![0u8];
            b.extend_from_slice(path.as_bytes());
            b.push(0);
            add(&mut out, subsection::DEBUG_S_STRINGTABLE, &b);
        }
        out
    }
}

/// The checksums' entry of a file whose name is at `name` in the strings
/// and whose contents' SHA-256 is `hash`.
pub fn checksum(name: u32, hash: &[u8; 32]) -> Vec<u8> {
    let mut b = name.to_le_bytes().to_vec();
    b.push(32);
    b.push(checksum_kind::CHKSUM_TYPE_SHA_256);
    b.extend_from_slice(hash);
    b.resize(b.len().next_multiple_of(4), 0);
    b
}

/// The debug information of the `.exp` object for `dir`.
pub fn debug_information(dir: &Directory, x: &Inputs<'_>) -> DebugInformation {
    let mut symbols = Vec::new();
    let mut record = |kind: u16, body: &[u8]| symbols.push((kind, body.to_vec()));
    // S_OBJNAME: signature 0, the .exp's name.
    let mut b = 0u32.to_le_bytes().to_vec();
    b.extend_from_slice(x.path.display().to_string().as_bytes());
    b.push(0);
    record(kind::S_OBJNAME, &b);
    // S_COMPILE3: LINK, the machine, version 0.0.0.0 / 14.52.37029.0.
    // (Its flag: an export object.)
    let mut b = (LANGUAGE_LINK | COMPILE3_EXPORT_OBJECT)
        .to_le_bytes()
        .to_vec();
    b.extend_from_slice(&link_exe::codeview_cpu(x.machine).to_le_bytes());
    let (major, minor, build) = (link_exe::MAJOR, link_exe::MINOR, link_exe::BUILD);
    for v in [0, 0, 0, 0, major, minor, build, 0] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(b"Microsoft (R) LINK\0");
    record(kind::S_COMPILE3, &b);
    // S_ENVBLOCK: the directory and the linker.
    let mut b = vec![0u8];
    for (k, v) in [("cwd", x.cwd), ("exe", x.exe)] {
        b.extend_from_slice(k.as_bytes());
        b.push(0);
        b.extend_from_slice(v.as_bytes());
        b.push(0);
    }
    b.push(0);
    record(kind::S_ENVBLOCK, &b);
    // S_EXPORT per export, by name (not EXPORTAS's): ordinal, flags, the symbol.
    for i in by_own_name(&dir.exports) {
        let e = &dir.exports[i];
        let mut flags = 0u16;
        if e.constant {
            flags |= 1;
        }
        if e.data {
            flags |= 2;
        }
        if e.private {
            flags |= 4;
        }
        if e.noname {
            flags |= 8;
        }
        if x.ordinals_given.contains(crate::exports::exported_name(e)) {
            flags |= 0x10;
        }
        // A forwarder: flagged, by its own name.
        let forwarded = dir.forwarders[i].is_some();
        if forwarded {
            flags |= 0x20;
        }
        let name = if forwarded {
            crate::exports::import_symbol(e)
        } else {
            crate::exports::target(e).to_owned()
        };
        let mut b = e.ordinal.unwrap_or(0).to_le_bytes().to_vec();
        b.extend_from_slice(&flags.to_le_bytes());
        b.extend_from_slice(name.as_bytes());
        b.push(0);
        record(kind::S_EXPORT, &b);
    }
    // (An empty file's checksum is zeros, not its SHA-256, as link.exe's.)
    let def = x.def.map(|(path, contents)| {
        use sha2::Digest;
        let hash = if contents.is_empty() {
            [0; 32]
        } else {
            sha2::Sha256::digest(contents).into()
        };
        (path.display().to_string(), hash)
    });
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
