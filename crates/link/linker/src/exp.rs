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

use crate::config::Export;
use crate::exports::Directory;
use crate::link_exe;
use crate::object::scn;
use turbonop_codeview::lines::subsection;
use turbonop_codeview::symbols::{COMPILE3_EXPORT_OBJECT, LANGUAGE_LINK, kind};
use turbonop_coff::{file_characteristics, object_features};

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
    dir.write(&mut edata, 0, x.dll_name, u32::MAX, |_| 0);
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
    let sections: u16 = if drectve.is_some() { 3 } else { 2 };

    // The file: header, three section headers, .edata and its relocations
    // (on 2 bytes), .debug$S, .drectve, the symbols (on 4 bytes), the strings.
    let edata_at = 20 + 40 * usize::from(sections);
    let relocations_at = (edata_at + edata.len()).next_multiple_of(2);
    let debug_at = relocations_at + 10 * relocation_count;
    let drectve_at = debug_at + debug.len();
    // (To an even length, the NUL after .drectve not counted in its size.)
    let symbols_at = drectve
        .as_ref()
        .map_or(drectve_at, |d| drectve_at + d.len().next_multiple_of(2));
    let mut strings: Vec<u8> = Vec::new();
    let mut name8 = |n: &str| -> [u8; 8] {
        let mut r = [0u8; 8];
        if n.len() <= 8 {
            r[..n.len()].copy_from_slice(n.as_bytes());
        } else {
            r[4..].copy_from_slice(&(4 + crate::n32(strings.len())).to_le_bytes());
            strings.extend_from_slice(n.as_bytes());
            strings.push(0);
        }
        r
    };
    let mut symbols: Vec<u8> = Vec::new();
    let symbol = |symbols: &mut Vec<u8>, n: [u8; 8], value: u32, section: i16, class: u8| {
        symbols.extend_from_slice(&n);
        symbols.extend_from_slice(&value.to_le_bytes());
        symbols.extend_from_slice(&section.to_le_bytes());
        symbols.extend_from_slice(&0u16.to_le_bytes());
        symbols.push(class);
        symbols.push(0);
    };
    symbol(
        &mut symbols,
        name8("@comp.id"),
        link_exe::EXPORT_COMP_ID,
        -1,
        3,
    );
    symbol(&mut symbols, name8("@feat.00"), FEATURES, -1, 3);
    symbol(&mut symbols, name8(".edata"), 0, 1, 3);
    symbol(&mut symbols, name8(".debug$S"), 0, 2, 3);
    for &n in &local_names {
        let offset = statics.iter().find(|(s, _)| s == n).map_or(0, |&(_, o)| o);
        symbol(&mut symbols, name8(n), offset, 1, 3);
    }
    for (n, offset) in names {
        symbol(&mut symbols, name8(n), *offset, 1, 3);
    }
    for (n, forwarder) in &externals {
        match forwarder {
            Some(at) => symbol(&mut symbols, name8(n), *at, 1, 3),
            None => symbol(&mut symbols, name8(n), 0, 0, 2),
        }
    }
    let count = crate::n32(symbols.len() / 18);

    let mut out = Vec::new();
    out.extend_from_slice(&x.machine.0.to_le_bytes());
    out.extend_from_slice(&sections.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&crate::n32(symbols_at).to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&[0; 2]);
    // (x86's: IMAGE_FILE_32BIT_MACHINE, as link.exe's.)
    let characteristics: u16 = if x.machine == turbonop_coff::Machine::I386 {
        file_characteristics::MACHINE_32BIT
    } else {
        0
    };
    out.extend_from_slice(&characteristics.to_le_bytes());
    let header = |out: &mut Vec<u8>,
                  name: &[u8; 8],
                  size: usize,
                  at: usize,
                  rel: usize,
                  nrel: usize,
                  chars: u32| {
        out.extend_from_slice(name);
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&crate::n32(size).to_le_bytes());
        out.extend_from_slice(&crate::n32(at).to_le_bytes());
        out.extend_from_slice(&crate::n32(rel).to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&u16::try_from(nrel).unwrap_or(u16::MAX).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&chars.to_le_bytes());
    };
    header(
        &mut out,
        b".edata\0\0",
        edata.len(),
        edata_at,
        relocations_at,
        relocation_count,
        scn::READ_ONLY_DATA | if overflow { scn::LNK_NRELOC_OVFL } else { 0 },
    );
    header(
        &mut out,
        b".debug$S",
        debug.len(),
        debug_at,
        0,
        0,
        scn::READ_ONLY_DATA | scn::MEM_DISCARDABLE | scn::aligned(1),
    );
    if let Some(d) = &drectve {
        header(
            &mut out,
            b".drectve",
            d.len(),
            drectve_at,
            0,
            0,
            scn::LNK_INFO,
        );
    }
    out.extend_from_slice(&edata);
    out.resize(relocations_at, 0);
    // (x64's for ARM64EC: its exports' tables are x64's.)
    let addr32nb: u16 = {
        use turbonop_coff::Machine;
        use turbonop_coff::relocation::{amd64, arm64, i386};
        match x.machine {
            Machine::I386 => i386::DIR32NB,
            Machine::ARM64 => arm64::ADDR32NB,
            _ => amd64::ADDR32NB,
        }
    };
    if overflow {
        out.extend_from_slice(&crate::n32(relocation_count).to_le_bytes());
        out.extend_from_slice(&[0; 6]);
    }
    for (at, sym) in relocations {
        out.extend_from_slice(&at.to_le_bytes());
        out.extend_from_slice(&sym.to_le_bytes());
        out.extend_from_slice(&addr32nb.to_le_bytes());
    }
    out.extend_from_slice(&debug);
    if let Some(d) = &drectve {
        out.extend_from_slice(d);
    }
    out.resize(symbols_at, 0);
    out.extend_from_slice(&symbols);
    out.extend_from_slice(&(4 + crate::n32(strings.len())).to_le_bytes());
    out.extend_from_slice(&strings);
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
        let mut out = 4u32.to_le_bytes().to_vec();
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
    b.push(3); // SHA-256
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
    let def = x.def.map(|(path, contents)| {
        use sha2::Digest;
        (
            path.display().to_string(),
            sha2::Sha256::digest(contents).into(),
        )
    });
    DebugInformation { symbols, def }
}
