//! What the tests read in images, PDBs, maps and libraries.

use std::path::Path;

pub fn n32(v: usize) -> u32 {
    u32::try_from(v).unwrap()
}

pub fn u16_at(d: &[u8], o: usize) -> u16 {
    turbonop_core::u16_le_at(d, o).unwrap()
}

pub fn u32_at(d: &[u8], o: usize) -> u32 {
    turbonop_core::u32_le_at(d, o).unwrap()
}

/// The image's sections: (name, virtual size, RVA, raw size, file offset).
pub fn sections(d: &[u8]) -> Vec<(String, u32, u32, u32, u32)> {
    let pe = u32_at(d, 0x3C) as usize;
    let n = u16_at(d, pe + 6) as usize;
    let at = pe + 24 + u16_at(d, pe + 20) as usize;
    (0..n)
        .map(|i| {
            let h = at + 40 * i;
            let name = String::from_utf8_lossy(&d[h..h + 8])
                .trim_end_matches('\0')
                .to_owned();
            (
                name,
                u32_at(d, h + 8),
                u32_at(d, h + 12),
                u32_at(d, h + 16),
                u32_at(d, h + 20),
            )
        })
        .collect()
}

/// The bytes at `rva`.
pub fn at_rva(d: &[u8], rva: u32, n: usize) -> &[u8] {
    let (_, _, va, _, ptr) = sections(d)
        .into_iter()
        .find(|s| s.2 <= rva && rva < s.2 + s.1)
        .expect("a section holds it");
    let o = (ptr + rva - va) as usize;
    &d[o..o + n]
}

pub fn optional_header(d: &[u8]) -> usize {
    u32_at(d, 0x3C) as usize + 24
}

/// Data directory `i`: (RVA, size).
pub fn directory(d: &[u8], i: usize) -> (u32, u32) {
    let header = optional_header(d);
    // (PE32's, x86's, are 16 bytes before PE32+'s.)
    let directories = if u16_at(d, header) == 0x10B { 96 } else { 112 };
    let at = header + directories + 8 * i;
    (u32_at(d, at), u32_at(d, at + 4))
}

/// The DBI's optional debug stream `slot` of the PDB at `path` (2 the
/// fixups, 7 the unwind data's copy, 8 the function table's).
pub fn debug_stream(path: &Path, slot: usize) -> Option<Vec<u8>> {
    let data = std::fs::read(path).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let index = pdb.dbi().unwrap().debug_stream(slot)?;
    Some(pdb.msf().stream(index).unwrap().to_vec())
}

/// The COFF groups the image's POGO (coffgrp) debug entry lists: (RVA,
/// size, name).
pub fn coff_groups(image: &[u8]) -> Vec<(u32, u32, String)> {
    let (debug, size) = directory(image, 6);
    let entries = at_rva(image, debug, size as usize).to_vec();
    let mut groups = Vec::new();
    for e in entries.chunks(28) {
        if u32_at(e, 12) != 13 {
            continue;
        }
        let data = at_rva(image, u32_at(e, 20), u32_at(e, 16) as usize).to_vec();
        let mut at = 4;
        while at + 8 <= data.len() {
            let (rva, len) = (u32_at(&data, at), u32_at(&data, at + 4));
            let end = data[at + 8..].iter().position(|&b| b == 0).unwrap() + at + 8;
            groups.push((
                rva,
                len,
                String::from_utf8_lossy(&data[at + 8..end]).into_owned(),
            ));
            at = (end + 1 + 3) & !3;
        }
    }
    groups
}

/// An archive's members: each header and its data.
pub fn archive_members(d: &[u8]) -> Vec<(&[u8], &[u8])> {
    assert_eq!(&d[..8], b"!<arch>\n");
    let mut out = Vec::new();
    let mut at = 8;
    while at < d.len() {
        let h = &d[at..at + 60];
        let size: usize = std::str::from_utf8(&h[48..58])
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        out.push((h, &d[at + 60..at + 60 + size]));
        at += 60 + size + (size & 1);
    }
    out
}

/// Each DLL's imports (by name), in the import directory's order.
pub fn import_names(image: &[u8]) -> Vec<(String, Vec<String>)> {
    let (rva, size) = directory(image, 1);
    let name = |rva: u32| {
        let s = at_rva(image, rva, 64);
        String::from_utf8_lossy(&s[..s.iter().position(|&b| b == 0).unwrap()]).into_owned()
    };
    let mut out = Vec::new();
    for d in at_rva(image, rva, size as usize).chunks(20) {
        if u32_at(d, 12) == 0 {
            break;
        }
        let mut names = Vec::new();
        for k in 0.. {
            let entry = u32_at(at_rva(image, u32_at(d, 0) + 8 * k, 8), 0);
            if entry == 0 {
                break;
            }
            names.push(name(entry + 2));
        }
        out.push((name(u32_at(d, 12)), names));
    }
    out
}

/// The image's CodeView record: the PDB's GUID and age.
pub fn codeview(image: &[u8]) -> ([u8; 16], u32) {
    let (rva, size) = directory(image, 6);
    for e in at_rva(image, rva, size as usize).chunks(28) {
        if u32_at(e, 12) == 2 {
            let cv = at_rva(image, u32_at(e, 20), 24);
            assert_eq!(&cv[..4], b"RSDS");
            return (cv[4..20].try_into().unwrap(), u32_at(cv, 20));
        }
    }
    panic!("no CodeView record");
}

/// Each section header's name and characteristics, in order.
pub fn section_characteristics(d: &[u8]) -> Vec<(String, u32)> {
    let pe = u32_at(d, 0x3C) as usize;
    let n = u16_at(d, pe + 6) as usize;
    let at = pe + 24 + u16_at(d, pe + 20) as usize;
    (0..n)
        .map(|i| {
            let h = at + 40 * i;
            let name = String::from_utf8_lossy(&d[h..h + 8])
                .trim_end_matches('\0')
                .to_owned();
            (name, u32_at(d, h + 36))
        })
        .collect()
}

/// The 32-bit words at `rva`.
pub fn words_at(image: &[u8], rva: u32, n: usize) -> Vec<u32> {
    at_rva(image, rva, 4 * n)
        .chunks(4)
        .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
        .collect()
}

/// Where the branch (`b`, `bl`) at `rva` goes.
pub fn branch_target(image: &[u8], rva: u32) -> u32 {
    let w = words_at(image, rva, 1)[0];
    let imm = i64::from(w & 0x03FF_FFFF);
    let imm = if imm & 0x0200_0000 != 0 {
        imm - 0x0400_0000
    } else {
        imm
    };
    u32::try_from(i64::from(rva) + 4 * imm).unwrap()
}

/// The PDB's section contributions as (size, data CRC), by the sizes of the
/// image's input sections (each made a size of its own).
pub fn contribution_crcs(pdb: &Path) -> Vec<(u32, u32)> {
    let data = std::fs::read(pdb).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let dbi = pdb.dbi().unwrap();
    let mut out: Vec<(u32, u32)> = dbi
        .section_contribs()
        .unwrap()
        .iter()
        .map(|c| (u32::try_from(c.size.get()).unwrap(), c.data_crc.get()))
        .collect();
    out.sort_unstable();
    out
}

/// What a PDB says of its injected sources: each `/src/headerblock`
/// entry's (name, virtual name, CRC, size, its stream's bytes), and
/// `* Linker *`'s source files with their checksums' kinds and bytes.
pub type Injected = (
    Vec<(String, String, u32, u32, Vec<u8>)>,
    Vec<(String, u8, Vec<u8>)>,
);

pub fn injected_sources(pdb: &Path) -> Injected {
    let data = std::fs::read(pdb).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let names = pdb.names().unwrap();
    let name = |o: u32| String::from_utf8(names.get(o).unwrap().to_vec()).unwrap();
    let stream = |n: &str| -> Option<Vec<u8>> {
        let s = pdb.msf().stream(pdb.info().named_stream(n)?).ok()?;
        Some(s.to_vec())
    };
    let mut sources = Vec::new();
    if let Some(block) = stream("/src/headerblock") {
        assert_eq!(u32_at(&block, 0), 19_980_827, "the header's version");
        assert_eq!(u32_at(&block, 4) as usize, block.len(), "the header's size");
        let count = u32_at(&block, 64) as usize;
        let words = u32_at(&block, 72) as usize;
        let at = 76 + 4 * words + 4;
        for k in 0..count {
            let e = at + 44 * k;
            let (file, virtual_name) = (name(u32_at(&block, e + 20)), name(u32_at(&block, e + 28)));
            assert_eq!(
                u32_at(&block, e),
                u32_at(&block, e + 28),
                "keyed by its virtual name"
            );
            let bytes = stream(&format!("/src/files/{virtual_name}")).expect("its stream");
            sources.push((
                file,
                virtual_name,
                u32_at(&block, e + 12),
                u32_at(&block, e + 16),
                bytes,
            ));
        }
    }
    sources.sort();
    let dbi = pdb.dbi().unwrap();
    let (i, linker) = dbi
        .modules()
        .iter()
        .enumerate()
        .find(|(_, m)| m.name == b"* Linker *")
        .unwrap();
    let files = dbi.module_files(i).unwrap();
    let mut checksums = Vec::new();
    let s = pdb.module_stream(linker).unwrap().unwrap();
    for (kind, c) in s.subsections() {
        if kind != 0xF4 {
            continue;
        }
        let mut at = 0usize;
        while at + 6 <= c.len() {
            let len = usize::from(c[at + 4]);
            checksums.push((
                name(u32_at(c, at)),
                c[at + 5],
                c[at + 6..at + 6 + len].to_vec(),
            ));
            at = (at + 6 + len).next_multiple_of(4);
        }
    }
    let files: Vec<String> = files
        .iter()
        .map(|f| String::from_utf8(f.to_vec()).unwrap())
        .collect();
    assert_eq!(
        files,
        checksums.iter().map(|c| c.0.clone()).collect::<Vec<_>>(),
        "* Linker *'s files are its checksums'"
    );
    (sources, checksums)
}

/// Each function a PDB's modules have (`S_GPROC32`), sorted, with the
/// simple type its type returns: `None` if it names no procedure type.
pub fn returned_types(pdb: &Path) -> Vec<(String, Option<u32>)> {
    let data = std::fs::read(pdb).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let returned: std::collections::HashMap<u32, u32> = (0x1000u32..)
        .zip(pdb.types().unwrap().iter())
        .filter(|(_, (_, r))| r.kind == 0x1008)
        .map(|(i, (_, r))| (i, u32_at(r.data, 0)))
        .collect();
    let mut found = Vec::new();
    for module in pdb.dbi().unwrap().modules() {
        let Some(stream) = pdb.module_stream(module).unwrap() else {
            continue;
        };
        let mut rest = stream.symbol_bytes();
        while rest.len() >= 4 {
            let (record, next) = rest.split_at(2 + usize::from(u16_at(rest, 0)));
            if u16_at(record, 2) == 0x1110 {
                let name = record[39..].split(|&b| b == 0).next().unwrap();
                found.push((
                    String::from_utf8(name.to_vec()).unwrap(),
                    returned.get(&u32_at(record, 28)).copied(),
                ));
            }
            rest = next;
        }
    }
    found.sort();
    found
}

/// Where the code starts.
pub fn text_rva(image: &[u8]) -> u32 {
    sections(image)
        .into_iter()
        .find(|s| s.0 == ".text")
        .expect("code")
        .2
}

/// A PDB's publics: each one's name, section, offset and flags, by name.
pub fn publics_of(path: &Path) -> Vec<(String, u16, u32, u32)> {
    let data = std::fs::read(path).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let records = pdb.symbol_records();
    let mut out = Vec::new();
    for record in turbonop_codeview::symbols::SymbolIter::new(records, 0) {
        if let Ok(turbonop_codeview::symbols::Symbol::Public {
            flags,
            offset,
            segment,
            name,
        }) = record.parse()
        {
            let name = String::from_utf8_lossy(name).into_owned();
            out.push((name, segment, offset, flags));
        }
    }
    out.sort_unstable();
    out
}

/// The checksum of `image`, whose own is at `at`: its 16-bit words' sum, the
/// carries added back in, and its length.
pub fn checksum(image: &[u8], at: usize) -> u32 {
    let words = image.chunks(2).enumerate().map(|(i, word)| {
        let own = (at..at + 4).contains(&(2 * i));
        let word = u32::from(word[0]) | u32::from(*word.get(1).unwrap_or(&0)) << 8;
        if own { 0 } else { word }
    });
    let folded = words.fold(0, |sum, word| {
        let sum: u32 = sum + word;
        (sum & 0xFFFF) + (sum >> 16)
    });
    folded + n32(image.len())
}
