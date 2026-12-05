//! The DBI stream: its header, the modules, the section contributions,
//! the section map, the source files of each module, the EC names, and
//! the optional debug streams' numbers.

use crate::streams::StringTable;

/// A section contribution (`SectionContrib`, 28 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Contrib {
    /// The section (1-based).
    pub section: u16,
    /// The offset in it.
    pub offset: u32,
    /// The size.
    pub size: u32,
    /// The input section's characteristics.
    pub characteristics: u32,
    /// The module (0-based; `0xFFFF` for none).
    pub module: u16,
    /// The contents' CRC (0 if not computed).
    pub data_crc: u32,
    /// The relocations' CRC.
    pub reloc_crc: u32,
}

impl Contrib {
    /// Its bytes in the section contributions substream.
    fn bytes(&self) -> [u8; CONTRIB_BYTES] {
        let mut b = [0u8; CONTRIB_BYTES];
        b[0..2].copy_from_slice(&self.section.to_le_bytes());
        b[4..8].copy_from_slice(&self.offset.to_le_bytes());
        b[8..12].copy_from_slice(&self.size.to_le_bytes());
        b[12..16].copy_from_slice(&self.characteristics.to_le_bytes());
        b[16..18].copy_from_slice(&self.module.to_le_bytes());
        b[20..24].copy_from_slice(&self.data_crc.to_le_bytes());
        b[24..28].copy_from_slice(&self.reloc_crc.to_le_bytes());
        b
    }
}

/// A section contribution's size (V60).
const CONTRIB_BYTES: usize = 28;

/// The modules' source files' names, each once (in order of first
/// naming), and each module's files' offsets among them, in order: the
/// names grouped by a hash of them, each group deduplicated at once (on a
/// large link, a million names).
fn file_names(modules: &[ModuleInfo]) -> (Vec<u8>, Vec<u32>) {
    let files: Vec<&[u8]> = modules
        .iter()
        .flat_map(|m| m.files.iter().map(Vec::as_slice))
        .collect();
    let groups: usize = if files.len() < 1 << 15 { 1 } else { 64 };
    let group_of: Vec<u8> = turbonop_par::map(&files, 1 << 14, |f| {
        let mut h = 0xCBF2_9CE4_8422_2325u64;
        for &b in *f {
            h = (h ^ u64::from(b)).wrapping_mul(0x100_0000_01B3);
        }
        u8::try_from(h % groups as u64).expect("under 64")
    });
    // Each name's first naming's index.
    let found: Vec<Vec<(u32, u32)>> = turbonop_par::map_range(groups, 1, |g| {
        let mut first: turbonop_hash::Map<&[u8], u32> = turbonop_hash::Map::default();
        let mut out = Vec::new();
        for (i, (&f, &k)) in files.iter().zip(&group_of).enumerate() {
            if usize::from(k) == g {
                let i = u32_of(i);
                out.push((i, *first.entry(f).or_insert(i)));
            }
        }
        out
    });
    let mut first = vec![0u32; files.len()];
    for (i, f) in found.into_iter().flatten() {
        first[i as usize] = f;
    }
    let mut names = Vec::new();
    let mut at = vec![0u32; files.len()];
    let mut offsets = Vec::with_capacity(files.len());
    for (i, &f) in first.iter().enumerate() {
        if f as usize == i {
            at[i] = u32_of(names.len());
            names.extend_from_slice(files[i]);
            names.push(0);
        }
        offsets.push(at[f as usize]);
    }
    (names, offsets)
}

/// One module (an object, or `* Linker *`).
#[derive(Clone, Debug, Default)]
pub struct ModuleInfo {
    /// The module's name (the object's path, or a library member's).
    pub name: Vec<u8>,
    /// The object file's name (the library, for a member).
    pub obj: Vec<u8>,
    /// Its stream, if it has symbols or lines.
    pub stream: Option<u16>,
    /// Its symbols' size, the 4-byte signature included.
    pub sym_bytes: u32,
    /// Its C13 subsections' size.
    pub c13_bytes: u32,
    /// Its source files.
    pub files: Vec<Vec<u8>>,
    /// Its first section contribution.
    pub first: Contrib,
    /// The module's PDB path's EC name index (0: none).
    pub pdb_path_ni: u32,
}

/// The optional debug header's stream slots.
pub mod debug_stream {
    /// FPO data.
    pub const FPO: usize = 0;
    /// The section headers.
    pub const SECTION_HEADERS: usize = 5;
    /// New FPO data (`FRAMEDATA`).
    pub const NEW_FPO: usize = 9;
    /// How many slots there are.
    pub const COUNT: usize = 11;
}

/// What the DBI stream's header names.
#[derive(Clone, Copy, Debug)]
pub struct Header {
    /// The PDB's age.
    pub age: u32,
    /// The machine.
    pub machine: u16,
    /// The globals' stream.
    pub globals: u16,
    /// The publics' stream.
    pub publics: u16,
    /// The symbol records' stream.
    pub records: u16,
}

fn u32_of(n: usize) -> u32 {
    u32::try_from(n).expect("a DBI stream under 4 GB")
}

/// The DBI stream. `sections` is each image section's characteristics and
/// size; `contribs` sorted by section and offset.
pub fn dbi_stream(
    h: Header,
    modules: &[ModuleInfo],
    contribs: &[Contrib],
    sections: &[(u32, u32)],
    ec_names: &StringTable,
    debug_streams: &[u16; debug_stream::COUNT],
) -> Vec<u8> {
    let mut modi = Vec::new();
    for m in modules {
        modi.extend_from_slice(&0u32.to_le_bytes());
        modi.extend_from_slice(&m.first.bytes());
        modi.extend_from_slice(&0u16.to_le_bytes()); // flags
        modi.extend_from_slice(&m.stream.unwrap_or(0xFFFF).to_le_bytes());
        modi.extend_from_slice(&m.sym_bytes.to_le_bytes());
        modi.extend_from_slice(&0u32.to_le_bytes()); // C11
        modi.extend_from_slice(&m.c13_bytes.to_le_bytes());
        let files = u16::try_from(m.files.len()).unwrap_or(u16::MAX);
        modi.extend_from_slice(&files.to_le_bytes());
        modi.extend_from_slice(&0u16.to_le_bytes());
        modi.extend_from_slice(&0u32.to_le_bytes());
        modi.extend_from_slice(&0u32.to_le_bytes()); // source file name index
        modi.extend_from_slice(&m.pdb_path_ni.to_le_bytes());
        modi.extend_from_slice(&m.name);
        modi.push(0);
        modi.extend_from_slice(&m.obj);
        modi.push(0);
        while modi.len() % 4 != 0 {
            modi.push(0);
        }
    }
    // (The section contributions written last, in place: tens of
    // megabytes on a large link.)
    let sc_len = 4 + CONTRIB_BYTES * contribs.len();
    // The section map: each section, then the absolute "section".
    let mut map = Vec::new();
    let n = u16::try_from(sections.len() + 1).unwrap_or(u16::MAX);
    map.extend_from_slice(&n.to_le_bytes());
    map.extend_from_slice(&n.to_le_bytes());
    let mut entry = |flags: u16, frame: u16, len: u32| {
        map.extend_from_slice(&flags.to_le_bytes());
        map.extend_from_slice(&0u16.to_le_bytes()); // ovl
        map.extend_from_slice(&0u16.to_le_bytes()); // group
        map.extend_from_slice(&frame.to_le_bytes());
        map.extend_from_slice(&u16::MAX.to_le_bytes()); // section name
        map.extend_from_slice(&u16::MAX.to_le_bytes()); // class name
        map.extend_from_slice(&0u32.to_le_bytes());
        map.extend_from_slice(&len.to_le_bytes());
    };
    for (i, &(chars, size)) in sections.iter().enumerate() {
        let mut f = 0x0008 | 0x0100; // 32-bit address, selector
        if chars & 0x4000_0000 != 0 {
            f |= 1;
        }
        if chars & 0x8000_0000 != 0 {
            f |= 2;
        }
        if chars & 0x2000_0000 != 0 {
            f |= 4;
        }
        entry(f, u16::try_from(i + 1).unwrap_or(u16::MAX), size);
    }
    entry(0x0208, n, u32::MAX);
    // Source files: per module, offsets of its files' names.
    let (names, offsets) = file_names(modules);
    let mut fi = Vec::new();
    let nmods = u16::try_from(modules.len()).unwrap_or(u16::MAX);
    fi.extend_from_slice(&nmods.to_le_bytes());
    fi.extend_from_slice(&(u16::try_from(offsets.len()).unwrap_or(u16::MAX)).to_le_bytes());
    let mut start = 0usize;
    for m in modules {
        // (Truncated, as the reference implementation's field is.)
        fi.extend_from_slice(&u16::try_from(start & 0xFFFF).unwrap_or(0).to_le_bytes());
        start += m.files.len();
    }
    for m in modules {
        fi.extend_from_slice(
            &u16::try_from(m.files.len())
                .unwrap_or(u16::MAX)
                .to_le_bytes(),
        );
    }
    for o in &offsets {
        fi.extend_from_slice(&o.to_le_bytes());
    }
    fi.extend_from_slice(&names);
    while fi.len() % 4 != 0 {
        fi.push(0);
    }
    let ec = ec_names.serialize();
    let dbg: Vec<u8> = debug_streams.iter().flat_map(|s| s.to_le_bytes()).collect();

    let mut out =
        Vec::with_capacity(64 + modi.len() + sc_len + map.len() + fi.len() + ec.len() + dbg.len());
    out.extend_from_slice(&(-1i32).to_le_bytes());
    out.extend_from_slice(&19_990_903u32.to_le_bytes()); // V70
    out.extend_from_slice(&h.age.to_le_bytes());
    out.extend_from_slice(&h.globals.to_le_bytes());
    out.extend_from_slice(&(0x8000u16 | (14 << 8) | 52).to_le_bytes()); // link 14.52's format
    out.extend_from_slice(&h.publics.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // PDB DLL version
    out.extend_from_slice(&h.records.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // PDB DLL rebuild
    for v in [modi.len(), sc_len, map.len(), fi.len(), 0] {
        out.extend_from_slice(&u32_of(v).to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // MFC type server
    out.extend_from_slice(&u32_of(dbg.len()).to_le_bytes());
    out.extend_from_slice(&u32_of(ec.len()).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&h.machine.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&modi);
    out.extend_from_slice(&(0xEFFE_0000u32 + 19_970_605).to_le_bytes()); // V60
    let start = out.len();
    out.resize(start + CONTRIB_BYTES * contribs.len(), 0);
    let mut slots: Vec<(&Contrib, &mut [u8; CONTRIB_BYTES])> = contribs
        .iter()
        .zip(out[start..].as_chunks_mut::<CONTRIB_BYTES>().0)
        .collect();
    turbonop_par::for_each_chunk_mut(&mut slots, 1 << 14, |part| {
        for (c, b) in part {
            **b = c.bytes();
        }
    });
    drop(slots);
    out.extend_from_slice(&map);
    out.extend_from_slice(&fi);
    out.extend_from_slice(&ec);
    out.extend_from_slice(&dbg);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The files' names deduplicated in groups at once are what one map,
    /// in order, makes: few files (one group) and many (64).
    #[test]
    fn file_names_are_each_named_once_in_order() {
        for (modules, per) in [(3usize, 5usize), (400, 120)] {
            let modules: Vec<ModuleInfo> = (0..modules)
                .map(|m| ModuleInfo {
                    files: (0..per)
                        .map(|f| format!("src/f{}.h", (m * 7 + f * 13) % 997).into_bytes())
                        .collect(),
                    ..ModuleInfo::default()
                })
                .collect();
            let mut names = Vec::new();
            let mut at: std::collections::HashMap<&[u8], u32> = std::collections::HashMap::new();
            let mut offsets = Vec::new();
            for f in modules.iter().flat_map(|m| &m.files) {
                let o = *at.entry(f.as_slice()).or_insert_with(|| {
                    let o = u32_of(names.len());
                    names.extend_from_slice(f);
                    names.push(0);
                    o
                });
                offsets.push(o);
            }
            assert_eq!(file_names(&modules), (names, offsets));
        }
    }
}
