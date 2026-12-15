//! The DBI stream: its header, the modules, the section contributions,
//! the section map, the source files of each module, the EC names, and
//! the optional debug streams' numbers.

use crate::streams::StringTable;
use turbonop_coff::section_characteristics as scn;
use turbonop_core::as_bytes;
pub use turbonop_pdb::dbi::dbg_stream as debug_stream;
use turbonop_pdb::dbi::{
    DbiHeader, FLAG_STRIPPED, ModInfoHeader, SC_VER60, SIGNATURE, SectionContrib, SectionMapEntry,
    VERSION_V70, section_map_flags as map_flags,
};
use turbonop_pdb::msf::SN_NIL;

/// A module, by its place among the PDB's.
///
/// (The section contributions have it so, from 0; the symbols' references
/// and the types' source lines count from 1: [`ModuleId::number`].)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModuleId(u16);

impl ModuleId {
    /// No module.
    pub const NONE: ModuleId = ModuleId(u16::MAX);

    /// The module at `place`.
    pub fn new(place: usize) -> ModuleId {
        ModuleId(crate::n16(place))
    }

    /// The module numbered `raw` from 0, as a file has it.
    pub const fn from_raw(raw: u16) -> ModuleId {
        ModuleId(raw)
    }

    /// Its number from 0, for a file.
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// Its number from 1; 0 for none.
    pub const fn number(self) -> u16 {
        self.0.wrapping_add(1)
    }

    /// Its place.
    pub const fn place(self) -> usize {
        self.0 as usize
    }

    /// The one before it.
    #[must_use]
    pub const fn before(self) -> ModuleId {
        ModuleId(self.0 - 1)
    }

    /// The one after it.
    #[must_use]
    pub const fn next(self) -> ModuleId {
        ModuleId(self.0.saturating_add(1))
    }
}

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
    pub module: ModuleId,
    /// The contents' CRC (0 if not computed).
    pub data_crc: u32,
    /// The relocations' CRC.
    pub reloc_crc: u32,
}

impl Contrib {
    /// A module's first contribution when it has none (of code).
    pub const NONE: Contrib = Contrib {
        section: u16::MAX,
        offset: 0,
        size: u32::MAX,
        characteristics: 0,
        module: ModuleId::NONE,
        data_crc: 0,
        reloc_crc: 0,
    };

    /// It as the stream has it.
    fn record(&self) -> SectionContrib {
        SectionContrib {
            section: self.section.into(),
            padding1: 0.into(),
            offset: self.offset.cast_signed().into(),
            size: self.size.cast_signed().into(),
            characteristics: self.characteristics.into(),
            module_index: self.module.raw().into(),
            padding2: 0.into(),
            data_crc: self.data_crc.into(),
            reloc_crc: self.reloc_crc.into(),
        }
    }
}

impl From<&SectionContrib> for Contrib {
    fn from(c: &SectionContrib) -> Contrib {
        Contrib {
            section: c.section.get(),
            offset: c.offset.get().cast_unsigned(),
            size: c.size.get().cast_unsigned(),
            characteristics: c.characteristics.get(),
            module: ModuleId::from_raw(c.module_index.get()),
            data_crc: c.data_crc.get(),
            reloc_crc: c.reloc_crc.get(),
        }
    }
}

/// A section contribution's size (V60).
const CONTRIB_BYTES: usize = size_of::<SectionContrib>();

/// The version of the linker whose format the stream has, 14.52, as the
/// header says it: the new format's flag, the major and minor versions.
const BUILD_NUMBER: u16 = NEW_BUILD_NUMBER_FORMAT | (14 << 8) | 52;

/// The header's build number's flag that it is in the new format (a
/// major version of 7 bits and a minor of 8).
const NEW_BUILD_NUMBER_FORMAT: u16 = 0x8000;

/// A substream's (and a module's names') alignment.
const SUBSTREAM_ALIGNMENT: usize = 4;

/// The modules' source files' names, each once (in order of first
/// naming), and each module's files' offsets among them, in order. (Split
/// across cores, no faster: a large link's half million names are only
/// ten thousand, each found in a small map.)
fn file_names(modules: &[ModuleInfo]) -> (Vec<u8>, Vec<u32>) {
    let mut names = Vec::new();
    let mut name_at: turbonop_hash::Map<&[u8], u32> = turbonop_hash::Map::default();
    let mut offsets = Vec::new();
    for m in modules {
        for f in &m.files {
            let o = *name_at.entry(f).or_insert_with(|| {
                let o = crate::n32(names.len());
                names.extend_from_slice(f);
                names.push(0);
                o
            });
            offsets.push(o);
        }
    }
    (names, offsets)
}

/// The DBI's file info substream: the modules' files' names, each once,
/// and each module's (padded to 4 bytes).
fn file_info(modules: &[ModuleInfo]) -> Vec<u8> {
    let (names, offsets) = file_names(modules);
    let mut file_info_bytes = Vec::new();
    let module_count = u16::try_from(modules.len()).unwrap_or(u16::MAX);
    file_info_bytes.extend_from_slice(&module_count.to_le_bytes());
    file_info_bytes
        .extend_from_slice(&(u16::try_from(offsets.len()).unwrap_or(u16::MAX)).to_le_bytes());
    let mut start = 0usize;
    for m in modules {
        // (Truncated, as the reference implementation's field is.)
        file_info_bytes.extend_from_slice(
            &u16::try_from(start & usize::from(u16::MAX))
                .unwrap_or(0)
                .to_le_bytes(),
        );
        start += m.files.len();
    }
    for m in modules {
        file_info_bytes.extend_from_slice(
            &u16::try_from(m.files.len())
                .unwrap_or(u16::MAX)
                .to_le_bytes(),
        );
    }
    for o in &offsets {
        file_info_bytes.extend_from_slice(&o.to_le_bytes());
    }
    file_info_bytes.extend_from_slice(&names);
    file_info_bytes.resize(
        file_info_bytes.len().next_multiple_of(SUBSTREAM_ALIGNMENT),
        0,
    );
    file_info_bytes
}

/// A DBI's file info substream kept as it was, and how many files each
/// module names in it (see [`crate::Input::file_info`]).
#[derive(Clone, Debug, Default)]
pub struct KeptFiles {
    /// The substream (its size a multiple of 4).
    pub substream: Vec<u8>,
    /// Each module's count of files.
    pub counts: Vec<u16>,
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
    pub files: ModuleFiles,
    /// Its first section contribution.
    pub first: Contrib,
    /// The module's PDB path's EC name index (0: none).
    pub pdb_path_ni: u32,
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
    /// Whether the PDB is without private symbols.
    pub stripped: bool,
}

/// The DBI stream. `sections` is each image section's characteristics and
/// size; `contribs` sorted by section and offset.
pub fn dbi_stream(
    header: Header,
    modules: &[ModuleInfo],
    contribs: &[Contrib],
    sections: &[(u32, u32)],
    ec_names: &StringTable,
    debug_streams: &[u16; debug_stream::COUNT],
    kept_files: Option<&KeptFiles>,
) -> Vec<u8> {
    let mut module_info = Vec::new();
    for (i, m) in modules.iter().enumerate() {
        let files = match kept_files {
            Some(k) => k.counts.get(i).copied().unwrap_or(0),
            None => u16::try_from(m.files.len()).unwrap_or(u16::MAX),
        };
        module_info.extend_from_slice(as_bytes(&ModInfoHeader {
            unused: 0.into(),
            section_contrib: m.first.record(),
            flags: 0.into(),
            module_sym_stream: m.stream.unwrap_or(SN_NIL).into(),
            sym_byte_size: m.sym_bytes.into(),
            c11_byte_size: 0.into(),
            c13_byte_size: m.c13_bytes.into(),
            source_file_count: files.into(),
            padding: 0.into(),
            unused2: 0.into(),
            source_file_name_index: 0.into(),
            pdb_file_path_name_index: m.pdb_path_ni.into(),
        }));
        module_info.extend_from_slice(&m.name);
        module_info.push(0);
        module_info.extend_from_slice(&m.obj);
        module_info.push(0);
        module_info.resize(module_info.len().next_multiple_of(SUBSTREAM_ALIGNMENT), 0);
    }
    // (The section contributions written last, in place: tens of
    // megabytes on a large link.)
    let contributions_len = size_of::<u32>() + CONTRIB_BYTES * contribs.len();
    // The section map: its count of entries and of segments (the same),
    // then each section's, then the absolute "section"'s, unnamed.
    let mut map = Vec::new();
    let n = u16::try_from(sections.len() + 1).unwrap_or(u16::MAX);
    map.extend_from_slice(&n.to_le_bytes());
    map.extend_from_slice(&n.to_le_bytes());
    let mut entry = |flags: u16, frame: u16, len: u32| {
        map.extend_from_slice(as_bytes(&SectionMapEntry {
            flags: (flags | map_flags::ADDRESS_IS_32_BIT).into(),
            ovl: 0.into(),
            group: 0.into(),
            frame: frame.into(),
            section_name: u16::MAX.into(),
            class_name: u16::MAX.into(),
            offset: 0.into(),
            section_length: len.into(),
        }));
    };
    for (i, &(chars, size)) in sections.iter().enumerate() {
        let mut flags = map_flags::IS_SELECTOR;
        for (has, flag) in [
            (scn::MEM_READ, map_flags::READ),
            (scn::MEM_WRITE, map_flags::WRITE),
            (scn::MEM_EXECUTE, map_flags::EXECUTE),
        ] {
            if chars & has != 0 {
                flags |= flag;
            }
        }
        entry(flags, u16::try_from(i + 1).unwrap_or(u16::MAX), size);
    }
    entry(map_flags::IS_ABSOLUTE_ADDRESS, 0, u32::MAX);
    // Source files: kept, or per module, offsets of its files' names.
    let made;
    let file_info_bytes: &[u8] = match kept_files {
        Some(k) => &k.substream,
        None => {
            made = file_info(modules);
            &made
        }
    };
    let ec = ec_names.serialize();
    let debug_stream_numbers: Vec<u8> =
        debug_streams.iter().flat_map(|s| s.to_le_bytes()).collect();

    let mut out = Vec::with_capacity(
        size_of::<DbiHeader>()
            + module_info.len()
            + contributions_len
            + map.len()
            + file_info_bytes.len()
            + ec.len()
            + debug_stream_numbers.len(),
    );
    let size = |n: usize| crate::n32(n).cast_signed().into();
    out.extend_from_slice(as_bytes(&DbiHeader {
        version_signature: SIGNATURE.into(),
        version_header: VERSION_V70.into(),
        age: header.age.into(),
        global_stream_index: header.globals.into(),
        build_number: BUILD_NUMBER.into(),
        public_stream_index: header.publics.into(),
        pdb_dll_version: 0.into(),
        sym_record_stream: header.records.into(),
        pdb_dll_rbld: 0.into(),
        mod_info_size: size(module_info.len()),
        section_contribution_size: size(contributions_len),
        section_map_size: size(map.len()),
        source_info_size: size(file_info_bytes.len()),
        type_server_map_size: 0.into(),
        mfc_type_server_index: 0.into(),
        optional_dbg_header_size: size(debug_stream_numbers.len()),
        ec_substream_size: size(ec.len()),
        flags: if header.stripped { FLAG_STRIPPED } else { 0 }.into(),
        machine: header.machine.into(),
        padding: 0.into(),
    }));
    out.extend_from_slice(&module_info);
    out.extend_from_slice(&SC_VER60.to_le_bytes());
    let start = out.len();
    out.resize(start + CONTRIB_BYTES * contribs.len(), 0);
    let mut slots: Vec<(&Contrib, &mut [u8; CONTRIB_BYTES])> = contribs
        .iter()
        .zip(out[start..].as_chunks_mut::<CONTRIB_BYTES>().0)
        .collect();
    turbonop_par::for_each_chunk_mut(&mut slots, 1 << 14, |part| {
        for (c, b) in part {
            b.copy_from_slice(as_bytes(&c.record()));
        }
    });
    drop(slots);
    out.extend_from_slice(&map);
    out.extend_from_slice(file_info_bytes);
    out.extend_from_slice(&ec);
    out.extend_from_slice(&debug_stream_numbers);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A module with more files than its count can say has as many as it
    /// can: the next module's are where its count puts them.
    #[test]
    fn a_module_has_at_most_65535_files() {
        let mut files = ModuleFiles::default();
        for _ in 0..65_540 {
            files.push(b"a.h");
        }
        let modules = [
            ModuleInfo {
                files,
                ..ModuleInfo::default()
            },
            ModuleInfo {
                files: [b"b.h".to_vec()].into_iter().collect(),
                ..ModuleInfo::default()
            },
        ];
        let info = file_info(&modules);
        let u16_at = |at: usize| turbonop_core::u16_le_at(&info, at).unwrap();
        assert_eq!((u16_at(8), u16_at(10)), (65_535, 1));
        // (The offsets, after the counts: the second module's one last.)
        let last = turbonop_core::u32_le_at(&info, 12 + 4 * 65_535).unwrap() as usize;
        let names = 12 + 4 * 65_536;
        assert_eq!(&info[names + last..names + last + 4], b"b.h\0");
    }

    /// Each file's name once, in order of first naming; each module's
    /// files' offsets among them.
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
                let o = *at.entry(f).or_insert_with(|| {
                    let o = crate::n32(names.len());
                    names.extend_from_slice(f);
                    names.push(0);
                    o
                });
                offsets.push(o);
            }
            assert_eq!(file_names(&modules), (names, offsets));
        }
    }

    /// A DBI with the last one's file info kept whole is the one its
    /// modules' files would make.
    #[test]
    fn kept_file_info_is_what_the_files_make() {
        let modules: Vec<ModuleInfo> = (0..5usize)
            .map(|m| ModuleInfo {
                name: format!("m{m}.obj").into_bytes(),
                files: (0..m)
                    .map(|f| format!("f{}.h", f % 3).into_bytes())
                    .collect(),
                ..ModuleInfo::default()
            })
            .collect();
        let header = || Header {
            age: 2,
            machine: 0x8664,
            globals: 7,
            publics: 8,
            records: 9,
            stripped: false,
        };
        let contribs = [Contrib::default()];
        let ec = StringTable::default();
        let debug = [0xFFFF; debug_stream::COUNT];
        let whole = dbi_stream(header(), &modules, &contribs, &[(0, 16)], &ec, &debug, None);
        let kept = KeptFiles {
            substream: file_info(&modules),
            counts: modules
                .iter()
                .map(|m| u16::try_from(m.files.len()).unwrap())
                .collect(),
        };
        let bare: Vec<ModuleInfo> = modules
            .iter()
            .map(|m| ModuleInfo {
                files: ModuleFiles::default(),
                ..m.clone()
            })
            .collect();
        let with_kept = dbi_stream(
            header(),
            &bare,
            &contribs,
            &[(0, 16)],
            &ec,
            &debug,
            Some(&kept),
        );
        assert_eq!(with_kept, whole);
    }
}

/// A module's source files' names, in order, in one buffer (not a list of
/// its own for each: a large link's modules name two million).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModuleFiles {
    /// The names, one after another.
    bytes: Vec<u8>,
    /// Where each ends in `bytes`.
    ends: Vec<u32>,
}

impl ModuleFiles {
    /// Room for `names` more names, of `bytes` bytes in all.
    pub fn reserve(&mut self, names: usize, bytes: usize) {
        self.bytes.reserve(bytes);
        self.ends.reserve(names);
    }

    /// Adds a name. (Past the most a module can have, left out: their
    /// count has 16 bits, and a reader finds the next module's by it.)
    pub fn push(&mut self, name: &[u8]) {
        if self.ends.len() == usize::from(u16::MAX) {
            return;
        }
        self.bytes.extend_from_slice(name);
        self.ends.push(crate::n32(self.bytes.len()));
    }

    /// How many names.
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// Name `i`.
    pub fn get(&self, i: usize) -> Option<&[u8]> {
        let end = *self.ends.get(i)? as usize;
        let start = if i == 0 { 0 } else { self.ends[i - 1] as usize };
        Some(&self.bytes[start..end])
    }

    /// The names, in order.
    pub fn iter(&self) -> FileNames<'_> {
        FileNames {
            files: self,
            next: 0,
            start: 0,
        }
    }
}

/// [`ModuleFiles`]' names, in order.
pub struct FileNames<'a> {
    files: &'a ModuleFiles,
    next: usize,
    start: usize,
}

impl<'a> Iterator for FileNames<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let end = *self.files.ends.get(self.next)? as usize;
        let name = &self.files.bytes[self.start..end];
        self.next += 1;
        self.start = end;
        Some(name)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.files.ends.len() - self.next;
        (n, Some(n))
    }
}

impl ExactSizeIterator for FileNames<'_> {}

impl<'a> IntoIterator for &'a ModuleFiles {
    type Item = &'a [u8];
    type IntoIter = FileNames<'a>;

    fn into_iter(self) -> FileNames<'a> {
        self.iter()
    }
}

impl<T: AsRef<[u8]>> FromIterator<T> for ModuleFiles {
    fn from_iter<I: IntoIterator<Item = T>>(names: I) -> ModuleFiles {
        let mut out = ModuleFiles::default();
        for n in names {
            out.push(n.as_ref());
        }
        out
    }
}

impl<T: AsRef<[u8]>> From<Vec<T>> for ModuleFiles {
    fn from(names: Vec<T>) -> ModuleFiles {
        names.into_iter().collect()
    }
}
