//! The DBI stream (stream 3): modules, section contributions, the section
//! map, source files, and the indexes of other streams.

use crate::msf::SN_NIL;
use turbonop_core::{
    Error, ErrorKind, I32Le, Reader, Result, U16Le, U32Le, pod, read_at, read_slice_at,
};

pod! {
    /// The DBI stream's header (`NewDBIHdr`): its version, the indexes of
    /// the symbol streams, and the sizes of the substreams that follow.
    #[derive(Debug)]
    pub struct DbiHeader {
        pub version_signature: I32Le,
        pub version_header: U32Le,
        pub age: U32Le,
        pub global_stream_index: U16Le,
        pub build_number: U16Le,
        pub public_stream_index: U16Le,
        pub pdb_dll_version: U16Le,
        pub sym_record_stream: U16Le,
        pub pdb_dll_rbld: U16Le,
        pub mod_info_size: I32Le,
        pub section_contribution_size: I32Le,
        pub section_map_size: I32Le,
        pub source_info_size: I32Le,
        pub type_server_map_size: I32Le,
        pub mfc_type_server_index: U32Le,
        pub optional_dbg_header_size: I32Le,
        pub ec_substream_size: I32Le,
        pub flags: U16Le,
        pub machine: U16Le,
        pub padding: U32Le,
    }

    /// A section contribution: a range of a section that came from a module.
    #[derive(Debug)]
    pub struct SectionContrib {
        pub section: U16Le,
        pub padding1: U16Le,
        pub offset: I32Le,
        pub size: I32Le,
        pub characteristics: U32Le,
        pub module_index: U16Le,
        pub padding2: U16Le,
        pub data_crc: U32Le,
        pub reloc_crc: U32Le,
    }

    /// A module's entry in the module info substream (`MODI`), before its
    /// name and its object's name.
    #[derive(Debug)]
    pub struct ModInfoHeader {
        pub unused: U32Le,
        pub section_contrib: SectionContrib,
        pub flags: U16Le,
        pub module_sym_stream: U16Le,
        pub sym_byte_size: U32Le,
        pub c11_byte_size: U32Le,
        pub c13_byte_size: U32Le,
        pub source_file_count: U16Le,
        pub padding: U16Le,
        pub unused2: U32Le,
        pub source_file_name_index: U32Le,
        pub pdb_file_path_name_index: U32Le,
    }

    /// An entry of the section map substream: a logical segment of the
    /// image.
    #[derive(Debug)]
    pub struct SectionMapEntry {
        pub flags: U16Le,
        pub ovl: U16Le,
        pub group: U16Le,
        pub frame: U16Le,
        pub section_name: U16Le,
        pub class_name: U16Le,
        pub offset: U32Le,
        pub section_length: U32Le,
    }
}

/// The header's signature: a DBI stream of a version that says which.
pub const SIGNATURE: i32 = -1;

/// The header's version, since Visual C++ 7.0.
pub const VERSION_V70: u32 = 19_990_903;

/// The header's flag of a PDB without private symbols.
pub const FLAG_STRIPPED: u16 = 2;

/// The section contribution substream's version (its first word): the
/// original layout, of [`SectionContrib`]s.
pub const SC_VER60: u32 = crate::VERSION_TAG + 19_970_605;
/// The section contribution substream's version: V2, each
/// [`SectionContrib`] followed by its COFF section index in its object.
pub const SC_V2: u32 = crate::VERSION_TAG + 20_140_516;

/// The size of the section contribution substream's version.
const SC_VERSION_SIZE: usize = size_of::<U32Le>();

/// The size of what V2 appends to each [`SectionContrib`]: the COFF
/// section index.
const SC_V2_COFF_SECTION_SIZE: usize = size_of::<U32Le>();

/// The size of the section map substream's header: its entry count and its
/// count of logical segments, 16 bits each.
const SECTION_MAP_HEADER_SIZE: usize = 2 * size_of::<U16Le>();

/// The alignment of each module's entry in the module info substream.
const MODULE_INFO_ALIGNMENT: usize = 4;

/// A section map entry's flags.
pub mod section_map_flags {
    /// The segment is readable.
    pub const READ: u16 = 0x0001;
    /// The segment is writable.
    pub const WRITE: u16 = 0x0002;
    /// The segment is executable.
    pub const EXECUTE: u16 = 0x0004;
    /// The segment's addresses are 32-bit.
    pub const ADDRESS_IS_32_BIT: u16 = 0x0008;
    /// The frame is a selector.
    pub const IS_SELECTOR: u16 = 0x0100;
    /// The frame is an absolute address.
    pub const IS_ABSOLUTE_ADDRESS: u16 = 0x0200;
}

/// Indexes of the optional debug header's streams.
pub mod dbg_stream {
    /// Frame pointer omission records (`FPO_DATA`).
    pub const FPO: usize = 0;
    /// Exception data.
    pub const EXCEPTION: usize = 1;
    /// The relocations the linker applied ([`crate::fixup`]).
    pub const FIXUP: usize = 2;
    /// The address map from a rewritten image's addresses to the original's.
    pub const OMAP_TO_SRC: usize = 3;
    /// The address map from the original image's addresses to the rewritten's.
    pub const OMAP_FROM_SRC: usize = 4;
    /// The image's section headers.
    pub const SECTION_HEADERS: usize = 5;
    /// The map of metadata tokens to record ids.
    pub const TOKEN_RID_MAP: usize = 6;
    /// A copy of the image's `.xdata`.
    pub const XDATA: usize = 7;
    /// A copy of the image's `.pdata`.
    pub const PDATA: usize = 8;
    /// Frame data records (`FRAMEDATA`).
    pub const NEW_FPO: usize = 9;
    /// The original image's section headers, before it was rewritten.
    pub const SECTION_HEADERS_ORIG: usize = 10;
    /// How many there are.
    pub const COUNT: usize = 11;
}

/// A record of the `FPO` debug stream (`FPO_DATA`): its length.
pub const FPO_RECORD_SIZE: usize = 16;

/// A record of the `NEW_FPO` debug stream (`FRAMEDATA`): its length.
pub const FRAME_DATA_RECORD_SIZE: usize = 32;

/// Where a `FRAMEDATA` record names its frame's program (`frameFunc`: an
/// offset in `/names`).
pub const FRAME_DATA_PROGRAM: usize = 20;

/// The section contribution substream: an array of [`SectionContrib`]s,
/// 28 bytes each in the original version and 32 in V2 (which appends the
/// contribution's COFF section index in its object).
#[derive(Clone, Copy, Debug)]
pub struct SectionContribs<'s> {
    entries: &'s [u8],
    stride: usize,
}

impl<'s> SectionContribs<'s> {
    fn parse(data: &'s [u8]) -> Result<Self> {
        if data.is_empty() {
            return Ok(Self {
                entries: &[],
                stride: size_of::<SectionContrib>(),
            });
        }
        let stride = match read_at::<U32Le>(data, 0)?.get() {
            SC_VER60 => size_of::<SectionContrib>(),
            SC_V2 => size_of::<SectionContrib>() + SC_V2_COFF_SECTION_SIZE,
            _ => {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    0,
                    "section contribution version",
                ));
            }
        };
        Ok(Self {
            entries: data.get(SC_VERSION_SIZE..).unwrap_or_default(),
            stride,
        })
    }

    /// Whether this is the V2 layout.
    pub fn is_v2(&self) -> bool {
        self.stride != size_of::<SectionContrib>()
    }

    /// How many contributions there are.
    pub fn len(&self) -> usize {
        self.entries.len() / self.stride
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Contribution `index`.
    pub fn get(&self, index: usize) -> Option<&'s SectionContrib> {
        let offset = index.checked_mul(self.stride)?;
        if index >= self.len() {
            return None;
        }
        read_at(self.entries, offset as u64).ok()
    }

    /// For V2: the COFF section index, in its object, of entry `index`.
    pub fn coff_section(&self, index: usize) -> Option<u32> {
        if !self.is_v2() || index >= self.len() {
            return None;
        }
        let offset = index * self.stride + size_of::<SectionContrib>();
        read_at::<U32Le>(self.entries, offset as u64)
            .ok()
            .map(|v| v.get())
    }

    /// Every contribution, in order.
    pub fn iter(&self) -> impl Iterator<Item = &'s SectionContrib> + 's {
        let this = *self;
        // `get` cannot fail for an index below `len`.
        (0..this.len()).filter_map(move |i| this.get(i))
    }
}

/// A module (compiland) as described by the DBI stream.
#[derive(Clone, Copy, Debug)]
pub struct Module<'s> {
    pub index: usize,
    pub header: &'s ModInfoHeader,
    pub name: &'s [u8],
    pub object_name: &'s [u8],
}

impl Module<'_> {
    /// The module's symbol stream, if any.
    pub fn stream(&self) -> Option<u32> {
        let s = self.header.module_sym_stream.get();
        (s != SN_NIL).then_some(u32::from(s))
    }

    /// The module's name, as text (lossily).
    pub fn name_str(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(self.name)
    }
}

/// The parsed DBI stream. Substreams are located once; their contents are
/// read on demand.
#[derive(Debug)]
pub struct DbiStream<'s> {
    pub header: &'s DbiHeader,
    modules: Vec<Module<'s>>,
    section_contribs: &'s [u8],
    section_map: &'s [u8],
    file_info: &'s [u8],
    ec: &'s [u8],
    debug_streams: &'s [U16Le],
}

impl<'s> DbiStream<'s> {
    /// The DBI stream `data`: its header, its modules, and where each
    /// substream is.
    pub fn parse(data: &'s [u8]) -> Result<Self> {
        let header: &DbiHeader = read_at(data, 0)?;
        if header.version_signature.get() != SIGNATURE {
            return Err(Error::new(ErrorKind::Unsupported, 0, "DBI version"));
        }
        let mut r = Reader::with_base(data, 0);
        r.skip(size_of::<DbiHeader>())?;
        let size = |v: i32| {
            usize::try_from(v)
                .map_err(|_| Error::new(ErrorKind::Malformed, 0, "DBI substream size"))
        };
        let mod_info = r.bytes(size(header.mod_info_size.get())?)?;
        let section_contribs = r.bytes(size(header.section_contribution_size.get())?)?;
        let section_map = r.bytes(size(header.section_map_size.get())?)?;
        let file_info = r.bytes(size(header.source_info_size.get())?)?;
        r.skip(size(header.type_server_map_size.get())?)?;
        let ec = r.bytes(size(header.ec_substream_size.get())?)?;
        let debug_header = r.bytes(size(header.optional_dbg_header_size.get())?)?;
        let debug_streams = read_slice_at(
            debug_header,
            0,
            (debug_header.len() / size_of::<U16Le>()) as u64,
        )?;

        let mut modules = Vec::new();
        let mut module_info = Reader::new(mod_info);
        while !module_info.is_empty() {
            let header: &ModInfoHeader = module_info.read()?;
            let name = module_info.cstr()?;
            let object_name = module_info.cstr()?;
            module_info.align_to(MODULE_INFO_ALIGNMENT)?;
            modules.push(Module {
                index: modules.len(),
                header,
                name,
                object_name,
            });
        }
        Ok(Self {
            header,
            modules,
            section_contribs,
            section_map,
            file_info,
            ec,
            debug_streams,
        })
    }

    /// The modules, in order.
    pub fn modules(&self) -> &[Module<'s>] {
        &self.modules
    }

    /// The image's machine (`IMAGE_FILE_MACHINE_*`).
    pub fn machine(&self) -> u16 {
        self.header.machine.get()
    }

    /// The stream index of the global symbols' hash (the GSI).
    pub fn globals_stream(&self) -> u32 {
        u32::from(self.header.global_stream_index.get())
    }

    /// The stream index of the public symbols' hash (the PSI).
    pub fn publics_stream(&self) -> u32 {
        u32::from(self.header.public_stream_index.get())
    }

    /// The stream index of the symbol records the hashes index.
    pub fn symbol_records_stream(&self) -> u32 {
        u32::from(self.header.sym_record_stream.get())
    }

    /// A stream from the optional debug header (see [`dbg_stream`]).
    pub fn debug_stream(&self, which: usize) -> Option<u32> {
        let s = self.debug_streams.get(which)?.get();
        (s != SN_NIL).then_some(u32::from(s))
    }

    /// Section contributions, sorted by section and offset, in either
    /// substream version.
    pub fn section_contribs(&self) -> Result<SectionContribs<'s>> {
        SectionContribs::parse(self.section_contribs)
    }

    /// The contribution containing `section:offset`, by binary search.
    pub fn contribution_at(&self, section: u16, offset: u32) -> Option<&'s SectionContrib> {
        let contribs = self.section_contribs().ok()?;
        let key = (section, i64::from(offset));
        let mut lo = 0;
        let mut hi = contribs.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let c = contribs.get(mid)?;
            if (c.section.get(), i64::from(c.offset.get())) <= key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let c = contribs.get(lo.checked_sub(1)?)?;
        (c.section.get() == section
            && i64::from(offset) < i64::from(c.offset.get()) + i64::from(c.size.get()))
        .then_some(c)
    }

    /// The section map's entries.
    pub fn section_map(&self) -> Result<&'s [SectionMapEntry]> {
        if self.section_map.len() < SECTION_MAP_HEADER_SIZE {
            return Ok(&[]);
        }
        let count = read_at::<U16Le>(self.section_map, 0)?.get();
        read_slice_at(
            self.section_map,
            SECTION_MAP_HEADER_SIZE as u64,
            u64::from(count),
        )
    }

    /// The source files of each module (as offsets into the file name
    /// buffer, resolved).
    pub fn module_files(&self, module: usize) -> Result<Vec<&'s [u8]>> {
        files_of(self.file_info, module)
    }

    /// The file info substream, as it is (its size padded to 4 bytes).
    pub fn file_info(&self) -> &'s [u8] {
        self.file_info
    }

    /// How many source files each module names (by the file info
    /// substream; none if it has none).
    pub fn module_file_counts(&self) -> Result<Vec<u16>> {
        if self.file_info.is_empty() {
            return Ok(Vec::new());
        }
        let mut r = Reader::new(self.file_info);
        let counts = file_counts(&mut r)?;
        Ok(counts.iter().map(|c| c.get()).collect())
    }

    /// The EC (edit and continue) name table.
    pub fn ec_names(&self) -> Result<crate::names::StringTable<'s>> {
        crate::names::StringTable::parse(self.ec)
    }
}

/// The file info substream's count of each module's files, `r` left after
/// them (at the files' name offsets). Its 16-bit total and start indices
/// are passed over: past 65,535 files they wrap.
fn file_counts<'s>(r: &mut Reader<'s>) -> Result<&'s [U16Le]> {
    let modules = usize::from(r.u16_le()?);
    let _total_files: u16 = r.u16_le()?;
    let _start_indices: &[U16Le] = r.read_slice(modules)?;
    r.read_slice(modules)
}

/// Module `module`'s source files, from the DBI's file info substream
/// (`file_info`).
fn files_of(file_info: &[u8], module: usize) -> Result<Vec<&[u8]>> {
    // PDBs with no modules (managed code) have no file info at all.
    if file_info.is_empty() {
        return Ok(Vec::new());
    }
    let mut r = Reader::new(file_info);
    let counts = file_counts(&mut r)?;
    let total: usize = counts.iter().map(|c| usize::from(c.get())).sum();
    let offsets: &[U32Le] = r.read_slice(total)?;
    let names = r.remaining();
    let Some(count) = counts.get(module) else {
        return Ok(Vec::new());
    };
    // (The start indices are 16-bit: past 65,535 files they wrap, and some
    // writers leave them unset. The counts before it are the start.)
    let start: usize = counts[..module].iter().map(|c| usize::from(c.get())).sum();
    let mut out = Vec::new();
    for off in offsets.iter().skip(start).take(usize::from(count.get())) {
        out.push(turbonop_core::cstr_at(names, u64::from(off.get()))?);
    }
    Ok(out)
}

#[cfg(test)]
mod files_tests {
    /// Past 65,535 files, a module's 16-bit start index wraps: its files
    /// are found by the counts before it.
    #[test]
    fn a_module_past_65535_files_has_its_own() {
        let counts = [40_000u16, 40_000, 1];
        let total: usize = counts.iter().map(|&c| usize::from(c)).sum();
        let mut d = Vec::new();
        d.extend_from_slice(&3u16.to_le_bytes());
        d.extend_from_slice(&(total as u16).to_le_bytes());
        let mut start = 0u32;
        for c in counts {
            d.extend_from_slice(&(start as u16).to_le_bytes());
            start += u32::from(c);
        }
        for c in counts {
            d.extend_from_slice(&c.to_le_bytes());
        }
        // (Every file "a", but the last module's, "z".)
        for i in 0..total {
            let off: u32 = if i + 1 == total { 2 } else { 0 };
            d.extend_from_slice(&off.to_le_bytes());
        }
        d.extend_from_slice(b"a\0z\0");
        assert_eq!(super::files_of(&d, 2).unwrap(), vec![&b"z"[..]]);
        assert_eq!(super::files_of(&d, 1).unwrap().len(), 40_000);
        assert_eq!(super::files_of(&d, 0).unwrap()[0], b"a");
    }
}
