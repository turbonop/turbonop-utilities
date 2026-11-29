//! Mach-O's on-disk structures, as laid out in the file. A thin file's
//! fields are in its byte order, read with its [`Endian`]
//! (`field.get(endian)`); a universal file's headers are big-endian.
//!
//! [`Endian`]: turbonop_core::Endian

use turbonop_core::{U16E, U32Be, U32E, U64Be, U64E, pod};

pod! {
    /// `mach_header`: a 32-bit file's header.
    pub struct MachHeader32 {
        pub magic: U32E,
        pub cputype: U32E,
        pub cpusubtype: U32E,
        pub filetype: U32E,
        pub ncmds: U32E,
        pub sizeofcmds: U32E,
        pub flags: U32E,
    }

    /// `mach_header_64`: a 64-bit file's header.
    pub struct MachHeader64 {
        pub magic: U32E,
        pub cputype: U32E,
        pub cpusubtype: U32E,
        pub filetype: U32E,
        pub ncmds: U32E,
        pub sizeofcmds: U32E,
        pub flags: U32E,
        pub reserved: U32E,
    }

    /// `load_command`: what every load command starts with.
    pub struct LoadCommand {
        pub cmd: U32E,
        pub cmdsize: U32E,
    }

    /// `segment_command` (`LC_SEGMENT`); its sections follow it.
    pub struct SegmentCommand32 {
        pub cmd: U32E,
        pub cmdsize: U32E,
        pub segname: [u8; 16],
        pub vmaddr: U32E,
        pub vmsize: U32E,
        pub fileoff: U32E,
        pub filesize: U32E,
        pub maxprot: U32E,
        pub initprot: U32E,
        pub nsects: U32E,
        pub flags: U32E,
    }

    /// `segment_command_64` (`LC_SEGMENT_64`); its sections follow it.
    pub struct SegmentCommand64 {
        pub cmd: U32E,
        pub cmdsize: U32E,
        pub segname: [u8; 16],
        pub vmaddr: U64E,
        pub vmsize: U64E,
        pub fileoff: U64E,
        pub filesize: U64E,
        pub maxprot: U32E,
        pub initprot: U32E,
        pub nsects: U32E,
        pub flags: U32E,
    }

    /// `section`: a 32-bit segment's section.
    pub struct Section32 {
        pub sectname: [u8; 16],
        pub segname: [u8; 16],
        pub addr: U32E,
        pub size: U32E,
        pub offset: U32E,
        pub align: U32E,
        pub reloff: U32E,
        pub nreloc: U32E,
        pub flags: U32E,
        pub reserved1: U32E,
        pub reserved2: U32E,
    }

    /// `section_64`: a 64-bit segment's section.
    pub struct Section64 {
        pub sectname: [u8; 16],
        pub segname: [u8; 16],
        pub addr: U64E,
        pub size: U64E,
        pub offset: U32E,
        pub align: U32E,
        pub reloff: U32E,
        pub nreloc: U32E,
        pub flags: U32E,
        pub reserved1: U32E,
        pub reserved2: U32E,
        pub reserved3: U32E,
    }

    /// `symtab_command` (`LC_SYMTAB`).
    pub struct SymtabCommand {
        pub cmd: U32E,
        pub cmdsize: U32E,
        pub symoff: U32E,
        pub nsyms: U32E,
        pub stroff: U32E,
        pub strsize: U32E,
    }

    /// `dysymtab_command` (`LC_DYSYMTAB`).
    pub struct DysymtabCommand {
        pub cmd: U32E,
        pub cmdsize: U32E,
        pub ilocalsym: U32E,
        pub nlocalsym: U32E,
        pub iextdefsym: U32E,
        pub nextdefsym: U32E,
        pub iundefsym: U32E,
        pub nundefsym: U32E,
        pub tocoff: U32E,
        pub ntoc: U32E,
        pub modtaboff: U32E,
        pub nmodtab: U32E,
        pub extrefsymoff: U32E,
        pub nextrefsyms: U32E,
        pub indirectsymoff: U32E,
        pub nindirectsyms: U32E,
        pub extreloff: U32E,
        pub nextrel: U32E,
        pub locreloff: U32E,
        pub nlocrel: U32E,
    }

    /// `nlist`: a 32-bit file's symbol.
    pub struct Nlist32 {
        pub n_strx: U32E,
        pub n_type: u8,
        pub n_sect: u8,
        pub n_desc: U16E,
        pub n_value: U32E,
    }

    /// `nlist_64`: a 64-bit file's symbol.
    pub struct Nlist64 {
        pub n_strx: U32E,
        pub n_type: u8,
        pub n_sect: u8,
        pub n_desc: U16E,
        pub n_value: U64E,
    }

    /// `relocation_info`: a plain relocation entry (`r_address`, then
    /// `r_symbolnum`, `r_pcrel`, `r_length`, `r_extern`, and `r_type`
    /// packed in a word, from its low bits on a little-endian CPU, from
    /// its high bits on a big-endian one); a scattered one
    /// (`scattered_relocation_info`) has `R_SCATTERED` in its first word.
    pub struct RelocationInfo {
        pub address: U32E,
        pub info: U32E,
    }

    /// `linkedit_data_command`: a link-edit table's place
    /// (`LC_CODE_SIGNATURE`, `LC_FUNCTION_STARTS`, `LC_DATA_IN_CODE`, ...).
    pub struct LinkeditDataCommand {
        pub cmd: U32E,
        pub cmdsize: U32E,
        pub dataoff: U32E,
        pub datasize: U32E,
    }

    /// `dyld_info_command` (`LC_DYLD_INFO`, `LC_DYLD_INFO_ONLY`).
    pub struct DyldInfoCommand {
        pub cmd: U32E,
        pub cmdsize: U32E,
        pub rebase_off: U32E,
        pub rebase_size: U32E,
        pub bind_off: U32E,
        pub bind_size: U32E,
        pub weak_bind_off: U32E,
        pub weak_bind_size: U32E,
        pub lazy_bind_off: U32E,
        pub lazy_bind_size: U32E,
        pub export_off: U32E,
        pub export_size: U32E,
    }

    /// `dylib_command` (`LC_LOAD_DYLIB`, `LC_ID_DYLIB`, ...); the name
    /// (an `lc_str`: its offset in the command) follows it.
    pub struct DylibCommand {
        pub cmd: U32E,
        pub cmdsize: U32E,
        pub name: U32E,
        pub timestamp: U32E,
        pub current_version: U32E,
        pub compatibility_version: U32E,
    }

    /// `rpath_command` (`LC_RPATH`), and `dylinker_command`
    /// (`LC_LOAD_DYLINKER`, ...): a command and one `lc_str`.
    pub struct PathCommand {
        pub cmd: U32E,
        pub cmdsize: U32E,
        pub path: U32E,
    }

    /// `uuid_command` (`LC_UUID`).
    pub struct UuidCommand {
        pub cmd: U32E,
        pub cmdsize: U32E,
        pub uuid: [u8; 16],
    }

    /// `entry_point_command` (`LC_MAIN`).
    pub struct EntryPointCommand {
        pub cmd: U32E,
        pub cmdsize: U32E,
        pub entryoff: U64E,
        pub stacksize: U64E,
    }

    /// `version_min_command` (`LC_VERSION_MIN_*`).
    pub struct VersionMinCommand {
        pub cmd: U32E,
        pub cmdsize: U32E,
        pub version: U32E,
        pub sdk: U32E,
    }

    /// `build_version_command` (`LC_BUILD_VERSION`); its `ntools`
    /// `build_tool_version`s follow it.
    pub struct BuildVersionCommand {
        pub cmd: U32E,
        pub cmdsize: U32E,
        pub platform: U32E,
        pub minos: U32E,
        pub sdk: U32E,
        pub ntools: U32E,
    }

    /// `build_tool_version`.
    pub struct BuildToolVersion {
        pub tool: U32E,
        pub version: U32E,
    }

    /// `source_version_command` (`LC_SOURCE_VERSION`).
    pub struct SourceVersionCommand {
        pub cmd: U32E,
        pub cmdsize: U32E,
        pub version: U64E,
    }

    /// `linker_option_command` (`LC_LINKER_OPTION`); its `count` strings
    /// follow it.
    pub struct LinkerOptionCommand {
        pub cmd: U32E,
        pub cmdsize: U32E,
        pub count: U32E,
    }

    /// `note_command` (`LC_NOTE`).
    pub struct NoteCommand {
        pub cmd: U32E,
        pub cmdsize: U32E,
        pub data_owner: [u8; 16],
        pub offset: U64E,
        pub size: U64E,
    }

    /// `encryption_info_command_64` (`LC_ENCRYPTION_INFO_64`; the 32-bit
    /// command lacks `pad`).
    pub struct EncryptionInfoCommand64 {
        pub cmd: U32E,
        pub cmdsize: U32E,
        pub cryptoff: U32E,
        pub cryptsize: U32E,
        pub cryptid: U32E,
        pub pad: U32E,
    }

    /// `fat_header`: a universal file's header (big-endian); its
    /// `nfat_arch` `fat_arch`es (or `fat_arch_64`s) follow it.
    pub struct FatHeader {
        pub magic: U32Be,
        pub nfat_arch: U32Be,
    }

    /// `fat_arch`: a universal file's image (`FAT_MAGIC`).
    pub struct FatArch32 {
        pub cputype: U32Be,
        pub cpusubtype: U32Be,
        pub offset: U32Be,
        pub size: U32Be,
        pub align: U32Be,
    }

    /// `fat_arch_64`: a universal file's image (`FAT_MAGIC_64`).
    pub struct FatArch64 {
        pub cputype: U32Be,
        pub cpusubtype: U32Be,
        pub offset: U64Be,
        pub size: U64Be,
        pub align: U32Be,
        pub reserved: U32Be,
    }
}
