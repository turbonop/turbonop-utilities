//! The image's headers: the DOS header and its stub, the Rich header, the
//! PE header, and the sections'.

use super::{Image, defined};
use crate::address::Rva;
use crate::config::{Config, Machine, PAGE, Subsystem, WINDOWS_8};
use crate::dos_stub::stub;
use crate::image_headers::{
    DIRECTORIES, NEW_HEADER_OFFSET_FIELD, PE_SIGNATURE, optional_header_size,
};
use crate::index::{ChunkId, GlobalId};
use crate::layout::{ChunkKind, OutputSection, align_up};
use crate::link_exe;
use crate::object::scn;
use std::mem::size_of;
use turbonop_coff::file_characteristics;
use turbonop_coff::raw::{FileHeader, SectionHeader};
use turbonop_core::{Pod, as_bytes};
use turbonop_pe_image::imports::{DelayLoadDescriptor, ImportDescriptor};
use turbonop_pe_image::raw::{DataDirectory, OptionalHeader32, OptionalHeader64};
use turbonop_pe_image::{directory, dll_characteristics, magic, tls};

/// The size x86's load configuration is given before Windows 8, whatever
/// its own `Size` says: what those loaders know of it.
const LOAD_CONFIGURATION_BEFORE_8: u32 = 0x40;

/// Writes structures one after another.
struct Writer<'a> {
    out: &'a mut [u8],
    at: usize,
}

impl Writer<'_> {
    fn bytes(&mut self, bytes: &[u8]) {
        self.out[self.at..self.at + bytes.len()].copy_from_slice(bytes);
        self.at += bytes.len();
    }

    fn put<T: Pod>(&mut self, value: &T) {
        self.bytes(as_bytes(value));
    }
}

/// A PE32 header's 32-bit field for a value given as 64 bits (a base,
/// stack, or heap size, which a 32-bit image can't exceed; the largest if
/// asked for more).
fn field32(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// `header` as a 32-bit image has it.
fn narrowed(header: &OptionalHeader64, base_of_data: u32) -> OptionalHeader32 {
    OptionalHeader32 {
        magic: magic::PE32.into(),
        major_linker_version: header.major_linker_version,
        minor_linker_version: header.minor_linker_version,
        size_of_code: header.size_of_code,
        size_of_initialized_data: header.size_of_initialized_data,
        size_of_uninitialized_data: header.size_of_uninitialized_data,
        address_of_entry_point: header.address_of_entry_point,
        base_of_code: header.base_of_code,
        base_of_data: base_of_data.into(),
        image_base: field32(header.image_base.get()).into(),
        section_alignment: header.section_alignment,
        file_alignment: header.file_alignment,
        major_operating_system_version: header.major_operating_system_version,
        minor_operating_system_version: header.minor_operating_system_version,
        major_image_version: header.major_image_version,
        minor_image_version: header.minor_image_version,
        major_subsystem_version: header.major_subsystem_version,
        minor_subsystem_version: header.minor_subsystem_version,
        win32_version_value: header.win32_version_value,
        size_of_image: header.size_of_image,
        size_of_headers: header.size_of_headers,
        check_sum: header.check_sum,
        subsystem: header.subsystem,
        dll_characteristics: header.dll_characteristics,
        size_of_stack_reserve: field32(header.size_of_stack_reserve.get()).into(),
        size_of_stack_commit: field32(header.size_of_stack_commit.get()).into(),
        size_of_heap_reserve: field32(header.size_of_heap_reserve.get()).into(),
        size_of_heap_commit: field32(header.size_of_heap_commit.get()).into(),
        loader_flags: header.loader_flags,
        number_of_rva_and_sizes: header.number_of_rva_and_sizes,
    }
}

/// The file header's characteristics.
fn file_flags(c: &Config, is_64: bool) -> u16 {
    use file_characteristics as flag;
    [
        (true, flag::EXECUTABLE_IMAGE),
        (c.fixed(), flag::RELOCS_STRIPPED),
        (c.large_addresses(), flag::LARGE_ADDRESS_AWARE),
        (!is_64, flag::MACHINE_32BIT),
        (c.dll || c.clr_net_core, flag::DLL),
        (c.driver.is_some_and(|d| d.up_only), flag::UP_SYSTEM_ONLY),
        (c.swap_run_cd, flag::REMOVABLE_RUN_FROM_SWAP),
        (c.swap_run_net, flag::NET_RUN_FROM_SWAP),
    ]
    .into_iter()
    .fold(0, |all, (given, flag)| if given { all | flag } else { all })
}

/// The optional header's DLL characteristics; `no_seh`, for a SafeSEH image
/// with no handlers, as link.exe marks it.
fn dll_flags(c: &Config, no_seh: bool) -> u16 {
    use dll_characteristics as flag;
    [
        (c.high_entropy_va(), flag::HIGH_ENTROPY_VA),
        (c.dynamic_base(), flag::DYNAMIC_BASE),
        (c.integrity_check, flag::FORCE_INTEGRITY),
        (c.nx_compat(), flag::NX_COMPAT),
        (!c.allow_isolation, flag::NO_ISOLATION),
        (no_seh, flag::NO_SEH),
        (!c.allow_bind, flag::NO_BIND),
        (c.app_container, flag::APPCONTAINER),
        (c.driver.is_some_and(|d| d.wdm), flag::WDM_DRIVER),
        (c.guarded(), flag::GUARD_CF),
        (c.ts_aware(), flag::TERMINAL_SERVER_AWARE),
    ]
    .into_iter()
    .fold(0, |all, (given, flag)| if given { all | flag } else { all })
}

/// The operating system's version and the subsystem's, as link.exe 14.52
/// sets them: a WDM driver's Windows 98's, 1.10, unless given; a console,
/// GUI or native image's OS version the subsystem's unless given, both the
/// machine's least if neither is (Windows 8's, 6.2, the first for ARM64;
/// else Vista's, 6.0); the others' OS version 0.0 unless given, their
/// subsystem's 1.0 (POSIX's 19.90).
fn versions(c: &Config, machine: Machine, subsystem: Subsystem) -> ((u16, u16), (u16, u16)) {
    let wdm = c.driver.is_some_and(|d| d.wdm);
    let windows = matches!(
        subsystem,
        Subsystem::Console | Subsystem::Windows | Subsystem::Native
    );
    let (os_least, least) = if wdm {
        let least = if machine.is_64() { (1, 10) } else { (1, 0) };
        (least, least)
    } else if windows {
        let least = if machine.is_arm64() || c.app_container {
            WINDOWS_8
        } else {
            (6, 0)
        };
        (least, least)
    } else if subsystem == Subsystem::Posix {
        ((0, 0), (19, 90))
    } else {
        ((0, 0), (1, 0))
    };
    let os = if windows || wdm {
        c.os_version.or(c.subsystem_version).unwrap_or(os_least)
    } else {
        c.os_version.unwrap_or(os_least)
    };
    (os, c.subsystem_version.unwrap_or(least))
}

/// What is reserved and committed of a stack or heap: without a commit, a
/// page, and at least that reserved (`/STACK:0` reserves one, as
/// link.exe's).
fn reserve_and_commit((reserve, commit): (u64, Option<u64>)) -> (u64, u64) {
    let page = u64::from(PAGE);
    match commit {
        Some(commit) => (reserve, commit),
        None => (reserve.max(page), page),
    }
}

/// `section`'s header; its memory's size is `virtual_size`.
fn section_header(section: &OutputSection, virtual_size: u32) -> SectionHeader {
    let mut name = [0u8; 8];
    let n = section.name.len().min(name.len());
    name[..n].copy_from_slice(&section.name[..n]);
    SectionHeader {
        name,
        virtual_size: virtual_size.into(),
        virtual_address: section.rva.into(),
        size_of_raw_data: section.raw_size.into(),
        pointer_to_raw_data: section.file_offset.into(),
        pointer_to_relocations: 0.into(),
        pointer_to_linenumbers: 0.into(),
        number_of_relocations: 0.into(),
        number_of_linenumbers: 0.into(),
        characteristics: section.characteristics.into(),
    }
}

impl Image<'_> {
    /// Writes the headers at the start of `out` (the checksum 0: it is the
    /// whole image's), the entry point the global `entry`.
    pub(super) fn headers(&self, out: &mut [u8], entry: Option<GlobalId>) {
        let c: &Config = &self.r.config;
        let machine = c.machine.unwrap_or(Machine::DEFAULT);
        let is_64 = machine.is_64();
        let dos = stub(c);
        out[..dos.len()].copy_from_slice(&dos);
        let (entries, key, pe) = &self.l.rich;
        if !entries.is_empty() {
            crate::rich::write(&mut out[dos.len()..], entries, *key);
        }
        out[NEW_HEADER_OFFSET_FIELD..NEW_HEADER_OFFSET_FIELD + 4]
            .copy_from_slice(&pe.to_le_bytes());
        let mut w = Writer {
            out,
            at: *pe as usize,
        };
        w.bytes(&PE_SIGNATURE);
        let sections = &self.l.sections;
        w.put(&FileHeader {
            machine: machine.coff().0.into(),
            number_of_sections: u16::try_from(sections.len()).unwrap_or(u16::MAX).into(),
            time_date_stamp: self.stamp.into(),
            pointer_to_symbol_table: 0.into(),
            number_of_symbols: 0.into(),
            #[allow(clippy::cast_possible_truncation)]
            size_of_optional_header: (optional_header_size(is_64) as u16).into(),
            characteristics: file_flags(c, is_64).into(),
        });
        // (Resolution infers it without /SUBSYSTEM, as link.exe does.)
        let subsystem = c.subsystem.unwrap_or(if c.dll {
            Subsystem::Windows
        } else {
            Subsystem::Console
        });
        let (os_version, subsystem_version) = versions(c, machine, subsystem);
        let header = self.optional_header(entry, subsystem, os_version, subsystem_version);
        if is_64 {
            w.put(&header);
        } else {
            let data = sections
                .iter()
                .find(|s| s.characteristics & scn::CNT_CODE == 0);
            // (A page, with no data: link.exe's.)
            w.put(&narrowed(&header, data.map_or(PAGE, |s| s.rva.raw())));
        }
        for (rva, size) in self.directories(machine, subsystem_version) {
            w.put(&DataDirectory {
                virtual_address: rva.into(),
                size: size.into(),
            });
        }
        for (i, s) in sections.iter().enumerate() {
            w.put(&section_header(s, self.l.header_virtual_size(i)));
        }
    }

    /// The optional header, as a 64-bit image has it.
    fn optional_header(
        &self,
        entry: Option<GlobalId>,
        subsystem: Subsystem,
        os_version: (u16, u16),
        subsystem_version: (u16, u16),
    ) -> OptionalHeader64 {
        let c: &Config = &self.r.config;
        let sections = &self.l.sections;
        let size_of = |contents: u32| -> u32 {
            sections
                .iter()
                .filter(|s| s.characteristics & contents != 0)
                .map(|s| s.raw_size.max(align_up(s.virtual_size, self.l.file_align)))
                .sum()
        };
        let stack = reserve_and_commit(c.stack);
        let heap = reserve_and_commit(c.heap);
        let no_seh = self.l.safe_seh.as_ref().is_some_and(Vec::is_empty);
        #[allow(clippy::cast_possible_truncation)]
        OptionalHeader64 {
            magic: magic::PE32_PLUS.into(),
            major_linker_version: link_exe::MAJOR as u8,
            minor_linker_version: link_exe::MINOR as u8,
            size_of_code: size_of(scn::CNT_CODE).into(),
            size_of_initialized_data: size_of(scn::CNT_INITIALIZED_DATA).into(),
            size_of_uninitialized_data: size_of(scn::CNT_UNINITIALIZED_DATA).into(),
            address_of_entry_point: entry
                .and_then(|g| self.rva_of(g))
                .unwrap_or_default()
                .into(),
            // (The first section's, whatever it holds, as link.exe's.)
            base_of_code: sections.first().map_or(Rva::new(PAGE), |s| s.rva).into(),
            image_base: self.base.into(),
            section_alignment: self.l.section_align.into(),
            file_alignment: self.l.file_align.into(),
            major_operating_system_version: os_version.0.into(),
            minor_operating_system_version: os_version.1.into(),
            major_image_version: c.version.0.into(),
            minor_image_version: c.version.1.into(),
            major_subsystem_version: subsystem_version.0.into(),
            minor_subsystem_version: subsystem_version.1.into(),
            win32_version_value: 0.into(),
            size_of_image: self.l.image_size.into(),
            size_of_headers: self.l.headers_size.into(),
            check_sum: 0.into(),
            subsystem: subsystem.number().into(),
            dll_characteristics: dll_flags(c, no_seh).into(),
            size_of_stack_reserve: stack.0.into(),
            size_of_stack_commit: stack.1.into(),
            size_of_heap_reserve: heap.0.into(),
            size_of_heap_commit: heap.1.into(),
            loader_flags: 0.into(),
            number_of_rva_and_sizes: crate::n32(DIRECTORIES).into(),
        }
    }

    /// Each data directory's RVA and size.
    fn directories(
        &self,
        machine: Machine,
        subsystem_version: (u16, u16),
    ) -> [(Rva, u32); DIRECTORIES] {
        let sections = &self.l.sections;
        let named = |name: &[u8]| sections.iter().find(|s| s.name == name);
        let symbol = |name: &[u8]| defined(self.r, name).and_then(|g| self.rva_of(g));
        let mut all = [(Rva::ZERO, 0u32); DIRECTORIES];
        // Its size up to what follows it in its section, as link.exe gives
        // it; its own if nothing does.
        let exports = |c: &crate::layout::Chunk| c.kind == ChunkKind::Exports;
        if let Some((i, c)) = self.l.chunks.enumerate().find(|(_, c)| exports(c)) {
            all[directory::EXPORT] = (c.rva, self.size_with_padding(i));
        }
        if let Some(d) = self.own_chunk(ChunkKind::DebugDirectory) {
            all[directory::DEBUG] = (d.rva, d.size);
        }
        if !self.l.dlls.is_empty() {
            if let Some(d) = self.own_chunk(ChunkKind::ImportDirectory) {
                // The DLLs' entries and the null one after them.
                let null = crate::n32(size_of::<ImportDescriptor>());
                all[directory::IMPORT] = (d.rva, d.size + null);
            }
            // (Its size too up to what follows it.)
            let rva = |&c: &ChunkId| self.l.chunks[c].rva;
            if let (Some(first), Some(last)) = (
                self.iat.iter().flatten().map(rva).min(),
                self.iat.iter().flatten().max_by_key(|&c| rva(c)),
            ) {
                let end = rva(last) + self.size_with_padding(*last);
                all[directory::IAT] = (first, end - first);
            }
        }
        // The delay-load directory: the descriptors and the null one.
        if let Some(rva) = self.delay_rva(ChunkKind::DelayDirectory) {
            let descriptors = self.l.delay_dlls.len() + 1;
            let size = crate::n32(descriptors * size_of::<DelayLoadDescriptor>());
            all[directory::DELAY_IMPORT] = (rva, size);
        }
        if let (Some(r), Some(res)) = (self.own_chunk(ChunkKind::Resources), &self.l.resources) {
            all[directory::RESOURCE] = (r.rva, res.size);
        } else if let Some(r) = named(b".rsrc") {
            // Resources from objects (cvtres's `.rsrc`$01` and ``).
            all[directory::RESOURCE] = (r.rva, r.virtual_size);
        }
        if let Some((_, rva, size)) = self.l.function_table() {
            all[directory::EXCEPTION] = (rva, size);
        }
        if let Some(r) = named(b".reloc") {
            all[directory::BASERELOC] = (r.rva, r.virtual_size);
        }
        if let Some(rva) = symbol(b"_tls_used") {
            all[directory::TLS] = (rva, tls::directory_size(machine.is_64()));
        }
        if let Some(rva) = symbol(b"_load_config_used") {
            // (x86's, for loaders that know only that much of it, those
            // before Windows 8, as link.exe gives it.)
            let size = if machine.is_x86() && subsystem_version < WINDOWS_8 {
                LOAD_CONFIGURATION_BEFORE_8
            } else {
                let usual = if machine.is_64() { 0x140 } else { 0xC0 };
                self.read_u32(rva).unwrap_or(usual)
            };
            all[directory::LOAD_CONFIG] = (rva, size);
        }
        all
    }
}
