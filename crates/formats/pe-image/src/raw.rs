//! An image's own on-disk structures, as laid out in the file (those COFF
//! objects share are `turbonop_coff::raw`'s).

use turbonop_core::{U16Le, U32Le, U64Le, pod};

pod! {
    /// `IMAGE_OPTIONAL_HEADER32`, without the trailing data directories.
    #[derive(Debug)]
    pub struct OptionalHeader32 {
        pub magic: U16Le,
        pub major_linker_version: u8,
        pub minor_linker_version: u8,
        pub size_of_code: U32Le,
        pub size_of_initialized_data: U32Le,
        pub size_of_uninitialized_data: U32Le,
        pub address_of_entry_point: U32Le,
        pub base_of_code: U32Le,
        pub base_of_data: U32Le,
        pub image_base: U32Le,
        pub section_alignment: U32Le,
        pub file_alignment: U32Le,
        pub major_operating_system_version: U16Le,
        pub minor_operating_system_version: U16Le,
        pub major_image_version: U16Le,
        pub minor_image_version: U16Le,
        pub major_subsystem_version: U16Le,
        pub minor_subsystem_version: U16Le,
        pub win32_version_value: U32Le,
        pub size_of_image: U32Le,
        pub size_of_headers: U32Le,
        pub check_sum: U32Le,
        pub subsystem: U16Le,
        pub dll_characteristics: U16Le,
        pub size_of_stack_reserve: U32Le,
        pub size_of_stack_commit: U32Le,
        pub size_of_heap_reserve: U32Le,
        pub size_of_heap_commit: U32Le,
        pub loader_flags: U32Le,
        pub number_of_rva_and_sizes: U32Le,
    }

    /// `IMAGE_OPTIONAL_HEADER64`, without the trailing data directories.
    #[derive(Debug)]
    pub struct OptionalHeader64 {
        pub magic: U16Le,
        pub major_linker_version: u8,
        pub minor_linker_version: u8,
        pub size_of_code: U32Le,
        pub size_of_initialized_data: U32Le,
        pub size_of_uninitialized_data: U32Le,
        pub address_of_entry_point: U32Le,
        pub base_of_code: U32Le,
        pub image_base: U64Le,
        pub section_alignment: U32Le,
        pub file_alignment: U32Le,
        pub major_operating_system_version: U16Le,
        pub minor_operating_system_version: U16Le,
        pub major_image_version: U16Le,
        pub minor_image_version: U16Le,
        pub major_subsystem_version: U16Le,
        pub minor_subsystem_version: U16Le,
        pub win32_version_value: U32Le,
        pub size_of_image: U32Le,
        pub size_of_headers: U32Le,
        pub check_sum: U32Le,
        pub subsystem: U16Le,
        pub dll_characteristics: U16Le,
        pub size_of_stack_reserve: U64Le,
        pub size_of_stack_commit: U64Le,
        pub size_of_heap_reserve: U64Le,
        pub size_of_heap_commit: U64Le,
        pub loader_flags: U32Le,
        pub number_of_rva_and_sizes: U32Le,
    }

    /// `IMAGE_DATA_DIRECTORY`.
    #[derive(Debug)]
    pub struct DataDirectory {
        pub virtual_address: U32Le,
        pub size: U32Le,
    }

    /// `IMAGE_DEBUG_DIRECTORY`.
    #[derive(Debug)]
    pub struct DebugDirectory {
        pub characteristics: U32Le,
        pub time_date_stamp: U32Le,
        pub major_version: U16Le,
        pub minor_version: U16Le,
        pub kind: U32Le,
        pub size_of_data: U32Le,
        pub address_of_raw_data: U32Le,
        pub pointer_to_raw_data: U32Le,
    }
}

/// Where the optional header's `CheckSum` is, from its start: the same in
/// both widths. An Authenticode hash and the checksum itself skip it.
pub const CHECKSUM_OFFSET: usize = core::mem::offset_of!(OptionalHeader32, check_sum);
const _: () = assert!(CHECKSUM_OFFSET == core::mem::offset_of!(OptionalHeader64, check_sum));
