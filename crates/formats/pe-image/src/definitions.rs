//! Named values of an image's own header fields (those COFF objects
//! share are `turbonop-coff`'s).

/// Optional header magic numbers.
pub mod magic {
    pub const PE32: u16 = 0x010B;
    pub const PE32_PLUS: u16 = 0x020B;
    pub const ROM: u16 = 0x0107;
}

/// `IMAGE_SUBSYSTEM_*` values.
pub mod subsystem {
    pub const UNKNOWN: u16 = 0;
    pub const NATIVE: u16 = 1;
    pub const WINDOWS_GUI: u16 = 2;
    pub const WINDOWS_CUI: u16 = 3;
    pub const OS2_CUI: u16 = 5;
    pub const POSIX_CUI: u16 = 7;
    pub const NATIVE_WINDOWS: u16 = 8;
    pub const WINDOWS_CE_GUI: u16 = 9;
    pub const EFI_APPLICATION: u16 = 10;
    pub const EFI_BOOT_SERVICE_DRIVER: u16 = 11;
    pub const EFI_RUNTIME_DRIVER: u16 = 12;
    pub const EFI_ROM: u16 = 13;
    pub const XBOX: u16 = 14;
    pub const WINDOWS_BOOT_APPLICATION: u16 = 16;
    pub const XBOX_CODE_CATALOG: u16 = 17;

    /// Its name (`Windows GUI`); `Unknown` for one that isn't here.
    pub fn name(value: u16) -> &'static str {
        match value {
            NATIVE => "Native",
            WINDOWS_GUI => "Windows GUI",
            WINDOWS_CUI => "Windows CUI",
            OS2_CUI => "OS/2 CUI",
            POSIX_CUI => "Posix CUI",
            NATIVE_WINDOWS => "Native Windows",
            WINDOWS_CE_GUI => "Windows CE GUI",
            EFI_APPLICATION => "EFI Application",
            EFI_BOOT_SERVICE_DRIVER => "EFI Boot Service Driver",
            EFI_RUNTIME_DRIVER => "EFI Runtime Driver",
            EFI_ROM => "EFI ROM",
            XBOX => "Xbox",
            WINDOWS_BOOT_APPLICATION => "Boot Application",
            XBOX_CODE_CATALOG => "Xbox Code Catalog",
            _ => "Unknown",
        }
    }
}

/// `IMAGE_DLLCHARACTERISTICS_*` flags.
pub mod dll_characteristics {
    pub const HIGH_ENTROPY_VA: u16 = 0x0020;
    pub const DYNAMIC_BASE: u16 = 0x0040;
    pub const FORCE_INTEGRITY: u16 = 0x0080;
    pub const NX_COMPAT: u16 = 0x0100;
    pub const NO_ISOLATION: u16 = 0x0200;
    pub const NO_SEH: u16 = 0x0400;
    pub const NO_BIND: u16 = 0x0800;
    pub const APPCONTAINER: u16 = 0x1000;
    pub const WDM_DRIVER: u16 = 0x2000;
    pub const GUARD_CF: u16 = 0x4000;
    pub const TERMINAL_SERVER_AWARE: u16 = 0x8000;
}

/// `IMAGE_DLLCHARACTERISTICS_EX_*` flags: the extended DLL characteristics,
/// in the debug directory's `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS` entry.
pub mod ex_dll_characteristics {
    /// Compatible with CET shadow stacks (`/CETCOMPAT`).
    pub const CET_COMPAT: u32 = 0x01;
    /// CET's strict mode (`/CETCOMPATSTRICT`).
    pub const CET_COMPAT_STRICT_MODE: u32 = 0x02;
    /// `SetThreadContext`'s instruction pointer validated in CET's relaxed
    /// mode (`/CETIPVALIDATIONRELAXED`).
    pub const CET_SET_CONTEXT_IP_VALIDATION_RELAXED_MODE: u32 = 0x04;
    /// CET's dynamic APIs allowed in the process only
    /// (`/CETDYNAMICAPISINPROC`).
    pub const CET_DYNAMIC_APIS_ALLOW_IN_PROC: u32 = 0x08;
    /// Reserved for CET.
    pub const CET_RESERVED_1: u32 = 0x10;
    /// Reserved for CET.
    pub const CET_RESERVED_2: u32 = 0x20;
    /// Compatible with forward control-flow integrity: Intel's indirect
    /// branch tracking, ARM64's branch target identification.
    pub const FORWARD_CFI_COMPAT: u32 = 0x40;
    /// Compatible with hot patching (`/HOTPATCHCOMPATIBLE`).
    pub const HOTPATCH_COMPATIBLE: u32 = 0x80;
}

/// Indexes into the data directory array.
pub mod directory {
    pub const EXPORT: usize = 0;
    pub const IMPORT: usize = 1;
    pub const RESOURCE: usize = 2;
    pub const EXCEPTION: usize = 3;
    pub const SECURITY: usize = 4;
    pub const BASERELOC: usize = 5;
    pub const DEBUG: usize = 6;
    pub const ARCHITECTURE: usize = 7;
    pub const GLOBALPTR: usize = 8;
    pub const TLS: usize = 9;
    pub const LOAD_CONFIG: usize = 10;
    pub const BOUND_IMPORT: usize = 11;
    pub const IAT: usize = 12;
    pub const DELAY_IMPORT: usize = 13;
    pub const COM_DESCRIPTOR: usize = 14;
}

/// `IMAGE_DEBUG_TYPE_*` values.
pub mod debug_type {
    pub const UNKNOWN: u32 = 0;
    pub const COFF: u32 = 1;
    pub const CODEVIEW: u32 = 2;
    pub const FPO: u32 = 3;
    pub const MISC: u32 = 4;
    pub const EXCEPTION: u32 = 5;
    pub const FIXUP: u32 = 6;
    pub const OMAP_TO_SRC: u32 = 7;
    pub const OMAP_FROM_SRC: u32 = 8;
    pub const BORLAND: u32 = 9;
    pub const RESERVED10: u32 = 10;
    pub const CLSID: u32 = 11;
    pub const VC_FEATURE: u32 = 12;
    pub const POGO: u32 = 13;
    pub const ILTCG: u32 = 14;
    pub const MPX: u32 = 15;
    pub const REPRO: u32 = 16;
    pub const EMBEDDED_PDB: u32 = 17;
    pub const PDB_CHECKSUM: u32 = 19;
    pub const EX_DLLCHARACTERISTICS: u32 = 20;
}
