//! Subsystems, and what each one means for an image.

/// `/SUBSYSTEM`'s subsystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subsystem {
    /// `CONSOLE`.
    Console,
    /// `WINDOWS`.
    Windows,
    /// `NATIVE`.
    Native,
    /// `POSIX`.
    Posix,
    /// `BOOT_APPLICATION`.
    BootApplication,
    /// `EFI_APPLICATION`.
    EfiApplication,
    /// `EFI_BOOT_SERVICE_DRIVER`.
    EfiBootServiceDriver,
    /// `EFI_ROM`.
    EfiRom,
    /// `EFI_RUNTIME_DRIVER`.
    EfiRuntimeDriver,
}

impl Subsystem {
    pub fn parse(v: &str) -> Option<Subsystem> {
        Some(match v.to_ascii_lowercase().as_str() {
            "console" => Subsystem::Console,
            "windows" => Subsystem::Windows,
            "native" => Subsystem::Native,
            "posix" => Subsystem::Posix,
            "boot_application" => Subsystem::BootApplication,
            "efi_application" => Subsystem::EfiApplication,
            "efi_boot_service_driver" => Subsystem::EfiBootServiceDriver,
            "efi_rom" => Subsystem::EfiRom,
            "efi_runtime_driver" => Subsystem::EfiRuntimeDriver,
            _ => return None,
        })
    }

    /// The optional header's `Subsystem` number.
    pub fn number(self) -> u16 {
        match self {
            Subsystem::Native => 1,
            Subsystem::Windows => 2,
            Subsystem::Console => 3,
            Subsystem::Posix => 7,
            Subsystem::EfiApplication => 10,
            Subsystem::EfiBootServiceDriver => 11,
            Subsystem::EfiRuntimeDriver => 12,
            Subsystem::EfiRom => 13,
            Subsystem::BootApplication => 16,
        }
    }

    /// `/SUBSYSTEM`'s name for it, as messages have it.
    pub fn name(self) -> &'static str {
        match self {
            Subsystem::Native => "NATIVE",
            Subsystem::Windows => "WINDOWS",
            Subsystem::Console => "CONSOLE",
            Subsystem::Posix => "POSIX",
            Subsystem::EfiApplication => "EFI_APPLICATION",
            Subsystem::EfiBootServiceDriver => "EFI_BOOT_SERVICE_DRIVER",
            Subsystem::EfiRuntimeDriver => "EFI_RUNTIME_DRIVER",
            Subsystem::EfiRom => "EFI_ROM",
            Subsystem::BootApplication => "BOOT_APPLICATION",
        }
    }

    /// Whether UEFI firmware loads the image.
    pub fn is_efi(self) -> bool {
        matches!(
            self,
            Subsystem::EfiApplication
                | Subsystem::EfiBootServiceDriver
                | Subsystem::EfiRuntimeDriver
                | Subsystem::EfiRom
        )
    }

    /// Whether something other than Windows loads the image: firmware, or
    /// the boot loader, which know nothing of `/DYNAMICBASE`, `/NXCOMPAT`,
    /// `/HIGHENTROPYVA` and exports.
    pub fn is_before_windows(self) -> bool {
        self.is_efi() || self == Subsystem::BootApplication
    }
}

/// Windows 8's version: the first with ARM64 programs and app containers.
pub const WINDOWS_8: (u16, u16) = (6, 2);
