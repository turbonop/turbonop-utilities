//! The machines that images are for.

/// The target machine (`/MACHINE`, or the first object's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    /// `X64` (`AMD64`).
    X64,
    /// `X86`.
    X86,
    /// `ARM64`.
    Arm64,
}

impl Machine {
    /// The one an image is for if nothing says (no `/MACHINE`, and no file
    /// with a machine): link.exe's own, so turbonop-link's on Windows; x64
    /// elsewhere, where there's no link.exe to be like.
    pub const DEFAULT: Machine = if cfg!(all(windows, target_arch = "aarch64")) {
        Machine::Arm64
    } else if cfg!(all(windows, target_arch = "x86")) {
        Machine::X86
    } else {
        Machine::X64
    };

    /// As `/MACHINE` names it.
    pub fn name(self) -> &'static str {
        match self {
            Machine::X64 => "X64",
            Machine::X86 => "X86",
            Machine::Arm64 => "ARM64",
        }
    }

    /// The machine `/MACHINE`'s value `v` names, in any case.
    pub fn parse(v: &str) -> Option<Machine> {
        Some(match v.to_ascii_lowercase().as_str() {
            "x64" | "amd64" => Machine::X64,
            "x86" | "i386" => Machine::X86,
            "arm64" => Machine::Arm64,
            _ => return None,
        })
    }

    /// The machine an object of COFF machine `m` makes the target (the
    /// first file's, without `/MACHINE`).
    pub fn of_coff(m: turbonop_coff::Machine) -> Option<Machine> {
        use turbonop_coff::Machine as M;
        Some(match m {
            M::AMD64 => Machine::X64,
            M::I386 => Machine::X86,
            M::ARM64 => Machine::Arm64,
            _ => return None,
        })
    }

    /// Whether a file of COFF machine `m` links into an image of this
    /// machine.
    pub fn takes(self, m: turbonop_coff::Machine) -> bool {
        self.coff() == m
    }

    /// Whether a library for COFF machine `m` may have something for this
    /// machine's image: one of a machine it takes, and for ARM64,
    /// ARM64EC's too (the toolset's ARM64 libraries are hybrid, their first
    /// members ARM64EC's; link.exe gives no LNK4272 for them, nor for one of
    /// ARM64EC members only).
    pub fn searches(self, m: turbonop_coff::Machine) -> bool {
        self.takes(m) || (self == Machine::Arm64 && m == turbonop_coff::Machine::ARM64EC)
    }

    /// The COFF machine.
    pub fn coff(self) -> turbonop_coff::Machine {
        use turbonop_coff::Machine as M;
        match self {
            Machine::X64 => M::AMD64,
            Machine::X86 => M::I386,
            Machine::Arm64 => M::ARM64,
        }
    }

    /// Whether images for it are PE32+ (64-bit).
    pub fn is_64(self) -> bool {
        self != Machine::X86
    }

    /// A pointer's size in its images.
    pub fn pointer_size(self) -> u32 {
        if self.is_64() { 8 } else { 4 }
    }

    /// The size of a function table (`.pdata`) entry: x64's start, end, and
    /// unwind data; ARM64's start, and the unwind data or its packed form.
    pub fn function_entry_size(self) -> u32 {
        if self.is_arm64() { 8 } else { 12 }
    }

    /// Whether its code is ARM64's (A64 instructions; their relocations,
    /// thunks and unwind data).
    pub fn is_arm64(self) -> bool {
        self == Machine::Arm64
    }

    /// Whether its code is x86's (32-bit; C names decorated with a
    /// leading underscore, SafeSEH, no function table).
    pub fn is_x86(self) -> bool {
        self == Machine::X86
    }

    /// The symbol a C name `name` is on this machine: x86's with a leading
    /// underscore (`main` is `_main`, `__ImageBase` `___ImageBase`), every
    /// other machine's as it is.
    pub fn symbol(self, name: &[u8]) -> Vec<u8> {
        if self.is_x86() {
            [b"_", name].concat()
        } else {
            name.to_vec()
        }
    }

    /// The delay-load helper's symbol (delayimp.lib's
    /// `__delayLoadHelper2`; x86's, a `__stdcall` function,
    /// `___delayLoadHelper2@8`).
    pub fn delay_load_helper(self) -> &'static [u8] {
        if self.is_x86() {
            b"___delayLoadHelper2@8"
        } else {
            b"__delayLoadHelper2"
        }
    }

    /// The relocation types of its objects' relocations.
    pub const fn relocation_types(self) -> turbonop_coff::relocation::Types {
        use turbonop_coff::relocation::Types;
        match self {
            Machine::X64 => Types::Amd64,
            Machine::X86 => Types::I386,
            Machine::Arm64 => Types::Arm64,
        }
    }
}

/// A COFF machine as link.exe names it in a message (`x64`, `x86`,
/// `ARM64`...).
pub fn machine_name(m: turbonop_coff::Machine) -> String {
    use turbonop_coff::Machine as M;
    match m {
        M::AMD64 => "x64".to_owned(),
        M::I386 => "x86".to_owned(),
        M::ARM64 => "ARM64".to_owned(),
        M::ARM64EC => "ARM64EC".to_owned(),
        M::ARMNT => "ARM".to_owned(),
        M(n) => format!("0x{n:X}"),
    }
}
