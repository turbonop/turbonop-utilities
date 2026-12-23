//! Whose compiler and linker built an image.

/// Whose compiler and linker built an image: the options the advice names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Toolchain {
    /// MSVC (and clang-cl and lld-link): `/Gy`, `/OPT:REF`, ...
    Msvc,
    /// GCC or Clang with GNU ld, gold, or lld, for ELF (or PE with DWARF,
    /// as MinGW builds it): `-ffunction-sections`, `--gc-sections`, ...
    Gnu,
    /// Clang with `ld64.lld`, for Mach-O (or a linker the image doesn't
    /// name).
    Apple,
    /// Clang with Apple's linker (ld64, or its successor), as the image's
    /// `LC_BUILD_VERSION` names it: it folds identical functions unless
    /// given `-no_deduplicate`.
    AppleLd,
    /// Clang (or rustc, or Emscripten) with wasm-ld, for WebAssembly: it
    /// collects what nothing reaches by default and folds nothing
    /// (Binaryen's wasm-opt does).
    Wasm,
}

impl Toolchain {
    /// The toolchain of an image, with its debug information if it has
    /// any: Apple's (by the linker `LC_BUILD_VERSION` names) for Mach-O;
    /// MSVC's for PE, unless its debug information is DWARF or the image
    /// carries MinGW's marks (DWARF sections, a COFF symbol table); wasm-ld
    /// for WebAssembly; else GCC's and Clang's.
    pub fn of(
        image: &turbonop_image::AnyImage<'_>,
        debug: Option<&turbonop_debuginfo::DebugInfo<'_>>,
    ) -> Self {
        if let Some(m) = image.macho() {
            if m.linker()
                .is_some_and(|t| t.tool == turbonop_macho::Tool::LD)
            {
                Toolchain::AppleLd
            } else {
                Toolchain::Apple
            }
        } else if image.wasm().is_some() {
            Toolchain::Wasm
        } else if let Some(pe) = image.coff() {
            let gnu = match debug.filter(|d| !d.is_none()) {
                Some(d) => d.pdb().is_none(),
                None => {
                    pe.file_header().pointer_to_symbol_table.get() != 0
                        || pe
                            .sections()
                            .iter()
                            .any(|s| pe.section_name(s).starts_with(b".debug_"))
                }
            };
            if gnu { Toolchain::Gnu } else { Toolchain::Msvc }
        } else {
            Toolchain::Gnu
        }
    }

    /// Its name, as it is serialized: `msvc`, `gnu`, `apple`, or `wasm`.
    pub fn name(self) -> &'static str {
        match self {
            Toolchain::Msvc => "msvc",
            Toolchain::Gnu => "gnu",
            Toolchain::Apple | Toolchain::AppleLd => "apple",
            Toolchain::Wasm => "wasm",
        }
    }

    /// The compiler's option that gives each function a section of its own.
    pub fn function_sections(self) -> &'static str {
        match self {
            Toolchain::Msvc => "/Gy",
            Toolchain::Gnu | Toolchain::Apple | Toolchain::AppleLd | Toolchain::Wasm => {
                "-ffunction-sections"
            }
        }
    }

    /// The compiler's option that gives each datum a section of its own.
    pub fn data_sections(self) -> &'static str {
        match self {
            Toolchain::Msvc => "/Gw",
            Toolchain::Gnu | Toolchain::Apple | Toolchain::AppleLd | Toolchain::Wasm => {
                "-fdata-sections"
            }
        }
    }

    /// The linker's option that drops what nothing reaches.
    pub fn gc_option(self) -> &'static str {
        match self {
            Toolchain::Msvc => "/OPT:REF",
            Toolchain::Gnu | Toolchain::Wasm => "-Wl,--gc-sections",
            Toolchain::Apple | Toolchain::AppleLd => "-Wl,-dead_strip",
        }
    }

    /// The option that leaves out of a link the libraries nothing uses:
    /// `--as-needed`, `-dead_strip_dylibs` (none for MSVC's, which names
    /// only DLLs something is imported from, and wasm-ld's, whose imports
    /// are each a function's).
    pub fn as_needed_option(self) -> Option<&'static str> {
        match self {
            Toolchain::Gnu => Some("-Wl,--as-needed"),
            Toolchain::Apple | Toolchain::AppleLd => Some("-Wl,-dead_strip_dylibs"),
            Toolchain::Msvc | Toolchain::Wasm => None,
        }
    }
}

impl serde::Serialize for Toolchain {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}
