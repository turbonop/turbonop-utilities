//! What each data source is in each format, in that format's own terms: a
//! PE image's object files are its PDB's compilands, an ELF image's its
//! DWARF's compile units; and which formats have none of one, and why.

use turbonop_image::{BytecodeKind, Format};

use crate::sources::Source;

/// The formats told apart (a COFF object's sources are a PE image's; the
/// other archives of bytecode's, a JAR's or an APK's).
pub const FORMATS: [Format; 10] = [
    Format::Pe,
    Format::Elf,
    Format::MachO,
    Format::Wasm,
    Format::Bytecode(BytecodeKind::Dex),
    Format::Bytecode(BytecodeKind::Class),
    Format::Bytecode(BytecodeKind::Jar),
    Format::Bytecode(BytecodeKind::Apk),
    Format::Bitcode,
    Format::Bytecode(BytecodeKind::RuntimeImage),
];

/// A format, as [`in_format`]'s text calls it.
pub fn format_name(format: Format) -> &'static str {
    match format {
        Format::Pe | Format::Coff => "PE",
        Format::Elf => "ELF",
        Format::MachO => "Mach-O",
        Format::Wasm => "WebAssembly",
        Format::Bytecode(kind) => kind.name(),
        Format::Bitcode => "LLVM bitcode",
    }
}

/// What the labels of `source` are in a file of `format`, and what says so.
///
/// # Errors
///
/// Why such a file has none (its bytes are labeled by section then), if it
/// can't have any.
pub fn in_format(source: Source, format: Format) -> Result<&'static str, &'static str> {
    use Format::{Bitcode, Bytecode, Coff, Elf, MachO, Pe, Wasm};
    Ok(match (source, format) {
        (_, Bytecode(kind)) => return in_bytecode(source, kind),
        (_, Bitcode) => return in_bitcode(source),

        (Source::Sections, Pe | Coff) => "sections (.text, .rdata)",
        (Source::Sections, Elf) => "sections (.text, .rodata), if it has section headers",
        (Source::Sections, MachO) => "sections, with their segments (__TEXT,__text)",
        (Source::Sections, Wasm) => "sections (Code, Data), the custom ones by name",

        (Source::Segments, Pe | Coff) => return Err("no segments: its sections"),
        (Source::Segments, Elf) => "program headers (LOAD #1 [RX])",
        (Source::Segments, MachO) => "segments (__TEXT, __LINKEDIT)",
        (Source::Segments, Wasm) => return Err("no segments of its file: its sections"),

        (Source::Groups, Pe | Coff) => {
            "COFF groups (.text$mn, .rdata$r), from the PDB or the linker's map"
        }
        (Source::Groups, Elf | MachO | Wasm) => {
            return Err("none: linkers don't record what sections they merged");
        }

        (Source::Symbols, Pe | Coff) => {
            "functions and data, from the PDB; else what the image shows"
        }
        (Source::Symbols, Elf) => {
            "its symbol table's (or its debug file's), C++ names without parameters"
        }
        (Source::Symbols, MachO) => {
            "its symbol table's (or its dSYM's), C++ names without parameters"
        }
        (Source::Symbols, Wasm) => {
            "functions, from the name section; data, from DWARF; C++ names without parameters"
        }
        (Source::RawSymbols, Pe | Coff) => {
            "the same, names as mangled (?run@app@@YAXXZ) where the PDB or the map records one"
        }
        (Source::RawSymbols, Elf | MachO | Wasm) => "the same, names as mangled (_ZN3app3runEv)",
        (Source::FullSymbols, Pe | Coff) => "the same as symbols",
        (Source::FullSymbols, Elf | MachO | Wasm) => "the same, C++ names with their parameters",

        (Source::CompileUnits, Pe | Coff) => {
            "object files (compilands), from the PDB or the linker's map"
        }
        (Source::CompileUnits, Elf) => {
            "compile units, by source file (a Rust crate's codegen units), from DWARF; object \
             files, from the linker's map"
        }
        (Source::CompileUnits, MachO) => {
            "compile units, by source file (a Rust crate's codegen units), from DWARF (a dSYM's); \
             object files, from the linker's map"
        }
        (Source::CompileUnits, Wasm) => {
            "compile units, by source file (a Rust crate's codegen units), from DWARF or a source \
             map; object files, from the linker's map"
        }
        (Source::ArMembers, Pe | Coff) => "a library's members; an image's object files",
        (Source::ArMembers, Elf | MachO) => "a static library's members; an image is one, itself",
        (Source::ArMembers, Wasm) => return Err("none: a module is one, itself"),

        (Source::Libraries, Pe | Coff) => {
            "the libraries (.lib) its object files are from, from the PDB or the linker's map"
        }
        (Source::Libraries, Elf | Wasm) => {
            "the archives (.a) its object files are from, from the linker's map; without one, a \
             Rust program's crates, from DWARF"
        }
        (Source::Libraries, MachO) => {
            "the archives (.a) its object files are from, from its debug map or the linker's map; \
             without them, a Rust program's crates, from DWARF"
        }

        (Source::InputFiles, _) => "the file's name: which of several it is",
        (Source::Archs, Pe | Coff | Elf | Wasm) => "its architecture: one for the whole file",
        (Source::Archs, MachO) => "a universal file's images, by architecture",

        (Source::Inlines, Pe | Coff) => "file:line of each span of code, from the PDB",
        (Source::Inlines, Elf | MachO) => "file:line of each span of code, from DWARF",
        (Source::Inlines, Wasm) => "file:line of each span of code, from DWARF or a source map",
        (Source::SourceFiles, Pe | Coff) => "the file each span of code is from, from the PDB",
        (Source::SourceFiles, Elf | MachO) => "the file each span of code is from, from DWARF",
        (Source::SourceFiles, Wasm) => {
            "the file each span of code is from, from DWARF or a source map"
        }

        (Source::Crates, _) => {
            "a Rust symbol's crate, from its name and debug information; a C++ symbol's top-level \
             namespace"
        }
        (Source::CrateOrigins, _) => "where a Rust symbol's crate is from, by its sources' path",
    })
}

/// [`in_format`], of LLVM bitcode.
fn in_bitcode(source: Source) -> Result<&'static str, &'static str> {
    Ok(match source {
        Source::Sections => "its blocks (FUNCTION_BLOCK, METADATA_BLOCK)",
        Source::Segments => return Err("no segments: its sections"),
        Source::Groups => return Err("none: a compiler of bitcode records no such groups"),
        Source::Symbols => {
            "functions and variables, and the metadata of each; the size of its IR, not of the \
             machine code it becomes"
        }
        Source::RawSymbols | Source::FullSymbols => "the same as symbols",
        Source::CompileUnits | Source::ArMembers => {
            "its modules, by their source files; of one that several were linked into, its \
             compile units"
        }
        Source::Libraries => "its modules",
        Source::Crates => {
            "a Rust symbol's crate, from its name; a C++ symbol's top-level namespace"
        }
        Source::CrateOrigins => "where a Rust symbol's crate is from, by its sources' path",
        Source::InputFiles => "the file's name: which of several it is",
        Source::Archs => "llvm-ir: its triple says what it will be compiled for",
        Source::Inlines => "file:line of each span of IR, from its debug metadata (-g)",
        Source::SourceFiles => "the file each span of IR is from, from its debug metadata (-g)",
    })
}

/// [`in_format`], of a file of bytecode.
fn in_bytecode(source: Source, kind: BytecodeKind) -> Result<&'static str, &'static str> {
    use BytecodeKind::{Class, Dex, Jar, RuntimeImage};
    Ok(match (source, kind) {
        (Source::Sections, Dex) => "the items of its map (code_item, string_data_item)",
        (Source::Sections, Class) => "the class file's parts (constant_pool, methods)",
        (Source::Sections, Jar) => "its entries, and the central directory that lists them",
        (Source::Sections, RuntimeImage) => "its modules, and the tables that find their files",
        (Source::Sections, _) => {
            "its files' directories (res/, lib/arm64-v8a/), and what lists and signs them"
        }
        (Source::Segments, _) => return Err("no segments: its sections"),
        (Source::Groups, _) => return Err("none: a compiler of bytecode records no such groups"),
        (Source::Symbols, Dex | Class) => "methods, fields, and the metadata of each",
        (Source::Symbols, Jar | RuntimeImage) => {
            "methods, fields, and the metadata of each, and other files; a compressed class's size \
             shared out over them by their sizes uncompressed, not measured"
        }
        (Source::Symbols, _) => {
            "methods, fields, and the metadata of each, and other files; a compressed DEX file's, \
             class's, or archive's size shared out over them by their sizes uncompressed, not \
             measured"
        }
        (Source::RawSymbols | Source::FullSymbols, _) => "the same as symbols",
        (Source::CompileUnits | Source::ArMembers, Dex | Class) => "classes",
        (Source::CompileUnits | Source::ArMembers, _) => "classes, and other files",
        (Source::Libraries | Source::Crates, _) => "its classes' packages",
        (Source::CrateOrigins, _) => return Err("none: it has no Rust"),
        (Source::InputFiles, _) => "the file's name: which of several it is",
        (Source::Archs, Dex) => "the virtual machine its code is for: Dalvik's",
        (Source::Archs, Class | RuntimeImage) => "the virtual machine its code is for: Java's",
        (Source::Archs, _) => {
            "each native library's; for the rest, the virtual machine its code is for"
        }
        (Source::Inlines, _) => "file:line of each span of bytecode, from its line tables",
        (Source::SourceFiles, _) => "the file each method's bytecode is from, as its class says",
    })
}

/// What the labels of `source` are in a .NET assembly, whose metadata says
/// what [`in_format`] has a PE image's PDB say.
///
/// # Errors
///
/// Why it has none.
pub fn in_an_assembly(source: Source) -> Result<&'static str, &'static str> {
    Ok(match source {
        Source::Groups => return Err("none: a .NET compiler records no COFF groups"),
        Source::Symbols => "methods, fields' data, and the metadata of each, from its metadata",
        Source::RawSymbols | Source::FullSymbols => "the same as symbols",
        Source::CompileUnits | Source::ArMembers => "types, from its metadata",
        Source::Libraries => "its types' namespaces, from its metadata",
        Source::Inlines => "file:line of each span of a method's IL, from its portable PDB",
        Source::SourceFiles => "the file each method's IL is from, from its portable PDB",
        Source::Crates => "a symbol's top-level namespace",
        Source::CrateOrigins => return Err("none: it has no Rust"),
        Source::Sections | Source::Segments | Source::InputFiles | Source::Archs => {
            return in_format(source, Format::Pe);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An assembly's are not a native image's.
    #[test]
    fn in_an_assembly_s_terms() {
        for &source in Source::ALL {
            let said = in_an_assembly(source).unwrap_or_else(|why| why);
            for theirs in [".lib)", "compiland", "the PDB", "DWARF"] {
                assert!(!said.contains(theirs), "{source:?}: {said}");
            }
        }
    }

    /// Every source is something in some format, and no format's terms are
    /// another's.
    #[test]
    fn in_every_format_s_terms() {
        for &source in Source::ALL {
            let all = FORMATS.map(|f| in_format(source, f));
            assert!(all.iter().any(Result::is_ok), "{source:?}");
            for (format, said) in FORMATS.into_iter().zip(all) {
                let said = said.unwrap_or_else(|why| why);
                assert!(!said.is_empty() && !said.ends_with('.'));
                if format == Format::Pe {
                    assert!(!said.contains("DWARF"), "{source:?}: {said}");
                } else {
                    for theirs in ["PDB", "COFF", "compiland", ".lib"] {
                        let of_another = said.contains(theirs);
                        assert!(!of_another, "{source:?} in {format:?}: {said}");
                    }
                }
            }
            // (Its description is of them all.)
            for theirs in ["PDB", "PE:", "ELF"] {
                assert!(!source.description().contains(theirs), "{source:?}");
            }
        }
    }
}
