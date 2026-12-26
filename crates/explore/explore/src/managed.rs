//! What a question about native code comes to for code that a virtual
//! machine runs (a .NET assembly's IL, Java's bytecode, Android's), or that
//! isn't machine code yet (LLVM bitcode). The runtime compiles it, and makes
//! the tables a native compiler and linker would have, as it runs. (An empty
//! answer is then said with why.)

use std::path::Path;

use turbonop_clr::CliImage;
use turbonop_debuginfo::DebugInfo;
use turbonop_image::AnyImage;
use turbonop_program::Program;
use turbonop_references::xref::Linker;

use crate::Session;

/// Why a question has no answer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Why {
    /// Of a .NET assembly.
    dotnet: &'static str,
    /// Of a class file, a JAR, or a DEX file.
    bytecode: &'static str,
    /// Of LLVM bitcode, which has no machine code yet: `None`, if the question
    /// has an answer.
    bitcode: Option<&'static str>,
}

impl Why {
    /// It, of a file that `linker` says the kind of.
    pub(crate) fn of_linker(self, linker: Linker) -> Option<&'static str> {
        match linker {
            Linker::Managed => Some(self.dotnet),
            Linker::Bytecode => Some(self.bytecode),
            Linker::Bitcode => self.bitcode,
            _ => None,
        }
    }

    /// It, if `debug` is such a program's.
    pub(crate) fn of(self, debug: &DebugInfo<'_>) -> Option<&'static str> {
        if debug.clr().is_some() {
            Some(self.dotnet)
        } else if debug.bytecode().is_some() {
            Some(self.bytecode)
        } else {
            debug.bitcode().and(self.bitcode)
        }
    }
}

pub(crate) const VTABLES: Why = Why {
    dotnet: "a .NET assembly has no virtual function tables: the runtime makes them as it loads its types",
    bytecode: "bytecode has no virtual function tables: the virtual machine makes them as it loads its classes",
    bitcode: Some(
        "LLVM bitcode's virtual function tables aren't looked for: until it is compiled, they are constants like any others",
    ),
};
pub(crate) const INLINES: Why = Why {
    dotnet: "nothing is inlined in IL: the runtime's compiler inlines methods as it runs, and the assembly doesn't say which",
    bytecode: "bytecode doesn't say what was inlined in it (R8 can; a virtual machine's compiler does as it runs)",
    bitcode: None,
};
pub(crate) const ANNOTATIONS: Why = Why {
    dotnet: "a .NET assembly has no annotations: they are a native compiler's (__annotation)",
    bytecode: "bytecode has no annotations of this kind: they are a native compiler's (__annotation), not Java's",
    bitcode: Some(
        "LLVM bitcode has no annotations: a compiler writes them (__annotation) with machine code",
    ),
};
pub(crate) const INITIALIZERS: Why = Why {
    dotnet: "a .NET assembly's type initializers (its .cctor methods) run when the runtime first needs their types: nothing in it says in what order, or whether they do",
    bytecode: "a class's initializer (its <clinit>) runs when the virtual machine first needs the class: nothing in the file says in what order, or whether they do",
    bitcode: Some(
        "LLVM bitcode's initializers are what @llvm.global_ctors lists: a linker decides their order among other files' of the same priority",
    ),
};
pub(crate) const FINDINGS: Why = Why {
    dotnet: "generic types' and methods' instances, and virtual function tables, are made as a .NET assembly runs: neither takes any of its bytes",
    bytecode: "bytecode has no templates' instances, virtual function tables, or data the size of a variable: there is none of these to find",
    bitcode: Some(
        "duplicate data isn't looked for in LLVM bitcode; and a template family's size is that of its IR",
    ),
};
pub(crate) const RECOMMENDATIONS: Why = Why {
    dotnet: "a .NET compiler writes every member of an assembly, and no linker drops or folds any: what nothing is seen to use, by its IL, and duplicate field data are looked for (their IL, native code, and data are counted, not their metadata)",
    bytecode: "of bytecode, only how it is packaged is looked at (what R8 or ProGuard would remove isn't measured); one file may be in several recommendations, whose savings then overlap",
    bitcode: Some(
        "nothing is recommended for LLVM bitcode: the recommendations are from machine code, and from what a linker did with it",
    ),
};
pub(crate) const RELOCATIONS: Why = Why {
    dotnet: "a .NET assembly's relocations are its native entry stub's: its IL refers to everything by its place in the metadata, which nothing patches",
    bytecode: "bytecode has no relocations: it refers to everything by its place in a table, which nothing patches",
    bitcode: Some("LLVM bitcode has no relocations: its instructions name what they use"),
};
pub(crate) const IDENTICAL: Why = Why {
    dotnet: "no linker folds a .NET assembly's methods: those with the same IL aren't looked for",
    bytecode: "no linker folds bytecode's methods: those with the same instructions aren't looked for",
    bitcode: None,
};
pub(crate) const TEMPLATES: Why = Why {
    dotnet: "generic methods are instantiated as a .NET assembly runs: it holds one copy of each",
    bytecode: "Java's generic methods aren't instantiated: the file holds one copy of each",
    bitcode: None,
};
pub(crate) const LAYOUTS: Why = Why {
    dotnet: "the runtime decides where a .NET type's fields are, and so its size, unless its layout is explicit: only what is declared is known of the others",
    bytecode: "the virtual machine decides where an object's fields are, and so its size: the file doesn't say",
    bitcode: None,
};
/// (Of a mixed image, C++/CLI's, with its PDB.)
pub(crate) const NATIVE_TYPES: &str = "native and managed (.NET) code together (C++/CLI's): these are its native code's types; the .NET types it defines aren't listed, for the runtime decides where their fields are";
/// (Bytecode's are looked for.)
pub(crate) const DOTNET_LOADS: &str = "a .NET assembly: what its IL loads by name (Assembly.Load, NativeLibrary.Load) isn't looked for";
pub(crate) const BITCODE_LOADS: &str = "LLVM bitcode is compiled and linked before anything loads it: what it will look up by name isn't known";
pub(crate) const RUST: Why = Why {
    dotnet: "a .NET assembly: it has no Rust",
    bytecode: "a file of bytecode: it has no Rust",
    bitcode: None,
};
pub(crate) const GENERICS: Why = Why {
    dotnet: "a .NET assembly: this answers of Rust's generic functions, and it has none (a .NET one is instantiated as the program runs)",
    bytecode: "a file of bytecode: this answers of Rust's generic functions, and it has none (Java's aren't instantiated)",
    bitcode: None,
};

/// Whether `debug` is the PDB of the mixed image (C++/CLI's) at `image`, all
/// of whose native code it knows.
pub(crate) fn is_joined(session: &Session, image: &Path, debug: &DebugInfo<'_>) -> bool {
    debug.pdb().is_some()
        && turbonop_member::open(image).is_ok_and(|data| {
            AnyImage::parse_with(&data, session.slice())
                .is_ok_and(|image| turbonop_program_model::clr::is_mixed(&image))
        })
}

/// Whether `program` is a .NET image with native code beside its IL.
fn is_compiled(program: &Program<'_>) -> bool {
    program.debug.clr().is_some_and(|c| c.native().is_some())
}

/// [`FINDINGS`], as it is of `program`.
pub(crate) fn findings(program: &Program<'_>) -> Why {
    match is_compiled(program) {
        true => Why {
            dotnet: "a .NET image compiled ahead of time: the families are of its native code's instances of generic types and methods; its virtual function tables are made as it runs, and take none of its bytes",
            ..FINDINGS
        },
        false => FINDINGS,
    }
}

/// [`TEMPLATES`], as it is of `program`.
pub(crate) fn templates(program: &Program<'_>) -> Why {
    match is_compiled(program) {
        true => Why {
            dotnet: "generic types are instantiated as a .NET assembly runs, but for the native code it was compiled to ahead of time: findings has that code's families",
            ..TEMPLATES
        },
        false => TEMPLATES,
    }
}

/// [`INLINES`], as it is of `program`, which lists some, or none.
pub(crate) fn inlines(program: &Program<'_>, some: bool) -> Why {
    match (is_compiled(program), some) {
        (true, true) => Why {
            dotnet: "what is inlined is in its native code, whose list says which methods into which: not where in them, how often, or how many bytes; and, of a generic method with several instances, not into which of them",
            ..INLINES
        },
        (true, false) => Why {
            dotnet: "nothing is inlined in IL, and the image lists nothing that was inlined in its native code",
            ..INLINES
        },
        (false, _) => INLINES,
    }
}

/// The name of the method that the symbol `name` is the IL of, or, compiled
/// ahead of time, the native code.
pub(crate) fn of_il(name: &str) -> &str {
    let native = name.strip_prefix(turbonop_debuginfo::clr_native::NATIVE);
    native.map_or(name, str::trim_start)
}

/// `notes`, and `why` if `program` is such code.
pub(crate) fn with(mut notes: Vec<String>, program: &Program<'_>, why: Why) -> Vec<String> {
    notes.extend(note(program, why));
    notes
}

/// `why`, if `program` is such code. (Not of a mixed image,
/// C++/CLI's, known by its metadata alone: it has native code, and what a
/// linker makes, and a note of its own that they aren't read.)
pub(crate) fn note(program: &Program<'_>, why: Why) -> Option<String> {
    let its = program.debug.clr().and_then(|c| c.image());
    if its.is_some_and(CliImage::is_mixed) {
        return None;
    }
    why.of(&program.debug).map(|why| {
        let path = program.path.display();
        format!("{path}: {why}")
    })
}
