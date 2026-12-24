//! What a question about native code comes to for a .NET assembly, whose
//! methods are IL: the runtime compiles them, and makes the tables a native
//! compiler and linker would have, as it runs. (An empty answer is then
//! said with why.)

use turbonop_program::Program;

pub(crate) const VTABLES: &str =
    "a .NET assembly has no virtual function tables: the runtime makes them as it loads its types";
pub(crate) const INLINES: &str = "nothing is inlined in IL: the runtime's compiler inlines methods as it runs, and the assembly doesn't say which";
pub(crate) const ANNOTATIONS: &str =
    "a .NET assembly has no annotations: they are a native compiler's (__annotation)";
pub(crate) const INITIALIZERS: &str = "a .NET assembly's type initializers (its .cctor methods) run when the runtime first needs their types: nothing in it says in what order, or whether they do";
pub(crate) const FINDINGS: &str = "generic types' and methods' instances, and virtual function tables, are made as a .NET assembly runs: neither takes any of its bytes";
pub(crate) const RECOMMENDATIONS: &str = "a .NET compiler writes every member of an assembly, and no linker drops or folds any: only duplicate field data is looked for (what trimming would remove isn't measured)";
pub(crate) const RELOCATIONS: &str = "a .NET assembly's relocations are its native entry stub's: its IL refers to everything by its place in the metadata, which nothing patches";
pub(crate) const IDENTICAL: &str =
    "no linker folds a .NET assembly's methods: those with the same IL aren't looked for";
pub(crate) const TEMPLATES: &str =
    "generic methods are instantiated as a .NET assembly runs: it holds one copy of each";
pub(crate) const LAYOUTS: &str = "the runtime decides where a .NET type's fields are, and so its size, unless its layout is explicit: only what is declared is known of the others";
pub(crate) const LOADS: &str = "a .NET assembly: the native libraries its methods are declared to be in (P/Invoke), and what its IL loads by name, aren't followed";
pub(crate) const RUST: &str = "a .NET assembly: it has no Rust";

pub(crate) const GENERICS: &str = "a .NET assembly: this answers of Rust's generic functions, and it has none (a .NET one is instantiated as the program runs)";

/// `notes`, and `why` if `program` is a .NET assembly.
pub(crate) fn with(mut notes: Vec<String>, program: &Program<'_>, why: &str) -> Vec<String> {
    notes.extend(note(program, why));
    notes
}

/// `why`, if `program` is a .NET assembly.
pub(crate) fn note(program: &Program<'_>, why: &str) -> Option<String> {
    program.debug.clr().map(|_| {
        let path = program.path.display();
        format!("{path}: {why}")
    })
}
