//! Recommendations: changes to a build that would make an image smaller,
//! each with the bytes it would save, measured from the image itself. What
//! can't be measured isn't recommended. The advice is in the terms of the
//! image's [`Toolchain`] (MSVC's options here):
//!
//! - Compile an object with `/Gy` (functions) or `/Gw` (data): what nothing
//!   reaches in its sections that aren't COMDATs, and the COMDATs only they
//!   refer to (see [`turbonop_references::xref::Kept`]). Objects from the toolset's own
//!   libraries are left out: they can't be rebuilt.
//! - Link with `/OPT:REF`: COMDATs nothing reaches, when the link didn't
//!   drop them.
//! - Link with `/OPT:ICF`: functions the linker could fold
//!   ([`turbonop_references::fingerprint::Mode::Foldable`]), when the link didn't fold.
//! - Define a duplicated variable once: a file-scope variable (or a
//!   `const` in a header) with the same bytes in several objects.
//! - Keep one definition of read-only data defined twice, under two names
//!   ([`identical_data`]): `/OPT:ICF`, wasm-ld, and the Mach-O linkers fold
//!   none; lld's ELF linker does, if told that no address of data matters.
//!
//! Only a PDB records the link's options. Elsewhere ([`Link::evidence`])
//! what the link left says what it did: functions of different objects at
//! one address were folded (ICF), and functions the debug information
//! describes but the image doesn't have were collected (`--gc-sections`).
//! A link with no such evidence is taken to have done neither: functions
//! nothing reaches that the linker could have dropped alone weren't
//! collected, and identical functions at different addresses weren't
//! folded.
//!
//! On Mach-O, functions of different names at one address in the symbol
//! table were folded (ld64.lld keeps each one's symbol). Apple's ld
//! (which `LC_BUILD_VERSION` names) folds identical functions unless given
//! `-no_deduplicate`, which clang gives it when it links at `-O0` or
//! `-O1`: such a link is taken to have folded, unless the objects'
//! recorded options are all at those levels.
//!
//! Where the debug information records how the objects were compiled
//! ([`turbonop_references::compiled`]), an ELF object compiled without
//! `-ffunction-sections` (or `-fdata-sections`) has its code (or data) in
//! one section the linker keeps whole: what nothing reaches in it is
//! advice to compile it so, not to link differently, and its functions
//! can't be folded. Advice to link so says to compile so too only when
//! the options aren't recorded.
//!
//! Each must save at least [`MIN_SAVING`] bytes.

mod data;
mod formats;
mod link;
mod rust;

use crate::findings::DuplicateData;
use turbonop_core::text::thousands as num;
use turbonop_elf::SectionType;
use turbonop_image::ImageView;
use turbonop_program_model::toolchain::Toolchain;
use turbonop_references::xref::{Kept, Xref};

pub use data::{identical_data, pointer_tables, strings};
pub use formats::{chained_fixups_size, relr_size, structural};
pub use link::Link;
pub(crate) use link::system_library;
pub use rust::{debug_impls, is_rust, rust};

use data::{examples, owned_by_code};

/// One recommendation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recommendation {
    /// What kind it is: `function-sections`, `data-sections`, `gc`, `icf`,
    /// `duplicates`, `identical-data`, `relr`, `hash-style`, `strip`, `unused-libraries`,
    /// ...
    pub kind: &'static str,
    /// What to do.
    pub advice: String,
    /// The bytes it would save (in memory; at least).
    pub saving: u64,
    /// What it would remove or shrink, with their sizes, largest first: all
    /// of it (showing the first few is the report's business).
    pub examples: Vec<(String, u64)>,
}

/// What a .NET assembly's fields whose initial data is the same recommend.
pub fn duplicate_field_data(
    duplicates: &[crate::findings::DuplicateData],
) -> Option<Recommendation> {
    let wasted = |d: &crate::findings::DuplicateData| d.wasted().file;
    let saving = duplicates.iter().map(wasted).sum();
    (saving > 0).then(|| Recommendation {
        kind: "duplicates",
        advice: "initialize these fields from one: their initial data is the same, byte for byte"
            .into(),
        saving,
        examples: duplicates
            .iter()
            .map(|d| (d.name.clone(), wasted(d)))
            .collect(),
    })
}

/// What a .NET assembly has that nothing is seen to use recommends;
/// `is_program`: whether it is one, not a library; `users`: whether the
/// assemblies that use it are known.
pub fn trimming(
    unused: turbonop_references::trimming::Unused,
    is_program: bool,
    users: bool,
) -> Option<Recommendation> {
    let advice = match (users, is_program) {
        (true, _) => {
            "remove these, or publish the program trimmed (PublishTrimmed): neither the assemblies given nor this one's own code is seen to use them (what finds a member by its name, as a program runs, isn't always seen)"
        }
        (false, true) => {
            "remove these, or publish the program trimmed (PublishTrimmed): nothing it does is seen to use them (what finds a member by its name, as a program runs, isn't always seen; nor are other assemblies that use this one, unless given)"
        }
        (false, false) => {
            "remove these: no other assembly can name them, and nothing in this one is seen to use them (what finds a member by its name, as a program runs, isn't always seen)"
        }
    };
    (unused.size != 0).then(|| Recommendation {
        kind: "trimming",
        advice: advice.into(),
        saving: unused.size,
        examples: unused.parts,
    })
}

/// Advice to collect what nothing reaches; `sections`: whether the
/// objects are known to have been compiled with their functions in
/// sections of their own (else the advice says to).
fn gc(toolchain: Toolchain, sections: bool) -> &'static str {
    match toolchain {
        Toolchain::Msvc => "link with /OPT:REF: COMDATs nothing reaches are kept",
        Toolchain::Gnu if sections => {
            "link with -Wl,--gc-sections: functions and data nothing reaches are kept"
        }
        Toolchain::Gnu => {
            "link with -Wl,--gc-sections (compiling with -ffunction-sections -fdata-sections): functions and data nothing reaches are kept"
        }
        Toolchain::Apple | Toolchain::AppleLd => {
            "link with -Wl,-dead_strip: functions and data nothing reaches are kept"
        }
        Toolchain::Wasm => {
            "link without -Wl,--no-gc-sections (wasm-ld collects by default): functions and data nothing reaches are kept"
        }
    }
}

/// Advice to fold identical functions (see [`gc`]).
fn icf(toolchain: Toolchain, sections: bool) -> &'static str {
    match toolchain {
        Toolchain::Msvc => "link with /OPT:ICF",
        Toolchain::Wasm => {
            "run wasm-opt -O2 on the module (Binaryen's duplicate-function elimination; wasm-ld has no --icf)"
        }
        Toolchain::Gnu if sections => "link with -Wl,--icf=all (lld or gold)",
        Toolchain::Gnu => {
            "link with -Wl,--icf=all (lld or gold; compiling with -ffunction-sections)"
        }
        Toolchain::Apple => {
            "link with -Wl,--icf=all (ld64.lld; Apple's ld folds them unless given -no_deduplicate)"
        }
        Toolchain::AppleLd => {
            "link without -no_deduplicate (Apple's ld folds identical functions unless given it; clang gives it when it links at -O0 or -O1)"
        }
    }
}

/// The least a recommendation must save to be made: a change to a build
/// for a few bytes isn't worth making.
pub const MIN_SAVING: u64 = 64;

/// The recommendations for an image: from its graph `x`, the
/// link's options (if known), the classes of [`turbonop_references::fingerprint::Mode::
/// Foldable`] (if computed), its duplicated variables, and how its objects
/// were compiled (where recorded). Largest saving first.
pub fn recommend(
    x: &Xref,
    toolchain: Toolchain,
    link: Option<Link>,
    foldable: Option<&[u64]>,
    duplicates: &[DuplicateData],
    compiled: &turbonop_references::compiled::Compiled,
) -> Vec<Recommendation> {
    // Whether all of `nodes` are known to be of objects compiled with
    // their functions (or data) in sections of their own.
    let sectioned = |nodes: &[u32]| {
        nodes.iter().all(|&n| {
            x.contribution[n as usize].is_some_and(|(c, _)| {
                if x.graph.nodes()[n as usize].code {
                    compiled.function_sections(c) == Some(true)
                } else {
                    compiled.data_sections(c) == Some(true)
                }
            })
        })
    };
    // Sections of their own save nothing unless the link drops them too.
    let and_gc = if link.is_some_and(|l| l.opt_ref) {
        String::new()
    } else {
        format!(" (and link with {})", toolchain.gc_option())
    };
    let mut out = Vec::new();
    // (None where what is used can't be known: no saving is claimed then.)
    let unreached = x.unreached();
    // Per object: what /Gy and /Gw would let /OPT:REF drop.
    let mut per_object: std::collections::BTreeMap<(u32, bool), Vec<u32>> =
        std::collections::BTreeMap::new();
    // (Most of an image linked without /OPT:REF: on every core.)
    let kept: Vec<Kept> = turbonop_par::map(&unreached, 4096, |&n| x.kept(n));
    for (&n, &kept) in unreached.iter().zip(&kept) {
        let (owner, code) = match kept {
            Kept::WithSection { code } => (n, code),
            Kept::ReferencedBy(by) => match x.kept(by) {
                Kept::WithSection { code } => (by, code),
                _ => continue,
            },
            _ => continue,
        };
        // Data a function owns (its unwind data, say) goes with it under
        // /Gy (an associative COMDAT).
        let code = code || owned_by_code(x, owner, 2);
        if let Some((c, _)) = x.contribution[owner as usize] {
            per_object.entry((c, code)).or_default().push(n);
        }
    }
    let library = |c: u32| x.libraries.get(c as usize).map_or("", String::as_str);
    for ((c, code), nodes) in per_object {
        let object = x.compilands.get(c as usize).map_or("", String::as_str);
        if system_library(library(c)) || system_library(object) {
            continue;
        }
        let saving = nodes.iter().map(|&n| x.size(n)).sum();
        let name = object.rsplit(['\\', '/']).next().unwrap_or(object);
        out.push(Recommendation {
            kind: if code { "function-sections" } else { "data-sections" },
            advice: if code {
                format!(
                    "compile {name} with {}{and_gc}: its functions nothing reaches are kept with the sections they share with ones that are used",
                    toolchain.function_sections()
                )
            } else {
                format!(
                    "compile {name} with {}{and_gc}: its data nothing reaches is kept with the sections it shares with data that is used",
                    toolchain.data_sections()
                )
            },
            saving,
            examples: examples(x, &nodes),
        });
    }
    if let Some(link) = link {
        if !link.opt_ref {
            let nodes: Vec<u32> = unreached
                .iter()
                .zip(&kept)
                .filter(|(_, kept)| matches!(kept, Kept::Comdat))
                .map(|(&n, _)| n)
                .collect();
            let saving: u64 = nodes.iter().map(|&n| x.size(n)).sum();
            if saving > 0 {
                out.push(Recommendation {
                    kind: "gc",
                    advice: gc(toolchain, sectioned(&nodes)).into(),
                    saving,
                    examples: examples(x, &nodes),
                });
            }
        }
        if !link.opt_icf
            && let Some(classes) = foldable
        {
            let groups = turbonop_references::fingerprint::identical(x, classes);
            let saving: u64 = groups.iter().map(|g| g.1).sum();
            if saving > 0 {
                let mut ex: Vec<(String, u64)> = groups
                    .iter()
                    .map(|(g, s)| {
                        (
                            format!("{} ({} copies)", x.names[g[0] as usize], num(g.len())),
                            *s,
                        )
                    })
                    .collect();
                ex.sort_by_key(|a| std::cmp::Reverse(a.1));
                out.push(Recommendation {
                    kind: "icf",
                    advice: format!(
                        "{}: {} groups of identical functions aren't folded",
                        // (Whether they were COMDATs, only a PDB says.)
                        if x.inferred && toolchain == Toolchain::Msvc {
                            "link with /OPT:ICF (compiling with /Gy)"
                        } else {
                            icf(
                                toolchain,
                                sectioned(
                                    &groups
                                        .iter()
                                        .flat_map(|g| g.0.iter().copied())
                                        .collect::<Vec<_>>(),
                                ),
                            )
                        },
                        num(groups.len())
                    ),
                    saving,
                    examples: ex,
                });
            }
        }
    }
    // Duplicated variables: all but one copy.
    let mut dup: Vec<(String, u64)> = duplicates
        .iter()
        .filter(|d| d.copies.len() > 1)
        .map(|d| {
            (
                format!("{} ({} copies)", d.name, num(d.copies.len())),
                d.size.vm.max(d.size.file) * (d.copies.len() as u64 - 1),
            )
        })
        .filter(|d| d.1 > 0)
        .collect();
    if !dup.is_empty() {
        dup.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let saving = dup.iter().map(|d| d.1).sum();
        out.push(Recommendation {
            kind: "duplicates",
            advice: format!(
                "define {} variables once: each has a copy in several objects (a file-scope `static`, or a `const` in a header: make it `inline` or `extern`)",
                num(dup.len())
            ),
            saving,
            examples: dup,
        });
    }
    out.retain(|r| r.saving >= MIN_SAVING);
    out.sort_by(|a, b| {
        b.saving
            .cmp(&a.saving)
            .then_with(|| a.advice.cmp(&b.advice))
    });
    out
}

/// Whether the compiler or linker made the data `name` names (a vtable, type
/// information, a string literal), so that no source defines it.
fn made_by_compiler(name: &str) -> bool {
    const PARTS: [&str; 9] = [
        "`vftable'",
        "`vbtable'",
        "`RTTI ",
        "`string'",
        "`local static",
        "{vtable",
        "vtable for ",
        "typeinfo ",
        "VTT for ",
    ];
    PARTS.iter().any(|p| name.contains(p))
}

/// The recommendation the libraries an image is linked with that nothing
/// of it uses make (`libraries`: each one's name, and the bytes naming it
/// costs the image: an ELF image's `DT_NEEDED` entry and name, a Mach-O
/// image's load command): to link without them, as `--as-needed` (or
/// `-dead_strip_dylibs`) would. The loader loads them all the same (and
/// runs their initializers): what's saved is more than the bytes.
pub fn unused_libraries(
    toolchain: Toolchain,
    libraries: &[(String, u64)],
) -> Option<Recommendation> {
    let option = toolchain.as_needed_option()?;
    if libraries.is_empty() {
        return None;
    }
    let mut examples = libraries.to_vec();
    examples.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Some(Recommendation {
        kind: "unused-libraries",
        advice: if libraries.len() == 1 {
            format!(
                "link with {option} (or without it): a library it's linked with that nothing of it uses, which the loader loads (and initializes) all the same"
            )
        } else {
            format!(
                "link with {option} (or without them): libraries it's linked with that nothing of it uses, which the loader loads (and initializes) all the same"
            )
        },
        saving: libraries.iter().map(|l| l.1).sum(),
        examples,
    })
}

/// The recommendation inlining makes ([`crate::inlining::weigh`]): calling
/// one copy of each function whose inlined copies cost more than calls
/// would (by at least [`MIN_SAVING`] in all), with a call's estimated cost.
pub fn inlining(
    inlinees: &[crate::inlining::Inlinee],
    toolchain: Toolchain,
    arch: turbonop_core::Arch,
    rust: bool,
) -> Option<Recommendation> {
    let worth: Vec<&crate::inlining::Inlinee> = inlinees
        .iter()
        .filter(|i| i.copies > 1 && i.saving() >= MIN_SAVING as i64)
        .collect();
    let saving: u64 = worth.iter().map(|i| i.saving().unsigned_abs()).sum();
    if saving < MIN_SAVING {
        return None;
    }
    let cost = crate::inlining::CallCost::of(arch)?;
    let mark = match toolchain {
        _ if rust => "#[inline(never)] (or build with opt-level = \"s\")",
        Toolchain::Msvc => "__declspec(noinline) (or compile with /O1 or /Ob1)",
        _ => "__attribute__((noinline)) (or compile with -Os)",
    };
    Some(Recommendation {
        kind: "inlining",
        advice: format!(
            "mark {} {mark}: {} inlined copies cost more than calls to one copy would (a call estimated at {} bytes, and {} an argument)",
            if worth.len() == 1 {
                "a function".to_string()
            } else {
                format!("{} functions", num(worth.len()))
            },
            if worth.len() == 1 { "its" } else { "their" },
            cost.call + cost.around,
            cost.argument
        ),
        saving,
        examples: worth
            .iter()
            .map(|i| {
                (
                    format!(
                        "{} ({} copies, {} bytes; {} as calls{})",
                        i.name,
                        num(i.copies),
                        num(i.inlined),
                        num(i.calls + i.body),
                        if i.out_of_line { "" } else { " and a copy" }
                    ),
                    i.saving().unsigned_abs(),
                )
            })
            .collect(),
    })
}

/// The recommendation exception handling makes
/// ([`turbonop_references::exceptions::Exceptions::needless`]): functions with cleanups
/// (handlers' data, and the landing pads it describes) though nothing they
/// call can throw, whose callees `noexcept` would let the compiler know.
/// The saving counts the data, not the landing pads' code: at least it.
pub fn noexcept(
    x: &Xref,
    eh: &turbonop_references::exceptions::Exceptions,
    toolchain: Toolchain,
    rust: bool,
) -> Option<Recommendation> {
    // (Rust has no noexcept: unwinding's cleanups are panic-abort's.)
    if rust {
        return None;
    }
    let needless: Vec<&turbonop_references::exceptions::FunctionEh> =
        eh.needless.iter().map(|&i| &eh.functions[i]).collect();
    let saving: u64 = needless.iter().map(|f| f.handlers).sum();
    if saving < MIN_SAVING {
        return None;
    }
    let mut examples: Vec<(String, u64)> = needless
        .iter()
        .map(|f| (x.names[f.node as usize].clone(), f.handlers))
        .collect();
    examples.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Some(Recommendation {
        kind: "noexcept",
        advice: format!(
            "mark what {} call noexcept ({}): they carry exception cleanups (landing pads, and their tables), though nothing they call can throw",
            if needless.len() == 1 {
                "a function".to_string()
            } else {
                format!("{} functions", num(needless.len()))
            },
            if toolchain == Toolchain::Msvc {
                "or, where nothing throws, compile with /EHs-c-"
            } else {
                "or, where nothing throws, compile with -fno-exceptions"
            }
        ),
        saving,
        examples,
    })
}

/// `n` of `what` (`one` if 1): "a function", "3 functions".
fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        one.to_string()
    } else {
        format!("{} {many}", num(n))
    }
}

/// Whose terms advice is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Terms {
    Cpp,
    Rust,
    DotNet,
}

impl Terms {
    /// Those of a program whose code `debug` describes; `rust`: it is Rust's.
    pub fn of(debug: &turbonop_debuginfo::DebugInfo<'_>, rust: bool) -> Self {
        match rust {
            _ if debug.native_aot().is_some() => Self::DotNet,
            true => Self::Rust,
            false => Self::Cpp,
        }
    }
}

/// The recommendation near-identical functions make
/// ([`turbonop_references::fingerprint::near_identical`]): sharing each family's code,
/// at most its saving (if at least [`MIN_SAVING`] in all).
pub fn near_identical(
    families: &[turbonop_references::fingerprint::NearFamily],
    terms: Terms,
) -> Option<Recommendation> {
    let saving: u64 = families.iter().map(|f| f.saving).sum();
    if saving < MIN_SAVING {
        return None;
    }
    let versions: usize = families.iter().map(|f| f.versions).sum();
    Some(Recommendation {
        kind: "near-identical",
        advice: format!(
            "share the code of {} {}' instantiations (up to this much), which differ only in constants, the sizes of what they work on, or what they call: {} each forwards to, given those as arguments ({} versions in all)",
            num(families.len()),
            match terms {
                Terms::Cpp => "templates",
                Terms::Rust | Terms::DotNet => "generics",
            },
            match terms {
                Terms::Cpp => "a non-template core",
                Terms::Rust => "a non-generic inner function",
                Terms::DotNet => "a non-generic method",
            },
            num(versions)
        ),
        saving,
        examples: families
            .iter()
            .map(|f| {
                let name = format!(
                    "{} ({} versions; the largest: {})",
                    f.family,
                    num(f.versions),
                    f.largest
                );
                (name, f.saving)
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::link::split_args;
    use super::rust::is_debug_impl;
    use super::*;

    /// Debug implementations by their mangled names: Rust's legacy scheme,
    /// v0, and v0 with the trait's path a back-reference; not Display's.
    #[test]
    fn debug_impls_by_mangled_name() {
        let mut d = turbonop_demangle::Demangler::new();
        for (name, debug) in [
            (&b"_RNvXs1_NtCsg6mp758xznh_12aho_corasick3dfaNtB5_3DFANtNtCs4mxzSKgHcRc_4core3fmt5Debug3fmt"[..], true),
            (b"_RNvXsh_NtCs4mxzSKgHcRc_4core3fmteNtB5_5Debug3fmt", true),
            (b"_ZN59_$LT$aho_corasick..dfa..DFA$u20$as$u20$core..fmt..Debug$GT$3fmt17h0123456789abcdefE", true),
            (b"_RNvXsg_NtCs4mxzSKgHcRc_4core3fmtbNtB5_7Display3fmt", false),
            (b"?fmt@Debug@@QEAAXXZ", false),
        ] {
            assert_eq!(is_debug_impl(&mut d, name), debug, "{}", String::from_utf8_lossy(name));
        }
    }

    fn symbol(name: &str, size: u64) -> turbonop_program_model::symbols::Symbol {
        turbonop_program_model::symbols::Symbol {
            addr: 0,
            size: turbonop_program_model::Size {
                file: size,
                vm: size,
            },
            kind: turbonop_program_model::symbols::SymbolKind::Function,
            folded: false,
            name: name.into(),
            compiland: None,
            file_static: false,
        }
    }

    /// A Rust program's: panic=abort (its cleanups' tables, and
    /// panic_unwind), and -Zfmt-debug (its Debug implementations).
    #[test]
    fn rust_programs() {
        use turbonop_references::exceptions::{Exceptions, FunctionEh};
        let syms = vec![
            symbol("core::panicking::panic", 40),
            symbol("std::rt::lang_start_internal", 300),
            symbol("panic_unwind::imp::panic", 200),
            symbol("<app::Point as core::fmt::Debug>::fmt", 120),
            symbol("<app::Shape as core::fmt::Debug>::fmt", 90),
            symbol("app::main", 500),
        ];
        assert!(is_rust(&syms));
        // (C++'s std isn't Rust's.)
        assert!(!is_rust(&[
            symbol("std::vector<int>::size()", 9),
            symbol("main", 4)
        ]));
        let eh = Exceptions {
            functions: vec![
                FunctionEh {
                    node: 0,
                    unwind: 40,
                    handlers: 30,
                },
                FunctionEh {
                    node: 1,
                    unwind: 20,
                    handlers: 0,
                },
            ],
            needless: Vec::new(),
        };
        let r = rust(&syms, &eh, &turbonop_hash::Set::default());
        let kinds: Vec<&str> = r.iter().map(|r| r.kind).collect();
        assert_eq!(kinds, ["panic-abort", "fmt-debug"]);
        assert_eq!(r[0].saving, 30 + 200);
        assert!(
            r[0].advice.contains("a function carries cleanups"),
            "{}",
            r[0].advice
        );
        assert_eq!(r[1].saving, 210);
        assert_eq!(r[1].examples[0].0, "<app::Point as core::fmt::Debug>::fmt");
        // Not Rust's: none.
        assert!(
            rust(
                &[symbol("main", 400), symbol("llvm::foo()", 900)],
                &eh,
                &turbonop_hash::Set::default()
            )
            .is_empty()
        );
        // One that aborts already: what is left is the library's.
        let mut aborting = syms.clone();
        aborting[2] = symbol("panic_abort::__rust_start_panic", 200);
        let mut long = eh.clone();
        long.functions[0].handlers = 300;
        let r = rust(&aborting, &long, &turbonop_hash::Set::default());
        assert_eq!((r[0].kind, r[0].saving), ("build-std", 300));
        // Nothing unwinding: no panic-abort.
        let none = Exceptions::default();
        assert_eq!(
            rust(&syms, &none, &turbonop_hash::Set::default())
                .iter()
                .map(|r| r.kind)
                .collect::<Vec<_>>(),
            ["fmt-debug"]
        );
    }

    /// A dropped function whose name is still there was folded, but for
    /// Rust's, which the compiler may have merged.
    #[test]
    fn folded_or_merged() {
        let judged = |dropped: &str, defined: &str| {
            let mut link = Link::judged();
            let d = turbonop_debuginfo::DiscardedFunctions {
                dropped: vec![dropped.into()],
                ..Default::default()
            };
            link.judge_dropped(&d, &std::iter::once(defined.into()).collect());
            (link.opt_ref, link.opt_icf)
        };
        assert_eq!(judged("_Z1fv", "_Z1fv"), (false, true));
        assert_eq!(judged("_Z1fv", "_Z1gv"), (true, false));
        let merged = "_RNvXss_NtCs1kUfppBMPy7_4core3fmtuNtB5_5Debug3fmt";
        assert_eq!(judged(merged, merged), (false, false));
        // One that kept code calls was folded; unless a compiler's copy of
        // it is what's called.
        let calls = |defined: &[&str]| {
            let d = turbonop_debuginfo::DiscardedFunctions {
                dropped: vec!["_Z1fv".into()],
                called: vec!["_Z1fv".into()],
                shared: false,
            };
            let defined = defined.iter().map(|n| n.as_bytes().to_vec()).collect();
            link::calls_folded(&d, Some(&defined))
        };
        assert!(calls(&["main", "_Z1gv", "_Z1gv.part.0"]));
        assert!(!calls(&["main", "_Z1fv.part.0"]));
    }

    /// Advice in Rust's terms: #[inline(never)], generics, LTO; and no
    /// noexcept (which Rust hasn't).
    #[test]
    fn rust_terms() {
        use turbonop_references::fingerprint::NearFamily;
        let fam = NearFamily {
            family: "Vec<>::grow".into(),
            largest: "Vec<u8>::grow".into(),
            members: vec![1, 2],
            versions: 2,
            saving: 400,
        };
        let r = near_identical(std::slice::from_ref(&fam), Terms::Rust).unwrap();
        assert!(
            r.advice.contains("generics' instantiations")
                && r.advice.contains("non-generic inner function"),
            "{}",
            r.advice
        );
        let named = "Vec<>::grow (2 versions; the largest: Vec<u8>::grow)";
        assert_eq!(r.examples, [(named.to_string(), 400)]);
        let c = near_identical(&[fam], Terms::Cpp).unwrap();
        assert!(
            c.advice.contains("templates' instantiations")
                && c.advice.contains("non-template core"),
            "{}",
            c.advice
        );
        let i = crate::inlining::Inlinee {
            name: "f".into(),
            copies: 10,
            functions: 10,
            parameters: Some(1),
            inlined: 1000,
            largest: 100,
            out_of_line: true,
            calls: 180,
            body: 0,
        };
        let r = inlining(
            std::slice::from_ref(&i),
            Toolchain::Msvc,
            turbonop_core::Arch::X64,
            true,
        )
        .unwrap();
        assert!(
            r.advice.starts_with("mark a function #[inline(never)]"),
            "{}",
            r.advice
        );
        let c = inlining(&[i], Toolchain::Msvc, turbonop_core::Arch::X64, false).unwrap();
        assert!(
            c.advice.starts_with("mark a function __declspec(noinline)"),
            "{}",
            c.advice
        );
    }

    #[test]
    fn link_options() {
        let l = |c: &str| Link::from_command_line(c);
        assert_eq!(
            l("/OUT:a.exe a.obj"),
            Link {
                opt_ref: true,
                opt_icf: true
            }
        );
        assert_eq!(
            l("/DEBUG a.obj"),
            Link {
                opt_ref: false,
                opt_icf: false
            }
        );
        assert_eq!(
            l("/debug:full /OPT:REF"),
            Link {
                opt_ref: true,
                opt_icf: true
            }
        );
        assert_eq!(
            l("-DEBUG -opt:ref,noicf"),
            Link {
                opt_ref: true,
                opt_icf: false
            }
        );
        assert_eq!(
            l("/DEBUG /OPT:ICF"),
            Link {
                opt_ref: false,
                opt_icf: true
            }
        );
        assert_eq!(
            l("/OPT:NOREF"),
            Link {
                opt_ref: false,
                opt_icf: true
            }
        );
        assert_eq!(
            l("/DEBUG:NONE"),
            Link {
                opt_ref: true,
                opt_icf: true
            }
        );
        assert_eq!(
            l("/DEBUG /OPT:ICF=3 \"/LIBPATH:C:\\a b\""),
            Link {
                opt_ref: false,
                opt_icf: true
            }
        );
        assert_eq!(split_args(" a  \"b c\"\td "), ["a", "b c", "d"]);
    }

    #[test]
    fn system_libraries() {
        assert!(system_library("msvcrt.lib"));
        assert!(system_library(
            r"C:\Program Files\Microsoft Visual Studio\18\VC\lib\x64\LIBCMT.lib"
        ));
        assert!(system_library(
            r"C:\Program Files (x86)\Windows Kits\10\lib\um\x64\kernel32.lib"
        ));
        assert!(system_library("Import:KERNEL32.dll"));
        assert!(!system_library(r"C:\src\app\build\mylib.lib"));
        assert!(!system_library(r"C:\src\app\dead.obj"));
        // A Unix system's, and Apple's, and Rust's.
        assert!(system_library("/usr/lib/x86_64-linux-gnu/libc.a"));
        assert!(system_library("libc.a(printf.o)"));
        assert!(system_library(
            "/usr/lib/gcc/x86_64-linux-gnu/13/crtbegin.o"
        ));
        assert!(system_library("libstdc++.a"));
        assert!(system_library("libclang_rt.builtins-x86_64.a"));
        assert!(system_library("../sysdeps/x86_64/start.S"));
        assert!(system_library("/build/glibc-xyz/csu/init-first.c"));
        assert!(system_library(
            "/llvm-project/compiler-rt/lib/builtins/udivti3.c"
        ));
        assert!(system_library("/rustc/abc123/library/core/src/fmt/mod.rs"));
        assert!(system_library(
            "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/include/stdio.h"
        ));
        assert!(!system_library("/home/user/src/app/libapp.a"));
        assert!(!system_library("./funcs.c"));
        assert!(!system_library("libcrypto.a"));
    }
}
