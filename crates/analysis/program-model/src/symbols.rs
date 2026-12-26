//! The symbols of an image: what occupies each range of bytes, by name.
//!
//! Symbols come from the debug information (functions, blocks of code,
//! thunks, data, publics) and from the image's own structures: exception
//! data ([`crate::eh`]), imports and directories ([`crate::pe_symbols`]),
//! and resources ([`crate::rsrc`]).
//!
//! Several names can share one address: identical COMDAT folding (ICF)
//! keeps one copy of identical functions or data. One name is *canonical*
//! (the least, by ordinal comparison, as SizeBench chooses) and carries the
//! size; the others are listed as *folded*, with size 0, so that sizes sum
//! to the bytes the image holds.

use turbonop_hash::{Map as HashMap, Set as HashSet};

use turbonop_core::Result;
use turbonop_debuginfo::{DebugInfo, Symbol as DebugSymbol, SymbolKind as DebugKind};
use turbonop_image::{AnyImage, ImageView};

use crate::{Model, Size};

mod image_symbols;
mod kind;
mod literals;
mod resolve;
mod thread_local;
mod vtables;
mod whole_names;

use image_symbols::{Sizes, undescribed, with_image_symbols};
pub use kind::SymbolKind;
use literals::literal;
pub(crate) use literals::literal_name;
pub use literals::{string_literal_length, string_name};
pub use resolve::{BLOCK_OF, from_debug_symbols};
use vtables::size_vtables;

/// A symbol of the image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub addr: u64,
    /// File and memory size; zero for folded symbols.
    pub size: Size,
    pub kind: SymbolKind,
    /// Whether this name was folded into another symbol at the same address.
    pub folded: bool,
    pub name: String,
    /// The compiland whose debug information holds the symbol, if known.
    pub compiland: Option<u32>,
    /// A variable with internal linkage at file scope (C++ `static`, or
    /// `const` without `extern`): every compiland that includes its
    /// definition gets a copy.
    pub file_static: bool,
}

/// Builds the symbol list of `image` from `debug`, attributing sizes as
/// file or memory-only by the groups of `model`.
pub fn build(image: &AnyImage<'_>, debug: &DebugInfo<'_>, model: &Model) -> Result<Vec<Symbol>> {
    if debug.clr().is_some() {
        return Ok(crate::clr::model(image)?.1);
    }
    if let Some(bytecode) = debug.bytecode() {
        return Ok(crate::bytecode::symbols(bytecode));
    }
    if let Some(bitcode) = debug.bitcode() {
        return Ok(crate::bitcode::symbols(bitcode));
    }
    let symbols = native(image, debug, model)?;
    if debug.pdb().is_some() && crate::clr::is_mixed(image) {
        return crate::clr::with_managed(image, debug, symbols);
    }
    Ok(symbols)
}

/// [`build`], of what has native code alone, or that of a mixed image.
fn native(image: &AnyImage<'_>, debug: &DebugInfo<'_>, model: &Model) -> Result<Vec<Symbol>> {
    let mut symbols = debug.symbols()?;
    thread_local::take_objects(image, &mut symbols);
    size_vtables(image, &mut symbols);
    // Thunks of modules with no section contributions at all (lld-link
    // records its import thunks in such modules, `Import:<dll>`) are not
    // shown, as DIA doesn't show them; they still give the publics at the
    // same addresses their sizes. (Other symbols of such modules are shown:
    // a module all of whose code was folded into others' contributes
    // nothing, but its functions are folded names.)
    // (Only a PDB has thunks.)
    let contributing: HashSet<u32> = if symbols.iter().any(|s| s.kind == DebugKind::Thunk) {
        let contributions = debug.contributions()?;
        contributions.iter().map(|c| c.compiland).collect()
    } else {
        HashSet::default()
    };
    let (mut shown, hidden): (Vec<DebugSymbol>, Vec<DebugSymbol>) =
        symbols.into_iter().partition(|s| {
            s.kind != DebugKind::Thunk || s.compiland.is_none_or(|m| contributing.contains(&m))
        });
    name_symbols(image, debug, &mut shown);
    // What the image itself describes, found while the rest are named.
    let pe = image
        .pe()
        .filter(|_| image.kind() != turbonop_image::FileType::Object);
    let handlers = pe.map(|pe| {
        let named = shown.iter().chain(&hidden).filter(|s| {
            matches!(
                s.kind,
                DebugKind::Function | DebugKind::Thunk | DebugKind::Public
            )
        });
        let named = named.map(|s| (s.name.as_str(), s.addr));
        crate::structures::handlers(pe, named, debug.is_none())
    });
    let scan = || {
        let pe = pe.zip(handlers);
        pe.map(|(pe, handlers)| crate::structures::Structures::scan(pe, handlers))
    };
    let (structures, from_debug) = turbonop_par::join(scan, || {
        let publics = Publics::of(&shown);
        // (A namer for each thread: its own demangler.)
        let make_display = || {
            let (publics, mut demangler) =
                (&publics, turbonop_demangle::msvc::Demangler::default());
            move |s: &DebugSymbol, kind: SymbolKind, size: u64, name: String| {
                publics.display(image, &mut demangler, s, kind, size, name)
            }
        };
        from_debug_symbols(&shown, &hidden, model, &make_display)
    });

    let Some(structures) = structures else {
        // (DWARF describes only what was compiled with it: the image's own
        // symbols name the rest, as a PDB's publics do; and an object's
        // symbols name what its CodeView doesn't.)
        return Ok(if debug.is_none() {
            undescribed(image, model, from_debug)
        } else {
            with_image_symbols(image, model, from_debug, Sizes::Measured)
        });
    };
    Ok(if debug.is_none() {
        // (The functions its exception data describes are found last, and
        // name it then.)
        let described = structures.described();
        let mut out = undescribed(image, model, structures.among(from_debug));
        crate::structures::name_exception_data(&mut out, &described);
        out
    } else if debug.pdb().is_none() {
        // (With DWARF, as MinGW builds an image: its COFF symbols and exports
        // name what the DWARF doesn't, as a PDB's publics would.)
        with_image_symbols(image, model, structures.among(from_debug), Sizes::Measured)
    } else {
        structures.among(from_debug)
    })
}

/// What a variable with no name is called (a string literal's, in DWARF).
const UNNAMED: &str = "(anonymous)";

/// Names functions with their signatures, which also tells overloads
/// apart, and what has no name of its own by what it is. (On every core,
/// each with its own cache.)
fn name_symbols(image: &AnyImage<'_>, debug: &DebugInfo<'_>, shown: &mut [DebugSymbol]) {
    let namer = crate::names::Namer::of_every_language(debug);
    let whole = whole_names::of(image, debug, shown);
    turbonop_par::for_each_chunk_mut(shown, 2048, |part| {
        let mut namer = namer.fork();
        let mut demangler = turbonop_demangle::itanium::Demangler::new();
        for s in part {
            if s.kind == DebugKind::Function && s.name.starts_with("_Z") {
                // (One with no name but its symbol's, such as
                // `non-virtual thunk to C::f()`: whole.)
                let mut whole = String::new();
                if demangler.demangle_into(&s.name, &mut whole) {
                    s.name = whole;
                }
            } else if s.kind == DebugKind::Data && s.name == UNNAMED {
                if let Some(text) = literal(image, debug, s) {
                    s.name = text;
                }
            } else if debug.native_aot().is_some_and(|n| n.is_type(s.compiland)) {
                // (.NET's names have their signatures.)
            } else if let Some(name) = whole_names::whole(&whole, &mut namer, s) {
                s.name = name;
            } else if matches!(s.kind, DebugKind::Function | DebugKind::SeparatedBlock) {
                let ty = turbonop_debuginfo::TypeRef(s.type_index);
                s.name = namer.function_of(s.compiland, &s.name, ty);
            } else if let (DebugKind::Data, Some(f)) = (s.kind, &s.function) {
                // A function's static: `x (in static bool C::f())`.
                s.name = format!(
                    "{} (in {})",
                    s.name,
                    namer.qualified_function(s.compiland, &f.name, f.ty, &f.params)
                );
            }
        }
    });
}

/// The public symbols, by what naming the others takes.
struct Publics<'a> {
    /// Each one's name, undecorated (mangled by whichever scheme:
    /// Microsoft's, Rust's and Swift's on Windows too, and Itanium's in a
    /// MinGW image's).
    undecorated: HashMap<&'a str, String>,
    /// Those at each address, for naming vtables and thunks.
    at: HashMap<u64, Vec<&'a str>>,
}

impl<'a> Publics<'a> {
    /// Those of `shown`: each undecorated once, on every core.
    fn of(shown: &'a [DebugSymbol]) -> Self {
        let public_names: Vec<&str> = {
            let mut v: Vec<&str> = shown
                .iter()
                .filter(|s| s.kind == DebugKind::Public && !s.name.starts_with("??_C@"))
                .map(|s| s.name.as_str())
                .collect();
            v.sort_unstable();
            v.dedup();
            v
        };
        let undecorated: HashMap<&str, String> = public_names
            .iter()
            .copied()
            .zip(turbonop_par::map_chunks(&public_names, 1024, |part| {
                let mut any = turbonop_demangle::Demangler::new();
                part.iter()
                    .map(|n| {
                        any.demangle(n, turbonop_demangle::msvc::flags::NO_PTR64)
                            .unwrap_or_else(|| (*n).to_string())
                    })
                    .collect()
            }))
            .collect();
        let mut at: HashMap<u64, Vec<&str>> = HashMap::default();
        for s in shown.iter().filter(|s| s.kind == DebugKind::Public) {
            at.entry(s.addr).or_default().push(&s.name);
        }
        Self { undecorated, at }
    }

    /// The name to show for a symbol of `kind` that is `name` in the debug
    /// information.
    fn display(
        &self,
        image: &AnyImage<'_>,
        demangler: &mut turbonop_demangle::msvc::Demangler,
        s: &DebugSymbol,
        kind: SymbolKind,
        size: u64,
        name: String,
    ) -> String {
        match kind {
            SymbolKind::String if s.kind == DebugKind::Public => {
                string_name(image, s.addr, size, &s.name).unwrap_or(name)
            }
            SymbolKind::Public => self.undecorated.get(name.as_str()).cloned().unwrap_or(name),
            // A thunk is named by its public, if it has one (x86 C names keep
            // their underscore), undecorated without access, `virtual`, return
            // type, calling convention, `this` qualifiers, or class-keys:
            // `[thunk]:C::f`adjustor{8}' (void)` (undname flags 0xA2E6).
            SymbolKind::Thunk => match self.at.get(&s.addr).and_then(|p| p.iter().min()) {
                Some(public) => {
                    use turbonop_demangle::msvc::flags::*;
                    let flags = NO_ACCESS_SPECIFIERS
                        | NO_MEMBER_TYPE
                        | NO_FUNCTION_RETURNS
                        | NO_MS_KEYWORDS
                        | NO_THISTYPE
                        | NO_ECSU
                        | NO_PTR64;
                    demangler
                        .demangle(public, flags)
                        .unwrap_or_else(|| public.to_string())
                }
                None => name,
            },
            // A vtable's data symbol records `X::`vftable'`; its public has the
            // whole name, `X::`vftable'{for `Base'}`. Of several publics here
            // (vtables folded together), the least name.
            SymbolKind::Data if name.ends_with("`vftable'") => self
                .at
                .get(&s.addr)
                .into_iter()
                .flatten()
                .filter_map(|p| demangler.demangle(p, turbonop_demangle::msvc::flags::NO_PTR64))
                .map(|p| p.strip_prefix("const ").map(str::to_string).unwrap_or(p))
                .filter(|p| p.starts_with(name.as_str()))
                .min()
                .unwrap_or(name),
            _ => name,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Compiland, Group, GroupOrigin, NO_GROUP, Piece, Range, Section};

    fn sym(kind: DebugKind, addr: u64, size: Option<u64>, name: &str) -> DebugSymbol {
        DebugSymbol {
            kind,
            addr,
            size,
            name: name.into(),
            compiland: Some(0),
            global: true,
            thread_local: false,
            function: None,
            parent: None,
            type_index: 0,
            flags: 0,
        }
    }

    /// A model with one code section (0x1000..0x2000, one contribution)
    /// and one data section with a zero-fill group at 0x3000.
    fn model() -> Model {
        Model {
            sections: vec![
                Section {
                    name: ".text".into(),
                    addr: 0x1000,
                    size: Size::new(0x1000, 0x1000),
                    vm_padding: 0,
                    characteristics: 0x6000_0020,
                    flags: turbonop_image::coff_section_flags(0x6000_0020),
                },
                Section {
                    name: ".data".into(),
                    addr: 0x3000,
                    size: Size::new(0, 0x100),
                    vm_padding: 0,
                    characteristics: 0xC000_0080,
                    flags: turbonop_image::coff_section_flags(0xC000_0080),
                },
            ],
            groups: vec![Group {
                name: ".bss".into(),
                section: 1,
                addr: 0x3000,
                size: Size::new(0, 0x100),
                padding: Size::default(),
                characteristics: 0xC000_0080,
                origin: GroupOrigin::DebugInfo,
            }],
            compilands: vec![Compiland {
                name: "a.obj".into(),
                library: 0,
                library_known: crate::libraries::Known::Linker,
            }],
            pieces: vec![Piece {
                range: Range::new(0x1000, 0x200, false),
                compiland: 0,
                section: 0,
                group: NO_GROUP,
            }],
            ..Model::default()
        }
    }

    fn run(symbols: &[DebugSymbol], hidden: &[DebugSymbol]) -> Vec<Symbol> {
        let mut sorted = symbols.to_vec();
        sorted.sort_by_key(|s| s.addr);
        from_debug_symbols(&sorted, hidden, &model(), &|| |_: &DebugSymbol, _, _, n| n)
    }

    #[test]
    fn folded_names_share_one_size() {
        let out = run(
            &[
                sym(DebugKind::Function, 0x1000, Some(0x20), "zeta()"),
                sym(DebugKind::Function, 0x1000, Some(0x20), "alpha()"),
                sym(DebugKind::Function, 0x1000, Some(0x20), "alpha()"),
            ],
            &[],
        );
        // One name per distinct name; the least is canonical.
        assert_eq!(out.len(), 2);
        let canonical = out.iter().find(|s| !s.folded).unwrap();
        assert_eq!(canonical.name, "alpha()");
        assert_eq!(canonical.size, Size::new(0x20, 0x20));
        let folded = out.iter().find(|s| s.folded).unwrap();
        assert_eq!(
            (folded.name.as_str(), folded.size),
            ("zeta()", Size::default())
        );
    }

    #[test]
    fn symbols_inside_the_previous_one_are_skipped() {
        let out = run(
            &[
                sym(DebugKind::Function, 0x1000, Some(0x40), "outer()"),
                sym(DebugKind::Data, 0x1010, Some(4), "inside"),
                sym(DebugKind::Function, 0x1040, Some(0x10), "next()"),
                // Address 0 never names anything.
                sym(DebugKind::Data, 0, Some(4), "__ImageBase"),
            ],
            &[],
        );
        let names: Vec<&str> = out.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["outer()", "next()"]);
    }

    #[test]
    fn publics_yield_to_other_symbols_and_thunks_to_code() {
        let out = run(
            &[
                sym(DebugKind::Public, 0x1000, None, "?f@@YAXXZ"),
                sym(DebugKind::Thunk, 0x1000, Some(0x10), "f_thunk"),
                sym(DebugKind::Function, 0x1000, Some(0x10), "f()"),
            ],
            &[],
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, SymbolKind::Function);
    }

    #[test]
    fn public_sizes() {
        let out = run(
            &[
                // Ends at the next public.
                sym(DebugKind::Public, 0x1000, None, "first"),
                sym(DebugKind::Public, 0x1018, None, "second"),
                // Ends at its contribution's end (0x1200).
                sym(DebugKind::Public, 0x1100, None, "last"),
                // Outside every contribution: 0.
                sym(DebugKind::Public, 0x1800, None, "nowhere"),
            ],
            &[],
        );
        let size = |n: &str| out.iter().find(|s| s.name == n).unwrap().size.file;
        assert_eq!(size("first"), 0x18);
        assert_eq!(size("second"), 0x1100 - 0x1018);
        assert_eq!(size("last"), 0x100);
        assert_eq!(size("nowhere"), 0);
        // A hidden thunk at a public's address gives it the thunk's size.
        let out = run(
            &[sym(DebugKind::Public, 0x1000, None, "memset")],
            &[sym(DebugKind::Thunk, 0x1000, Some(6), "memset")],
        );
        assert_eq!(out[0].size.file, 6);
    }

    #[test]
    fn duplicate_records_take_the_largest_that_fits() {
        let out = run(
            &[
                sym(DebugKind::Data, 0x1000, Some(0), "table"),
                sym(DebugKind::Data, 0x1000, Some(8), "table"),
                sym(DebugKind::Data, 0x1000, Some(64), "table"),
                sym(DebugKind::Data, 0x1010, Some(4), "after"),
            ],
            &[],
        );
        let table = out.iter().find(|s| s.name == "table").unwrap();
        // 64 would run into `after`; 8 fits.
        assert_eq!(table.size.file, 8);
        assert_eq!(out.iter().filter(|s| s.name == "table").count(), 1);
    }

    #[test]
    fn alternate_entry_points_are_part_of_their_procedure() {
        let mut label = sym(DebugKind::Label, 0x1008, None, "AltEntry");
        label.compiland = Some(0);
        let out = run(
            &[
                sym(DebugKind::Function, 0x1000, Some(0x10), "Proc()"),
                label,
                // The public at the label seems to run past the procedure.
                sym(DebugKind::Public, 0x1008, None, "AltEntry"),
                sym(DebugKind::Function, 0x1010, Some(0x8), "Next()"),
            ],
            &[],
        );
        let names: Vec<&str> = out.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["Proc()", "Next()"]);
    }

    #[test]
    fn zero_fill_data_has_no_file_size() {
        let out = run(&[sym(DebugKind::Data, 0x3010, Some(0x20), "buffer")], &[]);
        assert_eq!(out[0].size, Size::new(0, 0x20));
        // (Without groups, by its section: a `.bss`.)
        let model = Model {
            groups: Vec::new(),
            ..model()
        };
        assert_eq!(model.size_of(0x3010, 0x20), Some(Size::new(0, 0x20)));
        assert_eq!(model.size_of(0x3100, 0x20), None);
        assert_eq!(model.size_of(0x1000, 0x20), Some(Size::new(0x20, 0x20)));
    }

    #[test]
    fn markers_and_nameless_data_are_left_out() {
        let out = run(
            &[
                sym(DebugKind::Data, 0x1000, Some(1), "$xdatasym"),
                sym(DebugKind::Data, 0x1004, Some(4), ""),
                sym(DebugKind::Block, 0x1008, Some(4), "block"),
            ],
            &[],
        );
        assert!(out.is_empty());
    }

    #[test]
    fn strings_are_sized_by_their_decorated_length() {
        let out = run(
            &[sym(
                DebugKind::Public,
                0x1000,
                None,
                "??_C@_03KJCAMLEN@abc?$AA@",
            )],
            &[],
        );
        assert_eq!(out[0].kind, SymbolKind::String);
        assert_eq!(out[0].size.file, 4);
    }
}
