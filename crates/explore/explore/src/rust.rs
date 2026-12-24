//! What the questions about Rust programs share: a program's functions,
//! with their mangled names, and whose they are.

use turbonop_hash::Map as HashMap;
use turbonop_image::{ImageView, SectionFlags};
use turbonop_program::Program;
use turbonop_program_model::symbols::{Symbol, SymbolKind};
use turbonop_size::crates::{Crates, Origin, Owner};
use turbonop_size::rust_names;
use turbonop_size::sources::Source;

/// A Rust program's crates, and its symbols' mangled names.
pub(crate) struct Rust {
    pub(crate) crates: Crates,
    /// The mangled Rust names at each address.
    mangled: HashMap<u64, Vec<String>>,
    /// Where code is: (start, end).
    code: Vec<(u64, u64)>,
}

/// A Rust source file's path in the data of a program whose names are gone
/// (a panic's location: of the standard library, or of a crate of a
/// registry), which only Rust code has; none if `program` has debug
/// information, which would say.
pub(crate) fn source_path(program: &Program<'_>) -> Option<String> {
    /// The longest path given.
    const LONGEST: usize = 512;
    if !program.debug.is_none() {
        return None;
    }
    let path = |b: &u8| b.is_ascii_graphic() || *b == b' ';
    let sections = program.image.sections().iter();
    let data = sections.filter(|s| !s.flags.contains(SectionFlags::CODE));
    data.filter_map(|s| {
        program
            .image
            .bytes_at(s.address, s.file_size.min(s.vm_size))
    })
    .find_map(|bytes| {
        // (`/rustc/<commit>/library/core/src/...`, and
        // `.cargo/registry/src/<registry>/<crate>-1.0.0/src/...`.)
        let marks: [&[u8]; 3] = [
            b"/rustc/",
            b".cargo/registry/src/",
            b".cargo\\registry\\src\\",
        ];
        marks.iter().find_map(|mark| {
            memchr::memmem::find_iter(bytes, mark).find_map(|at| {
                let rest = &bytes[at..bytes.len().min(at + LONGEST)];
                let end = memchr::memmem::find(rest, b".rs")? + 3;
                let whole = rest[..end].iter().all(path);
                whole.then(|| String::from_utf8_lossy(&rest[..end]).into_owned())
            })
        })
    })
}

/// The label of a crate the program doesn't name.
pub(crate) const UNKNOWN: &str = "[unknown]";

impl Rust {
    pub(crate) fn read(program: &Program<'_>) -> Self {
        let crates = Crates::read(&program.image, Some(&program.debug));
        let mut mangled: HashMap<u64, Vec<String>> = HashMap::default();
        let mut push = |address: u64, raw: &[u8]| {
            if let Ok(raw) = std::str::from_utf8(raw)
                && turbonop_demangle::rust::is_rust(raw)
            {
                let there = mangled.entry(address).or_default();
                if !there.iter().any(|r| r == raw) {
                    there.push(raw.to_string());
                }
            }
        };
        if crates.is_rust() {
            for s in program.image.symbols() {
                push(s.address, s.name);
            }
            for (address, raw) in program.debug.publics_matching(|n| n.starts_with(b"_")) {
                push(address, raw);
            }
        }
        let code = program
            .image
            .sections()
            .iter()
            .filter(|s| s.flags.contains(SectionFlags::CODE))
            .map(|s| (s.address, s.address.saturating_add(s.vm_size)))
            .collect();
        Self {
            crates,
            mangled,
            code,
        }
    }

    /// Whether `symbol` is a function.
    pub(crate) fn is_function(&self, symbol: &Symbol) -> bool {
        match symbol.kind {
            SymbolKind::Function => true,
            SymbolKind::Public => self.code.iter().any(|c| (c.0..c.1).contains(&symbol.addr)),
            _ => false,
        }
    }

    /// `symbol`'s mangled name, if it is Rust's and certainly its: the one
    /// at its address, or, of several (functions folded into one), the one
    /// that reads as its name does.
    pub(crate) fn mangled(&self, symbol: &Symbol) -> Option<&str> {
        let there = self.mangled.get(&symbol.addr)?;
        let named = |raw: &&String| {
            demangled(raw).is_some_and(|d| {
                symbol.name.starts_with(&d)
                    || symbol.kind == SymbolKind::Function && there.len() == 1
            })
        };
        there.iter().find(named).map(String::as_str)
    }

    /// Whose `symbol` is.
    pub(crate) fn owner(&self, symbol: &Symbol) -> Option<Owner<'_>> {
        self.crates
            .owner(&symbol.name, self.mangled(symbol), Some(symbol.addr))
    }

    /// The crate `symbol` is of, as the `crates` source labels it, and its
    /// origin; `None` for one of no crate.
    pub(crate) fn crate_of(&self, symbol: &Symbol) -> Option<(String, Origin)> {
        let owner = self.owner(symbol)?;
        let origin = owner.origin()?;
        Some((self.crates.label_of(Source::Crates, &owner), origin))
    }

    /// The crate that caused `symbol` to be compiled, as `crates` labels
    /// it: as its name says, or the unit it is in.
    pub(crate) fn instantiated_by(&self, symbol: &Symbol) -> Option<String> {
        let said = self
            .mangled(symbol)
            .and_then(rust_names::instantiation)
            .and_then(|i| i.by);
        match said {
            Some((name, id)) => Some(match self.crates.by_id(id) {
                Some(c) => self.crates.crate_label(c),
                None => name,
            }),
            None => self
                .crates
                .compiled_by(symbol.addr)
                .map(|c| self.crates.crate_label(c)),
        }
    }
}

/// `raw` demangled, without what LLVM added to it.
pub(crate) fn demangled(raw: &str) -> Option<String> {
    // (A v0 name's; a legacy name may have dots of its own.)
    let is_v0 = raw.starts_with("_R") || raw.starts_with("__R");
    let raw = match raw.split_once('.') {
        Some((name, _)) if is_v0 => name,
        _ => raw,
    };
    let mut out = String::new();
    turbonop_demangle::rust::demangle_into(raw, &mut out).then_some(out)
}
