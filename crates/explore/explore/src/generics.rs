//! A Rust program's generic functions: how many times each was compiled,
//! what that cost, and which crates caused it.

use std::path::Path;

use serde::Serialize;
use turbonop_hash::{Map as HashMap, Set as HashSet};
use turbonop_image::{AnyImage, ImageView};
use turbonop_program_model::symbols::{Symbol, SymbolKind};
use turbonop_size::rust_names::{self, Generic};

use crate::rust::{self, Rust};
use crate::{Address, Error, Session};

/// Which generic functions.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// Only the functions whose names, or whose crates', have this.
    pub filter: Option<&'a str>,
    /// How many to list, at most.
    pub limit: usize,
}

/// The generic functions, and who instantiated them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// What is to be said of the answer: that there was no debug
    /// information.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Whether there is any Rust in the program.
    pub rust: bool,
    /// If nothing names its functions, so that nothing more is known of
    /// them: the Rust source file's path that shows there is Rust in it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unnamed: Option<String>,
    /// How many generic functions there are.
    pub function_count: usize,
    /// Each, by size: as many as were asked for.
    pub functions: Vec<Function>,
    /// The copies of all of them, by the crate that instantiated each.
    pub crates: Vec<Instantiator>,
    /// How many copies there are.
    pub copy_count: usize,
    /// Their size.
    pub size: u64,
    /// The size of all the program's functions.
    pub code_size: u64,
    /// Functions that may be generic, for all their names say: of an impl
    /// used with one type. (Not in `functions`.)
    pub unsaid: Unsaid,
}

/// Functions of which it isn't known whether they are generic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Unsaid {
    /// How many.
    pub function_count: usize,
    /// Their size.
    pub size: u64,
}

/// A generic function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Function {
    /// Its path, `_` for its type arguments, and for what differs in its
    /// impl's type.
    pub name: String,
    /// Its crate, with its version if known.
    #[serde(rename = "crate")]
    pub of_crate: String,
    /// Whether its copies are certainly one function's: else only their
    /// names are the same (the older mangling has no type arguments, and
    /// doesn't tell a crate's versions apart).
    pub certain: bool,
    /// How many different instantiations there are.
    pub instantiation_count: usize,
    /// How many copies: one instantiation may be compiled in several
    /// crates.
    pub copy_count: usize,
    /// How many more were folded into others (identical code).
    pub folded_count: usize,
    /// The copies' size.
    pub size: u64,
    /// The largest one's.
    pub largest_size: u64,
    /// The crates that instantiated it, by size.
    pub instantiators: Vec<Instantiator>,
    /// The copies themselves, by size.
    pub copies: Vec<Copy>,
}

/// A crate that instantiated functions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Instantiator {
    /// The crate; `[unknown]`, if the program doesn't say.
    #[serde(rename = "crate")]
    pub name: String,
    /// How many copies it caused.
    pub copy_count: usize,
    /// Their size.
    pub size: u64,
}

/// One copy of a generic function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Copy {
    /// Its whole name.
    pub name: String,
    /// Its address, as the format's own tools show it.
    pub address: Address,
    /// Its size.
    pub size: u64,
    /// The crate that instantiated it, if known.
    pub instantiated_by: Option<String>,
}

/// What is known of the copies of one function.
#[derive(Default)]
struct Family {
    generic: bool,
    /// Whether some can't be said to be generic.
    unsaid: bool,
    certain: bool,
    folded: usize,
    of_crate: String,
    /// Their names, without arguments: the mangled ones, and debug
    /// information's.
    mangled: Vec<String>,
    named: Vec<String>,
    whole: HashSet<String>,
    list: Vec<Copy>,
}

impl Family {
    /// Takes in one of its symbols.
    fn add(&mut self, image: &AnyImage<'_>, rust: &Rust, s: &Symbol, generic: Option<Generic>) {
        self.generic |= generic == Some(Generic::Yes);
        self.unsaid |= generic == Some(Generic::Unsaid);
        self.certain &= generic.is_some();
        if s.folded {
            self.folded += 1;
            return;
        }
        let raw = rust.mangled(s);
        let name = raw.and_then(rust::demangled);
        match &name {
            Some(n) => self.mangled.push(rust_names::without_arguments(n)),
            None => self
                .named
                .push(rust_names::unnamed_items(&rust_names::without_arguments(
                    &s.name,
                ))),
        }
        let name = name.unwrap_or_else(|| s.name.clone());
        // (The older names' hashes tell what their text doesn't.)
        self.whole.insert(match raw {
            Some(r) if generic.is_none() => r.to_string(),
            _ => name.clone(),
        });
        if self.of_crate.is_empty() {
            self.of_crate = rust.crate_of(s).map(|c| c.0).unwrap_or_default();
        }
        self.list.push(Copy {
            name,
            address: Address(image.shown_address(s.addr)),
            size: s.size.vm,
            instantiated_by: rust.instantiated_by(s),
        });
    }

    /// The function, unless it isn't generic (counted in `unsaid`, if that
    /// isn't known) or hasn't the text of `filter`.
    fn function(mut self, filter: Option<&str>, unsaid: &mut Unsaid) -> Option<Function> {
        let size: u64 = self.list.iter().map(|c| c.size).sum();
        // (Two different ones of one function: it is generic.)
        let several = self.whole.len() > 1 && (self.unsaid || !self.certain);
        if !self.generic && !several {
            if self.unsaid {
                unsaid.function_count += 1;
                unsaid.size += size;
            }
            return None;
        }
        if self.list.is_empty() {
            return None;
        }
        // (The two say it differently: `<Vec<_>>::push`, `Vec::push<_>`.)
        let names = if self.mangled.is_empty() {
            &self.named
        } else {
            &self.mangled
        };
        let name = rust_names::in_common(names.iter().map(String::as_str));
        if let Some(text) = filter
            && !crate::has_text(&name, text)
            && !crate::has_text(&self.of_crate, text)
        {
            return None;
        }
        self.list
            .sort_by(|a, b| (b.size, a.address).cmp(&(a.size, b.address)));
        Some(Function {
            name,
            of_crate: self.of_crate,
            certain: self.certain || self.generic,
            instantiation_count: self.whole.len(),
            copy_count: self.list.len(),
            folded_count: self.folded,
            size,
            largest_size: self.list.first().map_or(0, |c| c.size),
            instantiators: instantiators(self.list.iter()),
            copies: self.list,
        })
    }
}

/// Finds a program's generic functions.
///
/// # Errors
///
/// An image that can't be read, or has neither debug information nor a
/// symbol table.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let opened = session.open_or_infer(request.image, request.debug)?;
    let program = opened.program()?;
    let rust = Rust::read(&program);
    let mut out = Response {
        notes: crate::managed::with(
            crate::session::notes(&opened),
            &program,
            crate::managed::GENERICS,
        ),
        rust: rust.crates.is_rust(),
        unnamed: None,
        function_count: 0,
        functions: Vec::new(),
        crates: Vec::new(),
        copy_count: 0,
        size: 0,
        code_size: 0,
        unsaid: Unsaid::default(),
    };
    if !out.rust {
        out.unnamed = rust::source_path(&program);
        out.rust = out.unnamed.is_some();
        return Ok(out);
    }
    session.check()?;
    let symbols = program.symbols()?;
    session.check()?;
    let functions: Vec<&Symbol> = symbols.iter().filter(|s| rust.is_function(s)).collect();
    let mut by_debug_name: HashMap<String, String> = HashMap::default();
    let mut seen: Vec<(&Symbol, String, Option<Generic>)> = Vec::with_capacity(functions.len());
    for s in functions {
        out.code_size += s.size.vm;
        if let Some((key, generic)) = function_of(&rust, s, &mut by_debug_name) {
            seen.push((s, key, generic));
        }
    }
    session.check()?;
    let mut order: Vec<String> = Vec::new();
    let mut families: HashMap<String, Family> = HashMap::default();
    for (s, key, generic) in seen {
        let key = by_debug_name.get(&key).cloned().unwrap_or(key);
        let f = families.entry(key).or_insert_with_key(|k| {
            order.push(k.clone());
            Family {
                certain: true,
                ..Family::default()
            }
        });
        f.add(&program.image, &rust, s, generic);
    }
    for key in &order {
        let Some(f) = families.remove(key) else {
            continue;
        };
        if let Some(function) = f.function(request.filter, &mut out.unsaid) {
            out.copy_count += function.copies.len();
            out.size += function.size;
            out.functions.push(function);
        }
    }
    out.crates = instantiators(out.functions.iter().flat_map(|f| &f.copies));
    out.functions
        .sort_by(|a, b| (b.size, &a.name, &a.of_crate).cmp(&(a.size, &b.name, &b.of_crate)));
    out.function_count = out.functions.len();
    out.functions.truncate(request.limit);
    Ok(out)
}

/// Which function a symbol is of: by its mangled name, which says so
/// exactly, or by its crate and the debug information's name (of which
/// `by_debug_name` gets the exact one, from those that have both). And
/// whether it is generic, if its name can say. `None`: not a name of Rust's.
fn function_of(
    rust: &Rust,
    s: &Symbol,
    by_debug_name: &mut HashMap<String, String>,
) -> Option<(String, Option<Generic>)> {
    let (of_crate, _) = rust.crate_of(s)?;
    let described = s.kind == SymbolKind::Function;
    let debug_key =
        described.then(|| format!("{of_crate} {}", rust_names::without_arguments(&s.name)));
    let said = rust.mangled(s).and_then(rust_names::instantiation);
    Some(match (said, debug_key) {
        (Some(i), debug_key) => {
            if let Some(k) = debug_key {
                by_debug_name.entry(k).or_insert_with(|| i.function.clone());
            }
            // (Debug information's names have what arguments there are.)
            let generic = match i.generic {
                Generic::Unsaid if described => {
                    if rust_names::has_arguments(&s.name) {
                        Generic::Yes
                    } else {
                        Generic::No
                    }
                }
                g => g,
            };
            (i.function, Some(generic))
        }
        (None, Some(k)) => {
            let generic = if rust_names::has_arguments(&s.name) {
                Generic::Yes
            } else {
                Generic::No
            };
            (k, Some(generic))
        }
        // (A legacy name, or one not mangled.)
        (None, None) => {
            rust.mangled(s)?;
            let k = format!("{of_crate} {}", rust_names::without_arguments(&s.name));
            (k, None)
        }
    })
}

/// The crates that instantiated `copies`, by size.
fn instantiators<'a>(copies: impl Iterator<Item = &'a Copy>) -> Vec<Instantiator> {
    let mut by: HashMap<&str, (usize, u64)> = HashMap::default();
    for c in copies {
        let of = by
            .entry(c.instantiated_by.as_deref().unwrap_or(rust::UNKNOWN))
            .or_default();
        of.0 += 1;
        of.1 += c.size;
    }
    let mut out: Vec<Instantiator> = by
        .into_iter()
        .map(|(name, (copies, size))| Instantiator {
            name: name.to_string(),
            copy_count: copies,
            size,
        })
        .collect();
    out.sort_by(|a, b| (b.size, &a.name).cmp(&(a.size, &b.name)));
    out
}
