//! What a Rust program's panics cost it, and whose they are (see
//! [`turbonop_references::panics`] for what is counted, and how it is proved).

use std::path::Path;

use serde::Serialize;
use turbonop_hash::{Map as HashMap, Set as HashSet};
use turbonop_image::ImageView;
use turbonop_program_model::symbols::Symbol;
use turbonop_size::crates::Origin;
use turbonop_size::rust_names;

use crate::rust::{self, Rust};
use crate::{Address, Error, Session};

/// Whose panics.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// How many functions to list, at most: called, that call, and that
    /// only panics need, each.
    pub limit: usize,
}

/// What they cost. (No byte is counted twice: `size` is the sum of
/// `panic_functions`, `code`, `reached_functions`, and `reached_data`.)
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
    /// All of it.
    pub size: u64,
    /// The functions that do nothing but panic.
    pub panic_functions: Count,
    /// How many calls of them there are.
    pub call_count: usize,
    /// The functions that call them, and needn't; their code that runs only
    /// on the way to a panic.
    pub code: Count,
    /// The other functions nothing but a panic reaches (what formats its
    /// message, and prints a backtrace).
    pub reached_functions: Count,
    /// The data nothing but a panic reaches: at most, as what no symbol
    /// names is taken to go on to the next thing anything refers to.
    /// None, if the program doesn't tell its data apart.
    pub reached_data: Option<Count>,
    /// The source locations the panics are given.
    pub locations: Count,
    /// The source files' names in them: the copies of them all.
    pub location_files: Count,
    /// How many different ones there are.
    pub distinct_file_count: usize,
    /// By crate, by size.
    pub crates: Vec<CratePanics>,
    /// How many different functions are called.
    pub kind_count: usize,
    /// By the function called, by calls.
    pub kinds: Vec<Kind>,
    /// How many functions can panic and needn't.
    pub caller_count: usize,
    /// Each function that can panic and needn't, by its code on the way to
    /// one.
    pub callers: Vec<Caller>,
    /// How many functions there are that only panics need.
    pub only_count: usize,
    /// Each function nothing but a panic reaches, or that does nothing
    /// else, by size.
    pub only: Vec<Only>,
}

/// How many of something there are, and their size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Count {
    /// How many.
    pub count: usize,
    /// Their size.
    pub size: u64,
}

impl Count {
    fn add(&mut self, size: u64) {
        self.count += 1;
        self.size += size;
    }
}

/// A crate's panics.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CratePanics {
    /// The crate; `[unknown]`, if the program doesn't say.
    #[serde(rename = "crate")]
    pub name: String,
    /// The calls, in its functions.
    pub call_count: usize,
    /// Those functions, and their code on the way to a panic.
    pub code: Count,
    /// The locations in its source files.
    pub locations: Count,
}

/// A way to panic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Kind {
    /// The function called.
    pub name: String,
    /// How many calls there are.
    pub call_count: usize,
}

/// A function that can panic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Caller {
    /// Its name.
    pub name: String,
    /// Its crate.
    #[serde(rename = "crate")]
    pub of_crate: String,
    /// Its address, as the format's own tools show it.
    pub address: Address,
    /// How many calls it has.
    pub call_count: usize,
    /// Its code on the way to them.
    pub code_size: u64,
    /// All its code.
    pub size: u64,
}

/// A function only panics need.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Only {
    /// Its name.
    pub name: String,
    /// Its crate.
    #[serde(rename = "crate")]
    pub of_crate: String,
    /// Its address, as the format's own tools show it.
    pub address: Address,
    /// Its size.
    pub size: u64,
}

/// Finds what a program's panics cost.
///
/// # Errors
///
/// An image that can't be read, has neither debug information nor a symbol
/// table, or whose references aren't read.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let opened = session.open_or_infer(request.image, request.debug)?;
    let program = opened.program()?;
    let rust = Rust::read(&program);
    let mut out = Response {
        notes: crate::managed::with(
            crate::session::notes(&opened),
            &program,
            crate::managed::RUST,
        ),
        rust: rust.crates.is_rust(),
        unnamed: None,
        size: 0,
        panic_functions: Count::default(),
        call_count: 0,
        code: Count::default(),
        reached_functions: Count::default(),
        reached_data: None,
        locations: Count::default(),
        location_files: Count::default(),
        distinct_file_count: 0,
        crates: Vec::new(),
        kind_count: 0,
        kinds: Vec::new(),
        caller_count: 0,
        callers: Vec::new(),
        only_count: 0,
        only: Vec::new(),
    };
    if !out.rust {
        out.unnamed = rust::source_path(&program);
        out.rust = out.unnamed.is_some();
        return Ok(out);
    }
    session.check()?;
    let xref = program.references()?;
    session.check()?;
    // Each function's name and crate, by its address.
    let mut functions: HashMap<u64, (String, String, Origin)> = HashMap::default();
    let symbols: Vec<&Symbol> = program
        .symbols()?
        .iter()
        .filter(|s| rust.is_function(s))
        .collect();
    for s in symbols {
        if functions.contains_key(&s.addr) && s.folded {
            continue;
        }
        let name = rust.mangled(s).and_then(rust::demangled);
        let name = name
            .unwrap_or_else(|| rust_names::unnamed_items(rust_names::without_parameters(&s.name)));
        let (of_crate, origin) = rust
            .crate_of(s)
            .unwrap_or_else(|| (rust::UNKNOWN.to_string(), Origin::Unknown));
        functions.insert(s.addr, (name, of_crate, origin));
    }
    let nodes = xref.graph.nodes();
    let function = |n: u32| functions.get(&nodes[n as usize].start);
    let name = |n: u32| match function(n) {
        Some(f) => f.0.clone(),
        None => rust_names::without_parameters(&xref.names[n as usize]).to_string(),
    };
    let crate_of = |n: u32| function(n).map_or(rust::UNKNOWN, |f| f.1.as_str());
    let found = turbonop_references::panics::find(
        &program.image,
        xref,
        |n| function(n).is_some_and(|f| f.2 == Origin::Std && f.0.starts_with("core::panicking::")),
        |n| function(n).is_some_and(|f| f.2 == Origin::Std),
    );
    session.check()?;
    let shown = |n: u32| Address(program.image.shown_address(nodes[n as usize].start));
    let only = |n: u32| Only {
        name: name(n),
        of_crate: crate_of(n).to_string(),
        address: shown(n),
        size: xref.size(n),
    };
    for &n in &found.functions {
        out.panic_functions.add(xref.size(n));
        out.only.push(only(n));
    }
    let mut data = Count::default();
    for &n in &found.reached {
        // (A segment that runs has data too: Mach-O's `__TEXT`.)
        if function(n).is_some() {
            out.reached_functions.add(xref.size(n));
            out.only.push(only(n));
        } else {
            data.add(xref.size(n));
        }
    }
    // (Data no symbol names is told apart where pointers are; an image
    // with neither says nothing of it.)
    let mut places = found.locations.iter();
    if found.locations.is_empty() || places.any(|l| xref.graph.node_at(l.address).is_some()) {
        out.reached_data = Some(data);
    }
    let mut crates: HashMap<&str, CratePanics> = HashMap::default();
    let mut kinds: HashMap<u32, usize> = HashMap::default();
    let mut calls: HashMap<u32, usize> = HashMap::default();
    out.call_count = found.calls.len();
    for c in &found.calls {
        *kinds.entry(c.to).or_default() += 1;
        *calls.entry(c.from).or_default() += 1;
        crates.entry(crate_of(c.from)).or_default().call_count += 1;
    }
    for &(n, code) in &found.code {
        out.code.add(code);
        crates.entry(crate_of(n)).or_default().code.add(code);
        out.callers.push(Caller {
            name: name(n),
            of_crate: crate_of(n).to_string(),
            address: shown(n),
            call_count: calls.get(&n).copied().unwrap_or(0),
            code_size: code,
            size: xref.size(n),
        });
    }
    // A location is its file's crate's; where its path doesn't say (a
    // workspace's are relative), its users', if they are all one's.
    let of_location: Vec<String> = found
        .locations
        .iter()
        .map(|l| {
            rust.crates.label_of_file(&l.file).unwrap_or_else(|| {
                let mut users = l.users.iter().map(|&u| crate_of(u));
                let first = users.next().unwrap_or(rust::UNKNOWN);
                if users.all(|u| u == first) {
                    first
                } else {
                    rust::UNKNOWN
                }
                .to_string()
            })
        })
        .collect();
    let mut files: HashSet<u64> = HashSet::default();
    for (l, of) in found.locations.iter().zip(&of_location) {
        out.locations.add(l.size);
        crates.entry(of).or_default().locations.add(l.size);
        if files.insert(l.file_address) {
            out.location_files.add(l.file.len() as u64);
        }
    }
    let names: HashSet<&str> = found.locations.iter().map(|l| l.file.as_str()).collect();
    out.distinct_file_count = names.len();
    out.crates = crates
        .into_iter()
        .map(|(name, c)| CratePanics {
            name: name.to_string(),
            ..c
        })
        .collect();
    out.crates.sort_by(|a, b| {
        let size = |c: &CratePanics| c.code.size + c.locations.size;
        (size(b), &a.name).cmp(&(size(a), &b.name))
    });
    out.kinds = kinds
        .into_iter()
        .map(|(n, calls)| Kind {
            name: name(n),
            call_count: calls,
        })
        .collect();
    out.kinds
        .sort_by(|a, b| (b.call_count, &a.name).cmp(&(a.call_count, &b.name)));
    out.callers
        .sort_by(|a, b| (b.code_size, a.address).cmp(&(a.code_size, b.address)));
    out.only
        .sort_by(|a, b| (b.size, a.address).cmp(&(a.size, b.address)));
    (out.kind_count, out.caller_count) = (out.kinds.len(), out.callers.len());
    out.only_count = out.only.len();
    out.kinds.truncate(request.limit);
    out.callers.truncate(request.limit);
    out.only.truncate(request.limit);
    out.size = [
        out.panic_functions,
        out.code,
        out.reached_functions,
        out.reached_data.unwrap_or_default(),
    ]
    .iter()
    .map(|c| c.size)
    .sum();
    Ok(out)
}
