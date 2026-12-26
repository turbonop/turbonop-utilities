//! What a Rust program's panics cost it, and whose they are (see
//! [`turbonop_references::panics`] for what is counted, and how it is proved).

use std::path::Path;

use serde::Serialize;
use turbonop_hash::{Map as HashMap, Set as HashSet};
use turbonop_image::{AnyImage, ImageView};
use turbonop_program::Program;
use turbonop_program_model::symbols::Symbol;
use turbonop_references::panics::{Location, Panics};
use turbonop_references::xref::Xref;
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
    let functions = Functions::read(&program, &rust, xref)?;
    let found = turbonop_references::panics::find(
        &program.image,
        xref,
        |n| functions.is_core_panicking(n),
        |n| functions.is_std(n),
    );
    session.check()?;
    out.count_needed(&functions, &found);
    let mut crates: HashMap<&str, CratePanics> = HashMap::default();
    out.count_calls(&functions, &found, &mut crates);
    let of_location = functions.crates_of_locations(&rust, &found.locations);
    out.count_locations(&found.locations, &of_location, &mut crates);
    out.crates = crates
        .into_iter()
        .map(|(name, c)| CratePanics {
            name: name.to_string(),
            ..c
        })
        .collect();
    out.order(request.limit);
    Ok(out)
}

/// The program's functions, by the reference graph's nodes.
struct Functions<'a, 'i> {
    image: &'a AnyImage<'i>,
    xref: &'a Xref,
    /// Each one's name, crate, and that crate's origin, by its address.
    by_address: HashMap<u64, (String, String, Origin)>,
}

impl<'a, 'i> Functions<'a, 'i> {
    fn read(program: &'a Program<'i>, rust: &Rust, xref: &'a Xref) -> Result<Self, Error> {
        let mut by_address: HashMap<u64, (String, String, Origin)> = HashMap::default();
        let symbols: Vec<&Symbol> = program
            .symbols()?
            .iter()
            .filter(|s| rust.is_function(s))
            .collect();
        for s in symbols {
            if by_address.contains_key(&s.addr) && s.folded {
                continue;
            }
            let name = rust.mangled(s).and_then(rust::demangled);
            let name = name.unwrap_or_else(|| {
                rust_names::unnamed_items(rust_names::without_parameters(&s.name))
            });
            let (of_crate, origin) = rust
                .crate_of(s)
                .unwrap_or_else(|| (rust::UNKNOWN.to_string(), Origin::Unknown));
            by_address.insert(s.addr, (name, of_crate, origin));
        }
        Ok(Self {
            image: &program.image,
            xref,
            by_address,
        })
    }

    /// Where a node starts.
    fn start(&self, n: u32) -> u64 {
        self.xref.graph.nodes()[n as usize].start
    }

    /// What is known of a node, if it is a function.
    fn function(&self, n: u32) -> Option<&(String, String, Origin)> {
        self.by_address.get(&self.start(n))
    }

    fn is_std(&self, n: u32) -> bool {
        self.function(n).is_some_and(|f| f.2 == Origin::Std)
    }

    /// Whether it is one of those of `core` that only panic.
    fn is_core_panicking(&self, n: u32) -> bool {
        self.is_std(n) && (self.function(n)).is_some_and(|f| f.0.starts_with("core::panicking::"))
    }

    fn name(&self, n: u32) -> String {
        match self.function(n) {
            Some(f) => f.0.clone(),
            None => rust_names::without_parameters(&self.xref.names[n as usize]).to_string(),
        }
    }

    fn crate_of(&self, n: u32) -> &str {
        self.function(n).map_or(rust::UNKNOWN, |f| f.1.as_str())
    }

    fn shown(&self, n: u32) -> Address {
        Address(self.image.shown_address(self.start(n)))
    }

    fn only(&self, n: u32) -> Only {
        Only {
            name: self.name(n),
            of_crate: self.crate_of(n).to_string(),
            address: self.shown(n),
            size: self.xref.size(n),
        }
    }

    /// The crate of each of `locations`: its file's; where its path doesn't
    /// say (a workspace's are relative), its users', if they are all one's.
    fn crates_of_locations(&self, rust: &Rust, locations: &[Location]) -> Vec<String> {
        locations
            .iter()
            .map(|l| {
                rust.crates.label_of_file(&l.file).unwrap_or_else(|| {
                    let mut users = l.users.iter().map(|&u| self.crate_of(u));
                    let first = users.next().unwrap_or(rust::UNKNOWN);
                    if users.all(|u| u == first) {
                        first
                    } else {
                        rust::UNKNOWN
                    }
                    .to_string()
                })
            })
            .collect()
    }
}

impl Response {
    /// Counts what only panics need.
    fn count_needed(&mut self, functions: &Functions<'_, '_>, found: &Panics) {
        for &n in &found.functions {
            self.panic_functions.add(functions.xref.size(n));
            self.only.push(functions.only(n));
        }
        let mut data = Count::default();
        for &n in &found.reached {
            // (A segment that runs has data too: Mach-O's `__TEXT`.)
            if functions.function(n).is_some() {
                self.reached_functions.add(functions.xref.size(n));
                self.only.push(functions.only(n));
            } else {
                data.add(functions.xref.size(n));
            }
        }
        // (Data no symbol names is told apart where pointers are; an image
        // with neither says nothing of it.)
        let mut places = found.locations.iter();
        if found.locations.is_empty()
            || places.any(|l| functions.xref.graph.node_at(l.address).is_some())
        {
            self.reached_data = Some(data);
        }
    }

    /// Counts the calls that panic, by what they call and by whose they are,
    /// and the code that makes them.
    fn count_calls<'f>(
        &mut self,
        functions: &'f Functions<'_, '_>,
        found: &Panics,
        crates: &mut HashMap<&'f str, CratePanics>,
    ) {
        let mut kinds: HashMap<u32, usize> = HashMap::default();
        let mut calls: HashMap<u32, usize> = HashMap::default();
        self.call_count = found.calls.len();
        for c in &found.calls {
            *kinds.entry(c.to).or_default() += 1;
            *calls.entry(c.from).or_default() += 1;
            crates
                .entry(functions.crate_of(c.from))
                .or_default()
                .call_count += 1;
        }
        for &(n, code) in &found.code {
            self.code.add(code);
            crates
                .entry(functions.crate_of(n))
                .or_default()
                .code
                .add(code);
            self.callers.push(Caller {
                name: functions.name(n),
                of_crate: functions.crate_of(n).to_string(),
                address: functions.shown(n),
                call_count: calls.get(&n).copied().unwrap_or(0),
                code_size: code,
                size: functions.xref.size(n),
            });
        }
        self.kinds = kinds
            .into_iter()
            .map(|(n, calls)| Kind {
                name: functions.name(n),
                call_count: calls,
            })
            .collect();
    }

    /// Counts the source locations, each of the crate `of_location` says.
    fn count_locations<'f>(
        &mut self,
        locations: &[Location],
        of_location: &'f [String],
        crates: &mut HashMap<&'f str, CratePanics>,
    ) {
        let mut files: HashSet<u64> = HashSet::default();
        for (l, of) in locations.iter().zip(of_location) {
            self.locations.add(l.size);
            crates.entry(of).or_default().locations.add(l.size);
            if files.insert(l.file_address) {
                self.location_files.add(l.file.len() as u64);
            }
        }
        let names: HashSet<&str> = locations.iter().map(|l| l.file.as_str()).collect();
        self.distinct_file_count = names.len();
    }

    /// Puts each list in order, of which only `limit` are kept, and adds up
    /// the whole.
    fn order(&mut self, limit: usize) {
        self.crates.sort_by(|a, b| {
            let size = |c: &CratePanics| c.code.size + c.locations.size;
            (size(b), &a.name).cmp(&(size(a), &b.name))
        });
        self.kinds
            .sort_by(|a, b| (b.call_count, &a.name).cmp(&(a.call_count, &b.name)));
        self.callers
            .sort_by(|a, b| (b.code_size, a.address).cmp(&(a.code_size, b.address)));
        self.only
            .sort_by(|a, b| (b.size, a.address).cmp(&(a.size, b.address)));
        (self.kind_count, self.caller_count) = (self.kinds.len(), self.callers.len());
        self.only_count = self.only.len();
        self.kinds.truncate(limit);
        self.callers.truncate(limit);
        self.only.truncate(limit);
        self.size = [
            self.panic_functions,
            self.code,
            self.reached_functions,
            self.reached_data.unwrap_or_default(),
        ]
        .iter()
        .map(|c| c.size)
        .sum();
    }
}
