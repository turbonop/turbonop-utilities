//! A function's instructions, in any format; two functions' compared; and
//! where a function is defined.

pub(crate) mod bitcode;
pub(crate) mod bytecode;
pub(crate) mod clr;
mod clr_native;
mod form;
mod object;
mod pe;

use std::collections::HashMap;
use std::path::Path;

use serde::{Serialize, Serializer};
use turbonop_debuginfo::{DebugInfo, SymbolKind, TypeRef};
use turbonop_image::{AnyImage, ImageView as _};
use turbonop_listing::disasm::{self, Arch, Function, Labels, Listing};
use turbonop_listing::linediff::{self, Line};
use turbonop_mmap::Mmap;
use turbonop_program::Program;
use turbonop_program::data::address_of;
use turbonop_program::variables::Variable;
use turbonop_program_model::lookup::Lookup;
use turbonop_program_model::symbols::{Symbol, SymbolKind as Kind};

use crate::{Address, Error, Session};

/// What is asked of a function.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image (or an archive or object file, for its code alone).
    pub image: &'a Path,
    /// Its debug information (`None`: what is found for it).
    pub debug: Option<&'a Path>,
    /// The function's name: as the debug information, symbol table, or name
    /// section has it; or shorter, if just one's answers to it. Or an address
    /// in it: hexadecimal, after `0x` or beginning with a digit.
    pub function: &'a str,
    /// What of it.
    pub question: Question<'a>,
}

/// What of a function is asked.
#[derive(Clone, Copy, Debug)]
pub enum Question<'a> {
    /// Its instructions.
    Listing {
        /// How they are labeled.
        labels: Labels,
        /// Whether each instruction's source line, and the function's
        /// variables, are wanted too.
        sources: bool,
    },
    /// Its code compared with another function's, line by line, without
    /// addresses.
    Compared(&'a str),
    /// Where it is defined.
    Definition,
}

/// The answer to a [`Request`].
#[derive(Clone, Debug, Serialize)]
pub struct Response {
    /// What is to be said of the answer: that there was no debug
    /// information.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// The answer itself.
    #[serde(flatten)]
    pub found: Found,
}

/// The answer to each [`Question`].
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum Found {
    /// To [`Question::Listing`].
    Listing(Disassembly),
    /// To [`Question::Compared`].
    Compared(Compared),
    /// To [`Question::Definition`].
    Definition(Definition),
}

/// A function's instructions.
#[derive(Clone, Debug, Serialize)]
pub struct Disassembly {
    /// The function's name.
    pub name: String,
    /// Its instruction set (`x86-64`, `arm64`, `wasm`, `msil`, `jvm`,
    /// `dalvik`).
    pub isa: &'static str,
    /// They.
    #[serde(flatten)]
    pub body: Body,
    /// Of a .NET method's IL: the native code compiled from it ahead of
    /// time, a listing for each function.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub native: Vec<Disassembly>,
    /// Of a generic .NET method's IL: the native code of its
    /// instantiations.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub instances: Vec<Instance>,
}

/// The native code of an instantiation of a generic .NET method.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Instance {
    /// Its name, which [`Request::function`] takes.
    pub name: String,
    /// Where it is.
    pub address: Address,
    /// Its size.
    pub size: u64,
}

/// A function's instructions, as their instruction set has them.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum Body {
    /// A .NET method's that has none, as text that says so.
    Text {
        /// It.
        text: String,
    },
    /// They, in blocks.
    Code(Box<Code>),
}

impl Disassembly {
    /// They as text, a processor's as bloaty lists them, a .NET method's as
    /// IL.
    pub fn text(&self) -> String {
        match &self.body {
            Body::Text { text } => text.clone(),
            Body::Code(c) => match &c.text {
                Some(text) => text.clone(),
                None => disasm::text(&c.listing),
            },
        }
    }

    /// It without what else it could have.
    fn plain(name: String, isa: &'static str, body: Body) -> Self {
        Self {
            name,
            isa,
            body,
            native: Vec::new(),
            instances: Vec::new(),
        }
    }

    /// They as text to compare: a branch's target is a label in any.
    fn labeled(&self) -> String {
        match &self.body {
            Body::Text { text } => text.clone(),
            Body::Code(c) => disasm::text(&c.listing),
        }
    }
}

/// A function's instructions, in basic blocks. (It serializes as its lines,
/// and its basic blocks and the edges between them.)
#[derive(Clone, Debug)]
pub struct Code {
    /// Its lines and blocks.
    pub listing: Listing,
    /// Its address.
    pub address: u64,
    /// Its bytes.
    pub size: usize,
    /// Its lines' places in the source, if asked for and known.
    pub sources: Option<Sources>,
    /// Its parameters and locals, if asked for and known.
    pub variables: Option<Vec<Variable>>,
    /// What there is to say of a .NET method besides: its header, its
    /// locals' types, and its protected regions with their handlers.
    pub heading: Vec<String>,
    /// Its listing as text, if that isn't as a processor's is: IL.
    pub text: Option<String>,
    /// Of a .NET method's native code: the IL that the code from each line
    /// on is of, if it starts there. (Empty, of other code.)
    pub il: Vec<Vec<String>>,
    /// The method of the file that each line calls, by its whole name (of
    /// Java's and Android's bytecode; else empty).
    pub callees: Vec<Option<String>>,
}

impl Code {
    /// Code with nothing said of it but its listing.
    fn of(listing: Listing, address: u64, size: usize) -> Self {
        Self {
            listing,
            address,
            size,
            sources: None,
            variables: None,
            heading: Vec::new(),
            text: None,
            il: Vec::new(),
            callees: Vec::new(),
        }
    }
}

/// Where a listing's lines are in the source.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sources {
    /// The source files, each once.
    pub files: Vec<String>,
    /// Those of them whose text the debug information has itself (see
    /// [`crate::sourcefiles::text`]).
    pub embedded: Vec<String>,
    /// Each line's file (an index into `files`), and its line there.
    pub lines: Vec<Option<(usize, u32)>>,
}

/// Where a function is defined.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Definition {
    /// The function, as it was asked for.
    pub name: String,
    /// The source file.
    pub source: String,
    /// The line.
    pub line: u32,
}

/// Two functions' code compared, line by line, without their addresses.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Compared {
    /// The first one's name.
    pub first: String,
    /// The second one's.
    pub second: String,
    /// How many lines the first has.
    pub first_line_count: usize,
    /// How many the second has.
    pub second_line_count: usize,
    /// The share of their lines that are alike, from 0 to 1.
    #[serde(serialize_with = "three_decimals")]
    pub similarity: f64,
    /// The lines of both, in order.
    pub lines: Vec<ComparedLine>,
}

/// All that mean anything.
#[allow(clippy::trivially_copy_pass_by_ref)] // (as serde calls it)
fn three_decimals<S: Serializer>(share: &f64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_f64((share * 1000.0).round() / 1000.0)
}

/// A line of two functions compared.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ComparedLine {
    /// Whose it is.
    #[serde(rename = "in")]
    pub whose: Whose,
    /// The line.
    pub text: String,
}

/// Whose a line of two functions compared is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Whose {
    /// Both have it.
    Both,
    /// Only the first has it.
    First,
    /// Only the second has it.
    Second,
}

/// Answers `request`.
///
/// # Errors
///
/// If the image can't be read, no one function has the name asked for, or
/// `session` was cancelled.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    session.check()?;
    let bloaty = Question::Listing {
        labels: Labels::Bloaty,
        sources: false,
    };
    let found = match request.question {
        Question::Listing { .. } => Found::Listing(disassembly(session, request)?),
        Question::Definition => Found::Definition(definition(session, request)?),
        Question::Compared(other) => {
            let listing = |function| {
                let question = bloaty;
                let of = Request {
                    function,
                    question,
                    ..*request
                };
                Ok::<_, Error>(disassembly(session, &of)?.labeled())
            };
            Found::Compared(compared(&listing(request.function)?, &listing(other)?))
        }
    };
    Ok(Response {
        notes: notes(session, request),
        found,
    })
}

/// What is to be said, if the image's functions are what it shows without
/// debug information. (A managed one's metadata names its own.)
fn notes(session: &Session, request: &Request<'_>) -> Vec<String> {
    if turbonop_member::open(request.image)
        .is_ok_and(|d| turbonop_program_model::clr::is_managed(&d))
    {
        return Vec::new();
    }
    // (What can't be opened as a program, an archive, was read without.)
    session
        .open_or_infer(request.image, request.debug)
        .map_or_else(|_| Vec::new(), |opened| crate::session::notes(&opened))
}

/// `why`, of the file at `path`, as an error.
fn of_file(path: &Path) -> impl Fn(String) -> Error + '_ {
    move |why| Error::NotFound(format!("{}: {why}", path.display()))
}

fn read(path: &Path) -> Result<Mmap, Error> {
    turbonop_member::open(path).map_err(|error| {
        Error::Program(turbonop_program::Error::Io {
            path: path.to_path_buf(),
            error,
        })
    })
}

/// The function `name` of an ELF or Mach-O file.
fn unix_function<'d>(data: &'d [u8], name: &str) -> Option<Result<Function<'d>, String>> {
    if turbonop_size::macho::is_macho_input(data) {
        Some(turbonop_size::macho::function(data, name))
    } else if turbonop_size::elf::is_elf_input(data) {
        Some(turbonop_size::elf::function(data, name))
    } else {
        None
    }
}

/// Where a function is defined: DWARF's declaration of it
/// (`DW_AT_decl_file`, `DW_AT_decl_line`), else the line tables' row its
/// code starts at (a PDB's: its signature's line). The function is found by
/// its name as the symbols give it, or without its parameters if just one
/// has it; else, in an ELF or Mach-O image, as its listing is.
fn definition(session: &Session, request: &Request<'_>) -> Result<Definition, Error> {
    let (path, name) = (request.image, request.function);
    let opened = session.open(path, request.debug)?;
    let program = opened.program()?;
    let symbols = program.symbols()?;
    let live = || {
        symbols
            .iter()
            .filter(|s| !s.folded && s.size.vm.max(s.size.file) > 0)
    };
    let at = match address_of(name) {
        Some(address) => program.function_at(address)?,
        None => None,
    };
    let name = at.map_or(name, |s| s.name.as_str());
    let mut symbol = at.or_else(|| live().find(|s| s.name == name));
    if symbol.is_none() {
        let bare = |n: &str| n.split('(').next().unwrap_or(n).trim() == name;
        let mut found = live().filter(|s| bare(&s.name));
        if let (Some(one), None) = (found.next(), found.next()) {
            symbol = Some(one);
        }
    }
    let mut address = symbol.map(|s| s.addr);
    if address.is_none() {
        let data = read(path)?;
        if let Some(method) = clr::method_name(session, &data, name) {
            symbol = live().find(|s| s.name == method);
            address = symbol.map(|s| s.addr);
        } else {
            address = unix_function(&data, name)
                .and_then(Result::ok)
                .map(|f| f.address);
        }
    }
    let address = address.ok_or_else(|| Error::NotFound(format!("no function named '{name}'")))?;
    session.check()?;
    let lines = program.source_lines()?;
    let (start, size, kind) = match symbol {
        Some(s) => (s.addr, s.size.vm, s.kind),
        None => (
            address,
            0,
            turbonop_program_model::symbols::SymbolKind::Function,
        ),
    };
    let span = crate::about::first_span(&lines, start, size, kind)
        .ok_or_else(|| Error::NotFound(format!("{name}: the line tables don't cover its code")))?;
    // DWARF: the function's own declaration (an optimized function's first
    // row may be its body's), its DIE the symbol's reference.
    let declared = matches!(program.debug, DebugInfo::Dwarf(_))
        .then(|| {
            let all = program.debug.symbols().ok()?;
            let symbol = all.iter().find(|s| {
                s.addr == address && s.kind == SymbolKind::Function && s.type_index != 0
            })?;
            program.debug.type_definition(TypeRef(symbol.type_index))
        })
        .flatten();
    let (file, line) = declared.unwrap_or_else(|| {
        let file = lines.files.get(span.file as usize).cloned();
        (file.unwrap_or_default(), span.line)
    });
    Ok(Definition {
        name: name.to_string(),
        source: file,
        line,
    })
}

/// Two listings compared, without their addresses: what is the same and
/// what differs, and the share of lines alike.
fn compared(one: &str, two: &str) -> Compared {
    // The name (the listing's first line), and the instructions without
    // their addresses (their labels kept: branches name them, not
    // addresses).
    fn split(text: &str) -> (&str, Vec<&str>) {
        let mut lines = text.lines();
        let name = lines.next().unwrap_or("").trim_end_matches(':');
        let body = lines
            .map(|l| {
                let t = l.trim_start();
                match t.split_once(' ') {
                    Some((address, rest))
                        if address.len() >= 4 && address.bytes().all(|c| c.is_ascii_hexdigit()) =>
                    {
                        rest.trim_start_matches(' ')
                    }
                    _ => t,
                }
            })
            .collect();
        (name, body)
    }
    let ((a, a_lines), (b, b_lines)) = (split(one), split(two));
    let d = linediff::diff(&a_lines, &b_lines);
    Compared {
        first: a.to_string(),
        second: b.to_string(),
        first_line_count: a_lines.len(),
        second_line_count: b_lines.len(),
        similarity: linediff::similarity(&d),
        lines: d
            .iter()
            .map(|l| {
                let (whose, text) = match l {
                    Line::Same(t) => (Whose::Both, t),
                    Line::Removed(t) => (Whose::First, t),
                    Line::Added(t) => (Whose::Second, t),
                };
                let text = (*text).to_string();
                ComparedLine { whose, text }
            })
            .collect(),
    }
}

/// A function's listing, by its name as [`disassembly_of`] finds it; else
/// as the debug information has it (an ELF symbol table's `total(Order
/// const&)` is DWARF's `total(const Order&)`), whose name for it it then has.
fn disassembly(session: &Session, request: &Request<'_>) -> Result<Disassembly, Error> {
    let path = request.image;
    // (What can't be opened as a program, an object file, has its functions
    // by where they begin alone.)
    if let Some(address) = address_of(request.function)
        && let Ok(opened) = session.open_or_infer(path, request.debug)
    {
        let program = opened.program()?;
        let found = program
            .function_at(address)?
            .ok_or_else(|| of_file(path)(format!("no function is at {address:#x}")))?;
        let start = format!("{:#x}", program.image.shown_address(found.addr));
        let request = Request {
            function: &start,
            ..*request
        };
        return disassembly_of(session, &request);
    }
    let why = match disassembly_of(session, request) {
        Ok(found) => return Ok(found),
        Err(Error::Cancelled) => return Err(Error::Cancelled),
        Err(why) => why,
    };
    let raw = || -> Option<(String, String)> {
        let opened = session.open(request.image, request.debug).ok()?;
        let program = opened.program().ok()?;
        let found = crate::about::find(program.symbols().ok()?, request.function).ok()?;
        let symbol = found.first()?;
        let raw = crate::symbol_diff::raw_name(&program.image, symbol.addr)?;
        Some((raw, symbol.name.clone()))
    };
    let Some((raw, name)) = raw() else {
        return Err(why);
    };
    let request = Request {
        function: &raw,
        ..*request
    };
    let mut found = disassembly_of(session, &request).map_err(|_| why)?;
    found.name = name;
    Ok(found)
}

fn disassembly_of(session: &Session, request: &Request<'_>) -> Result<Disassembly, Error> {
    let (path, function) = (request.image, request.function);
    let (labels, sources) = match request.question {
        Question::Listing { labels, sources } => (labels, sources),
        _ => (Labels::Bloaty, false),
    };
    let data = read(path)?;
    if turbonop_size::wasm::is_wasm_input(&data) {
        return wasm(session, request, &data, labels, sources);
    }
    if clr::is_il(session, &data, function) {
        return clr::disassembly(session, request, &data, labels, sources);
    }
    if bytecode::is_bytecode(&data) {
        return bytecode::disassembly(session, request, labels, sources);
    }
    if turbonop_image::is_bitcode(&data) {
        return bitcode::disassembly(session, request, sources);
    }
    if turbonop_image::is_universal_bitcode(&data) {
        return Err(of_file(path)(turbonop_image::UNIVERSAL_BITCODE.into()));
    }
    let image = AnyImage::parse_with(&data, session.slice()).ok();
    if image.as_ref().is_some_and(|i| i.pe().is_some()) {
        return pe::disassembly(session, request, &data, labels, sources);
    }
    // (WebAssembly's are read above, but for a library of them.)
    if image.is_some_and(|i| i.kind() == turbonop_image::FileType::Object) {
        return object::disassembly(session, request, labels, sources);
    }
    let mut f = unix_function(&data, function)
        .unwrap_or_else(|| Err("no file of code that disasm reads".into()))
        .map_err(of_file(path))?;
    let opened = if sources {
        session.open(path, request.debug).ok()
    } else {
        None
    };
    let program = opened.as_ref().and_then(|o| o.program().ok());
    // (Functions are named as every other command names them.)
    if let Some(symbols) = program.as_ref().and_then(|p| p.symbols().ok()) {
        let functions = symbols.iter().filter(|s| {
            let is_code = matches!(
                s.kind,
                Kind::Function | Kind::PrimaryBlock | Kind::SeparatedBlock | Kind::Thunk
            );
            is_code && !s.folded
        });
        let names: HashMap<u64, &str> = functions.map(|s| (s.addr, s.name.as_str())).collect();
        if let Some(&name) = names.get(&f.address) {
            f.name = name.to_string();
        }
        for (address, name) in &mut f.symbols {
            if let Some(&known) = names.get(address) {
                *name = known.to_string().into();
            }
        }
    }
    let mut found = decoded(&f, labels);
    // Its source lines and variables, if its debug information is found.
    if let Some(program) = program {
        let compiland = program.symbols().ok().and_then(|symbols| {
            symbols
                .iter()
                .find(|s| s.addr == f.address && !s.folded)
                .and_then(|s| s.compiland)
        });
        add_sources(&mut found, &program, f.isa, compiland)?;
    }
    Ok(found)
}

/// The function of `program` named `name` (or at the address it is), or the
/// one that answers to it.
fn function_symbol<'s>(
    program: &Program<'_>,
    symbols: &'s [Symbol],
    name: &str,
) -> Result<&'s Symbol, String> {
    let image = &program.image;
    // (Without debug information, a name the image gives is a public's.)
    let public = program.debug.is_none();
    let executable = |at: u64| {
        let mut sections = image.sections().iter();
        sections.any(|s| s.contains(at) && s.flags.contains(turbonop_image::SectionFlags::CODE))
    };
    let code = |k: Kind| {
        matches!(
            k,
            Kind::Function
                | Kind::Inferred
                | Kind::PrimaryBlock
                | Kind::SeparatedBlock
                | Kind::Thunk
        )
    };
    let candidates: Vec<&Symbol> = symbols
        .iter()
        .filter(|s| code(s.kind) || (public && s.kind == Kind::Public && executable(s.addr)))
        .filter(|s| !s.folded && s.size.file > 0)
        .collect();
    let start = address_of(name).and_then(|a| a.checked_sub(image.image_base()));
    let mut named = candidates
        .iter()
        .filter(|s| s.name == name || start == Some(s.addr));
    match (named.next(), named.next()) {
        (Some(found), None) => return Ok(found),
        // (Several at one address are one.)
        (Some(found), Some(_)) if start == Some(found.addr) => return Ok(found),
        _ => {}
    }
    let mut alone = Lookup::new(name);
    alone.offer_all(
        &candidates,
        |s| (s.addr, s.name.as_str()),
        |i| candidates[i],
    );
    let base = image.image_base();
    alone
        .take()
        .map_err(|e| e.told_apart(base).describe("function"))
}

/// A WebAssembly module's function.
fn wasm(
    session: &Session,
    request: &Request<'_>,
    data: &[u8],
    labels: Labels,
    sources: bool,
) -> Result<Disassembly, Error> {
    let path = request.image;
    let f = turbonop_size::wasm::function(data, request.function).map_err(of_file(path))?;
    let mut found = wasm_decoded(&f, labels).map_err(of_file(path))?;
    if sources
        && let Ok(opened) = session.open(path, request.debug)
        && let Ok(program) = opened.program()
    {
        add_sources(&mut found, &program, program.image.arch(), None)?;
    }
    Ok(found)
}

fn wasm_decoded(
    f: &turbonop_size::wasm::Function<'_>,
    labels: Labels,
) -> Result<Disassembly, String> {
    let labels = match labels {
        Labels::Bloaty => Labels::Structured,
        other => other,
    };
    let listing = f.decode(labels)?;
    let name = listing.name.clone();
    let code = Code::of(listing, f.address, f.body.len());
    Ok(Disassembly::plain(name, "wasm", Body::Code(Box::new(code))))
}

fn decoded(f: &Function<'_>, labels: Labels) -> Disassembly {
    let listing = disasm::decode(f, labels);
    let isa = match f.isa {
        Arch::X64 => "x86-64",
        other => other.name(),
    };
    let name = listing.name.clone();
    let code = Code::of(listing, f.address, f.code.len());
    Disassembly::plain(name, isa, Body::Code(Box::new(code)))
}

/// Gives a listing each instruction's source line and the function's
/// parameters and locals (where each lives), from the program's debug
/// information.
fn add_sources(
    found: &mut Disassembly,
    program: &Program<'_>,
    isa: Arch,
    compiland: Option<u32>,
) -> Result<(), Error> {
    let Body::Code(code) = &mut found.body else {
        return Ok(());
    };
    place_sources(code, program)?;
    let at = code.address.wrapping_sub(program.image.image_base());
    code.variables = Some(program.variables(compiland, at, isa));
    Ok(())
}

/// Gives a listing each instruction's source line.
fn place_sources(code: &mut Code, program: &Program<'_>) -> Result<(), Error> {
    let base = program.image.image_base();
    let lines = program.source_lines()?;
    let mut sources = Sources::default();
    let mut indexes: HashMap<u32, usize> = HashMap::new();
    let mut place = |address: u64| -> Option<(usize, u32)> {
        let rva = address.checked_sub(base)?;
        let i = lines
            .spans
            .partition_point(|s| s.addr <= rva)
            .checked_sub(1)?;
        let span = &lines.spans[i];
        // (Line 0: code of no line, as DWARF has it.)
        if span.line == 0 || rva - span.addr >= span.size.max(1) {
            return None;
        }
        let name = lines.files.get(span.file as usize)?;
        let index = *indexes.entry(span.file).or_insert_with(|| {
            // (Two of the tables' files can have one name.)
            let there = sources.files.iter().position(|f| f == name);
            there.unwrap_or_else(|| {
                sources.files.push(name.clone());
                sources.files.len() - 1
            })
        });
        Some((index, span.line))
    };
    let places = code
        .listing
        .lines
        .iter()
        .map(|l| place(l.address))
        .collect();
    sources.lines = places;
    let mut embedded = program.debug.embedded_sources();
    embedded.retain(|path| sources.files.contains(path));
    sources.embedded = embedded;
    code.sources = Some(sources);
    Ok(())
}
