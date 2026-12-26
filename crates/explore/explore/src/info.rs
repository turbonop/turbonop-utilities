//! What a file is, what it holds, and which commands read it.

use std::path::{Path, PathBuf};

use serde::Serialize;
use turbonop_clr::CliImage;
use turbonop_clr::r2r::section;
use turbonop_image::{AnyImage, BytecodeKind};
use turbonop_metadata::{Bytecode, DebugKind, Facts, Format, Kind};
use turbonop_native_aot::NativeAot;
use turbonop_pe_image::directory;
use turbonop_program::Opened;

use crate::{Error, Session};

/// Which files.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The files: each is answered of, whatever it is.
    pub files: &'a [PathBuf],
}

/// What each file is.
#[derive(Clone, Debug, Serialize)]
pub struct Response {
    /// The files, in the order they were asked of.
    pub files: Vec<File>,
}

/// A file.
#[derive(Clone, Debug, Serialize)]
pub struct File {
    /// It, as it was given.
    pub path: PathBuf,
    /// What it is, or why it can't be read.
    #[serde(flatten)]
    pub outcome: Outcome,
}

/// What a file is, if it could be read.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum Outcome {
    /// What it is.
    Read(Box<Contents>),
    /// It couldn't be read.
    Unread {
        /// Why.
        error: String,
    },
}

/// What a file is, and holds.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Contents {
    /// Its format, kind, architectures, and debug information.
    #[serde(flatten)]
    pub facts: Facts,
    /// What it holds, as its format and kind have it, a line each.
    pub details: Vec<String>,
    /// What it says of itself, if it is a class file, a DEX file, or an
    /// archive of them.
    #[serde(flatten)]
    pub bytecode: Bytecode,
    /// Whether a strip would take something from it: its debug information,
    /// or its symbols.
    pub strippable: bool,
    /// Whether it has constants that a report of sizes can count as what
    /// alone uses each has them.
    pub constants_by_use: bool,
    /// The commands that read it, by their names.
    pub commands: Vec<&'static str>,
}

/// Says what `request`'s files are. (One that can't be read is an answer
/// too.)
///
/// # Errors
///
/// None but [`Error::Cancelled`].
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let mut files = Vec::with_capacity(request.files.len());
    for path in request.files {
        session.check()?;
        let outcome = match turbonop_member::open(path) {
            Ok(data) => Outcome::Read(Box::new(contents(session, path, &data))),
            Err(e) => Outcome::Unread {
                error: e.to_string(),
            },
        };
        files.push(File {
            path: path.clone(),
            outcome,
        });
    }
    Ok(Response { files })
}

fn contents(session: &Session, path: &Path, data: &[u8]) -> Contents {
    let facts = Facts::of(path, data, session.slice());
    let (details, bytecode) = turbonop_metadata::details_and_bytecode(data);
    Contents {
        details,
        bytecode,
        strippable: !turbonop_size::strip::ranges(data).is_empty(),
        constants_by_use: matches!(facts.format, Format::Bytecode(_)),
        commands: commands(session, path, data, &facts),
        facts,
    }
}

/// The commands that read the file at `path`: those that have something to
/// say of it.
fn commands(session: &Session, path: &Path, data: &[u8], facts: &Facts) -> Vec<&'static str> {
    let mut all = vec!["info"];
    if turbonop_binary_diff::is_pdb(data) {
        all.extend(["dump pdb", "types", "diff"]);
    }
    if facts.has_pdb() {
        all.push("dump pdb");
    }
    if facts.has_dwarf {
        all.push("dump dwarf");
    }
    if turbonop_clr::pdb::is_metadata_file(data) {
        all.push("dump dotnet");
    }
    if facts.format == Format::Other {
        return all;
    }
    all.extend(["dump", "size"]);
    // (Its loader, protections, and types' layouts are its virtual
    // machine's to say.)
    if let Format::Bytecode(kind) = facts.format {
        all.extend([
            "diff",
            "symbols",
            "about",
            "disasm",
            "data",
            "refs",
            "why",
            "part",
            "at",
            "findings",
            "recommend",
            "export",
            "symbolize",
            "batch",
            "sourcefiles",
            "budget",
            "deps",
        ]);
        // (Each of the others is a ZIP archive.)
        if !matches!(
            kind,
            BytecodeKind::Dex | BytecodeKind::Class | BytecodeKind::RuntimeImage
        ) {
            all.extend(["resources", "signature"]);
        }
        return all;
    }
    if facts.format == Format::Bitcode {
        all.extend([
            "diff",
            "symbols",
            "about",
            "disasm",
            "refs",
            "why",
            "part",
            "at",
            "export",
            "symbolize",
            "batch",
            "sourcefiles",
            "budget",
            "templates",
            "inlines",
        ]);
        return all;
    }
    let linked = facts.kind == Kind::Linked;
    // (A debug file is read as an object is.)
    let object = match facts.kind {
        // (A library's, if any of it is read.)
        Kind::Object => facts.format != Format::Archive || facts.arch.is_some(),
        kind => kind == Kind::Debug,
    };
    if linked {
        all.extend(["resources", "deps", "security", "budget"]);
        if matches!(facts.format, Format::Pe | Format::MachO) {
            all.push("signature");
        }
    }
    let managed = AnyImage::parse_with(data, session.slice()).is_ok_and(|image| {
        image
            .pe()
            .is_some_and(|pe| pe.data_directory(directory::COM_DESCRIPTOR).is_some())
    });
    if linked && AnyImage::parse(data).is_ok_and(|i| NativeAot::find(&i).is_some()) {
        all.push("dump dotnet");
    }
    // (A .NET assembly's metadata is what names its members.)
    if managed && linked {
        all.extend(["dump dotnet", "disasm"]);
        let named = Opened::open_with(path, None, session.slice())
            .is_ok_and(|o| o.debug_info().is_ok_and(|d| d.clr().is_some()));
        if named {
            all.extend([
                "diff",
                "symbols",
                "about",
                "data",
                "refs",
                "why",
                "part",
                "at",
                "findings",
                "recommend",
                "export",
                "types",
                "symbolize",
                "batch",
                "relocations",
            ]);
            // (Compiled ahead of time, it lists what was inlined.)
            let header = CliImage::parse_bytes(data).ok().flatten();
            let header = header.and_then(|cli| cli.ready_to_run().ok()?);
            let lists = [section::INLINING_INFO2, section::CROSS_MODULE_INLINE_INFO];
            if header.is_some_and(|h| lists.iter().any(|&l| h.section(l).is_some())) {
                all.push("inlines");
            }
            // (Its native start, if it has one of its own: C++/CLI's.)
            all.push("init");
            if facts
                .debug
                .as_ref()
                .is_some_and(|d| d.kind == DebugKind::PortablePdb)
            {
                all.push("sourcefiles");
            }
        }
        return all;
    }
    if !linked && !object {
        return all;
    }
    all.extend([
        "diff",
        "symbols",
        "about",
        "disasm",
        "data",
        "refs",
        "why",
        "vtables",
        "part",
        "at",
        "findings",
        "recommend",
        "export",
    ]);
    // (An object's is its own.)
    let debug = if linked {
        facts.has_debug()
    } else {
        Opened::open_with(path, None, session.slice()).is_ok()
    };
    if debug {
        all.extend(["types", "inlines", "sourcefiles"]);
    }
    if !linked {
        return all;
    }
    all.extend(["init", "symbolize", "batch"]);
    // (A WebAssembly module's references are by index: it has none.)
    if facts.format != Format::Wasm {
        all.push("relocations");
    }
    // (MSVC's `__annotation`s: a PDB's.)
    if facts.has_pdb() {
        all.push("annotations");
    }
    // (What Rust compiles to, by its names; a future's type, only the debug
    // information has.)
    if facts.rust {
        all.extend(["generics", "panics"]);
        if debug {
            all.push("futures");
        }
    }
    all
}
