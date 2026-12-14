//! The `hexcavator` command-line driver, as a library: [`run`] runs one command
//! (`hexcavator size ...` is `run(&["size", ...])`). The binary is a thin
//! `main` around it; the fuzzer drives every command through it.

use turbonop_elf::{DynamicTag, FileType, SegmentType};
#[cfg(test)]
use turbonop_global_alloc as _;
use turbonop_image::ImageView;

#[macro_use]
mod out;
mod about;
mod batch;
mod checksec;
mod data;
mod deps;
mod detect;
mod diff;
mod dump;
mod dwarfdump;
mod init;
mod lines;
mod linkerlog;
mod ltcg;
mod mcp;
mod pdbdump;
mod query;
mod recommend;
mod relocations;
mod resources;
mod serve;
mod signature;
mod size;
mod symbolize;
mod symbols;
mod time;
mod types;
mod vtables;
mod xref;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use turbonop_macho::SliceChoice;
use turbonop_mmap::Mmap;

const USAGE: &str = "\
Hexcavator: explore executables, objects, and libraries, and their
debug information.

usage: hexcavator [--cache <path>] [--arch <name>] [symbol servers] <command> [args]

commands:
  about <image> <name>       everything known about one function or datum, or
                             why the image doesn't have it
  annotations <image>        the strings code attached to addresses (__annotation)
  batch <files or dirs>...   a JSON line summarizing each image (sections, libraries, ...)
  checksec [-audit] <image>  its exploit mitigations; -audit: its objects' compilers and options
  data [options] <image> <name>  a datum's bytes, and its value read as its type
  deps [options] <image>     what it loads (as its loader finds it), and what's missing
  diff [options] <a> <b>     what differs between two images (to the byte, and why),
                             or two PDBs (by what they say)
  dump [options] <file>...   dumpbin-style dump (see `hexcavator dump` for options)
  dwarf [options] <file>     dump a file's DWARF, as llvm-dwarfdump does (see `hexcavator dwarf`)
  info <file>...             identify the format of each file
  init [options] <image>     what runs before main (or when a library loads), and what it calls
  inlines [options] <image>  the functions inlined into its code, by their copies' bytes
  licenses                   the licenses of Hexcavator and of the code it includes
  linkerlog [options] <log>  the linker's /VERBOSE output: why each library member was linked
  ltcg [options] <file>...   dump Visual C++ LTCG (/GL) objects, and libraries of them
  mcp                        serve size, symbol, and reference tools to AI agents (MCP, stdio)
  pdb [options] <file>       dump a PDB, or an image's (see `hexcavator pdb` for options)
  query <image> <query>      the image's symbols, filtered, grouped, and sorted
  recommend <image>          build changes that would make the image smaller, measured
  relocations <image>        what the loader patches, by type, section, data, and target
  resources [options] <image>  its resources and metadata (version, manifest, icons, dialogs, Info.plist, notes)
  serve                      run commands for an editor, keeping what they read in memory
  signature [-json] <image>  its code signatures (Authenticode, Apple), verified on any platform
  size [options] <image>     where the bytes go, by section, library, and compiland
  sourcefiles <image>        its code by source file (and line)
  symbolize <image> [<address>...]  the function, line, and inlined functions at
                             each address; or, without, added to a log's addresses
  types [options] <image>    the layouts of its classes and structures, and their padding
  vtables [options] <image>  its virtual function tables, each slot named (public symbols suffice)
  xref [options] <image>     what refers to what, and why each function and datum is there
  help                       show this message
  version                    show the version

options:
  --cache <path>             keep an index of each image's symbols, so that the
                             next command on it needn't build them: in <path>
                             if it is a file, or in the directory <path> (as
                             app.exe.<hash>.turbonop-index); '--cache .' keeps them
                             in the current directory
  --arch <name>              the image of universal (fat) Mach-O files to read
                             (arm64, x86_64, ...; default: this machine's, else
                             the first)

Every command reads any format (PE, ELF, Mach-O, WebAssembly) with its
debug information (a PDB, or DWARF: in the image, a separate debug file, a
dSYM), which -debug <path> gives (-pdb is another name for it). Debug
information is otherwise looked for beside the image, then in the symbol
directories (TURBONOP_SYMBOL_PATH; _NT_SYMBOL_PATH's local directories and
caches; debuginfod's cache), then on symbol servers, if given (nothing is
asked of a server otherwise; files are fetched with curl):
  --symbol-server <url>      a server with Microsoft's layout (SSQP), such as
                             https://msdl.microsoft.com/download/symbols
                             (TURBONOP_SYMBOL_SERVER: URLs separated by ';')
  --debuginfod <url>         a debuginfod server (TURBONOP_DEBUGINFOD: URLs
                             separated by spaces)
  --symbol-cache <dir>       where to keep what is fetched (TURBONOP_SYMBOL_CACHE;
                             else it is kept in memory only)

A Mach-O image with no dSYM found has its DWARF read from the object files
its debug map names (as the linker left them: relative to the image, or
where the linker ran; archive members too).";

/// hexcavator's own options, wherever they are among a command's.
#[derive(Default)]
struct Global {
    /// `--cache <path>`: the last given.
    cache: Option<PathBuf>,
    /// `--arch <name>`: the last given (a universal file's image to read).
    slice: SliceChoice,
    /// `--symbol-server`, `--debuginfod`, `--symbol-cache`.
    servers: turbonop_program::server::Servers,
}

/// A symbol-server option at `a` (`--symbol-server <url>` or
/// `--symbol-server=<url>`, and `--debuginfod`, `--symbol-cache`) and its
/// value, taking it from `it` if it is the next argument.
fn server_option<'a>(
    a: &str,
    it: &mut impl Iterator<Item = &'a String>,
) -> Result<Option<(&'static str, String)>, String> {
    for option in ["--symbol-server", "--debuginfod", "--symbol-cache"] {
        if a == option {
            let v = it
                .next()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("{option}: expected a value"))?;
            return Ok(Some((option, v.clone())));
        }
        if let Some(v) = a.strip_prefix(option).and_then(|r| r.strip_prefix('=')) {
            if v.is_empty() {
                return Err(format!("{option}: expected a value"));
            }
            return Ok(Some((option, v.to_string())));
        }
    }
    Ok(None)
}

/// `args` without hexcavator's own options (any before a `--`), and those
/// options.
fn global_options(args: &[String]) -> Result<(Vec<String>, Global), String> {
    let mut rest = Vec::with_capacity(args.len());
    let mut global = Global::default();
    let mut arch = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            rest.push(a.clone());
            rest.extend(it.cloned());
            break;
        }
        if let Some(path) = a.strip_prefix("--cache=") {
            global.cache = Some(PathBuf::from(path));
        } else if a == "--cache" {
            let path = it.next().ok_or("--cache: expected a file or directory")?;
            global.cache = Some(PathBuf::from(path));
        } else if let Some((option, value)) = server_option(a, &mut it)? {
            let s = &mut global.servers;
            match option {
                "--symbol-server" => s.symbol_servers.push(value),
                "--debuginfod" => s.debuginfod.push(value),
                _ => s.cache = Some(PathBuf::from(value)),
            }
        } else if let Some(name) = a.strip_prefix("--arch=") {
            arch = Some(name.to_string());
        } else if a == "--arch" {
            let name = it.next().ok_or("--arch: expected an architecture's name")?;
            arch = Some(name.clone());
        } else {
            rest.push(a.clone());
        }
    }
    if global
        .cache
        .as_ref()
        .is_some_and(|p| p.as_os_str().is_empty())
    {
        return Err("--cache: expected a file or directory".into());
    }
    if let Some(name) = &arch {
        global.slice = arch_option(name)?;
    }
    Ok((rest, global))
}

/// The universal files' image `--arch <name>` chooses.
fn arch_option(name: &str) -> Result<SliceChoice, String> {
    SliceChoice::named(name).ok_or_else(|| {
        let known: Vec<String> = SliceChoice::names().collect();
        format!(
            "--arch: no architecture named '{name}' (the names are {})",
            known.join(", ")
        )
    })
}

/// Runs the command `args` names (without the program's name), with
/// hexcavator's own options (`--cache`, `--arch`, the symbol servers') anywhere
/// among them. The process is taken to end after it: what the command is
/// done with (a program's symbols, its files' mappings) is left for the
/// exit to reclaim.
pub fn run(args: &[String]) -> ExitCode {
    run_as(args, true)
}

/// [`run`], for a process that runs many commands (the fuzzer): what each
/// command is done with is freed, its files closed, before the next.
pub fn run_in_process(args: &[String]) -> ExitCode {
    run_as(args, false)
}

fn run_as(args: &[String], one_shot: bool) -> ExitCode {
    let (args, global) = match global_options(args) {
        Ok(x) => x,
        Err(e) => {
            ereport!("hexcavator: {e}");
            return ExitCode::from(2);
        }
    };
    turbonop_program::cache::set_file(global.cache);
    // Servers given here; else the environment's (if any).
    let mut servers = global.servers;
    if servers.is_empty() {
        let env = turbonop_program::server::Servers::from_env();
        servers.symbol_servers = env.symbol_servers;
        servers.debuginfod = env.debuginfod;
        servers.cache = servers.cache.or(env.cache);
    }
    turbonop_program::server::set_servers(servers);
    match args.first().map(String::as_str) {
        Some("mcp") => mcp::run(&args[1..], global.slice),
        Some("serve") => serve::run(&args[1..], global.slice),
        _ => {
            if one_shot {
                out::one_shot();
            }
            command(&args, global.slice)
        }
    }
}

/// Runs the command `args` names: one of those that answer once (not the
/// servers).
fn command(args: &[String], slice: SliceChoice) -> ExitCode {
    let Some((command, rest)) = args.split_first() else {
        ereport!("{USAGE}");
        return ExitCode::from(2);
    };
    match command.as_str() {
        "about" => about::run(rest, slice),
        "data" => data::run(rest, slice),
        "deps" => deps::run(rest, slice),
        "diff" => diff::run(rest, slice),
        "dump" => dump::run(rest),
        "pdb" => pdbdump::run(rest, slice),
        "dwarf" => dwarfdump::run(rest, slice),
        "ltcg" => ltcg::run(rest),
        "checksec" => checksec::run(rest, slice),
        "signature" => signature::run(rest),
        "size" => size::run(rest, slice),
        "linkerlog" => linkerlog::run(rest, slice),
        "xref" => xref::run(rest, slice),
        "query" => query::run(rest, slice),
        "recommend" => recommend::run(rest, slice),
        "relocations" | "relocs" => relocations::run(rest, slice),
        "resources" => resources::run(rest, slice),
        "vtables" => vtables::run(rest, slice),
        "types" => types::run(rest, slice),
        "inlines" => lines::run_inlines(rest, slice),
        "sourcefiles" => lines::run_sourcefiles(rest, slice),
        "symbolize" => symbolize::run(rest, slice),
        "annotations" => lines::run_annotations(rest, slice),
        "batch" => batch::run(rest, slice),
        "info" => info(rest, slice),
        "init" => init::run(rest, slice),
        "licenses" => {
            // THIRD_PARTY_NOTICES.txt (generated by the licenses test from
            // the crates linked in), compressed by build.rs: 247 KB of
            // license texts, most of them alike, in 17 KB.
            let packed = include_bytes!(concat!(env!("OUT_DIR"), "/notices.deflate"));
            match miniz_oxide::inflate::decompress_to_vec(packed) {
                Ok(notices) => out::print(&notices),
                Err(e) => {
                    ereport!("hexcavator licenses: {e:?}");
                    ExitCode::FAILURE
                }
            }
        }
        "help" | "-h" | "--help" => out::print(format!("{USAGE}\n").as_bytes()),
        "version" | "-V" | "--version" => {
            out::print(format!("hexcavator {}\n", env!("CARGO_PKG_VERSION")).as_bytes())
        }
        other => {
            ereport!("hexcavator: unknown command '{other}'\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// What `hexcavator info` adds for a PE image: whether it is managed, the tools
/// its Rich header names, its certificates, overlay, and bound imports.
/// A COFF object's: its sections and symbols, and whether it has DWARF
/// (clang's, or MinGW's) or CodeView.
fn coff_details(o: &turbonop_coff_object::ObjectFile<'_>) -> Vec<String> {
    let names: Vec<&[u8]> = o.sections().iter().map(|s| o.section_name(s)).collect();
    let symbols = o.symbols().ok().flatten().map_or(0, |t| t.len());
    let mut out = vec![format!("{} sections, {symbols} symbols", names.len())];
    let debug: Vec<&str> = [
        (
            names.iter().any(|n| n.starts_with(b".debug$")),
            "CodeView (.debug$S, .debug$T)",
        ),
        (names.iter().any(|n| n.starts_with(b".debug_")), "DWARF"),
    ]
    .into_iter()
    .filter_map(|(has, what)| has.then_some(what))
    .collect();
    if !debug.is_empty() {
        out.push(format!("debug information: {}", debug.join(", ")));
    }
    out
}

/// What `hexcavator info` adds for an LTCG object: what its IL holds (`hexcavator
/// ltcg` dumps it).
/// A bitcode file's modules (triple, source, producer, data layout, what
/// they define, their instructions), or another bitstream's blocks.
fn bitcode_details(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(bc) = turbonop_llvm_ir::Bitcode::parse(data) else {
        if let Ok(s) = turbonop_bitcode::Stream::new(data) {
            out.push(format!("{} top-level blocks", s.top_blocks().len()));
        }
        return out;
    };
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let several = bc.modules.len() > 1;
    for (i, m) in bc.modules.iter().enumerate() {
        let indent = if several {
            out.push(format!("module {}:", i + 1));
            "  "
        } else {
            ""
        };
        let mut line = format!("{indent}target {}", text(&m.triple));
        if !m.source_filename.is_empty() {
            line += &format!(", from {}", text(&m.source_filename));
        }
        if let Some(id) = &m.identification {
            line += &format!(" ({})", text(&id.producer));
        }
        out.push(line);
        if !m.datalayout.is_empty() {
            out.push(format!("{indent}data layout: {}", text(&m.datalayout)));
        }
        let defined = m.functions.iter().filter(|f| !f.is_declaration).count();
        let aliases = m
            .aliases
            .iter()
            .filter(|a| a.kind == turbonop_llvm_ir::AliasKind::Alias)
            .count();
        out.push(format!(
            "{indent}{defined} functions defined, {} declared; {} globals, {aliases} aliases, {} ifuncs, {} comdats",
            m.functions.len() - defined,
            m.globals.len(),
            m.aliases.len() - aliases,
            m.comdats.len()
        ));
        let instructions: usize = m.bodies.iter().map(|b| b.instructions.len()).sum();
        let blocks: u64 = m.bodies.iter().map(|b| b.blocks).sum();
        let bits: u64 = m.bodies.iter().map(|b| b.bits).sum();
        out.push(format!(
            "{indent}{instructions} instructions in {blocks} basic blocks; function bodies {} bytes of the module's {}",
            bits / 8,
            m.bits / 8
        ));
        let units = m.metadata.compile_units();
        if let Some(u) = units.first() {
            out.push(format!(
                "{indent}debug information: {} compile unit{} ({})",
                units.len(),
                if units.len() == 1 { "" } else { "s" },
                text(u.producer)
            ));
        }
        if let Some(id) = m.summary {
            out.push(format!(
                "{indent}{} summary",
                if id == turbonop_bitcode::tables::GLOBALVAL_SUMMARY_BLOCK_ID {
                    "ThinLTO"
                } else {
                    "full LTO"
                }
            ));
        }
    }
    if let Some(st) = bc.symtab {
        // (The symbols LTO links: llvm-nm's and llvm-lto2's.)
        use turbonop_bitcode::symtab::flags;
        let symbols = st
            .symbols()
            .iter()
            .filter(|s| s.has(flags::GLOBAL) && !s.has(flags::FORMAT_SPECIFIC))
            .count();
        out.push(format!("symbol table: {symbols} symbols"));
    }
    out
}

/// Bitcode an object embeds (`-fembed-bitcode`, fat LTO objects).
fn embedded_bitcode(data: &[u8]) -> Vec<String> {
    turbonop_bitcode_embedded::find(data)
        .iter()
        .filter(|e| e.container != turbonop_bitcode_embedded::Container::File)
        .map(|e| {
            let triple = turbonop_llvm_ir::Bitcode::parse(e.data)
                .ok()
                .and_then(|b| {
                    b.modules
                        .first()
                        .map(|m| String::from_utf8_lossy(&m.triple).into_owned())
                })
                .unwrap_or_else(|| "unreadable".to_string());
            format!(
                "embedded bitcode: {}, {} bytes ({triple})",
                String::from_utf8_lossy(e.section.as_deref().unwrap_or_default()),
                e.data.len()
            )
        })
        .collect()
}

fn ltcg_details(o: &turbonop_coff_object::ltcg::LtcgObject<'_>) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(g) = o.globals() {
        let defined = g
            .symbols
            .iter()
            .filter(|s| s.storage().is_public_definition())
            .count();
        out.push(format!(
            "{} symbols ({defined} public definitions), {} source files",
            g.symbols.len(),
            g.source_files.len()
        ));
    }
    if let Some(c) = o.compiler() {
        out.push(format!("back end: {}", String::from_utf8_lossy(c)));
    }
    out.push("dump it with `hexcavator ltcg`".into());
    out
}

fn pe_details(pe: &turbonop_pe_image::ImageFile<'_>) -> Vec<String> {
    use turbonop_pe_image::extras::{
        COMIMAGE_FLAGS_32BITREQUIRED, COMIMAGE_FLAGS_ILONLY, COMIMAGE_FLAGS_STRONGNAMESIGNED,
    };
    let mut out = Vec::new();
    if let Some(clr) = pe.clr() {
        let version = clr
            .version
            .map_or_else(String::new, |v| format!(" {}", String::from_utf8_lossy(v)));
        let mut flags = Vec::new();
        for (bit, what) in [
            (COMIMAGE_FLAGS_ILONLY, "IL only"),
            (COMIMAGE_FLAGS_32BITREQUIRED, "32-bit required"),
            (COMIMAGE_FLAGS_STRONGNAMESIGNED, "strong-name signed"),
        ] {
            if clr.flags & bit != 0 {
                flags.push(what);
            }
        }
        out.push(format!(
            "managed: CLR {}.{}, metadata{version}{}",
            clr.major_runtime_version,
            clr.minor_runtime_version,
            if flags.is_empty() {
                String::new()
            } else {
                format!(" ({})", flags.join(", "))
            }
        ));
        out.extend(clr_details(pe));
    }
    if let Some(r) = pe.rich() {
        let objects: u64 = r.entries.iter().map(|e| u64::from(e.count)).sum();
        out.push(format!(
            "Rich header: {} tool builds, {objects} objects{}",
            r.entries.len(),
            if r.valid {
                ""
            } else {
                " (its checksum doesn't hold)"
            }
        ));
    }
    let certs = pe.certificates();
    if !certs.is_empty() {
        let bytes: usize = certs.iter().map(|c| c.data.len()).sum();
        out.push(format!("{} certificates ({bytes} bytes)", certs.len()));
    }
    if let Some((at, size)) = pe.overlay() {
        out.push(format!("overlay: {size} bytes at file offset {at:#x}"));
    }
    let bound = pe.bound_imports();
    if !bound.is_empty() {
        out.push(format!("{} bound imports", bound.len()));
    }
    out
}

/// What `hexcavator info` adds for a managed image: the assembly (or
/// module), its references, its metadata tables' row counts, and a
/// ReadyToRun header.
fn clr_details(pe: &turbonop_pe_image::ImageFile<'_>) -> Vec<String> {
    use turbonop_clr::TableId;
    let cli = match turbonop_clr::CliImage::parse(pe) {
        Ok(Some(c)) => c,
        Ok(None) => return Vec::new(),
        Err(e) => return vec![format!("metadata unreadable: {e}")],
    };
    let md = cli.metadata();
    let t = md.tables();
    let mut out = Vec::new();
    match (md.assembly_name(), md.assembly_version()) {
        (Some(name), Some(v)) => out.push(format!(
            "assembly {name} {v}, {} assembly references",
            t.rows(TableId::AssemblyRef)
        )),
        _ => out.push(format!(
            "module {} (no assembly manifest)",
            md.module_name().unwrap_or_default()
        )),
    }
    out.push(format!(
        "{} types, {} methods, {} fields; {} type references, {} member references",
        t.rows(TableId::TypeDef),
        t.rows(TableId::MethodDef),
        t.rows(TableId::Field),
        t.rows(TableId::TypeRef),
        t.rows(TableId::MemberRef)
    ));
    let rows: Vec<String> = md
        .row_counts()
        .iter()
        .map(|(table, n)| format!("{table} {n}"))
        .collect();
    out.push(format!("metadata tables: {}", rows.join(", ")));
    match cli.ready_to_run() {
        Ok(Some(r)) => {
            let compiler = cli
                .compiler_identifier()
                .map_or_else(String::new, |c| format!(", {c}"));
            out.push(format!(
                "ReadyToRun {}.{}, {} sections{compiler}",
                r.major_version,
                r.minor_version,
                r.sections.len()
            ));
        }
        Ok(None) => {}
        Err(e) => out.push(format!("ReadyToRun header unreadable: {e}")),
    }
    out
}

/// What `hexcavator info` adds for a Java class file: its declaration,
/// members, constant pool, and source file.
fn class_details(data: &[u8]) -> Vec<String> {
    let cf = match turbonop_java::ClassFile::parse(data) {
        Ok(c) => c,
        Err(e) => return vec![format!("class file unreadable: {e}")],
    };
    let mut out = Vec::new();
    let name = cf
        .name()
        .map_or_else(|e| format!("<{e}>"), |n| n.replace('/', "."));
    if cf.is_module() {
        out.push(format!("module descriptor ({name})"));
    } else {
        let kind = if cf.access_flags & turbonop_java::access::ANNOTATION != 0 {
            "annotation interface"
        } else if cf.is_interface() {
            "interface"
        } else if cf.access_flags & turbonop_java::access::ENUM != 0 {
            "enum"
        } else {
            "class"
        };
        let sup = match cf.super_name() {
            Ok(Some(s)) if s != "java/lang/Object" => format!(" extends {}", s.replace('/', ".")),
            _ => String::new(),
        };
        out.push(format!("{kind} {name}{sup}"));
    }
    out.push(format!(
        "{} fields, {} methods, {} interfaces; constant pool of {} entries ({} bytes)",
        cf.fields.len(),
        cf.methods.len(),
        cf.interfaces.len(),
        cf.constant_pool.count().saturating_sub(1),
        cf.layout().constant_pool.end - cf.layout().constant_pool.start
    ));
    if let Some(s) = cf.source_file() {
        out.push(format!("source file: {s}"));
    }
    let bad = cf.malformed_attributes().len();
    if bad > 0 {
        out.push(format!("{bad} attributes unreadable"));
    }
    out
}

/// What `hexcavator info` adds for a ZIP archive, and for a JAR: its
/// manifest's main class, classes and packages, versions, signatures.
fn zip_details(a: turbonop_zip::Archive<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let total: u64 = a.entries().iter().map(|e| e.uncompressed_size).sum();
    out.push(format!(
        "{} entries, {total} bytes uncompressed{}",
        a.len(),
        if a.base() > 0 {
            format!(", after {} bytes of other data", a.base())
        } else {
            String::new()
        }
    ));
    let jar = turbonop_java::Jar::from_archive(a);
    if let Some(e) = jar.manifest_error() {
        out.push(format!("manifest unreadable: {e}"));
    }
    if let Some(m) = jar.manifest() {
        if let Some(c) = m.main_class() {
            out.push(format!("Main-Class: {c}"));
        }
        if let Some(c) = m.created_by() {
            out.push(format!("Created-By: {c}"));
        }
    }
    let classes = jar.read_classes();
    if !classes.is_empty() {
        let packages = jar.package_sizes().len();
        let majors: Vec<u16> = classes
            .iter()
            .filter_map(|(_, s)| s.as_ref().ok().map(|s| s.major_version))
            .collect();
        let unreadable = classes.len() - majors.len();
        let range = match (majors.iter().min(), majors.iter().max()) {
            (Some(lo), Some(hi)) => {
                let name = |m: u16| {
                    turbonop_java::java_version_name(m)
                        .map_or_else(|| format!("version {m}"), |v| format!("Java {v}"))
                };
                if lo == hi {
                    format!(", class version {lo} ({})", name(*lo))
                } else {
                    format!(
                        ", class versions {lo} to {hi} ({} to {})",
                        name(*lo),
                        name(*hi)
                    )
                }
            }
            _ => String::new(),
        };
        out.push(format!(
            "{} classes in {packages} packages{range}",
            classes.len()
        ));
        if unreadable > 0 {
            out.push(format!("{unreadable} classes unreadable"));
        }
        if let Some((_, Ok(_))) = classes
            .iter()
            .find(|(c, _)| c.class_name == "module-info" && c.release.is_none())
        {
            out.push("modular JAR (module-info.class)".into());
        }
    }
    if jar.is_multi_release() {
        let r: Vec<String> = jar.releases().iter().map(ToString::to_string).collect();
        out.push(format!("multi-release: versions {}", r.join(", ")));
    }
    let sigs = jar.signature_files();
    if !sigs.is_empty() {
        let names: Vec<&str> = sigs.iter().map(|s| s.path.as_str()).collect();
        out.push(format!("signed: {}", names.join(", ")));
    }
    out
}

/// What `hexcavator info` adds for a Mach-O image: its Objective-C metadata,
/// function starts, compact unwind, and code signature.
fn macho_details(m: &turbonop_macho_image::ImageFile<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let objc = m.objc();
    if !objc.classes.is_empty() || !objc.categories.is_empty() || !objc.protocols.is_empty() {
        let methods: usize = objc
            .classes
            .iter()
            .map(|c| c.methods.len() + c.class_methods.len())
            .chain(
                objc.categories
                    .iter()
                    .map(|c| c.methods.len() + c.class_methods.len()),
            )
            .sum();
        let swift = objc.classes.iter().filter(|c| c.swift).count();
        out.push(format!(
            "Objective-C: {} classes{}, {} categories, {} protocols, {methods} methods{}",
            objc.classes.len(),
            if swift > 0 {
                format!(" ({swift} Swift)")
            } else {
                String::new()
            },
            objc.categories.len(),
            objc.protocols.len(),
            if objc.truncated {
                " (and more: too many to read)"
            } else {
                ""
            }
        ));
    }
    let starts = m.function_starts();
    if !starts.is_empty() {
        out.push(format!("{} function starts", starts.len()));
    }
    if let Some(u) = m.unwind_info() {
        out.push(format!(
            "compact unwind: {} entries, {} personalities",
            u.entries().len(),
            u.personalities().count()
        ));
    }
    if let Some(sig) = m.code_signature() {
        match sig.directory {
            Some(d) => out.push(format!(
                "code signature: {} ({} pages){}",
                String::from_utf8_lossy(d.identifier),
                d.code_slots,
                d.team.map_or_else(String::new, |t| format!(
                    ", team {}",
                    String::from_utf8_lossy(t)
                ))
            )),
            None => out.push(format!("code signature: {} blobs", sig.blobs.len())),
        }
    }
    out
}

/// What `hexcavator info` adds for an ELF file: its kind, interpreter, the
/// libraries it needs and its own name, search paths, and debug links.
/// (`image`: what it has as an image, unless it is an object: its segments
/// and dynamic section.)
fn elf_details(
    e: &turbonop_elf::Elf<'_>,
    image: Option<&turbonop_elf_image::ImageFile<'_>>,
) -> Vec<String> {
    let mut out = Vec::new();
    let segments: Vec<_> = image.iter().flat_map(|i| i.segments()).collect();
    let kind = match e.header().kind {
        FileType::Relocatable => "relocatable object",
        FileType::Executable => "executable",
        FileType::SharedObject if segments.iter().any(|s| s.kind == SegmentType::INTERP) => {
            "position-independent executable"
        }
        FileType::SharedObject => "shared object",
        FileType::Core => "core dump",
        FileType::Other(_) => "unknown kind",
    };
    match e.header().entry {
        0 => out.push(kind.to_string()),
        entry => out.push(format!("{kind}, entry {entry:#x}")),
    }
    if let Some(interp) = segments.iter().find(|s| s.kind == SegmentType::INTERP) {
        let data = e.data();
        let path = usize::try_from(interp.offset)
            .ok()
            .and_then(|o| data.get(o..o.checked_add(usize::try_from(interp.filesz).ok()?)?))
            .unwrap_or_default();
        let path = path.split(|&b| b == 0).next().unwrap_or_default();
        out.push(format!("interpreter: {}", String::from_utf8_lossy(path)));
    }
    let dynamic = image
        .map(turbonop_elf_image::ImageFile::dynamic)
        .unwrap_or_default();
    // Dynamic strings: offsets into the table at DT_STRTAB.
    let strtab = dynamic
        .iter()
        .find(|d| d.tag == DynamicTag::STRTAB)
        .and_then(|d| image?.address_to_offset(d.value))
        .and_then(|o| usize::try_from(o).ok());
    let string = |offset: u64| -> String {
        let bytes = strtab
            .and_then(|t| t.checked_add(usize::try_from(offset).ok()?))
            .and_then(|o| e.data().get(o..))
            .unwrap_or_default();
        String::from_utf8_lossy(bytes.split(|&b| b == 0).next().unwrap_or_default()).into_owned()
    };
    for (tag, label) in [
        (DynamicTag::SONAME, "soname"),
        (DynamicTag::RPATH, "rpath"),
        (DynamicTag::RUNPATH, "runpath"),
    ] {
        for d in dynamic.iter().filter(|d| d.tag == tag) {
            out.push(format!("{label}: {}", string(d.value)));
        }
    }
    let needed: Vec<String> = dynamic
        .iter()
        .filter(|d| d.tag == DynamicTag::NEEDED)
        .map(|d| string(d.value))
        .collect();
    if !needed.is_empty() {
        out.push(format!("needs: {}", needed.join(", ")));
    }
    if let Some(id) = e.build_id() {
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        out.push(format!("build ID: {hex}"));
    }
    if let Some(link) = e.debug_link() {
        out.push(format!(
            "debug link: {} (CRC {:08x})",
            String::from_utf8_lossy(link.path),
            link.crc
        ));
    }
    let sections = e.sections().iter().count();
    let symbols = e.symbols().len();
    out.push(format!("{sections} sections, {symbols} symbols"));
    out
}

/// What `hexcavator info` adds for an Android DEX file (each of a
/// container's): its version, whether its checksum and signature are
/// right, how many strings, types, fields, methods, and classes; how many
/// methods have code, and its bytes.
fn dex_details(data: &[u8]) -> Vec<String> {
    let all = match turbonop_dex::Dex::parse_all(data) {
        Ok(all) => all,
        Err(e) => return vec![format!("unreadable: {e}")],
    };
    let mut out = Vec::new();
    if all.len() > 1 {
        out.push(format!("container of {} DEX files", all.len()));
    }
    for d in &all {
        let h = d.header();
        let v = d.verify();
        let ok = |b: bool| if b { "valid" } else { "INVALID" };
        let at = if all.len() > 1 {
            format!(" at {:#x}", d.offset())
        } else {
            String::new()
        };
        out.push(format!(
            "DEX {}{at}, {} bytes: checksum {:08x} {}, signature {} {}",
            h.version_str(),
            h.file_size,
            h.checksum,
            ok(v.checksum_ok),
            h.signature
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            ok(v.signature_ok)
        ));
        out.push(format!(
            "{} strings, {} types, {} prototypes, {} fields, {} methods, {} classes",
            h.string_ids_size,
            h.type_ids_size,
            h.proto_ids_size,
            h.field_ids_size,
            h.method_ids_size,
            h.class_defs_size
        ));
        let (mut methods, mut code_bytes) = (0u64, 0u64);
        for s in turbonop_dex::size::class_sizes(d).into_iter().flatten() {
            for m in s.methods.iter().filter(|m| m.code != 0) {
                methods += 1;
                code_bytes += u64::from(m.code);
            }
        }
        out.push(format!(
            "{methods} methods with code, {code_bytes} bytes of code items"
        ));
        let extra: Vec<String> = [
            (d.call_site_count(), "call sites"),
            (d.method_handle_count(), "method handles"),
        ]
        .iter()
        .filter(|(n, _)| *n != 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
        if !extra.is_empty() {
            out.push(extra.join(", "));
        }
        if d.hiddenapi_offset().is_some() {
            out.push("hidden-API flags".to_string());
        }
    }
    out
}

/// What `hexcavator info` adds for a WebAssembly module: its functions, data,
/// custom sections, and debug links.
fn wasm_details(m: &turbonop_wasm::Module<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let defined = m.functions().len();
    out.push(format!(
        "{defined} functions ({} imported), {} data segments",
        m.imported_functions(),
        m.data_segments().len()
    ));
    let custom: Vec<String> = m
        .sections()
        .iter()
        .filter(|s| s.id == 0)
        .map(|s| String::from_utf8_lossy(s.name).into_owned())
        .collect();
    if !custom.is_empty() {
        out.push(format!("custom sections: {}", custom.join(", ")));
    }
    if let Some(url) = m.source_mapping_url() {
        out.push(format!("source map: {}", String::from_utf8_lossy(url)));
    }
    if let Some(id) = m.build_id() {
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        out.push(format!("build ID: {hex}"));
    }
    if let Some(path) = m.external_debug_info() {
        out.push(format!(
            "debug information: {}",
            String::from_utf8_lossy(path)
        ));
    }
    out
}

/// What `hexcavator info` adds for a 16-bit NE or a linear (LE/LX) executable:
/// its name, description, and tables' sizes.
fn legacy_details(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let quote = |s: Option<String>| s.map_or_else(String::new, |s| format!(" {s:?}"));
    if let Ok(ne) = turbonop_ne::NeFile::parse(data) {
        let h = ne.header();
        let os = match h.target_os {
            turbonop_ne::NE_OS_OS2 => "OS/2",
            turbonop_ne::NE_OS_WINDOWS => "Windows",
            turbonop_ne::NE_OS_DOS4 => "DOS 4",
            turbonop_ne::NE_OS_WIN386 => "Windows/386",
            _ => "an unknown system",
        };
        out.push(format!(
            "{}{}{} for {os} {}.{}",
            if ne.is_library() {
                "library"
            } else {
                "program"
            },
            quote(ne.module_name()),
            quote(ne.description()),
            h.windows_version.0,
            h.windows_version.1
        ));
        let segments = ne.segments();
        let relocations: usize = segments.iter().map(|s| ne.relocations(s).len()).sum();
        out.push(format!(
            "{} segments ({relocations} relocations), {} resources, {} entries, imports from {}",
            segments.len(),
            ne.resources().len(),
            ne.entries().len(),
            match ne.modules() {
                m if m.is_empty() => "nothing".to_string(),
                m => m.join(", "),
            }
        ));
    } else if let Ok(lx) = turbonop_lx::LxFile::parse(data) {
        let h = lx.header();
        let what = if lx.is_vxd() {
            format!("virtual device driver (ID {:#06x})", h.device_id)
        } else if h.flags & turbonop_lx::MOD_LIBRARY != 0 {
            "library".to_string()
        } else {
            "program".to_string()
        };
        out.push(format!(
            "{what}{}{}",
            quote(lx.module_name()),
            quote(lx.description())
        ));
        let pages = lx.pages();
        let fixups: usize = (0..h.pages.min(1 << 20)).map(|p| lx.fixups(p).len()).sum();
        out.push(format!(
            "{} objects, {} pages of {} bytes ({fixups} fixups), {} entries, imports from {}",
            lx.objects().len(),
            pages.len(),
            h.page_size,
            lx.entries().len(),
            match lx.import_modules() {
                m if m.is_empty() => "nothing".to_string(),
                m => m.join(", "),
            }
        ));
    }
    out
}

/// What a file is and what hexcavator does with it, for editors: its format
/// (`pe`, `elf`, `macho`, `wasm`, `archive`, `other`), its kind
/// (`linked`, `object`, `dump`, `debug`), its architectures, the debug
/// information found for it (or why none was), and the tools that apply
/// (see [`tools_for`]).
fn info_json(path: &str, slice: turbonop_macho::SliceChoice) -> serde_json::Value {
    use serde_json::json;
    let map = match Mmap::open(path) {
        Ok(m) => m,
        Err(e) => return json!({ "path": path, "error": e.to_string() }),
    };
    let data: &[u8] = &map;
    let description = detect::describe(data);
    let archive = turbonop_archive::Archive::is_archive(data);
    let fat = turbonop_macho::fat_archs(data);
    let image = turbonop_image::AnyImage::parse_with(data, slice).ok();
    // (A COFF object is a PE file of kind object, as an ELF or Mach-O
    // object is of its format.)
    let coff = image.is_none() && size::is_object_input(data);
    let format = match image.as_ref().map(turbonop_image::AnyImage::format) {
        _ if archive => "archive",
        Some(turbonop_image::Format::Pe | turbonop_image::Format::Coff) => "pe",
        Some(turbonop_image::Format::Elf) => "elf",
        Some(turbonop_image::Format::MachO) => "macho",
        Some(turbonop_image::Format::Wasm) => "wasm",
        None if coff => "pe",
        None => "other",
    };
    let kind = match image.as_ref().map(turbonop_image::AnyImage::kind) {
        _ if archive => "object",
        Some(turbonop_image::FileType::Linked) => "linked",
        Some(turbonop_image::FileType::Object) => "object",
        Some(turbonop_image::FileType::Dump) => "dump",
        Some(turbonop_image::FileType::Debug) => "debug",
        None if coff => "object",
        None => "other",
    };
    let archs: Vec<String> = match (&fat, &image) {
        (Some(archs), _) => archs
            .iter()
            .map(|a| a.cputype.arch_name(a.cpusubtype))
            .collect(),
        (None, Some(i)) => vec![i.arch().name().to_string()],
        (None, None) => Vec::new(),
    };
    let arch = image.as_ref().map(|i| match i.macho() {
        Some(m) => m.header().cputype.arch_name(m.header().cpusubtype),
        None => i.arch().name().to_string(),
    });
    // Debug information: linked images only (objects' needs relocating).
    let (debug, debug_error) = match &image {
        Some(i) if kind == "linked" => {
            match turbonop_program::find_debug(Path::new(path), i, None, slice) {
                Ok((p, m)) => {
                    let what = match turbonop_debuginfo::DebugInfo::parse_with(&m, slice) {
                        Ok(turbonop_debuginfo::DebugInfo::Pdb(_)) => "pdb",
                        Ok(_) => "dwarf",
                        Err(_) => "unreadable",
                    };
                    let own = p == Path::new(path);
                    (
                        Some(json!({ "path": p.display().to_string(), "kind": what, "own": own })),
                        None,
                    )
                }
                Err(e) => match turbonop_program::Opened::open_with(Path::new(path), None, slice) {
                    // A Mach-O image's debug map: its objects' DWARF.
                    Ok(o) if o.is_debug_map() => (
                        Some(json!({
                            "path": path,
                            "kind": "debugmap",
                            "own": true,
                            "objects": o.split_paths().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                        })),
                        None,
                    ),
                    _ => (None, Some(e.to_string())),
                },
            }
        }
        _ => (None, None),
    };
    let has_debug = debug.as_ref().is_some_and(|d| d["kind"] != "unreadable");
    // (An object's DWARF, or a debug file's own, is dumped too.)
    let has_dwarf = debug
        .as_ref()
        .is_some_and(|d| d["kind"] == "dwarf" || d["kind"] == "debugmap")
        || (kind != "linked"
            && turbonop_debuginfo::dwarf_backend::DwarfInfo::parse_with(data, slice).is_ok());
    json!({
        "path": path,
        "description": description,
        "size": data.len(),
        "format": format,
        "kind": kind,
        "archs": archs,
        "arch": arch,
        "debug": debug,
        "debugError": debug_error,
        "tools": tools_for(
            format,
            kind,
            has_debug,
            has_dwarf,
            strippable(data),
            debug.as_ref().is_some_and(|d| d["kind"] == "pdb"),
        ),
    })
}

/// Whether stripping the file would take something from it (its debug
/// information or symbols: see `turbonop_size::strip`).
fn strippable(data: &[u8]) -> bool {
    !turbonop_size::strip::ranges(data).is_empty()
}

/// The tools that apply to a file of `format` and `kind` (with debug
/// information or not, a PDB or not), by the editor's names for them:
/// `stripped` if a strip would take something from it.
fn tools_for(
    format: &str,
    kind: &str,
    debug: bool,
    dwarf: bool,
    stripped: bool,
    pdb: bool,
) -> Vec<&'static str> {
    let mut t = vec!["report", "compare", "info"];
    if stripped {
        t.push("stripped");
    }
    let dumps = ["pe", "archive", "elf", "macho", "wasm"].contains(&format);
    if dumps {
        t.push("dump");
    }
    if kind == "linked" && format != "other" {
        t.push("disassemble");
    }
    if kind == "linked" && ["pe", "elf", "macho", "wasm"].contains(&format) {
        t.push("resources");
    }
    if kind == "linked" && ["pe", "elf", "macho", "wasm"].contains(&format) {
        t.push("deps");
        t.push("checksec");
        if debug {
            t.push("audit");
        }
    }
    // (A WebAssembly module's references are by index: it has none.)
    if kind == "linked" && ["pe", "elf", "macho"].contains(&format) {
        t.push("relocations");
    }
    if kind == "linked" && debug && ["pe", "elf", "macho", "wasm"].contains(&format) {
        t.push("init");
    }
    if kind == "linked" && debug {
        t.extend([
            "findings",
            "recommend",
            "why",
            "refs",
            "xref",
            "unreachable",
            "vtables",
            "identical",
            "query",
            "types",
            "layout",
            "inlines",
            "sourcefiles",
            "data",
            "functionsDiff",
            "findingsDiff",
            "typesDiff",
            "lenses",
        ]);
        // (MSVC's `__annotation`s: a PDB's.)
        if pdb {
            t.push("annotations");
        }
    }
    // Its debug information's dump: a PDB's, or DWARF's.
    if pdb {
        t.push("pdb");
    }
    if dwarf {
        t.push("dwarf");
    }
    t
}

fn info(args: &[String], slice: turbonop_macho::SliceChoice) -> ExitCode {
    let json = args.iter().any(|a| a == "-json" || a == "/json");
    let paths: Vec<&String> = args
        .iter()
        .filter(|a| *a != "-json" && *a != "/json")
        .collect();
    if paths.is_empty() {
        ereport!("usage: hexcavator info [-json] <file>...");
        return ExitCode::from(2);
    }
    if json {
        let all: Vec<serde_json::Value> = paths.iter().map(|p| info_json(p, slice)).collect();
        return out::print(format!("{}\n", serde_json::Value::Array(all)).as_bytes());
    }
    let mut status = ExitCode::SUCCESS;
    for path in paths {
        match Mmap::open(path) {
            Ok(map) => {
                use std::fmt::Write as _;
                let mut out = String::new();
                let _ = writeln!(
                    out,
                    "{path}: {}, {} bytes",
                    detect::describe(&map),
                    map.len()
                );
                let bitstream = turbonop_bitcode::is_bitcode(&map)
                    || [b"DIAG", b"RMRK", b"CPCH"]
                        .iter()
                        .any(|m| map.starts_with(*m));
                if bitstream {
                    for line in bitcode_details(&map) {
                        let _ = writeln!(out, "  {line}");
                    }
                } else if turbonop_java::is_class(&map) {
                    for line in class_details(&map) {
                        let _ = writeln!(out, "  {line}");
                    }
                } else if let Ok(pe) = turbonop_pe_image::ImageFile::parse(&map) {
                    for line in pe_details(&pe) {
                        let _ = writeln!(out, "  {line}");
                    }
                } else if let Ok(m) = turbonop_macho::MachO::parse(&map) {
                    // (An object has none of these.)
                    if let Ok(image) = turbonop_macho_image::ImageFile::new(m) {
                        for line in macho_details(&image) {
                            let _ = writeln!(out, "  {line}");
                        }
                    }
                } else if let Ok(e) = turbonop_elf::Elf::parse(&map) {
                    // (An object has no program headers.)
                    let parsed = turbonop_elf_image::ImageFile::from_elf(e);
                    let (e, image) = match &parsed {
                        Ok(image) => (image.elf(), Some(image)),
                        Err(object) => (object, None),
                    };
                    for line in elf_details(e, image) {
                        let _ = writeln!(out, "  {line}");
                    }
                } else if let Ok(m) = turbonop_wasm::Module::parse(&map) {
                    for line in wasm_details(&m) {
                        let _ = writeln!(out, "  {line}");
                    }
                } else if turbonop_dex::header::is_dex(&map) {
                    for line in dex_details(&map) {
                        let _ = writeln!(out, "  {line}");
                    }
                } else if let Ok(o) = turbonop_coff_object::ltcg::LtcgObject::parse(&map) {
                    for line in ltcg_details(&o) {
                        let _ = writeln!(out, "  {line}");
                    }
                } else if let Ok(o) = turbonop_coff_object::ObjectFile::parse(&map) {
                    for line in coff_details(&o) {
                        let _ = writeln!(out, "  {line}");
                    }
                } else if let Ok(a) = turbonop_zip::Archive::parse(&map) {
                    for line in zip_details(a) {
                        let _ = writeln!(out, "  {line}");
                    }
                } else {
                    for line in legacy_details(&map) {
                        let _ = writeln!(out, "  {line}");
                    }
                }
                if !bitstream {
                    for line in embedded_bitcode(&map) {
                        let _ = writeln!(out, "  {line}");
                    }
                }
                if !out::printed(out.as_bytes()) {
                    status = ExitCode::FAILURE;
                }
            }
            Err(err) => {
                ereport!("hexcavator: {path}: {err}");
                status = ExitCode::FAILURE;
            }
        }
    }
    status
}
