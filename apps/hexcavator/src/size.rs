//! `hexcavator size`: what the bytes of an image are, by section (and COFF
//! group), library, and compiland, of any format; or, with `-d`, a
//! bloaty-style report by any data sources, optionally as a diff against a
//! base image.

use std::path::{Path, PathBuf};

use turbonop_explore::size::{
    self, Attributed, DataSource, DebugSource, Images, Noted, Overview, ReportRequest, SectionSize,
};
use turbonop_explore::{Error, Session};
use turbonop_program::maps::{Charge, Counting, Files};
use turbonop_size::custom::Config;
use turbonop_size::rollup::{self, Domain, SortBy};
use turbonop_size::sources::Source;

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::num;

pub(crate) const ABOUT: &str = "\
Attributes an image's bytes (PE, ELF, Mach-O, or WebAssembly) to sections
(and a PE image's COFF groups), libraries, and compilands, using its debug
information (a PDB, or DWARF), or a PE image's map (--map). With --by, or for
objects and libraries (archives), images whose debug information isn't
found, and images with a Unix linker's map: by data sources, as Google's
Bloaty reports them, every byte of the file and of memory labeled once.

With base images after `--`: what changed from them. Several images (and
several base images) make one report, summed; the inputfiles source tells
them apart. Bloaty's own option names do too: a command line for it works
here.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::value(
        &["by", "d"],
        "<sources>",
        "the data sources to report by, comma-separated, a level each: sections, \
         segments, groups, symbols, compileunits, libraries, inputfiles, ... (--list-sources lists them)",
    )
    .repeated(),
    options::flag(
        &["list-sources"],
        "list the data sources, and what each is in each format, or in the file given (with \
         --config, its own too)",
    ),
    options::value(
        &["limit", "n", "top"],
        "<n>",
        "how many to list, of each level (default 20; 0: all)",
    ),
    options::value(
        &["min"],
        "<size>",
        "fold rows smaller than this into [N Others] too: bytes (512, 4k, 1M) or a \
         percentage of the rows beside it (0.5%)",
    ),
    options::value(
        &["sort", "s"],
        "<vm|file|both>",
        "by memory size, file size, or the larger (default: by what --domain shows)",
    ),
    options::value(
        &["domain"],
        "<vm|file|both>",
        "which sizes to show (default: both)",
    ),
    options::flag(
        &["stripped"],
        "as if the file were stripped: the bytes of its debug information and symbol tables \
         (ELF: .debug_*, .symtab; Mach-O: the debug map and local symbols; WebAssembly: .debug_* and name) aren't \
         counted, though they still name what is left (a base image's too)",
    ),
    options::flag(
        &["constants-by-use"],
        "of Java's and Android's bytecode: count each constant, string, and id as the class's, \
         method's, or field's that alone uses it, not as the constant pool's or the DEX file's \
         table's (the totals are the same)",
    ),
    options::JSON,
    options::flag(&["csv"], "as CSV"),
    options::flag(&["tsv"], "as tab-separated values"),
    options::DEBUG,
    options::ARCHIVE,
    options::value(
        &["map"],
        "<path>",
        "use the linker's map instead of debug information: MSVC's (link /MAP): groups, \
         and symbols attributed to their objects and libraries; lld's, GNU ld's, gold's, mold's, or ld64's (ELF, \
         Mach-O, WebAssembly): compileunits as the objects each input section came from, libraries as their archives",
    ),
    options::value(
        &["debug-file"],
        "<path>",
        "separate debug information for compileunits: a dSYM's DWARF file (found \
         next to a Mach-O image by default), an ELF debug file, or a WebAssembly module's source map (found next to \
         it, by its sourceMappingURL, by default)",
    ),
    options::value(
        &["source-map"],
        "<id>=<path>",
        "the source map of the module whose sourceMappingURL or path (as \
         given) is <id>",
    )
    .repeated(),
    options::BASE_DEBUG,
    options::value(&["base-map"], "<path>", "the base image's map"),
    options::value(
        &["base-debug-file"],
        "<path>",
        "the base image's --debug-file",
    ),
    options::value(
        &["source-filter"],
        "<regex>",
        "only regions some label of which matches; the rest are counted as \
         omitted",
    ),
    options::value(
        &["config", "c"],
        "<path>",
        "a Bloaty config file (protobuf text): custom_data_source (labels of a \
         base source rewritten by regular expressions), data_source, source_filter, filename, base_filename",
    ),
    options::value(
        &["config-text"],
        "<text>",
        "what a config file would say, itself: with --config, added to that file's",
    )
    .repeated(),
    options::value(
        &["demangle", "C"],
        "<none|short|full>",
        "the symbols source's names",
    ),
    options::flag(
        &["table"],
        "as JSON, the sizes of each distinct section, COFF group, object, library, and symbol \
         (and mangled name), at once: any grouping of them is their rows summed (with --by, of those sources)",
    ),
    options::flag(
        &["mangled"],
        "as JSON, each symbol's shown name and its mangled one",
    ),
    options::flag(
        &["addresses"],
        "as JSON, where each symbol is, by the names a report gives them (those --by's sources give)",
    ),
    options::flag(
        &["sizebench"],
        "SizeBench's view instead, one fact per line, sorted",
    ),
    options::value(
        &["debug-vmaddr"],
        "<address>",
        "what each source says about an address (any number)",
    )
    .repeated(),
    options::value(
        &["debug-fileoff"],
        "<offset>",
        "what each source says about a file offset (any number)",
    )
    .repeated(),
    options::flag(
        &["raw-map", "v", "vv", "vvv"],
        "dump the maps after the report",
    ),
    options::flag(&["wide", "w"], "labels in full (as they always are here)"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Pretty,
    Csv,
    Tsv,
    Json,
}

/// What is asked for.
struct Asked {
    image: Given,
    /// More images, summed with the first.
    more: Vec<PathBuf>,
    base: Option<Given>,
    /// More base images, likewise.
    more_bases: Vec<PathBuf>,
    source_maps: Vec<(String, PathBuf)>,
    /// `--stripped`: the file as if stripped (see `turbonop_size::strip`).
    stripped: bool,
    /// `--constants-by-use`: whose a file of bytecode's constants are.
    constants: Charge,
    /// By what (nothing: the overview).
    sources: Vec<DataSource>,
    /// Whether `--by` gave them.
    sources_given: bool,
    filter: Option<regex::Regex>,
    rows: rollup::Options,
    format: Format,
    sizebench: bool,
    /// `--mangled`: each symbol's shown name and its mangled one.
    mangled: bool,
    /// `--addresses`: where each symbol is.
    addresses: bool,
    /// `--table`: every source's labels at once, for a viewer to group.
    table: bool,
    /// Addresses (in memory, then in the file) to explain, as bloaty's
    /// `--debug-vmaddr` and `--debug-fileoff`.
    debug_vm: Vec<u64>,
    debug_file_offsets: Vec<u64>,
    /// Dump the maps before the report (`--raw-map`, `-v`).
    raw_map: bool,
}

/// An image, and what is given for it.
struct Given {
    image: PathBuf,
    debug: Option<PathBuf>,
    map: Option<PathBuf>,
    debug_file: Option<PathBuf>,
}

impl Given {
    fn files(&self) -> Files<'_> {
        Files {
            image: &self.image,
            debug: self.debug.as_deref(),
            map: self.map.as_deref(),
            debug_file: self.debug_file.as_deref(),
            archives: &[],
        }
    }
}

impl Asked {
    fn images(&self) -> Images<'_> {
        Images {
            image: self.image.files(),
            base: self.base.as_ref().map(Given::files),
            more: &self.more,
            more_bases: &self.more_bases,
            source_maps: &self.source_maps,
            counting: Counting {
                stripped: self.stripped,
                constants: self.constants,
            },
        }
    }

    /// Whether what the sources say of addresses is asked for too.
    fn debugging(&self) -> bool {
        !self.debug_vm.is_empty() || !self.debug_file_offsets.is_empty() || self.raw_map
    }
}

/// An address given on the command line: hex with `0x`, else decimal.
fn address(s: &str) -> Result<u64, String> {
    let parsed = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => s.parse(),
    };
    parsed.map_err(|_| format!("not an address: {s}"))
}

/// What the config file, if any, and what is given as one's text say.
fn configuration(args: &Arguments) -> Result<Config, Error> {
    let file = args.path("config");
    size::configuration(file.as_deref(), args.values("config-text"))
}

/// `--list-sources`.
fn list_sources(args: &Arguments, session: &Session) -> Result<String, options::Failure> {
    // (Of a file, in its format's terms, if it has one format: a universal
    // file or an archive has none of its own.)
    let format = match args.rest.first() {
        None => None,
        Some(file) => match size::format_of(Path::new(file), session) {
            None if !Path::new(file).is_file() => {
                return Err(options::Failure::Failed(format!("{file}: no such file")));
            }
            format => format,
        },
    };
    let config = configuration(args)?;
    let of_assembly = (args.rest.first()).is_some_and(|f| size::is_assembly(Path::new(f)));
    let found = if of_assembly {
        size::assembly_sources(&config)
    } else {
        size::sources(&config, format)
    };
    if args.has("json") {
        return Ok(line_of_json(found)?);
    }
    let built_in = found.sources.iter();
    let mut lines: Vec<String> = built_in
        .map(|s| {
            let what = match s.available {
                Some(false) => format!("({})", s.description),
                _ => s.description.to_string(),
            };
            let what = options::wrapped(&what, 14, 80);
            let mut out = format!("{:<13} {}", s.name, what.trim_start());
            // (Formats it is the same in, together.)
            let mut said: Vec<(&str, Vec<&str>)> = Vec::new();
            for f in &s.formats {
                match said.iter_mut().find(|(what, _)| *what == f.description) {
                    Some((_, of)) => of.push(f.format),
                    None => said.push((f.description, vec![f.format])),
                }
            }
            for (what, of) in said {
                let of = match of.len() {
                    4 => "every format".to_string(),
                    _ => of.join(", "),
                };
                let line = options::wrapped(&format!("{of}: {what}"), 16, 80);
                out.push_str(&line);
            }
            out
        })
        .collect();
    lines.extend(found.custom.iter().map(|s| {
        let rules = match s.rewrites.len() {
            1 => "1 rule".to_string(),
            n => format!("{n} rules"),
        };
        format!("{:<13} {}, rewritten by {rules}\n", s.name, s.base)
    }));
    Ok(lines.concat())
}

/// What `args` ask for, of `images`.
fn asked(args: &Arguments, images: &[String]) -> Result<Asked, options::Failure> {
    let config = configuration(args)?;
    let source_maps = args.source_maps()?;
    choices(args, images, source_maps, &config).map_err(options::misused)
}

/// [`asked`], with what the config file, if any, says.
fn choices(
    args: &Arguments,
    images: &[String],
    source_maps: Vec<(String, PathBuf)>,
    config: &Config,
) -> Result<Asked, String> {
    let rows: usize = match args.value("limit") {
        None => 20,
        Some(n) => match n.parse() {
            Ok(0) => usize::MAX,
            Ok(n) => n,
            Err(_) => return Err(format!("--limit needs a number, not '{n}'")),
        },
    };
    let min = match args.value("min") {
        None => rollup::Threshold::None,
        Some(m) => rollup::Threshold::parse(m).ok_or_else(|| {
            format!("--min needs a size (512, 4k) or a percentage (0.5%), not '{m}'")
        })?,
    };
    let sort_by = match args.value("sort") {
        None => None,
        Some("both") => Some(SortBy::Both),
        Some("vm") => Some(SortBy::Vm),
        Some("file") => Some(SortBy::File),
        Some(other) => return Err(format!("--sort needs vm, file, or both, not '{other}'")),
    };
    let domain = match args.value("domain") {
        None | Some("both") => Domain::Both,
        Some("vm") => Domain::Vm,
        Some("file") => Domain::File,
        Some(other) => return Err(format!("--domain needs vm, file, or both, not '{other}'")),
    };
    let format = if args.has("json") {
        Format::Json
    } else if args.has("csv") {
        Format::Csv
    } else if args.has("tsv") {
        Format::Tsv
    } else {
        Format::Pretty
    };
    let addresses = |name: &str| {
        args.values(name)
            .map(address)
            .collect::<Result<Vec<u64>, _>>()
    };
    let (debug_vm, debug_file_offsets) = (addresses("debug-vmaddr")?, addresses("debug-fileoff")?);
    let (raw_map, sizebench) = (args.has("raw-map"), args.has("sizebench"));
    let mut raw_sources: Vec<String> = args
        .values("by")
        .flat_map(|v| v.split(','))
        .filter(|n| !n.is_empty())
        .map(String::from)
        .collect();
    let sources_given = args.has("by");
    let mut source_filter = args.text("source-filter");
    let mut paths = images.iter().map(PathBuf::from);
    let (mut image, mut more) = (paths.next(), paths.collect::<Vec<_>>());
    let mut bases = args.base.iter().map(PathBuf::from);
    let (mut base, mut more_bases) = (bases.next(), bases.collect::<Vec<_>>());
    // A config file gives what the command line doesn't.
    if raw_sources.is_empty() {
        raw_sources.clone_from(&config.data_sources);
    }
    if source_filter.is_none() {
        source_filter.clone_from(&config.source_filter);
    }
    if image.is_none() {
        image = config.filenames.first().map(PathBuf::from);
        more.extend(config.filenames.iter().skip(1).map(PathBuf::from));
    }
    if base.is_none() {
        base = config.base_filenames.first().map(PathBuf::from);
        more_bases.extend(config.base_filenames.iter().skip(1).map(PathBuf::from));
    }
    // -C picks the symbols source's names.
    if let Some(mode) = args.value("demangle") {
        let symbols = match mode {
            "none" => "rawsymbols",
            "short" => "symbols",
            "full" => "fullsymbols",
            other => {
                return Err(format!(
                    "--demangle needs none, short, or full, not '{other}'"
                ));
            }
        };
        for s in &mut raw_sources {
            if s == "symbols" || s == "shortsymbols" {
                symbols.clone_into(s);
            }
        }
    }
    let several = !more.is_empty() || !more_bases.is_empty();
    if several && sizebench {
        return Err("--sizebench takes one image".into());
    }
    let mut sources: Vec<DataSource> = Vec::new();
    for name in &raw_sources {
        let custom = || config.custom_sources.iter().find(|c| &c.name == name);
        let (source, custom) = match (Source::parse(name), custom()) {
            (Some(source), _) => (source, None),
            (None, Some(custom)) => (custom.base, Some(custom.clone())),
            (None, None) => {
                return Err(format!(
                    "unknown data source '{name}' (hexcavator size --list-sources lists them)"
                ));
            }
        };
        sources.push(DataSource {
            name: name.clone(),
            source,
            custom,
        });
    }
    // A diff is by data sources (sections, unless given); so are several
    // images, and what isn't text: the overview is only that.
    let debugging = !debug_vm.is_empty() || !debug_file_offsets.is_empty() || raw_map;
    let structured = ["json", "csv", "tsv"].iter().any(|f| args.has(f));
    let overview = !structured && source_filter.is_none();
    if (base.is_some() || several || debugging || !overview) && !sizebench && sources.is_empty() {
        sources.push(Source::Sections.into());
    }
    let constants = match args.has("constants-by-use") {
        true => Charge::ToUsers,
        false => Charge::ToTables,
    };
    // (Of classes and what they have: the overview has only the first.)
    if constants == Charge::ToUsers && sources.is_empty() {
        sources.extend([Source::CompileUnits.into(), Source::Symbols.into()]);
    }
    let filter = source_filter
        .map(|f| regex::Regex::new(&f).map_err(|e| format!("--source-filter: {e}")))
        .transpose()?;
    Ok(Asked {
        image: Given {
            image: image.ok_or("no image given")?,
            debug: args.path("debug"),
            map: args.path("map"),
            debug_file: args.path("debug-file"),
        },
        more,
        base: base.map(|image| Given {
            image,
            debug: args.path("base-debug"),
            map: args.path("base-map"),
            debug_file: args.path("base-debug-file"),
        }),
        more_bases,
        source_maps,
        stripped: args.has("stripped"),
        constants,
        sources,
        sources_given,
        filter,
        rows: rollup::Options {
            max_rows: rows,
            min,
            sort_by: sort_by.unwrap_or(domain.sort_by()),
            domain,
        },
        format,
        sizebench,
        mangled: args.has("mangled"),
        addresses: args.has("addresses"),
        table: args.has("table"),
        debug_vm,
        debug_file_offsets,
        raw_map,
    })
}

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    if args.has("list-sources") {
        return Ok(crate::out::print(list_sources(args, session)?.as_bytes()));
    }
    let asked = asked(args, &args.rest)?;
    let images = asked.images();
    let text = if asked.table {
        // (Only sources of --by: they are apart from a viewer's others,
        // being costly.)
        let sources = match asked.sources_given {
            true => &asked.sources[..],
            false => &[],
        };
        let table = said(size::table(
            session,
            &images,
            sources,
            asked.filter.as_ref(),
        )?);
        line_of_json(table)?
    } else if asked.mangled {
        line_of_json(said(size::mangled_names(session, &images)?))?
    } else if asked.addresses {
        line_of_json(said(size::addresses(session, &images, &asked.sources)?))?
    } else if !asked.sources.is_empty() {
        report(session, &asked, &asked.sources)?
    } else if asked.sizebench {
        let mut lines = size::sizebench(session, &images.image)?;
        lines.push(String::new());
        lines.join("\n")
    } else {
        // By sections, libraries, and compilands; or by sections alone,
        // when nothing says more.
        match overview(session, &images.image)? {
            Some(found) => {
                crate::out::notes(&found.notes);
                tables(&found, &images.image, asked.rows.max_rows)
            }
            None => report(session, &asked, &[Source::Sections.into()])?,
        }
    };
    Ok(crate::out::print(text.as_bytes()))
}

/// `found`, what is to be said of it said.
fn said<T>(found: Noted<T>) -> Noted<T> {
    crate::out::notes(&found.notes);
    found
}

fn line_of_json(response: impl serde::Serialize) -> Result<String, String> {
    let answer = turbonop_explore::Answer::new(response);
    let mut text = serde_json::to_string(&answer).map_err(|e| e.to_string())?;
    text.push('\n');
    Ok(text)
}

/// [`size::overview`], or none for an image without debug information
/// (if none was given for it), saying so.
fn overview(session: &Session, files: &Files<'_>) -> Result<Option<Overview>, Error> {
    let given = files.debug.or(files.debug_file).is_some();
    match size::overview(session, files) {
        Err(Error::Program(e @ turbonop_program::Error::NoDebug { .. })) if !given => {
            ereport!("hexcavator size: {e}: reporting by sections (give it with --debug)");
            Ok(None)
        }
        found => found,
    }
}

/// The report of `asked` by `sources`, after what they say of the
/// addresses asked about, and their maps, if those are (of the first
/// image).
fn report(
    session: &Session,
    asked: &Asked,
    sources: &[DataSource],
) -> Result<String, options::Failure> {
    let images = asked.images();
    let Noted {
        answer: report,
        notes,
    } = said(size::report(
        session,
        &ReportRequest {
            images,
            sources,
            filter: asked.filter.as_ref(),
            rows: asked.rows,
        },
    )?);
    let mut text = String::new();
    if asked.debugging() {
        let maps = size::maps(session, &images, sources)?;
        explain(&maps, sources, asked, &mut text);
    }
    text.push_str(&match asked.format {
        Format::Pretty => report.pretty(&asked.rows),
        Format::Csv => report.csv(false),
        Format::Tsv => report.csv(true),
        Format::Json => line_of_json(Noted {
            answer: size::Rows(report),
            notes,
        })?,
    });
    Ok(text)
}

/// bloaty's `--debug-vmaddr`, `--debug-fileoff`, and `--raw-map`: each
/// source's label at each address asked about, then (if asked) every map's
/// ranges.
fn explain(
    maps: &turbonop_size::sources::Maps,
    data_sources: &[DataSource],
    asked: &Asked,
    out: &mut String,
) {
    use std::fmt::Write as _;
    let name = |l| maps.labels.name(l);
    let mut sources: Vec<(&str, &turbonop_size::rangemap::DualMap)> = vec![("[base]", &maps.base)];
    let names = data_sources.iter().map(|s| s.name.as_str());
    sources.extend(names.zip(maps.sources.iter().map(|(_, m)| m)));
    for (domain, list) in [
        ("VM address", &asked.debug_vm),
        ("file offset", &asked.debug_file_offsets),
    ] {
        for &addr in list {
            let _ = writeln!(out, "{domain} {addr:#x}:");
            for (source, m) in &sources {
                let map = if domain == "VM address" {
                    &m.vm
                } else {
                    &m.file
                };
                match map.get(addr) {
                    Some(e) => {
                        let _ = writeln!(
                            out,
                            "  {source:<14} [{:#x}, {:#x})  {}",
                            e.start,
                            e.end,
                            name(e.label)
                        );
                    }
                    None => {
                        let _ = writeln!(out, "  {source:<14} (nothing)");
                    }
                }
            }
        }
    }
    if asked.raw_map {
        for (source, m) in &sources {
            for (domain, map) in [("VM", &m.vm), ("file", &m.file)] {
                let _ = writeln!(out, "{source} {domain} map:");
                for e in map.iter() {
                    let _ = writeln!(
                        out,
                        "  [{:#010x}, {:#010x})  {}",
                        e.start,
                        e.end,
                        name(e.label)
                    );
                }
            }
        }
    }
    out.push('\n');
}

fn or_unknown(name: &str) -> &str {
    if name.is_empty() { "[unknown]" } else { name }
}

/// An image's sections (and COFF groups), and its `top` largest libraries
/// and compilands.
fn tables(found: &Overview, files: &Files<'_>, top: usize) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let (what, path) = match &found.debug {
        DebugSource::Pdb(path) => ("PDB", path),
        DebugSource::Dwarf(path) => ("Debug", path),
        DebugSource::Map(path) => ("Map", path),
        DebugSource::NativeAot(path) => (".NET runtime's tables (no debug information)", path),
        DebugSource::Archives(path) => ("Symbols (compared with the archives given)", path),
        DebugSource::DebugMap(path) => ("Debug map (its objects aren't found)", path),
    };
    let _ = writeln!(out, "{} ({})", files.image.display(), found.arch);
    let _ = writeln!(out, "{what}: {}\n", path.display());

    let _ = writeln!(
        out,
        "{:<32} {:>14} {:>14} {:>12}  What it holds",
        if found.attributed.of_groups {
            "Section / COFF group"
        } else {
            "Section"
        },
        "File size",
        "Memory size",
        "Padding"
    );
    for section in &found.sections {
        section_line(&mut out, format!("{:<32}", section.name), section);
        for group in &section.groups {
            section_line(&mut out, format!("  {:<30}", group.name), group);
        }
    }
    let total = found.total;
    let _ = writeln!(
        out,
        "{:<32} {:>14} {:>14}",
        "Total",
        num(total.file),
        num(total.vm)
    );

    for (what, one, all) in [
        ("Libraries", "Library", &found.libraries),
        ("Compilands", "Compiland", &found.compilands),
    ] {
        if all.is_empty() {
            let _ = writeln!(out, "\n{what}: not known");
        }
        let more = if all.len() > top {
            format!(", top {top}; --limit 0 lists all")
        } else {
            String::new()
        };
        if !all.is_empty() {
            let _ = writeln!(out, "\n{what}: {} (by file size{more})", all.len());
            let _ = writeln!(out, "{:>14} {:>14}  {one}", "File size", "Memory size");
        }
        for n in all.iter().take(top) {
            let _ = writeln!(
                out,
                "{:>14} {:>14}  {}{}",
                num(n.size.file),
                num(n.size.vm),
                or_unknown(&n.name),
                if n.likely { " (likely)" } else { "" }
            );
        }
    }

    let Attributed {
        size,
        of,
        of_groups,
    } = found.attributed;
    let _ = writeln!(
        out,
        "\nAttributed to compilands: {} of {} bytes in {} ({} of {} in memory)",
        num(size.file),
        num(of.file),
        if of_groups { "COFF groups" } else { "sections" },
        num(size.vm),
        num(of.vm)
    );
    out
}

fn section_line(out: &mut String, name: String, section: &SectionSize) {
    let line = format!(
        "{name} {:>14} {:>14} {:>12}  {}",
        num(section.size.file),
        num(section.size.vm),
        num(section.padding),
        section.description.unwrap_or("")
    );
    out.push_str(line.trim_end());
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        assert_eq!(num(0), "0");
        assert_eq!(num(999), "999");
        assert_eq!(num(1000), "1,000");
        assert_eq!(num(1_234_567), "1,234,567");
        assert_eq!(num(u64::MAX), "18,446,744,073,709,551,615");
    }

    /// The options of `size` given `args`.
    fn parse(args: &[&str]) -> Result<Asked, options::Failure> {
        let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
        let args = Arguments::parse(&args, OPTIONS, true)?;
        asked(&args, &args.rest)
    }

    fn sources(asked: &Asked) -> Vec<Source> {
        asked.sources.iter().map(|s| s.source).collect()
    }

    #[test]
    fn options_of_an_image() {
        let o = parse(&["-pdb", "x.pdb", "--limit", "5", "a.dll"]).unwrap();
        assert_eq!(o.image.image, PathBuf::from("a.dll"));
        assert_eq!(o.image.debug, Some(PathBuf::from("x.pdb")));
        assert_eq!(o.rows.max_rows, 5);
        assert!(!o.sizebench);
        let o = parse(&["a.dll", "--sizebench", "-n", "0"]).unwrap();
        assert!(o.sizebench);
        assert_eq!(o.rows.max_rows, usize::MAX);
        // Two images: summed (not with --sizebench).
        assert_eq!(
            parse(&["a.dll", "b.dll"]).unwrap().more,
            [PathBuf::from("b.dll")]
        );
        for wrong in [
            &[][..],
            &["--sizebench", "a.dll", "b.dll"],
            &["--limit", "x", "a.dll"],
            &["--debug"],
            &["--bogus", "a.dll"],
        ] {
            assert!(parse(wrong).is_err(), "{wrong:?}");
        }
    }

    /// A command line for Bloaty works.
    #[test]
    fn bloaty_options() {
        let o = parse(&["-d", "sections,symbols", "-d", "armembers", "a.dll"]).unwrap();
        assert_eq!(
            sources(&o),
            [Source::Sections, Source::Symbols, Source::ArMembers]
        );
        assert_eq!(o.rows.max_rows, 20);
        assert_eq!(o.format, Format::Pretty);
        let o = parse(&[
            "a.dll",
            "-n",
            "0",
            "-s",
            "vm",
            "--domain=file",
            "--csv",
            "-w",
            "-C",
            "full",
            "--",
            "b.dll",
        ])
        .unwrap();
        assert_eq!(o.rows.max_rows, usize::MAX);
        assert_eq!(o.rows.sort_by, SortBy::Vm);
        assert_eq!(o.rows.domain, Domain::File);
        assert_eq!(o.format, Format::Csv);
        assert_eq!(o.base.as_ref().unwrap().image, PathBuf::from("b.dll"));
        // Sorted by the sizes shown unless told otherwise, as bloaty does.
        for (domain, sort_by) in [
            ("vm", SortBy::Vm),
            ("file", SortBy::File),
            ("both", SortBy::Both),
        ] {
            let o = parse(&["--domain", domain, "a.dll"]).unwrap();
            assert_eq!(o.rows.sort_by, sort_by, "{domain}");
        }
        // A diff reports by sections unless told otherwise.
        assert_eq!(sources(&o), [Source::Sections]);
        let o = parse(&["a.o", "b.o", "--", "c.o", "d.o"]).unwrap();
        assert_eq!(o.more, [PathBuf::from("b.o")]);
        assert_eq!(o.more_bases, [PathBuf::from("d.o")]);
        assert_eq!(sources(&o), [Source::Sections]);
        for wrong in [
            &["-d", "bogus", "a.dll"][..],
            &["-s", "size", "a.dll"],
            &["--domain", "x", "a.dll"],
            &["a.dll", "--"],
        ] {
            assert!(parse(wrong).is_err(), "{wrong:?}");
        }
    }
}
