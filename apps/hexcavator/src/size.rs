//! `hexcavator size`: what the bytes of an image are, by section (and COFF
//! group), library, and compiland, of any format; or, with `-d`, a
//! bloaty-style report by any data sources, optionally as a diff against a
//! base image.

use crate::options::{self, Arguments, OptionSpec, Outcome};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use turbonop_image::{AnyImage, ImageView};
use turbonop_mmap::Mmap;
use turbonop_size::custom::{Config, CustomSource};
use turbonop_size::rollup::{self, Domain, Report, Rollup, SortBy};
use turbonop_size::sources::{self, Source};
use turbonop_size::{Model, NO_GROUP, Size, report, symbols};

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
    ),
    options::flag(&["list-sources"], "list the data sources"),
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
    options::JSON,
    options::flag(&["csv"], "as CSV"),
    options::flag(&["tsv"], "as tab-separated values"),
    options::DEBUG,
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
    ),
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
        &["sizebench"],
        "SizeBench's view instead, one fact per line, sorted",
    ),
    options::value(
        &["debug-vmaddr"],
        "<address>",
        "what each source says about an address (any number)",
    ),
    options::value(
        &["debug-fileoff"],
        "<offset>",
        "what each source says about a file offset (any number)",
    ),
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

#[derive(Clone)]
pub(crate) struct Options {
    pub(crate) image: PathBuf,
    /// More images, summed with the first (bloaty-style reports only).
    more: Vec<PathBuf>,
    /// More base images, likewise.
    more_bases: Vec<PathBuf>,
    pub(crate) pdb: Option<PathBuf>,
    sizebench: bool,
    /// bloaty mode: the sources (empty: not bloaty mode, unless `base`).
    sources: Vec<Source>,
    /// Each source's name, and for a custom source its definition (its
    /// entry in `sources` is its base).
    source_names: Vec<String>,
    customs: Vec<Option<CustomSource>>,
    source_filter: Option<regex::Regex>,
    pub(crate) base: Option<PathBuf>,
    pub(crate) base_pdb: Option<PathBuf>,
    pub(crate) map: Option<PathBuf>,
    pub(crate) base_map: Option<PathBuf>,
    pub(crate) debug_file: Option<PathBuf>,
    pub(crate) base_debug_file: Option<PathBuf>,
    /// `-source-map` pairs: a module's ID (its sourceMappingURL or path)
    /// and its source map.
    pub(crate) source_maps: Vec<(String, PathBuf)>,
    rows: usize,
    /// `-min`: rows smaller than this are Others too.
    min: rollup::Threshold,
    sort_by: SortBy,
    domain: Domain,
    format: Format,
    /// `-mangled`: each symbol's shown name and its mangled one.
    mangled: bool,
    /// `-stripped`: the file as if stripped (see `turbonop_size::strip`).
    pub(crate) stripped: bool,
    /// `-table`: every source's labels at once, for a viewer to group.
    table: bool,
    /// Whether `-d` was given (else the sources are a default's).
    sources_given: bool,
    /// Addresses (VM, then file offsets) to explain, as bloaty's
    /// `--debug-vmaddr` and `--debug-fileoff`.
    debug_vm: Vec<u64>,
    debug_file_offsets: Vec<u64>,
    /// Dump the maps after the report (`--raw-map`, `-v`).
    raw_map: bool,
}

/// An address given on the command line: hex with `0x`, else decimal.
fn address(s: &str) -> Result<u64, String> {
    let parsed = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => s.parse(),
    };
    parsed.map_err(|_| format!("not an address: {s}"))
}

/// What `args` ask for, of `images`.
pub(crate) fn asked(args: &Arguments, images: &[String]) -> Result<Options, options::Failure> {
    let mut config = Config::default();
    if let Some(path) = args.value("config") {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        config = turbonop_size::custom::parse_config(&text).map_err(|e| format!("{path}: {e}"))?;
    }
    choices(args, images, &config).map_err(options::misused)
}

/// [`asked`], with what the config file, if any, says.
fn choices(args: &Arguments, images: &[String], config: &Config) -> Result<Options, String> {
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
    let mut source_maps = Vec::new();
    for v in args.values("source-map") {
        let (id, path) = v
            .split_once('=')
            .ok_or(format!("--source-map needs <id>=<path>, not '{v}'"))?;
        source_maps.push((id.to_string(), PathBuf::from(path)));
    }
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
    let mut sources = Vec::new();
    let mut source_names = Vec::new();
    let mut customs = Vec::new();
    for name in &raw_sources {
        if let Some(s) = Source::parse(name) {
            sources.push(s);
            customs.push(None);
        } else if let Some(c) = config.custom_sources.iter().find(|c| &c.name == name) {
            sources.push(c.base);
            customs.push(Some(c.clone()));
        } else {
            return Err(format!(
                "unknown data source '{name}' (hexcavator size --list-sources lists them)"
            ));
        }
        source_names.push(name.clone());
    }
    // A diff is by data sources (sections, unless given); so are several
    // images.
    let debugging = !debug_vm.is_empty() || !debug_file_offsets.is_empty() || raw_map;
    if (base.is_some() || several || debugging) && sources.is_empty() {
        sources.push(Source::Sections);
        source_names.push("sections".into());
        customs.push(None);
    }
    let source_filter = source_filter
        .map(|f| regex::Regex::new(&f).map_err(|e| format!("--source-filter: {e}")))
        .transpose()?;
    let image = image.ok_or("no image given")?;
    Ok(Options {
        image,
        more,
        more_bases,
        pdb: args.path("debug"),
        sizebench,
        sources,
        source_names,
        customs,
        source_filter,
        base,
        base_pdb: args.path("base-debug"),
        map: args.path("map"),
        base_map: args.path("base-map"),
        debug_file: args.path("debug-file"),
        base_debug_file: args.path("base-debug-file"),
        source_maps,
        rows,
        min,
        sort_by: sort_by.unwrap_or(domain.sort_by()),
        domain,
        format,
        mangled: args.has("mangled"),
        stripped: args.has("stripped"),
        table: args.has("table"),
        sources_given,
        debug_vm,
        debug_file_offsets,
        raw_map,
    })
}

/// `-table`: `{"columns": [source names], "strings": [labels], "rows":
/// [[label index per column..., file, vm]], "file", "vm"}`, the rows those
/// of [`turbonop_size::rollup::table`] by the sections, groups,
/// compileunits, libraries, and symbols sources (and rawsymbols, where
/// names are mangled: not PE's). A label a source doesn't give is
/// `[None]`.
///
/// With a base (`-- <base>`), a diff's: `"diff": true`, each row a set of
/// labels either build has, `[label index..., file change, vm change, base
/// file, base vm]`, every one (the unchanged too, whose base sizes its
/// groups' need), and the totals' changes and base sizes (`"old_file"`,
/// `"old_vm"`).
fn size_table(options: &Options, slice: turbonop_macho::SliceChoice) -> Result<String, String> {
    let path = &options.image;
    let data = Mmap::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let pe = data.starts_with(b"MZ") || is_object_input(&data);
    let mut sources = vec![
        Source::Sections,
        Source::Groups,
        Source::CompileUnits,
        Source::Libraries,
        Source::Symbols,
    ];
    if !pe {
        sources.push(Source::RawSymbols);
    }
    // (-d names others: the table of those, as the Symbols page's Source
    // grouping asks for apart, it being costly.)
    if options.sources_given && !options.sources.is_empty() {
        sources.clone_from(&options.sources);
    }
    drop(data);
    // Each build's rows: their labels by name (the two builds' labels are
    // matched by name), and their sizes.
    type Rows = Vec<(Vec<String>, i64, i64)>;
    let rows_of = |path: &Path,
                   pdb: Option<&Path>,
                   map: Option<&Path>,
                   debug: Option<&Path>|
     -> Result<Rows, String> {
        let maps = maps_of(path, pdb, map, debug, &sources, options.stripped, slice)?;
        Ok(turbonop_size::rollup::table(&maps)
            .into_iter()
            .map(|(labels, f, v)| {
                let names = labels
                    .iter()
                    .map(|l| {
                        l.map_or_else(|| "[None]".to_string(), |l| maps.labels.name(l).to_string())
                    })
                    .collect();
                (names, f, v)
            })
            .collect())
    };
    let base = options.base.as_deref();
    // (Both builds at once: each is read apart.)
    let (rows, old) = std::thread::scope(|scope| {
        let old = base.map(|b| {
            scope.spawn(|| {
                rows_of(
                    b,
                    options.base_pdb.as_deref(),
                    options.base_map.as_deref(),
                    options.base_debug_file.as_deref(),
                )
            })
        });
        let rows = rows_of(
            path,
            options.pdb.as_deref(),
            options.map.as_deref(),
            options.debug_file.as_deref(),
        );
        let old = old.map(|h| {
            h.join()
                .unwrap_or_else(|_| Err("reading the base failed".into()))
        });
        (rows, old)
    });
    let rows = rows?;
    let old = old.transpose()?;
    // The labels used, each once, in the order first used; [None] first.
    let mut strings: Vec<String> = vec!["[None]".to_string()];
    let mut index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    index.insert("[None]".to_string(), 0);
    let mut out = String::with_capacity(rows.len() * 48);
    out.push_str("{\"columns\":");
    out.push_str(
        &serde_json::to_string(&sources.iter().map(|s| s.name()).collect::<Vec<_>>())
            .unwrap_or_default(),
    );
    if old.is_some() {
        out.push_str(",\"diff\":true");
    }
    out.push_str(",\"rows\":[");
    let mut first = true;
    let mut row = |out: &mut String, labels: &[String], nums: &[i64]| {
        if !first {
            out.push(',');
        }
        first = false;
        out.push('[');
        for l in labels {
            let i = match index.get(l) {
                Some(&i) => i,
                None => {
                    strings.push(l.clone());
                    index.insert(l.clone(), strings.len() - 1);
                    strings.len() - 1
                }
            };
            out.push_str(&i.to_string());
            out.push(',');
        }
        for (k, n) in nums.iter().enumerate() {
            if k > 0 {
                out.push(',');
            }
            out.push_str(&n.to_string());
        }
        out.push(']');
    };
    let (mut file, mut vm, mut old_file, mut old_vm) = (0i64, 0i64, 0i64, 0i64);
    match &old {
        None => {
            for (labels, f, v) in &rows {
                row(&mut out, labels, &[*f, *v]);
                file += f;
                vm += v;
            }
        }
        Some(old) => {
            // Every set of labels either build has: the change, then the
            // base's sizes.
            let mut before: std::collections::HashMap<&[String], (i64, i64)> =
                std::collections::HashMap::with_capacity(old.len());
            for (labels, f, v) in old {
                let e = before.entry(labels.as_slice()).or_default();
                e.0 += f;
                e.1 += v;
            }
            let mut now: std::collections::HashMap<&[String], (i64, i64)> =
                std::collections::HashMap::with_capacity(rows.len());
            for (labels, f, v) in &rows {
                let e = now.entry(labels.as_slice()).or_default();
                e.0 += f;
                e.1 += v;
            }
            for (labels, _, _) in &rows {
                let Some(&(nf, nv)) = now.get(labels.as_slice()) else {
                    continue;
                };
                // (Once per set of labels.)
                now.remove(labels.as_slice());
                let (of, ov) = before.remove(labels.as_slice()).unwrap_or((0, 0));

                row(&mut out, labels, &[nf - of, nv - ov, of, ov]);
                file += nf - of;
                vm += nv - ov;
                old_file += of;
                old_vm += ov;
            }
            // What only the base has: removed.
            for (labels, _, _) in old {
                if let Some((of, ov)) = before.remove(labels.as_slice()) {
                    row(&mut out, labels, &[-of, -ov, of, ov]);
                    file -= of;
                    vm -= ov;
                    old_file += of;
                    old_vm += ov;
                }
            }
        }
    }
    out.push_str("],\"strings\":");
    out.push_str(&serde_json::to_string(&strings).unwrap_or_default());
    out.push_str(&format!(",\"file\":{file},\"vm\":{vm}"));
    if old.is_some() {
        out.push_str(&format!(",\"old_file\":{old_file},\"old_vm\":{old_vm}"));
    }
    out.push_str("}\n");
    Ok(out)
}

/// `-mangled`: as JSON, each symbol whose shown name (the `symbols`
/// source's: demangled, shortened) isn't its mangled one, with that:
/// `{"names": [{"name", "mangled"}]}`, a name once (its first symbol's).
/// For ELF, Mach-O, and WebAssembly, the `symbols` and `rawsymbols`
/// sources' labels where they start together; for a PE image, the
/// decorated public symbol at each function's or datum's address.
fn mangled_names(options: &Options, slice: turbonop_macho::SliceChoice) -> Result<String, String> {
    use std::collections::HashMap;
    let path = &options.image;
    let data = Mmap::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut pairs: Vec<(String, String)> = Vec::new();
    if data.starts_with(b"MZ") {
        let opened = turbonop_program::Opened::open_with(path, options.pdb.as_deref(), slice)?;
        let program = opened.program()?;
        let mut decorated: HashMap<u64, String> = HashMap::new();
        if let Ok(list) = program.debug.symbols() {
            for s in list {
                if s.kind == turbonop_debuginfo::SymbolKind::Public
                    && (s.name.starts_with('?')
                        || s.name.starts_with('_')
                        || s.name.starts_with('@'))
                {
                    decorated.entry(s.addr).or_insert(s.name);
                }
            }
        }
        for s in program.symbols()? {
            if let Some(d) = decorated.get(&s.addr)
                && *d != s.name
            {
                pairs.push((s.name.clone(), d.clone()));
            }
        }
    } else {
        let maps = maps_of(
            path,
            None,
            None,
            options.debug_file.as_deref(),
            &[Source::Symbols, Source::RawSymbols],
            false,
            slice,
        )?;
        let shown = &maps.sources[0].1.vm;
        let raw = &maps.sources[1].1.vm;
        let mut at: HashMap<u64, turbonop_size::rangemap::Label> = HashMap::new();
        for e in shown.iter() {
            at.entry(e.start).or_insert(e.label);
        }
        for e in raw.iter() {
            if let Some(&l) = at.get(&e.start) {
                let (name, mangled) = (maps.labels.name(l), maps.labels.name(e.label));
                if name != mangled && !mangled.starts_with('[') {
                    pairs.push((name.to_string(), mangled.to_string()));
                }
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    pairs.retain(|(n, _)| seen.insert(n.clone()));
    let names: Vec<serde_json::Value> = pairs
        .iter()
        .map(|(n, m)| serde_json::json!({ "name": n, "mangled": m }))
        .collect();
    let mut out = serde_json::to_string(&serde_json::json!({ "names": names })).unwrap_or_default();
    out.push('\n');
    Ok(out)
}

pub(crate) fn run(args: &Arguments, slice: turbonop_macho::SliceChoice) -> Outcome {
    if args.has("list-sources") {
        let text: String = Source::ALL
            .iter()
            .map(|s| format!("{:<15} {}\n", s.name(), s.description()))
            .collect();
        return Ok(crate::out::print(text.as_bytes()));
    }
    analyze(&asked(args, &args.rest)?, slice)?;
    Ok(ExitCode::SUCCESS)
}

/// The rollup of one image by `sources`, loading its PDB if a source
/// needs it.
/// The size model and symbols from a linker map.
fn map_model(
    image: &AnyImage<'_>,
    map_path: &Path,
) -> Result<(Model, Vec<turbonop_size::symbols::Symbol>), String> {
    let text = std::fs::read(map_path).map_err(|e| format!("{}: {e}", map_path.display()))?;
    let map = turbonop_linkmap::parse(&String::from_utf8_lossy(&text));
    if map.groups.is_empty() {
        return Err(format!(
            "{}: not a linker map (no COFF groups)",
            map_path.display()
        ));
    }
    turbonop_size::map::model(image, &map).map_err(|e| format!("{}: {e}", map_path.display()))
}

fn rollup_of(
    path: &Path,
    pdb: Option<&Path>,
    map: Option<&Path>,
    debug_file: Option<&Path>,
    options: &Options,
    slice: turbonop_macho::SliceChoice,
) -> Result<Rollup, String> {
    let maps = maps_of(
        path,
        pdb,
        map,
        debug_file,
        &options.sources,
        options.stripped,
        slice,
    )?;
    Ok(finish_rollup(
        maps,
        &options.customs,
        options.source_filter.as_ref(),
    ))
}

/// Rewrites custom sources' labels, then rolls up (filtered).
fn finish_rollup(
    maps: std::sync::Arc<turbonop_size::sources::Maps>,
    customs: &[Option<CustomSource>],
    filter: Option<&regex::Regex>,
) -> Rollup {
    let maps = customized(maps, customs);
    let rollup = Rollup::filtered(&maps, filter);
    crate::out::dispose(maps);
    rollup
}

/// `maps` with custom sources' labels rewritten (a copy, if there are any:
/// the maps may be kept).
fn customized(
    maps: std::sync::Arc<turbonop_size::sources::Maps>,
    customs: &[Option<CustomSource>],
) -> std::sync::Arc<turbonop_size::sources::Maps> {
    if customs.iter().all(Option::is_none) {
        return maps;
    }
    let mut maps = std::sync::Arc::unwrap_or_clone(maps);
    for (i, c) in customs.iter().enumerate() {
        if let Some(c) = c {
            c.apply(&mut maps, i);
        }
    }
    std::sync::Arc::new(maps)
}

/// The maps of `sources` for the image at `path` (with the files given
/// for it), as if stripped if `stripped`: kept in memory, if what is built
/// is (`hexcavator serve`), until the files change. (A PDB found, not given, is
/// the image's: the image changes when it is relinked.)
pub(crate) fn maps_of(
    path: &Path,
    pdb: Option<&Path>,
    map: Option<&Path>,
    debug_file: Option<&Path>,
    sources: &[Source],
    stripped: bool,
    slice: turbonop_macho::SliceChoice,
) -> Result<std::sync::Arc<turbonop_size::sources::Maps>, String> {
    let mut files = vec![path];
    files.extend(pdb);
    files.extend(map);
    files.extend(debug_file);
    let what = format!(
        "size maps {sources:?} pdb={} map={} debug={}",
        pdb.is_some(),
        map.is_some(),
        debug_file.is_some()
    );
    if stripped {
        // (The whole file's maps, kept too, less what a strip removes.)
        return turbonop_program::cache::remember(
            &files,
            slice,
            &format!("{what} stripped"),
            || {
                let whole = maps_of(path, pdb, map, debug_file, sources, false, slice)?;
                let data = Mmap::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
                let mut maps = std::sync::Arc::unwrap_or_clone(whole);
                maps.strip(&turbonop_size::strip::ranges(&data));
                Ok(maps)
            },
        );
    }
    turbonop_program::cache::remember(&files, slice, &what, || {
        // (Crates are full symbols, relabeled.)
        let built = turbonop_size::sources::built_as(sources);
        let mut maps = build_maps(path, pdb, map, debug_file, &built, slice)?;
        turbonop_size::sources::label_crates(&mut maps, sources);
        Ok(maps)
    })
}

fn build_maps(
    path: &Path,
    pdb: Option<&Path>,
    map: Option<&Path>,
    debug_file: Option<&Path>,
    sources: &[Source],
    slice: turbonop_macho::SliceChoice,
) -> Result<turbonop_size::sources::Maps, String> {
    let show = |p: &Path| p.display().to_string();
    let image_map = Mmap::open(path).map_err(|e| format!("{}: {e}", show(path)))?;
    // (-pdb and -debug name an ELF, Mach-O, or WebAssembly file's DWARF
    // too, as -debug-file does.)
    let debug_file = debug_file.or(pdb);
    // The input as given, as bloaty names it (inputfiles, and armembers
    // outside an archive).
    let file_name = show(path);
    // WebAssembly modules: bloaty's sources for them.
    if turbonop_size::wasm::is_wasm_input(&image_map) {
        let source_map = if sources
            .iter()
            .any(|s| matches!(s, Source::CompileUnits | Source::Inlines))
        {
            wasm_source_map(path, &image_map, debug_file)?
        } else {
            None
        };
        let mut maps = turbonop_size::wasm::maps_with_source_map(
            &image_map,
            &file_name,
            sources,
            source_map.as_ref(),
        )
        .map_err(|e| format!("{}: {e}", show(path)))?;
        unix_map(&mut maps, map)?;
        return Ok(maps);
    }
    // Mach-O and universal files: bloaty's Mach-O sources.
    if turbonop_size::macho::is_macho_input(&image_map) {
        let debug = match debug_file {
            Some(_) => debug_map(debug_file)?,
            None => found_debug(path, &image_map, slice),
        };
        let mut maps = turbonop_size::macho::maps_with_debug(
            &image_map,
            &file_name,
            sources,
            debug.as_deref(),
        )
        .map_err(|e| format!("{}: {e}", show(path)))?;
        // (Without a linker's map, a debug map's archives are the
        // libraries.)
        if map.is_none()
            && sources.contains(&Source::Libraries)
            && let Ok(opened) = turbonop_program::Opened::open_with(path, debug_file, slice)
            && opened.is_debug_map()
            && let Ok(program) = opened.program()
            && let Ok(model) = program.model()
        {
            sources::apply_libraries(&mut maps, model);
        }
        unix_map(&mut maps, map)?;
        return Ok(maps);
    }
    // ELF files and archives of them: bloaty's ELF sources.
    if turbonop_size::elf::is_elf_input(&image_map) {
        let debug = match debug_file {
            Some(_) => debug_map(debug_file)?,
            None => found_debug(path, &image_map, slice),
        };
        let mut maps =
            turbonop_size::elf::maps_with_debug(&image_map, &file_name, sources, debug.as_deref())
                .map_err(|e| format!("{}: {e}", show(path)))?;
        unix_map(&mut maps, map)?;
        return Ok(maps);
    }
    // Objects, import objects, and libraries have no PDB to read.
    if is_object_input(&image_map) {
        let maps = turbonop_size::objects::maps(&image_map, &file_name, sources)
            .map_err(|e| format!("{}: {e}", show(path)))?;
        return Ok(maps);
    }
    let image =
        AnyImage::parse_with(&image_map, slice).map_err(|e| format!("{}: {e}", show(path)))?;
    // A managed (.NET) image without a map: its model and symbols from its
    // CLI metadata (types as compilands, namespaces as libraries).
    if map.is_none() && turbonop_size::clr::is_managed(&image_map) {
        let (model, syms) =
            turbonop_size::clr::model(&image).map_err(|e| format!("{}: {e}", show(path)))?;
        let inputs = sources::Inputs {
            model: Some(&model),
            symbols: Some(&syms),
            file_name: &file_name,
            lines: None,
        };
        return Ok(sources::maps(&image, inputs, sources));
    }
    let maps = if let Some(map) = map {
        let (model, syms) = map_model(&image, map)?;
        let inputs = sources::Inputs {
            model: Some(&model),
            symbols: Some(&syms),
            file_name: &file_name,
            lines: None,
        };
        sources::maps(&image, inputs, sources)
    } else if sources.iter().any(|s| s.needs_debug_info()) {
        let opened = turbonop_program::Opened::open_with(path, pdb, slice)?;
        let program = opened.program()?;
        let model = program.model()?;
        let syms: &[symbols::Symbol] = if sources.iter().any(|s| s.is_symbols()) {
            program.symbols()?
        } else {
            &[]
        };
        // The line tables, for the source files (absent: none labeled).
        let lines = if sources.contains(&Source::SourceFiles) {
            program.debug.source_lines().ok()
        } else {
            None
        };
        let inputs = sources::Inputs {
            model: Some(model),
            symbols: Some(syms),
            file_name: &file_name,
            lines: lines.as_ref(),
        };
        let maps = sources::maps(&image, inputs, sources);
        // (Freeing the program's symbols and types takes longer than
        // building the maps from them did.)
        crate::out::dispose(lines);
        crate::out::dispose(program);
        crate::out::dispose(opened);
        maps
    } else {
        let inputs = sources::Inputs {
            model: None,
            symbols: None,
            file_name: &file_name,
            lines: None,
        };
        sources::maps(&image, inputs, sources)
    };
    Ok(maps)
}

/// A WebAssembly module's source map: the one at `explicit`, or else the
/// one its `sourceMappingURL` names, if that is a file beside the module.
pub(crate) fn wasm_source_map(
    module_path: &Path,
    module: &[u8],
    explicit: Option<&Path>,
) -> Result<Option<turbonop_size::sourcemap::SourceMap>, String> {
    let path = match explicit {
        Some(p) => p.to_path_buf(),
        None => {
            let Some(url) = turbonop_wasm::Module::parse(module)
                .ok()
                .and_then(|m| m.source_mapping_url())
            else {
                return Ok(None);
            };
            let url = String::from_utf8_lossy(url);
            let url = url.strip_prefix("file://").unwrap_or(&url);
            if url.contains("://") {
                return Ok(None);
            }
            // (Named by the module: only beside it, or below; -source-map
            // gives any other.)
            let named = Path::new(url);
            if named.components().any(|c| {
                !matches!(
                    c,
                    std::path::Component::Normal(_) | std::path::Component::CurDir
                )
            }) {
                return Ok(None);
            }
            let p = module_path.parent().unwrap_or(Path::new("")).join(url);
            // (Named by the module: a share or device isn't asked about.)
            if !turbonop_mmap::is_local_path(&p) || !p.is_file() {
                return Ok(None);
            }
            p
        }
    };
    let text = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    turbonop_size::sourcemap::parse(&text)
        .map(Some)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The `-source-map` file for `image`: the one whose ID is the image's path
/// as given, or its sourceMappingURL.
pub(crate) fn source_map_option(image: &Path, maps: &[(String, PathBuf)]) -> Option<PathBuf> {
    if maps.is_empty() {
        return None;
    }
    let given = image.to_string_lossy();
    if let Some((_, p)) = maps.iter().find(|(id, _)| *id == given) {
        return Some(p.clone());
    }
    let data = Mmap::open(image).ok()?;
    let module = turbonop_wasm::Module::parse(&data).ok()?;
    let url = String::from_utf8_lossy(module.source_mapping_url()?).into_owned();
    maps.iter()
        .find(|(id, _)| *id == url)
        .map(|(_, p)| p.clone())
}

/// The debug file at `path`, mapped.
fn debug_map(path: Option<&Path>) -> Result<Option<Mmap>, String> {
    path.map(|p| Mmap::open(p).map_err(|e| format!("{}: {e}", p.display())))
        .transpose()
}

/// With a Unix linker's map (`-map`: lld's, GNU ld's, gold's, mold's,
/// ld64's), `maps`'
/// `compileunits` and `libraries` from it (see `turbonop_size::unixmap`).
fn unix_map(maps: &mut turbonop_size::sources::Maps, map: Option<&Path>) -> Result<(), String> {
    let Some(path) = map else { return Ok(()) };
    let text = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let link = turbonop_linkmap::unix::parse(&String::from_utf8_lossy(&text)).ok_or_else(|| {
        format!(
            "{}: not a linker map (lld's, GNU ld's, gold's, mold's, or ld64's)",
            path.display()
        )
    })?;
    turbonop_size::unixmap::apply(maps, &link);
    Ok(())
}

/// The separate debug file of the ELF or Mach-O image at `path`, found
/// as every command finds it (see `turbonop_program::find_debug`): none
/// if the image has its own DWARF, or none is found (its symbol table
/// then serves).
fn found_debug(path: &Path, data: &[u8], slice: turbonop_macho::SliceChoice) -> Option<Mmap> {
    let image = AnyImage::parse_with(data, slice).ok()?;
    let (found, map) = turbonop_program::find_debug(path, &image, None, slice).ok()?;
    (found != path).then_some(map)
}

/// Whether `data` is a COFF object (a `/GL` one included), an import
/// object, or an archive.
pub(crate) fn is_object_input(data: &[u8]) -> bool {
    // (A COFF object's header has no magic: an ELF, Mach-O, or WebAssembly
    // file's start can read as one, and isn't.)
    let other = turbonop_size::elf::is_elf_input(data)
        || turbonop_size::macho::is_macho_input(data)
        || turbonop_size::wasm::is_wasm_input(data);
    turbonop_archive::Archive::is_archive(data)
        || turbonop_coff_object::import_object::ImportObject::is_import_object(data)
        || turbonop_coff_object::ltcg::LtcgObject::is_ltcg(data)
        || (!other
            && !data.starts_with(b"MZ")
            && turbonop_coff_object::ObjectFile::parse(data).is_ok())
}

/// The format of the image at `path` (none for an archive, a universal
/// Mach-O file, or what isn't an image).
fn image_format(path: &Path, slice: turbonop_macho::SliceChoice) -> Option<turbonop_image::Format> {
    let data = Mmap::open(path).ok()?;
    AnyImage::parse_with(&data, slice).ok().map(|i| i.format())
}

fn bloaty(
    options: &Options,
    out: &mut impl Write,
    slice: turbonop_macho::SliceChoice,
) -> Result<(), String> {
    let debug_file = options
        .debug_file
        .clone()
        .or_else(|| source_map_option(&options.image, &options.source_maps));
    let mut rollup = rollup_of(
        &options.image,
        options.pdb.as_deref(),
        options.map.as_deref(),
        debug_file.as_deref(),
        options,
        slice,
    )?;
    // More images: summed (each finds its own debug information).
    for more in &options.more {
        add_image(&mut rollup, more, options, slice)?;
    }
    let base = match &options.base {
        Some(b) => {
            let mut r = rollup_of(
                b,
                options.base_pdb.as_deref(),
                options.base_map.as_deref(),
                options
                    .base_debug_file
                    .clone()
                    .or_else(|| source_map_option(b, &options.source_maps))
                    .as_deref(),
                options,
                slice,
            )?;
            for more in &options.more_bases {
                add_image(&mut r, more, options, slice)?;
            }
            Some(r)
        }
        None => None,
    };
    // What every source says about the addresses asked about, and the
    // maps themselves (of the first image).
    if !options.debug_vm.is_empty() || !options.debug_file_offsets.is_empty() || options.raw_map {
        let maps = maps_of(
            &options.image,
            options.pdb.as_deref(),
            options.map.as_deref(),
            debug_file.as_deref(),
            &options.sources,
            options.stripped,
            slice,
        )?;
        let mut text = String::new();
        explain(&maps, &options.source_names, options, &mut text);
        out.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    }
    let names: Vec<&str> = options.source_names.iter().map(String::as_str).collect();
    let report_options = rollup::Options {
        max_rows: options.rows,
        min: options.min,
        sort_by: options.sort_by,
        domain: options.domain,
    };
    let mut report = Report::new(&names, &rollup, base.as_ref(), &report_options);
    // What its sections hold, if its images (and base images) are of one
    // format.
    let formats: Vec<Option<turbonop_image::Format>> = std::iter::once(&options.image)
        .chain(&options.more)
        .chain(&options.base)
        .map(|p| image_format(p, slice))
        .collect();
    report.format = formats
        .first()
        .copied()
        .flatten()
        .filter(|f| formats.iter().all(|g| *g == Some(*f)));
    let text = match options.format {
        Format::Pretty => report.pretty(&report_options),
        Format::Csv => report.csv(false),
        Format::Tsv => report.csv(true),
        Format::Json => report.json(),
    };
    out.write_all(text.as_bytes()).map_err(|e| e.to_string())
}

/// bloaty's `--debug-vmaddr`, `--debug-fileoff`, and `--raw-map`: each
/// source's label at each address asked about, then (if asked) every map's
/// ranges.
fn explain(
    maps: &turbonop_size::sources::Maps,
    names: &[String],
    options: &Options,
    out: &mut String,
) {
    use std::fmt::Write as _;
    let name = |l| maps.labels.name(l);
    let mut sources: Vec<(&str, &turbonop_size::rangemap::DualMap)> = vec![("[base]", &maps.base)];
    for (i, (_, m)) in maps.sources.iter().enumerate() {
        sources.push((names.get(i).map_or("?", String::as_str), m));
    }
    for (domain, list) in [
        ("VM address", &options.debug_vm),
        ("file offset", &options.debug_file_offsets),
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
    if options.raw_map {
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

/// Adds the image at `path` to `rollup` (one of several given), with its
/// own debug information.
fn add_image(
    rollup: &mut Rollup,
    path: &Path,
    options: &Options,
    slice: turbonop_macho::SliceChoice,
) -> Result<(), String> {
    let debug = source_map_option(path, &options.source_maps);
    let maps = maps_of(
        path,
        None,
        None,
        debug.as_deref(),
        &options.sources,
        options.stripped,
        slice,
    )?;
    let maps = customized(maps, &options.customs);
    rollup.add_maps_filtered(&maps, options.source_filter.as_ref());
    Ok(())
}

fn finish(result: io::Result<()>) -> Result<(), String> {
    result.or_else(|e| {
        // A closed pipe (`| head`) is not an error.
        if e.kind() == io::ErrorKind::BrokenPipe {
            Ok(())
        } else {
            Err(e.to_string())
        }
    })
}

fn analyze(options: &Options, slice: turbonop_macho::SliceChoice) -> Result<(), String> {
    if options.table {
        let text = size_table(options, slice)?;
        return finish(crate::out::stdout().write_all(text.as_bytes()));
    }
    if options.mangled {
        let text = mangled_names(options, slice)?;
        return finish(crate::out::stdout().write_all(text.as_bytes()));
    }
    // A linked image of any format is reported by its sections, COFF
    // groups, libraries, and compilands, from its debug information (or a
    // PE image's map); an object or library, an image whose debug
    // information isn't found, or one with a Unix linker's map, by data
    // sources (bloaty's).
    let wants_model = options.sizebench;
    let debug_option = options.pdb.as_deref().or(options.debug_file.as_deref());
    let opened = if options.sources.is_empty() {
        default_program(options, debug_option, wants_model, slice)?
    } else {
        None
    };
    if opened.is_none() {
        let mut options_with_default;
        let options = if options.sources.is_empty() {
            // Reported by sections by default.
            options_with_default = Options {
                sources: vec![Source::Sections],
                ..options.clone()
            };
            options_with_default.base = options.base.clone();
            &options_with_default
        } else {
            options
        };
        let mut out = io::BufWriter::new(crate::out::stdout());
        return match bloaty(options, &mut out, slice) {
            Ok(()) => finish(out.flush()),
            Err(e) if e.contains("Broken pipe") || e.contains("pipe is being closed") => Ok(()),
            Err(e) => Err(e),
        };
    }
    let path = &options.image;
    let show = |p: &Path| p.display().to_string();
    let image_map = Mmap::open(path).map_err(|e| format!("{}: {e}", show(path)))?;
    let image =
        AnyImage::parse_with(&image_map, slice).map_err(|e| format!("{}: {e}", show(path)))?;
    if let Some(map_path) = &options.map {
        let (model, _) = map_model(&image, map_path)?;
        let mut out = io::BufWriter::new(crate::out::stdout());
        let result = if options.sizebench {
            report::sizebench_lines(&model)
                .iter()
                .try_for_each(|l| writeln!(out, "{l}"))
        } else {
            write_tables(
                &mut out,
                &model,
                image.format(),
                &arch_label(&image, &model),
                path,
                &format!("Map: {}", map_path.display()),
                options.rows,
            )
        };
        return finish(result.and_then(|()| out.flush()));
    }
    let Some(Some(opened)) = opened else {
        return Err(format!("{}: no debug information", show(path)));
    };
    let program = opened.program()?;
    let (debug, pdb_path) = (&program.debug, opened.debug_path());
    let model = program.model()?;

    let mut out = io::BufWriter::new(crate::out::stdout());
    let result = if options.sizebench {
        report::sizebench_lines(model)
            .iter()
            .try_for_each(|l| writeln!(out, "{l}"))
    } else {
        write_tables(
            &mut out,
            model,
            image.format(),
            &arch_label(&image, model),
            path,
            &format!(
                "{}: {}",
                if debug.pdb().is_some() {
                    "PDB"
                } else {
                    "Debug"
                },
                pdb_path.display()
            ),
            options.rows,
        )
    };
    finish(result.and_then(|()| out.flush()))
}

/// How `hexcavator size` reports the image of `options` without data sources
/// given: `None` by data sources (an object or library; an image with a
/// Unix linker's map, or whose debug information isn't found); else by its
/// model, with its debug information opened (`Some(None)`: a PE image's
/// map instead).
fn default_program(
    options: &Options,
    debug: Option<&Path>,
    wants_model: bool,
    slice: turbonop_macho::SliceChoice,
) -> Result<Option<Option<turbonop_program::Opened>>, String> {
    let path = &options.image;
    let show = || path.display().to_string();
    let map = Mmap::open(path).map_err(|e| format!("{}: {e}", show()))?;
    let linked = !is_object_input(&map)
        && AnyImage::parse_with(&map, slice)
            .is_ok_and(|i| i.kind() == turbonop_image::FileType::Linked);
    if !linked {
        if wants_model {
            return Err(format!(
                "{}: --sizebench reads linked images, not objects or libraries",
                show()
            ));
        }
        return Ok(None);
    }
    let pe = AnyImage::parse_with(&map, slice).is_ok_and(|i| i.coff().is_some());
    if options.map.is_some() {
        // (A PE image's map is a model; a Unix linker's labels the data
        // sources.)
        return match (pe, wants_model) {
            (true, _) => Ok(Some(None)),
            (false, false) => Ok(None),
            (false, true) => Err(format!(
                "{}: --sizebench reads debug information (or a PE image's map), not a Unix linker's map",
                show()
            )),
        };
    }
    let wasm = turbonop_size::wasm::is_wasm_input(&map);
    match turbonop_program::Opened::open_with(path, debug, slice) {
        Ok(opened) => Ok(Some(Some(opened))),
        // Without debug information: its data sources, which its own
        // structures and symbols label.
        Err(e @ turbonop_program::Error::NoDebug { .. }) if debug.is_none() && !wants_model => {
            ereport!("hexcavator size: {e}: reporting by sections (give it with --debug)");
            Ok(None)
        }
        // (A module's source map, given, isn't debug information that a
        // model is built from: it labels compile units.)
        Err(_) if wasm && !wants_model => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// `n` with thousands separators.
fn num(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn or_unknown(name: &str) -> &str {
    if name.is_empty() { "[unknown]" } else { name }
}

/// The image's architecture, as the header names it: a Mach-O image's by
/// its CPU subtype too (`arm64e`), others' by the ISA.
fn arch_label(image: &AnyImage<'_>, model: &Model) -> String {
    match image.macho() {
        Some(m) => m.header().cputype.arch_name(m.header().cpusubtype),
        None => model.arch.map_or("unknown", |a| a.name()).to_string(),
    }
}

fn write_tables(
    out: &mut impl Write,
    model: &Model,
    format: turbonop_image::Format,
    arch: &str,
    image: &Path,
    source: &str,
    top: usize,
) -> io::Result<()> {
    writeln!(out, "{} ({arch})", image.display())?;
    writeln!(out, "{source}")?;
    writeln!(out)?;

    let total = model
        .sections
        .iter()
        .fold(Size::default(), |acc, s| acc + s.size);
    // (COFF groups are a PE image's; other formats' sections stand alone.)
    let grouped = !model.groups.is_empty();
    writeln!(
        out,
        "{:<32} {:>14} {:>14} {:>12}  What it holds",
        if grouped {
            "Section / COFF group"
        } else {
            "Section"
        },
        "File size",
        "Memory size",
        "Padding"
    )?;
    // (What each holds, where its name says: turbonop_size::describe.)
    let line = |out: &mut dyn Write, name: String, size: Size, padding: u64, what: Option<&str>| {
        let row = format!(
            "{name} {:>14} {:>14} {:>12}  {}",
            num(size.file),
            num(size.vm),
            num(padding),
            what.unwrap_or("")
        );
        writeln!(out, "{}", row.trim_end())
    };
    for (si, s) in model.sections.iter().enumerate() {
        line(
            out,
            format!("{:<32}", s.name),
            s.size,
            s.vm_padding,
            turbonop_size::describe::section(format, &s.name),
        )?;
        for g in model.groups.iter().filter(|g| g.section as usize == si) {
            line(
                out,
                format!("  {:<30}", g.name),
                g.size,
                g.padding.vm.min(u64::from(u32::MAX)),
                turbonop_size::describe::group(&g.name),
            )?;
        }
    }
    writeln!(
        out,
        "{:<32} {:>14} {:>14}",
        "Total",
        num(total.file),
        num(total.vm)
    )?;

    let by_library = model.totals(|p| Some(model.library_of(p.compiland)));
    let mut libraries: Vec<(u32, Size)> = by_library.iter().map(|(&l, t)| (l, t.size)).collect();
    libraries.sort_by(|a, b| {
        b.1.file
            .cmp(&a.1.file)
            .then(b.1.vm.cmp(&a.1.vm))
            .then(a.0.cmp(&b.0))
    });
    writeln!(out)?;
    writeln!(
        out,
        "Libraries: {} (by file size{})",
        libraries.len(),
        if libraries.len() > top {
            format!(", top {top}")
        } else {
            String::new()
        }
    )?;
    writeln!(out, "{:>14} {:>14}  Library", "File size", "Memory size")?;
    for (l, size) in libraries.iter().take(top) {
        writeln!(
            out,
            "{:>14} {:>14}  {}",
            num(size.file),
            num(size.vm),
            or_unknown(&model.libraries[*l as usize].name)
        )?;
    }

    let by_compiland = model.totals(|p| Some(p.compiland));
    let mut compilands: Vec<(u32, Size)> = by_compiland.iter().map(|(&c, t)| (c, t.size)).collect();
    compilands.sort_by(|a, b| {
        b.1.file
            .cmp(&a.1.file)
            .then(b.1.vm.cmp(&a.1.vm))
            .then(a.0.cmp(&b.0))
    });
    writeln!(out)?;
    writeln!(
        out,
        "Compilands: {} (by file size{})",
        compilands.len(),
        if compilands.len() > top {
            format!(", top {top}")
        } else {
            String::new()
        }
    )?;
    writeln!(out, "{:>14} {:>14}  Compiland", "File size", "Memory size")?;
    for (c, size) in compilands.iter().take(top) {
        writeln!(
            out,
            "{:>14} {:>14}  {}",
            num(size.file),
            num(size.vm),
            or_unknown(&model.compilands[*c as usize].name)
        )?;
    }

    // What the model doesn't attribute yet: bytes of groups (or, without
    // COFF groups, sections) no compiland contributed (linker-generated
    // tables, padding, ...).
    let (attributed, of, what) = if grouped {
        let attributed = model.totals(|p| (p.group != NO_GROUP).then_some(()));
        let in_groups = model
            .groups
            .iter()
            .fold(Size::default(), |acc, g| acc + g.size);
        (attributed, in_groups, "COFF groups")
    } else {
        (model.totals(|_| Some(())), total, "sections")
    };
    let attributed = attributed.get(&()).map_or(Size::default(), |t| t.size);
    writeln!(out)?;
    writeln!(
        out,
        "Attributed to compilands: {} of {} bytes in {what} ({} of {} in memory)",
        num(attributed.file),
        num(of.file),
        num(attributed.vm),
        num(of.vm)
    )?;
    Ok(())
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
    fn parse(args: &[&str]) -> Result<Options, options::Failure> {
        let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
        let args = Arguments::parse(&args, OPTIONS, true)?;
        asked(&args, &args.rest)
    }

    #[test]
    fn options_of_an_image() {
        let o = parse(&["-pdb", "x.pdb", "--limit", "5", "a.dll"]).unwrap();
        assert_eq!(o.image, PathBuf::from("a.dll"));
        assert_eq!(o.pdb, Some(PathBuf::from("x.pdb")));
        assert_eq!(o.rows, 5);
        assert!(!o.sizebench);
        let o = parse(&["a.dll", "--sizebench", "-n", "0"]).unwrap();
        assert!(o.sizebench);
        assert_eq!(o.rows, usize::MAX);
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
            o.sources,
            [Source::Sections, Source::Symbols, Source::ArMembers]
        );
        assert_eq!(o.rows, 20);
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
        assert_eq!(o.rows, usize::MAX);
        assert_eq!(o.sort_by, SortBy::Vm);
        assert_eq!(o.domain, Domain::File);
        assert_eq!(o.format, Format::Csv);
        assert_eq!(o.base, Some(PathBuf::from("b.dll")));
        // Sorted by the sizes shown unless told otherwise, as bloaty does.
        for (domain, sort_by) in [
            ("vm", SortBy::Vm),
            ("file", SortBy::File),
            ("both", SortBy::Both),
        ] {
            let o = parse(&["--domain", domain, "a.dll"]).unwrap();
            assert_eq!(o.sort_by, sort_by, "{domain}");
        }
        // A diff reports by sections unless told otherwise.
        assert_eq!(o.sources, [Source::Sections]);
        let o = parse(&["a.o", "b.o", "--", "c.o", "d.o"]).unwrap();
        assert_eq!(o.more, [PathBuf::from("b.o")]);
        assert_eq!(o.more_bases, [PathBuf::from("d.o")]);
        assert_eq!(o.sources, [Source::Sections]);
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
