//! `hexcavator types`: the layouts of a program's classes, structures, and unions
//! (from its debug information: a PDB, or DWARF), and the bytes their
//! padding wastes.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use serde_json::{Value, json};
use turbonop_debuginfo::layout::{Layout, Part, PartKind, Selector, VariantPart};
use turbonop_debuginfo::{DebugInfo, TypeSpelling};
use turbonop_image::AnyImage;
use turbonop_mmap::Mmap;

pub const USAGE: &str = "\
usage: hexcavator types [options] <image or debug file> [-- <base image or debug file>]

The classes, structures, and unions of a program (from its PDB or DWARF),
by the bytes their padding wastes; or one type's layout: each base, vfptr,
vbptr, member (bitfields by bit), and hole; a Rust enum's variants (from
DWARF), each with the discriminants it is live for and its members. With a base: the types whose
layout changed, and those added or removed.

options:
  -debug <path>    the image's debug information: its PDB, or a file with
                   its DWARF (default: the one it names, or its own)
  -layout <name>   one type's layout (its name, or a regular expression that
                   matches just one)
  -ty <n>          one type's layout, by its reference (a layout's parts
                   give their types' as `expand`, with -json)
  -definition <name>  where one type is defined: its source file and line
                   (with -json: its name, file, and line)
  -refs <name>     what refers to one type: the types it is a base or a
                   member of, and the variables and functions whose types
                   name it
  -code            the types by the code and data they own: their member
                   functions (and the lambdas in them), static members,
                   vtables, and RTTI, largest first (an image's: its
                   symbols); with -layout, a type's, symbol by symbol, and
                   the methods it declares that have no code here
  -templates       with -code: a template's instantiations together
  -n <n>           rows to list (default 20; 0: all)
  -json            as JSON
  -filter <text>   with -json: the types whose name or mangled name has it
                   (any case; -regex: a regular expression), a page of them:
  -sort <by>       name (the default), mangled, size, waste, or code (an
                   image's: what it owns); -desc for the largest (or
                   last) first
  -from <n>        the first row (with -n, how many)";

struct Options {
    input: PathBuf,
    pdb: Option<PathBuf>,
    base: Option<PathBuf>,
    layout: Option<String>,
    /// `-ty`: one type's layout, by its reference (as `"expand"` gives it).
    ty: Option<u64>,
    refs: Option<String>,
    /// `-definition`: where one type is defined.
    definition: Option<String>,
    /// A page of the list (see [`page`]).
    filter: Option<String>,
    regex: bool,
    sort: Option<String>,
    desc: bool,
    from: usize,
    rows: usize,
    json: bool,
    /// `-code`: what each type's code and data are.
    code: bool,
    /// `-templates`: with `-code`, by template.
    templates: bool,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let mut o = Options {
        input: PathBuf::new(),
        pdb: None,
        base: None,
        layout: None,
        ty: None,
        refs: None,
        definition: None,
        filter: None,
        regex: false,
        sort: None,
        desc: false,
        from: 0,
        rows: 20,
        json: false,
        code: false,
        templates: false,
    };
    let mut input = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            o.base = Some(it.next().ok_or("-- needs a base")?.into());
            if let Some(extra) = it.next() {
                return Err(format!("unexpected argument '{extra}'"));
            }
            break;
        }
        let mut value = |name: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("-{name} needs a value"))
        };
        match a.strip_prefix('-').or_else(|| a.strip_prefix('/')) {
            Some("pdb" | "debug") => o.pdb = Some(value("pdb")?.into()),
            Some("layout") => o.layout = Some(value("layout")?),
            Some("refs") => o.refs = Some(value("refs")?),
            Some("definition") => o.definition = Some(value("definition")?),
            Some("filter") => o.filter = Some(value("filter")?),
            Some("regex") => o.regex = true,
            Some("sort") => o.sort = Some(value("sort")?),
            Some("desc") => o.desc = true,
            Some("from") => {
                o.from = value("from")?
                    .parse()
                    .map_err(|_| "-from needs a number".to_string())?;
            }
            Some("ty") => {
                o.ty = Some(
                    value("ty")?
                        .parse()
                        .map_err(|_| "-ty needs a number".to_string())?,
                );
            }
            Some("n") => {
                o.rows = value("n")?
                    .parse()
                    .map_err(|_| "-n needs a number".to_string())?;
            }
            Some("json") => o.json = true,
            Some("code") => o.code = true,
            Some("templates") => o.templates = true,
            Some(other) if !other.is_empty() && input.is_none() && !Path::new(a).exists() => {
                return Err(format!("unknown option '{other}'"));
            }
            _ if input.is_none() => input = Some(PathBuf::from(a)),
            _ => return Err(format!("unexpected argument '{a}'")),
        }
    }
    o.input = input.ok_or("no image or PDB given")?;
    Ok(o)
}

pub fn run(args: &[String], slice: turbonop_macho::SliceChoice) -> ExitCode {
    if args.is_empty() {
        ereport!("{USAGE}");
        return ExitCode::from(2);
    }
    let o = match parse(args) {
        Ok(o) => o,
        Err(e) => {
            crate::commands::misused("types", &e);
            return ExitCode::from(2);
        }
    };
    match report(&o, slice) {
        Ok(text) => crate::out::print(text.as_bytes()),
        Err(e) => {
            ereport!("hexcavator types: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Runs `f` with the debug information of `path` (an image, or a PDB or
/// file with DWARF) and the layouts of every type in it, most waste first.
pub(crate) fn with_layouts<R>(
    path: &Path,
    pdb: Option<&Path>,
    f: impl FnOnce(&DebugInfo<'_>, &Catalog, &Code<'_>) -> Result<R, String>,
    slice: turbonop_macho::SliceChoice,
) -> Result<R, String> {
    let show = |p: &Path| p.display().to_string();
    let data = Mmap::open(path).map_err(|e| format!("{}: {e}", show(path)))?;
    // An image (but a PDB, or a file of DWARF given as one): its debug
    // information, found.
    let image = AnyImage::parse_with(&data, slice).is_ok()
        && (pdb.is_some() || turbonop_pdb::check(&data).is_err());
    if image {
        drop(data);
        let opened = turbonop_program::Opened::open_with(path, pdb, slice)?;
        let debug = opened.debug_info()?;
        let mut files = vec![opened.path(), opened.debug_path()];
        files.extend(opened.split_paths());
        let code = Code {
            opened: Some(&opened),
            files: files.clone(),
        };
        return layouts_of(&debug, &files, |d, c| f(d, c, &code), slice);
    }
    let debug = DebugInfo::parse_with(&data, slice).map_err(|e| format!("{}: {e}", show(path)))?;
    let code = Code {
        opened: None,
        files: vec![path],
    };
    layouts_of(&debug, &[path], |d, c| f(d, c, &code), slice)
}

/// `with_layouts`, the debug information read (from `files`: the image
/// first, then its debug files). The layouts are kept (`hexcavator serve` keeps
/// them for the next command) until the files change.
fn layouts_of<R>(
    debug: &DebugInfo<'_>,
    files: &[&Path],
    f: impl FnOnce(&DebugInfo<'_>, &Catalog) -> Result<R, String>,
    slice: turbonop_macho::SliceChoice,
) -> Result<R, String> {
    let show = |p: &Path| p.display().to_string();
    let catalog = turbonop_program::cache::remember(files, slice, "type catalog", || {
        let mut all = debug.layouts().map_err(|e| {
            format!(
                "{}: {e}",
                show(files.last().copied().unwrap_or(Path::new("")))
            )
        })?;
        turbonop_par::sort_by(&mut all, |a, b| {
            b.waste().cmp(&a.waste()).then_with(|| a.name.cmp(&b.name))
        });
        Ok::<_, String>(Catalog::new(all))
    })?;
    f(debug, &catalog)
}

/// The layouts of a program's types (most waste first), and what a page
/// of them needs, made once: each one's mangled name, and the order of
/// their names (any case).
pub(crate) struct Catalog {
    all: Vec<Layout>,
    mangled: Vec<Option<String>>,
    /// Indexes, by name.
    by_name: Vec<u32>,
    /// Each one's place among them by name.
    rank: Vec<u32>,
}

impl Catalog {
    fn new(all: Vec<Layout>) -> Self {
        // (On every core.)
        let (mangled, lower): (Vec<Option<String>>, Vec<String>) = turbonop_par::join(
            || turbonop_par::map(&all, 1024, mangled),
            || turbonop_par::map(&all, 1024, |l| l.name.to_lowercase()),
        );
        let mut by_name: Vec<u32> = (0..u32::try_from(all.len()).unwrap_or(u32::MAX)).collect();
        turbonop_par::sort_by(&mut by_name, |&a, &b| {
            let (a, b) = (a as usize, b as usize);
            lower[a]
                .cmp(&lower[b])
                .then_with(|| all[a].name.cmp(&all[b].name))
        });
        let mut rank = vec![0u32; all.len()];
        for (r, &i) in by_name.iter().enumerate() {
            rank[i as usize] = u32::try_from(r).unwrap_or(u32::MAX);
        }
        Catalog {
            all,
            mangled,
            by_name,
            rank,
        }
    }
}

impl std::ops::Deref for Catalog {
    type Target = [Layout];
    fn deref(&self) -> &[Layout] {
        &self.all
    }
}

fn report(o: &Options, slice: turbonop_macho::SliceChoice) -> Result<String, String> {
    with_layouts(
        &o.input,
        o.pdb.as_deref(),
        |debug, all, code| {
            if let Some(base) = &o.base {
                let old = with_layouts(base, None, |_, old, _| Ok(old.to_vec()), slice)?;
                return Ok(diff(&old, all, o.rows, o.json));
            }
            if let Some(name) = &o.refs {
                let found = find(all, name)?;
                return Ok(refs(debug, all, found, o.json));
            }
            if let Some(name) = &o.definition {
                let found = find(all, name)?;
                let (file, line) = debug.type_definition(found.ty).ok_or_else(|| {
                    format!(
                        "{}: the debug information doesn't say where it is defined",
                        found.name
                    )
                })?;
                return Ok(if o.json {
                    pretty(&serde_json::json!({ "name": found.name, "file": file, "line": line }))
                } else {
                    format!("{file}:{line}\n")
                });
            }
            // One type's layout: by its name, or (-ty) by its reference.
            let one = match (&o.layout, o.ty) {
                (_, Some(ty)) => Some(
                    debug
                        .layout(turbonop_debuginfo::TypeRef(ty))
                        .ok_or_else(|| format!("type {ty} has no layout here"))?,
                ),
                (Some(name), None) => {
                    let found = find(all, name)?;
                    Some(debug.layout(found.ty).unwrap_or_else(|| found.clone()))
                }
                (None, None) => None,
            };
            if let Some(l) = one {
                // With -code, what it owns: its symbols, and what it declares
                // that has no code here. (Nothing more, for a PDB alone.)
                let owned = match o.code.then(|| code.get(all, slice)) {
                    Some(Ok(found)) => {
                        let at = all.iter().position(|x| x.ty == l.ty);
                        let owned = at
                            .and_then(|i| found.owned.get(i))
                            .and_then(Option::as_ref)
                            .cloned();
                        let absent = absent_methods(debug, &l, owned.as_ref());
                        Some((owned, absent))
                    }
                    _ => None,
                };
                return Ok(if o.json {
                    let mut v = layout_json(debug, &l);
                    if let Some((owned, absent)) = &owned {
                        v["owns"] = owned_json(owned.as_ref(), absent);
                    }
                    pretty(&v)
                } else {
                    let mut text = layout_text(&l);
                    if let Some((owned, absent)) = &owned {
                        text.push_str(&owned_text(owned.as_ref(), absent, o.rows));
                    }
                    text
                });
            }
            if o.code {
                return Ok(code_list(all, &*code.get(all, slice)?, o));
            }
            if o.json && (o.filter.is_some() || o.sort.is_some() || o.from > 0) {
                return page(all, code, o, slice);
            }
            Ok(list(all, o.rows, o.json))
        },
        slice,
    )
}

/// A row of a page: name, mangled name, size, waste, union, incomplete,
/// and (from the image's symbols, if it was given) the bytes of code and
/// data it owns and its functions.
type PageRow<'a> = (
    &'a str,
    Option<&'a str>,
    u64,
    u64,
    bool,
    bool,
    Option<u64>,
    Option<u64>,
    Option<usize>,
);

/// A page of the list, for a viewer (`-json` with `-filter`, `-sort`, or
/// `-from`): the types whose name or mangled name has `-filter` (any case;
/// a regular expression with `-regex`), sorted by `-sort` (name, mangled,
/// size, or waste; `-desc` for largest or last first), `-n` of them from
/// `-from`: `{"types", "matched", "from", "list": [[name, mangled, size,
/// waste, union, incomplete], ...]}`.
fn page(
    cat: &Catalog,
    code: &Code<'_>,
    o: &Options,
    slice: turbonop_macho::SliceChoice,
) -> Result<String, String> {
    let all = &cat.all;
    // (What each owns, if the input is an image; the page without, else.)
    let owned = code.get(cat, slice).ok();
    let owns = |i: usize| {
        owned
            .as_ref()
            .and_then(|c| c.owned.get(i))
            .and_then(Option::as_ref)
    };
    let mangled_names = &cat.mangled;
    // (By name already: the catalog's order.)
    let order = cat.by_name.iter().map(|&i| i as usize);
    let mut kept: Vec<usize> = match o.filter.as_deref().map(str::trim).filter(|f| !f.is_empty()) {
        None => order.collect(),
        Some(f) if o.regex => {
            let re = regex::RegexBuilder::new(f)
                .case_insensitive(true)
                .build()
                .map_err(|e| format!("-filter: {e}"))?;
            order
                .filter(|&i| {
                    re.is_match(&all[i].name)
                        || mangled_names[i].as_deref().is_some_and(|m| re.is_match(m))
                })
                .collect()
        }
        Some(f) => {
            let needle = f.to_lowercase();
            // (A Rust type as rustc spells it in a PDB finds it in its own
            // spelling, all there is in DWARF.)
            let respelled = turbonop_demangle::rust::debugger::type_name(f)
                .map(|n| n.to_lowercase())
                .filter(|n| *n != needle);
            let has_text = |s: &str, needle: &str| {
                // (ASCII names, the usual: no allocation.)
                if s.is_ascii() && needle.is_ascii() {
                    s.as_bytes()
                        .windows(needle.len())
                        .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
                } else {
                    s.to_lowercase().contains(needle)
                }
            };
            let has = |s: &str| {
                has_text(s, &needle) || respelled.as_deref().is_some_and(|n| has_text(s, n))
            };
            order
                .filter(|&i| has(&all[i].name) || mangled_names[i].as_deref().is_some_and(has))
                .collect()
        }
    };
    let by = o.sort.as_deref().unwrap_or("name");
    // Ties (and the name order) by the name's rank.
    match by {
        "size" => kept.sort_by_key(|&i| (all[i].size, cat.rank[i])),
        "waste" => kept.sort_by_key(|&i| (all[i].waste(), cat.rank[i])),
        "code" => kept.sort_by_key(|&i| (owns(i).map_or(0, |t| t.code), cat.rank[i])),
        "mangled" => kept.sort_by(|&a, &b| {
            mangled_names[a]
                .cmp(&mangled_names[b])
                .then(cat.rank[a].cmp(&cat.rank[b]))
        }),
        _ => {}
    }
    if o.desc {
        kept.reverse();
    }
    let from = o.from.min(kept.len());
    let to = if o.rows == 0 {
        kept.len()
    } else {
        (from + o.rows).min(kept.len())
    };
    let rows: Vec<PageRow<'_>> = kept[from..to]
        .iter()
        .map(|&i| {
            let l = &all[i];
            (
                l.name.as_str(),
                mangled_names[i].as_deref(),
                l.size,
                l.waste(),
                l.union,
                l.incomplete,
                owned.as_ref().map(|_| owns(i).map_or(0, |t| t.code)),
                owned.as_ref().map(|_| owns(i).map_or(0, |t| t.data)),
                owned.as_ref().map(|_| owns(i).map_or(0, |t| t.functions)),
            )
        })
        .collect();
    let waste: u64 = all.iter().map(Layout::waste).sum();
    let mut out = serde_json::to_string(&json!({
        "types": all.len(),
        "waste": waste,
        "matched": kept.len(),
        "from": from,
        "list": rows,
    }))
    .unwrap_or_default();
    out.push('\n');
    Ok(out)
}

/// The image's symbols, for what each type's code and data are: found
/// when first asked for (see [`Code::get`]), if the input is an image.
pub(crate) struct Code<'a> {
    opened: Option<&'a turbonop_program::Opened>,
    files: Vec<&'a Path>,
}

/// One symbol a type owns.
#[derive(Clone, Debug)]
pub(crate) struct Member {
    name: String,
    kind: &'static str,
    addr: u64,
    size: turbonop_size::Size,
    folded: bool,
    code: bool,
}

/// What one type owns: its code, its data, its functions, and those
/// symbols (largest first).
#[derive(Clone, Debug, Default)]
pub(crate) struct OwnedType {
    code: u64,
    data: u64,
    functions: usize,
    members: Vec<Member>,
}

/// What each type of a catalog owns, by its index there.
pub(crate) struct TypeCode {
    owned: Vec<Option<OwnedType>>,
}

impl Code<'_> {
    /// What each type of `cat` owns (made once per image, and kept as
    /// the catalog is).
    fn get(
        &self,
        cat: &Catalog,
        slice: turbonop_macho::SliceChoice,
    ) -> Result<Arc<TypeCode>, String> {
        let opened = self
            .opened
            .ok_or("what types' code is needs the image, not its debug information alone")?;
        turbonop_program::cache::remember(&self.files, slice, "type code", || {
            let program = opened.program().map_err(|e| e.to_string())?;
            let symbols = program.symbols().map_err(|e| e.to_string())?;
            // (As the symbols' names spell them.)
            let names: Vec<&str> = cat.all.iter().map(Layout::recorded_name).collect();
            let by = turbonop_size::members::by_type(symbols, &names);
            let mut owned: Vec<Option<OwnedType>> = vec![None; cat.all.len()];
            for (t, o) in by {
                let mut members: Vec<Member> = o
                    .symbols
                    .iter()
                    .filter_map(|&i| symbols.get(i as usize))
                    .map(|s| Member {
                        name: s.name.clone(),
                        kind: s.kind.label(),
                        addr: s.addr,
                        size: s.size,
                        folded: s.folded,
                        code: matches!(
                            s.kind,
                            turbonop_size::symbols::SymbolKind::Function
                                | turbonop_size::symbols::SymbolKind::PrimaryBlock
                                | turbonop_size::symbols::SymbolKind::SeparatedBlock
                                | turbonop_size::symbols::SymbolKind::Thunk
                        ),
                    })
                    .collect();
                members.sort_by(|a, b| {
                    b.size
                        .file
                        .max(b.size.vm)
                        .cmp(&a.size.file.max(a.size.vm))
                        .then_with(|| a.name.cmp(&b.name))
                });
                if let Some(slot) = owned.get_mut(t as usize) {
                    *slot = Some(OwnedType {
                        code: o.code.file.max(o.code.vm),
                        data: o.data.file.max(o.data.vm),
                        functions: o.functions,
                        members,
                    });
                }
            }
            Ok::<_, String>(TypeCode { owned })
        })
    }
}

/// The types by the code they own, largest first (`-code`); with
/// `-templates`, a template's instantiations together.
fn code_list(cat: &Catalog, code: &TypeCode, o: &Options) -> String {
    // (Name, code, data, functions, instances.)
    let mut rows: Vec<(String, u64, u64, usize, usize)> = Vec::new();
    if o.templates {
        let mut families: BTreeMap<String, (u64, u64, usize, usize)> = BTreeMap::new();
        for (l, t) in cat.all.iter().zip(&code.owned) {
            if let Some(t) = t {
                let family = turbonop_size::findings::template_family(&l.name)
                    .unwrap_or_else(|| l.name.clone());
                let f = families.entry(family).or_default();
                f.0 += t.code;
                f.1 += t.data;
                f.2 += t.functions;
                f.3 += 1;
            }
        }
        rows.extend(
            families
                .into_iter()
                .map(|(n, (c, d, f, i))| (n, c, d, f, i)),
        );
    } else {
        rows.extend(cat.all.iter().zip(&code.owned).filter_map(|(l, t)| {
            t.as_ref()
                .map(|t| (l.name.clone(), t.code, t.data, t.functions, 1))
        }));
    }
    rows.sort_by(|a, b| (b.1 + b.2).cmp(&(a.1 + a.2)).then_with(|| a.0.cmp(&b.0)));
    let (code_total, data_total) = rows.iter().fold((0, 0), |(c, d), r| (c + r.1, d + r.2));
    let shown = if o.rows == 0 {
        rows.len()
    } else {
        o.rows.min(rows.len())
    };
    if o.json {
        let list: Vec<Value> = rows
            .iter()
            .take(shown)
            .map(|(name, code, data, functions, instances)| {
                let mut v =
                    json!({ "name": name, "code": code, "data": data, "functions": functions });
                if o.templates {
                    v["instances"] = json!(instances);
                }
                v
            })
            .collect();
        let mut out = serde_json::to_string(&json!({
            "types": rows.len(),
            "code": code_total,
            "data": data_total,
            "list": list,
        }))
        .unwrap_or_default();
        out.push('\n');
        return out;
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} own {code_total} bytes of code and {data_total} of data: member functions (and the lambdas in them), static members, vtables, RTTI.",
        rows.len(),
        if o.templates {
            "templates and types"
        } else {
            "types"
        }
    );
    let _ = writeln!(
        out,
        "{:>10} {:>10} {:>9}{}  Type",
        "Code",
        "Data",
        "Functions",
        if o.templates { "  Instances" } else { "" }
    );
    for (name, code, data, functions, instances) in rows.iter().take(shown) {
        let _ = writeln!(
            out,
            "{code:>10} {data:>10} {functions:>9}{}  {name}",
            if o.templates {
                format!("  {instances:>9}")
            } else {
                String::new()
            }
        );
    }
    if shown < rows.len() {
        let _ = writeln!(out, "({} more: -n 0 lists them all)", rows.len() - shown);
    }
    out
}

/// A function's name without its scopes and parameters (`f` of
/// `ns::C::f(int) const`).
fn short_name(name: &str) -> &str {
    let unqualified = turbonop_size::findings::strip_parameters(name);
    match turbonop_size::members::scopes(name).first() {
        Some(scope) => unqualified
            .strip_prefix(*scope)
            .and_then(|r| r.strip_prefix("::"))
            .unwrap_or(unqualified),
        None => unqualified,
    }
}

/// The methods `l` declares that have no code in the binary, by name:
/// inlined wherever they are called, or never called and removed.
fn absent_methods(debug: &DebugInfo<'_>, l: &Layout, owned: Option<&OwnedType>) -> Vec<String> {
    let Ok(classes) = debug.classes() else {
        return Vec::new();
    };
    let Some(class) = classes.iter().find(|c| c.ty == l.ty) else {
        return Vec::new();
    };
    let present: std::collections::HashSet<&str> = owned
        .into_iter()
        .flat_map(|o| &o.members)
        .filter(|m| m.code)
        .map(|m| short_name(&m.name))
        .collect();
    let mut absent: Vec<String> = class
        .methods
        .iter()
        .map(|m| m.name.clone())
        // (Not the compiler's own helpers, which MSVC declares as methods:
        // `__vecDelDtor`, `__local_vftable_ctor_closure`, ...)
        .filter(|n| !n.starts_with("__") && !present.contains(n.as_str()))
        .collect();
    absent.sort();
    absent.dedup();
    absent
}

/// What `l` owns, as text after its layout.
fn owned_text(owned: Option<&OwnedType>, absent: &[String], rows: usize) -> String {
    let mut out = String::new();
    let Some(o) = owned else {
        let _ = writeln!(out, "\nIts code: none in the binary.");
        return out;
    };
    let _ = writeln!(
        out,
        "\nIts code: {} functions, {} bytes; its data (static members, vtables, RTTI): {} bytes.",
        o.functions, o.code, o.data
    );
    let shown = if rows == 0 {
        o.members.len()
    } else {
        rows.min(o.members.len())
    };
    for m in o.members.iter().take(shown) {
        let _ = writeln!(
            out,
            "{:>10}  {}{}",
            m.size.file.max(m.size.vm),
            m.name,
            if m.folded {
                "  (folded into another: no bytes of its own)"
            } else {
                ""
            }
        );
    }
    if shown < o.members.len() {
        let _ = writeln!(
            out,
            "({} more: -n 0 lists them all)",
            o.members.len() - shown
        );
    }
    if !absent.is_empty() {
        let _ = writeln!(
            out,
            "Declared, with no code in the binary (inlined wherever called, or never called and removed): {}",
            absent.join(", ")
        );
    }
    out
}

/// What `l` owns, as JSON.
fn owned_json(owned: Option<&OwnedType>, absent: &[String]) -> Value {
    let members: Vec<Value> = owned
        .into_iter()
        .flat_map(|o| &o.members)
        .map(|m| {
            json!({
                "name": m.name,
                "kind": m.kind,
                "rva": format!("0x{:x}", m.addr),
                "file": m.size.file,
                "vm": m.size.vm,
                "folded": m.folded,
                "code": m.code,
            })
        })
        .collect();
    json!({
        "code": owned.map_or(0, |o| o.code),
        "data": owned.map_or(0, |o| o.data),
        "functions": owned.map_or(0, |o| o.functions),
        "symbols": members,
        "absent": absent,
    })
}

fn list(all: &[Layout], rows: usize, json_out: bool) -> String {
    let shown = if rows == 0 {
        all.len()
    } else {
        rows.min(all.len())
    };
    let waste: u64 = all.iter().map(Layout::waste).sum();
    let incomplete = all.iter().filter(|l| l.incomplete).count();
    if json_out {
        let list: Vec<Value> = all[..shown]
            .iter()
            .map(|l| {
                json!({"name": l.name, "mangled": mangled(l), "size": l.size, "union": l.union,
                       "waste": l.waste(), "padding": l.padding,
                       "bitPadding": l.bit_padding, "incomplete": l.incomplete})
            })
            .collect();
        // (Compact: a large program has hundreds of thousands.)
        let mut s = serde_json::to_string(
            &json!({"types": all.len(), "incomplete": incomplete, "waste": waste, "list": list}),
        )
        .unwrap_or_default();
        s.push('\n');
        return s;
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} types; their padding wastes {waste} bytes (per instance), most first:",
        all.len()
    );
    let _ = writeln!(out, "  {:>8}  {:>8}  name", "size", "wasted");
    for l in &all[..shown] {
        let _ = writeln!(out, "  {:>8}  {:>8}  {}", l.size, l.waste(), l.name);
    }
    if shown < all.len() {
        let _ = writeln!(out, "  ({} more; -n 0 lists all)", all.len() - shown);
    }
    if incomplete > 0 {
        let _ = writeln!(
            out,
            "({incomplete} types have a member of a type with no definition in the debug information: their padding isn't known)"
        );
    }
    out
}

/// A type's mangled (decorated) name: its PDB's unique name, or for one
/// from DWARF (which has none for C++ types), its Itanium name where it can
/// be made exactly (see [`itanium`]). A Rust type's: its name as rustc
/// spells it in a PDB, if that differs.
fn mangled(l: &Layout) -> Option<String> {
    if l.spelling == TypeSpelling::Rust {
        return l.recorded.clone();
    }
    if l.key != l.name {
        return Some(l.key.clone());
    }
    itanium(&l.name)
}

/// A C++ type's Itanium mangled name, as a typeinfo name spells it
/// (`N3foo3barE`), for names of identifiers (nested, `std::` first) with
/// template arguments that are built-in types; `None` for any other (one
/// whose mangling would need substitutions, say), rather than a wrong one.
pub(crate) fn itanium(name: &str) -> Option<String> {
    fn builtin(t: &str) -> Option<&'static str> {
        Some(match t {
            "void" => "v",
            "bool" => "b",
            "char" => "c",
            "signed char" => "a",
            "unsigned char" => "h",
            "short" => "s",
            "unsigned short" => "t",
            "int" => "i",
            "unsigned int" => "j",
            "long" => "l",
            "unsigned long" => "m",
            "long long" => "x",
            "unsigned long long" => "y",
            "float" => "f",
            "double" => "d",
            "long double" => "e",
            "wchar_t" => "w",
            "char8_t" => "Du",
            "char16_t" => "Ds",
            "char32_t" => "Di",
            _ => return None,
        })
    }
    fn ident(s: &str) -> bool {
        !s.is_empty()
            && !s.as_bytes()[0].is_ascii_digit()
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    }
    // The components, split at `::` outside template arguments.
    let mut parts: Vec<&str> = Vec::new();
    let (mut depth, mut start) = (0i32, 0usize);
    let bytes = name.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => depth += 1,
            b'>' => depth -= 1,
            b':' if depth == 0 && bytes.get(i + 1) == Some(&b':') => {
                parts.push(&name[start..i]);
                i += 2;
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&name[start..]);
    let mut out = String::new();
    let std = parts.first() == Some(&"std") && parts.len() > 1;
    let names = if std { &parts[1..] } else { &parts[..] };
    let mut encoded: Vec<String> = Vec::new();
    for p in names {
        let (id, args) = match p.find('<') {
            Some(at) => {
                let inner = p[at + 1..].strip_suffix('>')?.trim();
                (&p[..at], Some(inner))
            }
            None => (*p, None),
        };
        if !ident(id) {
            return None;
        }
        let mut e = format!("{}{id}", id.len());
        if let Some(inner) = args {
            e.push('I');
            for a in inner.split(',') {
                e.push_str(builtin(a.trim())?);
            }
            e.push('E');
        }
        encoded.push(e);
    }
    // (A repeated component would be a substitution.)
    for (k, e) in encoded.iter().enumerate() {
        if encoded[..k].contains(e) {
            return None;
        }
    }
    match (std, encoded.len()) {
        (false, 1) => out.push_str(&encoded[0]),
        (true, 1) => {
            out.push_str("St");
            out.push_str(&encoded[0]);
        }
        (std, _) => {
            out.push('N');
            if std {
                out.push_str("St");
            }
            for e in &encoded {
                out.push_str(e);
            }
            out.push('E');
        }
    }
    Some(out)
}

/// Whether the type name `hay` names `needle` (as itself: not a longer
/// name, nor a type nested in it), as `Foo`, `Foo *`, `const Foo &`, or a
/// template argument.
fn names_type(hay: &str, needle: &str) -> bool {
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let h = hay.as_bytes();
    let mut from = 0;
    while let Some(at) = hay[from..].find(needle) {
        let start = from + at;
        let end = start + needle.len();
        let before_ok = start == 0 || (!ident(h[start - 1]) && h[start - 1] != b':');
        let after_ok = end == h.len() || (!ident(h[end]) && !hay[end..].starts_with("::"));
        if before_ok && after_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

/// What refers to the type `target`: the types it is a base or member of
/// (a pointer to it, an array of it, a template argument), and the
/// variables and functions whose types name it.
fn refs(debug: &DebugInfo<'_>, all: &[Layout], target: &Layout, json_out: bool) -> String {
    let name = target.name.as_str();
    let mut types: Vec<(String, String, String)> = Vec::new();
    for l in all {
        // (PDB layouts' parts are named only in a type's own layout.)
        let full = debug.layout(l.ty);
        let l = full.as_ref().unwrap_or(l);
        let variants = l.variant_parts.iter().flat_map(|v| &v.variants);
        let in_variants = variants.flat_map(|v| v.parts.iter().map(|p| (Some(v.name.as_str()), p)));
        for (variant, p) in l.parts.iter().map(|p| (None, p)).chain(in_variants) {
            let how = match p.kind {
                PartKind::Base => "base",
                PartKind::VirtualBase => "virtual base",
                PartKind::Member => "member",
                _ => continue,
            };
            if names_type(&p.type_name, name) {
                types.push((
                    l.name.clone(),
                    how.to_string(),
                    if let Some(variant) = variant {
                        format!("{} {variant}::{}", p.type_name, p.name)
                    } else if p.kind == PartKind::Member {
                        format!("{} {}", p.type_name, p.name)
                    } else {
                        p.type_name.clone()
                    },
                ));
            }
        }
    }
    types.sort();
    types.dedup();
    let mut symbols: Vec<(String, &'static str, String)> = Vec::new();
    if let Ok(list) = debug.symbols() {
        use turbonop_debuginfo::{SymbolKind, TypeRef};
        let mut seen = std::collections::HashSet::new();
        for s in &list {
            let kind = match s.kind {
                SymbolKind::Function => "function",
                SymbolKind::Data => "variable",
                _ => continue,
            };
            if s.type_index == 0 || !seen.insert((s.name.clone(), s.type_index)) {
                continue;
            }
            let t = debug.type_name(TypeRef(s.type_index));
            if names_type(&t, name) {
                symbols.push((s.name.clone(), kind, t));
            }
        }
    }
    symbols.sort();
    if json_out {
        return pretty(&json!({
            "name": name,
            "types": types.iter().map(|(t, how, part)| json!({"type": t, "how": how, "part": part})).collect::<Vec<_>>(),
            "symbols": symbols.iter().map(|(n, k, t)| json!({"name": n, "kind": k, "type": t})).collect::<Vec<_>>(),
        }));
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{name}: in {} types, {} variables and functions",
        types.len(),
        symbols.len()
    );
    if !types.is_empty() {
        let _ = writeln!(out, "\nTypes it is in:");
        for (t, how, part) in &types {
            let _ = writeln!(out, "  {t}  ({how}: {part})");
        }
    }
    if !symbols.is_empty() {
        let _ = writeln!(out, "\nVariables and functions whose types name it:");
        for (n, k, t) in &symbols {
            let _ = writeln!(out, "  {k:<9} {n}  ({t})");
        }
    }
    out
}

/// The type `name` names: exactly (a Rust type in its own spelling, or as
/// rustc spells it in a PDB, whatever `all` is from), or the one a regular
/// expression matches.
fn find<'a>(all: &'a [Layout], name: &str) -> Result<&'a Layout, String> {
    let exactly = |name: &str| {
        all.iter()
            .find(|l| l.name == name || l.recorded.as_deref() == Some(name))
    };
    let respelled = || turbonop_demangle::rust::debugger::type_name(name);
    if let Some(l) = exactly(name).or_else(|| exactly(&respelled()?)) {
        return Ok(l);
    }
    let re = regex::Regex::new(name)
        .map_err(|e| format!("'{name}' is no type's name, nor a regular expression: {e}"))?;
    let found: Vec<&Layout> = all
        .iter()
        .filter(|l| re.is_match(&l.name) || l.recorded.as_deref().is_some_and(|n| re.is_match(n)))
        .collect();
    match found.as_slice() {
        [one] => Ok(one),
        [] => Err(format!("no type named '{name}'")),
        many => Err(format!(
            "'{name}' matches {} types ({}{}); give one exactly",
            many.len(),
            many.iter()
                .take(5)
                .map(|l| l.name.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            if many.len() > 5 { ", ..." } else { "" }
        )),
    }
}

fn pretty(v: &Value) -> String {
    let mut s = serde_json::to_string_pretty(v).unwrap_or_default();
    s.push('\n');
    s
}

/// Where a part is: its offset, and for bits, `offset.bit`.
fn at(p: &Part) -> String {
    match p.bits {
        Some((bit, _)) => format!("{}.{bit}", p.offset),
        None => p.offset.to_string(),
    }
}

/// How big a part is: bytes, or for bits, `:n`.
fn extent(p: &Part) -> String {
    match p.bits {
        Some((_, n)) => format!(":{n}"),
        None => p.size.to_string(),
    }
}

fn label(p: &Part) -> String {
    match p.kind {
        PartKind::Member => p.name.clone(),
        k => format!("[{}]", k.label()),
    }
}

fn layout_text(l: &Layout) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}{} ({} bytes; {}{})",
        if l.union { "union " } else { "" },
        l.name,
        l.size,
        if l.incomplete {
            "padding unknown: a member's type has no definition here".to_string()
        } else {
            format!("{} wasted", l.waste())
        },
        if l.bit_padding.is_multiple_of(8) {
            String::new()
        } else {
            format!(", and {} bits", l.bit_padding % 8)
        }
    );
    let row = |p: &Part| (at(p), extent(p), label(p), p.type_name.clone());
    // Those always there (a discriminant is), then each variant's.
    let mut fixed: Vec<&Part> = l.parts.iter().collect();
    fixed.extend(
        l.variant_parts
            .iter()
            .filter_map(|v| v.discriminant.as_ref()),
    );
    if !l.variant_parts.is_empty() {
        fixed.sort_by_key(|p| p.offset);
    }
    let mut sections = vec![(None, fixed.into_iter().map(row).collect::<Vec<_>>())];
    for part in &l.variant_parts {
        for v in &part.variants {
            let when = part.selector_text(&v.selector);
            let mut title = format!("variant {}: ", v.name);
            match (&v.selector, when) {
                (Selector::Values(_), Some(when)) => {
                    let _ = write!(title, "discriminant {when}");
                }
                (_, Some(when)) => title.push_str(&when),
                (_, None) => title.push_str("no discriminant recorded"),
            }
            if v.uninhabited {
                title.push_str(" (can't be: uninhabited)");
            }
            sections.push((Some(title), v.parts.iter().map(row).collect()));
        }
    }
    let rows = || sections.iter().flat_map(|s| &s.1);
    let w0 = rows().map(|r| r.0.len()).max().unwrap_or(0).max(6);
    let w1 = rows().map(|r| r.1.len()).max().unwrap_or(0).max(4);
    let w2 = rows().map(|r| r.2.chars().count()).max().unwrap_or(0);
    let _ = writeln!(out, "  {:>w0$}  {:>w1$}  part", "offset", "size");
    for (title, rows) in sections {
        if let Some(title) = title {
            let _ = writeln!(out, "  {title}");
        }
        for (a, s, n, t) in rows {
            let _ = writeln!(
                out,
                "  {a:>w0$}  {s:>w1$}  {}",
                if t.is_empty() {
                    n
                } else {
                    format!("{n:<w2$}  {t}")
                }
            );
        }
    }
    out
}

/// The class, structure, or union a part's type is (through cv-modifiers
/// and arrays), to show its own layout below the part's.
fn expandable(debug: &DebugInfo<'_>, ty: turbonop_debuginfo::TypeRef) -> Option<u64> {
    use turbonop_debuginfo::TypeShape;
    let mut at = ty;
    for _ in 0..32 {
        match debug.type_shape(at) {
            TypeShape::Modified { base, .. } => at = base,
            TypeShape::Array { element, .. } => at = element,
            TypeShape::Udt { .. } => return Some(at.0),
            _ => return None,
        }
    }
    None
}

fn part_json(debug: &DebugInfo<'_>, p: &Part) -> Value {
    json!({
        "offset": p.offset,
        "size": p.size,
        "bit": p.bits.map(|b| b.0),
        "bits": p.bits.map(|b| b.1),
        "kind": p.kind.label(),
        "name": p.name,
        "type": p.type_name,
        "expand": match p.kind {
            PartKind::Base | PartKind::VirtualBase | PartKind::Member if p.ty.0 != 0 => expandable(debug, p.ty),
            _ => None,
        },
    })
}

/// A variant part: its discriminant (null if it has none), and each
/// variant's name, `when` it is live (its discriminants as text, for they
/// can be past what a JSON number holds; `otherwise`; `always`; or null, if
/// that isn't recorded), whether it can't be, and its members.
fn variant_part_json(debug: &DebugInfo<'_>, part: &VariantPart) -> Value {
    json!({
        "discriminant": part.discriminant.as_ref().map(|p| part_json(debug, p)),
        "variants": part.variants.iter().map(|v| json!({
            "name": v.name,
            "when": part.selector_text(&v.selector),
            "uninhabited": v.uninhabited,
            "parts": v.parts.iter().map(|p| part_json(debug, p)).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

/// A type's layout. (`variantParts` only for a type that has them.)
fn layout_json(debug: &DebugInfo<'_>, l: &Layout) -> Value {
    let mut out = json!({
        "name": l.name,
        "size": l.size,
        "union": l.union,
        "waste": l.waste(),
        "padding": l.padding,
        "bitPadding": l.bit_padding,
        "incomplete": l.incomplete,
        "parts": l.parts.iter().map(|p| part_json(debug, p)).collect::<Vec<_>>(),
    });
    if !l.variant_parts.is_empty() {
        let parts = l.variant_parts.iter().map(|v| variant_part_json(debug, v));
        out["variantParts"] = parts.collect();
    }
    out
}

/// The types whose layout changed between `old` and `new`, and those added
/// or removed.
fn diff(old: &[Layout], new: &[Layout], rows: usize, json_out: bool) -> String {
    let d = turbonop_debuginfo::layout::compare(old, new);
    let (changed, added, removed) = (d.changed, d.added, d.removed);
    let take = |len: usize| if rows == 0 { len } else { rows.min(len) };
    if json_out {
        return pretty(&json!({
            "changed": changed[..take(changed.len())].iter().map(|(o, n)| json!({
                "name": n.name,
                "oldSize": o.size, "newSize": n.size,
                "oldWaste": o.waste(), "newWaste": n.waste(),
            })).collect::<Vec<_>>(),
            "changedCount": changed.len(),
            "added": added.iter().take(take(added.len())).map(|l| json!({"name": l.name, "size": l.size})).collect::<Vec<_>>(),
            "addedCount": added.len(),
            "removed": removed.iter().take(take(removed.len())).map(|l| json!({"name": l.name, "size": l.size})).collect::<Vec<_>>(),
            "removedCount": removed.len(),
        }));
    }
    let left_out = |out: &mut String, count: usize| {
        let shown = take(count);
        if shown < count {
            let _ = writeln!(out, "  ({} more; -n 0 lists all)", count - shown);
        }
    };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Types: {} changed layout, {} added, {} removed",
        changed.len(),
        added.len(),
        removed.len()
    );
    if !changed.is_empty() {
        let _ = writeln!(
            out,
            "\nChanged (size, and wasted bytes), largest change first:"
        );
        for (o, n) in &changed[..take(changed.len())] {
            let _ = writeln!(
                out,
                "  {:>+8}  {} ({} -> {} bytes; wasted {} -> {})",
                i128::from(n.size) - i128::from(o.size),
                n.name,
                o.size,
                n.size,
                o.waste(),
                n.waste()
            );
        }
        left_out(&mut out, changed.len());
    }
    for (title, list) in [("Added", &added), ("Removed", &removed)] {
        if list.is_empty() {
            continue;
        }
        let _ = writeln!(out, "\n{title}:");
        for l in list.iter().take(take(list.len())) {
            let _ = writeln!(out, "  {:>8}  {}", l.size, l.name);
        }
        left_out(&mut out, list.len());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{itanium, names_type};

    #[test]
    fn itanium_type_names_round_trip() {
        for (name, want) in [
            ("Padded", Some("6Padded")),
            ("foo::bar", Some("N3foo3barE")),
            ("std::string_view_like", Some("St16string_view_like")),
            ("std::a::b", Some("NSt1a1bE")),
            ("Pair<int, unsigned long>", Some("4PairIimE")),
            ("ns::Box<char16_t>", Some("N2ns3BoxIDsEE")),
            // (A repeated component, or a class argument: substitutions.)
            ("a::a", None),
            ("Vec<Foo>", None),
            ("(anonymous namespace)::X", None),
            ("Func<int (*)(int)>", None),
        ] {
            let got = itanium(name);
            assert_eq!(got.as_deref(), want, "{name}");
            // As a typeinfo name, our demangler reads it back.
            if let Some(m) = got {
                let back = turbonop_demangle::itanium::demangle(&format!("_ZTS{m}")).unwrap();
                assert_eq!(back, format!("typeinfo name for {name}"), "{m}");
            }
        }
    }

    #[test]
    fn a_type_named_in_another() {
        assert!(names_type("Foo *", "Foo"));
        assert!(names_type("const Foo &", "Foo"));
        assert!(names_type("std::vector<Foo, std::allocator<Foo> >", "Foo"));
        assert!(!names_type("FooBar", "Foo"));
        assert!(!names_type("Foo::Inner", "Foo"));
        assert!(!names_type("ns::Foo", "Foo"));
        assert!(names_type("ns::Foo", "ns::Foo"));
    }
}
