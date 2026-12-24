//! What a Rust program shows of the Cargo profile it was built with, and
//! advice in its terms.
//!
//! No setting is recorded as such. What each leaves in the program is:
//!
//! - `panic`: the runtime crate linked, `panic_unwind` or `panic_abort`.
//! - `lto`: whether the standard library's objects were linked as its
//!   libraries have them, were made anew (thin), or are gone, though code
//!   only they had is there (fat). `lto = false` and `"off"` look alike.
//! - `codegen-units`: the units a crate's names or numbers count. (One may
//!   be a small crate's, whatever the setting.)
//! - `incremental`: the program's units, named by hashes alone.
//! - `opt-level`: MSVC's linker's command line, where rustc asks for
//!   identical functions to be folded unless it is 0.
//! - `overflow-checks`: calls to what reports an overflow, from crates
//!   other than the standard library's.
//! - `debug` and `strip`: the debug information and the symbols there are.
//!
//! What none of these says is not said ([`Settings::unsaid`]).

use std::collections::BTreeMap;

use turbonop_debuginfo::DebugInfo;
use turbonop_hash::Set as HashSet;
use turbonop_image::{AnyImage, ImageView};

use crate::recommend::{MIN_SAVING, Recommendation, system_library};
use turbonop_program_model::symbols::{Symbol, SymbolKind};
use turbonop_program_model::toolchain::Toolchain;
use turbonop_references::xref::Xref;
use turbonop_size::crates::{Crates, Origin};

/// `panic`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Panic {
    Unwind,
    Abort,
}

/// `lto`, as far as a program shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkTimeOptimization {
    /// `true`, or `"fat"`.
    Fat,
    /// `"thin"`.
    Thin,
    /// `"thin"`, `false`, or `"off"`: not fat.
    NotFat,
    /// `false`, or `"off"`: not across crates.
    None,
}

/// `opt-level`, as far as a program shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptLevel {
    Zero,
    /// Any other.
    Optimized,
}

/// The settings a Rust program shows it was built with; `None`, or none,
/// for what it doesn't show.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    pub opt_level: Option<OptLevel>,
    pub lto: Option<LinkTimeOptimization>,
    /// The crates compiled in more than one unit, and in how many at least,
    /// most first.
    pub codegen_units: Vec<(String, u32)>,
    /// Whether the program's units are an incremental build's; never a
    /// `false` that is known.
    pub incremental: bool,
    pub panic: Option<Panic>,
    /// The crates whose code checks for overflow.
    pub overflow_checks: Vec<String>,
    /// Whether crates other than the standard library's have debug
    /// information, if there is any to look at.
    pub debug: Option<bool>,
    /// Whether the program is as `strip = "symbols"` leaves it, or not, if
    /// its format would show it (a PDB is apart).
    pub stripped: Option<bool>,
}

/// A setting as a program shows it, for a report.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Shown {
    /// Its name in a Cargo profile.
    pub setting: &'static str,
    /// Its value, or what is known of it.
    pub value: String,
    /// What in the program shows it.
    pub evidence: String,
}

/// A codegen unit, by its object's name or its debug information's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Unit<'a> {
    /// What comes before the crate's name, and the dot after it
    /// (`semver-53cc5f8c232e6c3d`).
    prefix: &'a str,
    name: &'a str,
    id: u64,
    number: u32,
}

/// The unit `text` names: `semver.d8e88031eb797ede-cgu.0`, or an object's
/// (or a library's member's) name or path that ends so, or with `.rcgu.o`
/// after.
fn unit(text: &str) -> Option<Unit<'_>> {
    let text = object(text);
    let (before, number) = text.rsplit_once("-cgu.")?;
    let (before, id) = before.rsplit_once('.')?;
    let (prefix, name) = before.rsplit_once('.').unwrap_or(("", before));
    (!name.is_empty()).then_some(())?;
    Some(Unit {
        prefix,
        name,
        id: u64::from_str_radix(id, 16).ok()?,
        number: number.parse().ok()?,
    })
}

/// An object's name, without its directory, library, and `.rcgu.o`.
fn object(text: &str) -> &str {
    let text = text.strip_suffix(')').unwrap_or(text);
    let text = text.rsplit(['/', '\\', '(']).next().unwrap_or(text);
    // (Thin LTO's have it twice.)
    text.trim_end_matches(".rcgu.o")
}

/// The program an incremental build's object is of, by the object's name
/// (`shop.eigni9qic5b73yfr5l708hdtm.0luj5de.rcgu.o`), or `""` for a unit's
/// own (`0706ly4ydjkv7cjp8qbk9wre1`).
fn incremental_unit(text: &str) -> Option<&str> {
    let hash = |s: &str| {
        s.len() == 25
            && s.bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
            && s.bytes().any(|b| b.is_ascii_digit())
    };
    let name = object(text);
    if hash(name) {
        return Some("");
    }
    let (before, _) = name.rsplit_once('.')?;
    let (program, unit) = before.rsplit_once('.')?;
    (text.ends_with(".rcgu.o") && hash(unit)).then_some(program)
}

/// The most crates compiled in several units that a setting names.
const UNITS_NAMED: usize = 8;

/// The crates the standard library's own objects are of.
const LIBRARY: [&str; 3] = ["std", "core", "alloc"];

/// Functions (no generics) only the standard library's own objects have.
fn of_library(name: &str) -> bool {
    name.starts_with("std::rt::lang_start_internal")
        || name.starts_with("panic_unwind::")
        || name.starts_with("panic_abort::")
}

/// The link-time optimization `objects`, the names of the objects a program
/// was linked of, show; `library`: whether code only the standard library's
/// have is in it.
fn link_time_optimization(objects: &[&str], library: bool) -> Option<LinkTimeOptimization> {
    let units: Vec<Unit<'_>> = objects.iter().filter_map(|o| unit(o)).collect();
    if let Some(u) = units.iter().find(|u| LIBRARY.contains(&u.name)) {
        // (`core-4577d92718737b2b.core.<id>-cgu.0`, as its library has it;
        // `shop.core-4577d92718737b2b.core.<id>-cgu.0`, made for the
        // program; a symbol table names either `core.<id>-cgu.0`.)
        return Some(match u.prefix.rsplit_once('.') {
            _ if u.prefix.is_empty() => LinkTimeOptimization::NotFat,
            Some(_) => LinkTimeOptimization::Thin,
            None => LinkTimeOptimization::None,
        });
    }
    // (compiler_builtins never takes part.)
    let others: HashSet<(&str, u64)> = units
        .iter()
        .filter(|u| u.name != "compiler_builtins")
        .map(|u| (u.name, u.id))
        .collect();
    (library && others.len() == 1).then_some(LinkTimeOptimization::Fat)
}

/// `opt-level` by the command line rustc gave MSVC's linker.
fn opt_level(command: &str) -> Option<OptLevel> {
    // (rustc's, by the toolchain's files it names.)
    if !command.contains("rustlib") {
        return None;
    }
    command.split_ascii_whitespace().find_map(|a| match a {
        "/OPT:REF,ICF" => Some(OptLevel::Optimized),
        "/OPT:REF,NOICF" => Some(OptLevel::Zero),
        _ => None,
    })
}

/// Whether a function is what reports an overflow that is checked for only
/// with `overflow-checks` (a division's always is).
fn reports_overflow(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("core::panicking::panic_const::panic_const_") else {
        return false;
    };
    ["add", "sub", "mul", "neg", "shl", "shr"].iter().any(|o| {
        rest.strip_prefix(o)
            .is_some_and(|r| r.starts_with("_overflow"))
    })
}

/// Whether the program is Rust's: one Rust's runtime starts, or one with
/// more of Rust's code than of other languages', but for the system's.
/// (C++ with some Rust in it isn't: its build isn't Cargo's.)
pub fn is_rust_program(debug: &DebugInfo<'_>, symbols: &[Symbol]) -> bool {
    if !crate::recommend::is_rust(symbols) {
        return false;
    }
    if symbols
        .iter()
        .any(|s| s.name.starts_with("std::rt::lang_start"))
    {
        return true;
    }
    let options = debug.compile_options().unwrap_or_default();
    let compilands = debug.compilands().unwrap_or_default();
    // Whether each compiland's code is Rust's; `None`: the system's, or
    // not known.
    let rust: Vec<Option<bool>> = (0..options.len().max(compilands.len()))
        .map(|i| {
            let o = options.get(i);
            let c = compilands.get(i);
            if o.is_some_and(|o| o.language == "Rust") || c.is_some_and(|c| unit(&c.name).is_some())
            {
                return Some(true);
            }
            let system = c.is_some_and(|c| system_library(&c.name) || system_library(&c.library))
                || o.is_some_and(|o| system_library(&o.source));
            (!system && o.is_some_and(|o| !o.language.is_empty())).then_some(false)
        })
        .collect();
    let (mut of_rust, mut of_others) = (0u64, 0u64);
    for s in symbols.iter().filter(|s| s.kind == SymbolKind::Function) {
        match s.compiland.and_then(|c| rust.get(c as usize)) {
            Some(Some(true)) => of_rust = of_rust.saturating_add(s.size.vm),
            Some(Some(false)) => of_others = of_others.saturating_add(s.size.vm),
            _ => {}
        }
    }
    of_rust >= of_others
}

impl Settings {
    /// Those of a Rust program ([`is_rust_program`]), of its functions and
    /// data `symbols`, and what refers to what, `x`.
    pub fn read(
        image: &AnyImage<'_>,
        debug: &DebugInfo<'_>,
        symbols: &[Symbol],
        x: &Xref,
    ) -> Settings {
        let crates = Crates::read(image, Some(debug));
        let options = debug.compile_options().unwrap_or_default();
        let compilands = debug.compilands().unwrap_or_default();
        // The objects' names: a PDB's or a debug map's, or a symbol
        // table's.
        let files = files(image);
        let mut objects: Vec<&str> = files.iter().map(String::as_str).collect();
        objects.extend(options.iter().map(|o| o.object.as_str()));
        let mut units: Vec<&str> = options.iter().map(|o| o.source.as_str()).collect();
        let names = compilands.iter().map(|c| c.name.as_str());
        if debug.pdb().is_some() {
            objects.extend(names);
        } else {
            units.extend(names);
        }
        let functions = symbols
            .iter()
            .filter(|s| s.kind == SymbolKind::Function)
            .map(|s| s.name.as_str());
        let mut out = Settings::of_objects(image, &crates, &objects, units, functions);
        out.opt_level = debug
            .linker_info()
            .ok()
            .flatten()
            .and_then(|i| i.command_line().and_then(opt_level));
        // Who checks for overflow.
        let nodes = x.graph.nodes();
        for n in x
            .ids()
            .filter(|&n| x.names.get(n as usize).is_some_and(|n| reports_overflow(n)))
        {
            for &(by, _) in x.graph.referrers(n) {
                let by = by as usize;
                let (Some(node), Some(name)) = (nodes.get(by), x.names.get(by)) else {
                    continue;
                };
                if !node.code || reports_overflow(name) {
                    continue;
                }
                // (The crate that compiled it: a generic of core's checks if
                // its user does.)
                let label = match crates.compiled_by(node.start) {
                    Some(c) if c.origin == Origin::Std => continue,
                    Some(c) => crates.crate_label(c),
                    None => match crates.owner(name, None, Some(node.start)) {
                        Some(o) if matches!(o.origin(), Some(Origin::Dependency | Origin::Own)) => {
                            o.label()
                        }
                        _ => continue,
                    },
                };
                if !out.overflow_checks.contains(&label) {
                    out.overflow_checks.push(label);
                }
            }
        }
        out.overflow_checks.sort();
        // Whose debug information there is.
        let described = |i: usize| {
            let o = &options[i];
            if o.language != "Rust" {
                return None;
            }
            let c = compilands.get(i);
            let library = c.is_some_and(|c| c.library.replace('\\', "/").contains("/rustlib/"));
            let of = [Some(o.source.as_str()), c.map(|c| c.name.as_str())];
            let mut of = of.into_iter().flatten().filter_map(unit);
            let std = library || o.source.starts_with("/rustc/") || of.any(|u| of_std(&crates, &u));
            Some(!std)
        };
        let known: Vec<bool> = (0..options.len()).filter_map(described).collect();
        if !known.is_empty() {
            out.debug = Some(known.contains(&true));
        } else if debug.pdb().is_none() {
            out.debug = Some(false);
        }
        out
    }

    /// Those of an image without debug information, by its symbol table, if
    /// that shows it to be a Rust program: one Rust's runtime starts, or one
    /// with more of Rust's names than of C++'s.
    pub fn of_symbols(image: &AnyImage<'_>) -> Option<Settings> {
        let mut names = Vec::new();
        let mut others = 0usize;
        for s in image.symbols() {
            let Ok(raw) = std::str::from_utf8(s.name) else {
                continue;
            };
            let mut name = String::new();
            if turbonop_demangle::rust::is_rust(raw)
                && turbonop_demangle::rust::demangle_into(raw, &mut name)
            {
                names.push(name);
            } else if raw.starts_with(['?']) || raw.starts_with("_Z") || raw.starts_with("__Z") {
                others += 1;
            }
        }
        let starts = |n: &String| n.starts_with("std::rt::lang_start");
        if names.is_empty() || names.len() < others && !names.iter().any(starts) {
            return None;
        }
        let crates = Crates::read(image, None);
        let files = files(image);
        let objects: Vec<&str> = files.iter().map(String::as_str).collect();
        let names = names.iter().map(String::as_str);
        let mut out = Settings::of_objects(image, &crates, &objects, Vec::new(), names);
        // (A Mach-O image's is in its objects, or a dSYM.)
        if image.macho().is_none() {
            out.debug = Some(false);
        }
        Some(out)
    }

    /// What the names of `objects`, the objects a program was linked of, and
    /// of the units its debug information has, and `functions`, its
    /// functions', show.
    fn of_objects<'a>(
        image: &AnyImage<'_>,
        crates: &Crates,
        objects: &[&'a str],
        mut units: Vec<&'a str>,
        functions: impl Iterator<Item = &'a str>,
    ) -> Settings {
        let (mut library, mut unwinds, mut aborts) = (false, false, false);
        for name in functions {
            library |= of_library(name);
            unwinds |= name.starts_with("panic_unwind::");
            aborts |= name.starts_with("panic_abort::");
        }
        let mut out = Settings {
            lto: link_time_optimization(objects, library),
            panic: match (unwinds, aborts) {
                (true, false) => Some(Panic::Unwind),
                (false, true) => Some(Panic::Abort),
                _ => None,
            },
            stripped: stripped(image),
            ..Settings::default()
        };
        units.extend(objects);
        // Each crate's units, by the most its numbers or their count say.
        let mut numbers: BTreeMap<(&str, u64), HashSet<u32>> = BTreeMap::new();
        for u in units
            .iter()
            .filter_map(|u| unit(u))
            .filter(|u| !of_std(crates, u))
        {
            numbers.entry((u.name, u.id)).or_default().insert(u.number);
        }
        for ((name, id), numbers) in &numbers {
            let last = numbers.iter().copied().max().unwrap_or(0);
            let count = last.saturating_add(1);
            if count > 1 {
                let label = crates.by_id(*id).map(|c| crates.crate_label(c));
                out.codegen_units
                    .push((label.unwrap_or_else(|| (*name).to_string()), count));
            }
        }
        out.codegen_units
            .sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        // (One is the allocator's shim, in any build.)
        let mut hashed: BTreeMap<&str, HashSet<&str>> = BTreeMap::new();
        for o in objects {
            if let Some(program) = incremental_unit(o) {
                hashed.entry(program).or_default().insert(object(o));
            }
        }
        out.incremental = hashed.values().any(|units| units.len() > 1);
        out
    }

    /// Each setting the program shows, in a profile's order. (Every crate
    /// compiled in several units is in [`Settings::codegen_units`].)
    pub fn shown(&self) -> Vec<Shown> {
        let mut out = Vec::new();
        let mut show = |setting, value: &str, evidence: String| {
            out.push(Shown {
                setting,
                value: value.to_string(),
                evidence,
            });
        };
        match self.opt_level {
            Some(OptLevel::Zero) => show(
                "opt-level",
                "0",
                "rustc told the linker not to fold identical functions (/OPT:REF,NOICF)".into(),
            ),
            Some(OptLevel::Optimized) => show(
                "opt-level",
                "1, 2, 3, \"s\", or \"z\"",
                "rustc told the linker to fold identical functions (/OPT:REF,ICF)".into(),
            ),
            None => {}
        }
        match self.debug {
            Some(true) => show(
                "debug",
                "\"line-tables-only\" or more",
                "crates other than the standard library's have debug information".into(),
            ),
            Some(false) => show(
                "debug",
                "false, or stripped",
                "no crate has debug information, but for the standard library's, which come with it"
                    .into(),
            ),
            None => {}
        }
        match self.stripped {
            Some(true) => show(
                "strip",
                "\"symbols\" (true), or another tool's",
                "there are no symbols".into(),
            ),
            Some(false) => show(
                "strip",
                "not \"symbols\"",
                "there are symbols, which it would take away".into(),
            ),
            None => {}
        }
        if !self.overflow_checks.is_empty() {
            show(
                "overflow-checks",
                "true",
                format!("called for by code of {}", self.overflow_checks.join(", ")),
            );
        }
        match self.lto {
            Some(LinkTimeOptimization::Fat) => show(
                "lto",
                "true (\"fat\")",
                "one object has the program, and the standard library's code with it".into(),
            ),
            Some(LinkTimeOptimization::Thin) => show(
                "lto",
                "\"thin\"",
                "the standard library's objects were made anew for the program".into(),
            ),
            Some(LinkTimeOptimization::NotFat) => show(
                "lto",
                "\"thin\", false, or \"off\"",
                "the standard library's objects are apart from the program's".into(),
            ),
            Some(LinkTimeOptimization::None) => show(
                "lto",
                "false, or \"off\"",
                "the standard library's objects are linked as its libraries have them".into(),
            ),
            None => {}
        }
        match self.panic {
            Some(Panic::Unwind) => {
                show("panic", "\"unwind\"", "panic_unwind is linked".into());
            }
            Some(Panic::Abort) => {
                show("panic", "\"abort\"", "panic_abort is linked".into());
            }
            None => {}
        }
        if self.incremental {
            show(
                "incremental",
                "true",
                "the program's units are named by hashes".into(),
            );
        }
        if !self.codegen_units.is_empty() {
            let all = &self.codegen_units;
            let mut units: Vec<String> = (all.iter().take(UNITS_NAMED))
                .map(|(c, n)| format!("{c} in {n}"))
                .collect();
            if all.len() > UNITS_NAMED {
                units.push(format!("and {} more", all.len() - UNITS_NAMED));
            }
            show(
                "codegen-units",
                "more than 1",
                format!(
                    "{} compiled in several units, at least: {}",
                    if all.len() == 1 {
                        "1 crate".to_string()
                    } else {
                        format!("{} crates", all.len())
                    },
                    units.join(", ")
                ),
            );
        }
        out
    }

    /// The settings that matter to size which the program doesn't show.
    pub fn unsaid(&self) -> Vec<&'static str> {
        let shown = self.shown();
        [
            "opt-level",
            "debug",
            "strip",
            "lto",
            "panic",
            "codegen-units",
        ]
        .into_iter()
        .filter(|s| !shown.iter().any(|j| j.setting == *s))
        .collect()
    }

    /// The bytes `strip` in the profile would take from an ELF or Mach-O
    /// program ([`turbonop_size::strip::ranges`]): its debug information and
    /// symbols. (A PDB is apart; [`crate::recommend::structural`] has
    /// WebAssembly's.)
    pub fn strip(image: &AnyImage<'_>) -> Option<Recommendation> {
        let sections = image.sections();
        if image.elf().is_none() && image.macho().is_none() {
            return None;
        }
        let ranges = turbonop_size::strip::ranges(image.data());
        let saving: u64 = ranges.iter().map(|r| r.1.saturating_sub(r.0)).sum();
        if saving < MIN_SAVING {
            return None;
        }
        let mut examples: Vec<(String, u64)> = sections
            .iter()
            .filter(|s| {
                let start = s.file_offset;
                s.file_size > 0 && ranges.iter().any(|r| r.0 <= start && start < r.1)
            })
            .map(|s| (String::from_utf8_lossy(s.name).into_owned(), s.file_size))
            .collect();
        examples.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        Some(Recommendation {
            kind: "strip",
            advice: "build with strip = \"symbols\" in the profile (or \"debuginfo\", which keeps function names for backtraces; split-debuginfo = \"packed\" keeps the debug information in a file of its own): the program holds its debug information and symbols, which it doesn't need to run".into(),
            saving,
            examples,
        })
    }

    /// `recommendations` in Rust's terms: a profile's settings, and rustc's
    /// and the `cc` crate's options, for the compiler's and the linker's.
    /// What only C++ could do is left out, and what is done already.
    pub fn in_rusts_terms(
        &self,
        recommendations: Vec<Recommendation>,
        toolchain: Toolchain,
    ) -> Vec<Recommendation> {
        recommendations
            .into_iter()
            .filter_map(|r| self.in_rusts_term(r, toolchain))
            .collect()
    }

    fn in_rusts_term(&self, mut r: Recommendation, toolchain: Toolchain) -> Option<Recommendation> {
        // What to do, and why.
        let (what, why) = r.advice.split_once(": ").unwrap_or((&r.advice, ""));
        let what = match r.kind {
            "function-sections" | "data-sections" => {
                let parts = what
                    .strip_prefix("compile ")
                    .and_then(|w| w.split_once(" with "));
                let Some((name, option)) = parts else {
                    return Some(r);
                };
                let option = option.split(" (").next().unwrap_or(option);
                if unit(name).is_some() || incremental_unit(name).is_some() {
                    // (rustc's default, for code and data both.)
                    "build without -Z function-sections=no".to_string()
                } else {
                    format!(
                        "compile {name} with {option} (from a build script: cc::Build::flag, or CFLAGS)"
                    )
                }
            }
            "gc" => "build without -C link-dead-code (rustc has the linker drop what nothing reaches, unless given it)".to_string(),
            "icf" => match toolchain {
                Toolchain::Msvc if self.opt_level == Some(OptLevel::Zero) => {
                    "build with opt-level = 1 or more in the profile, as the release profile does (rustc then has the linker fold functions), or with -C link-arg=/OPT:ICF".to_string()
                }
                Toolchain::Msvc => "build with -C link-arg=/OPT:ICF".to_string(),
                Toolchain::Gnu => "build with -C link-arg=-Wl,--icf=all (lld)".to_string(),
                Toolchain::Apple => {
                    "build with -C link-arg=-Wl,--icf=all (ld64.lld)".to_string()
                }
                Toolchain::AppleLd => {
                    "build with -C link-arg=-O2 (at -O0 and -O1, clang has Apple's ld fold none)"
                        .to_string()
                }
                Toolchain::Wasm => what.to_string(),
            },
            // (LTO is what would merge them.)
            "duplicate-strings" if self.lto == Some(LinkTimeOptimization::Fat) => return None,
            "duplicates" => {
                "build with lto = true in the profile (or codegen-units = 1, for copies in one crate's units), which leaves one copy of what is the same".to_string()
            }
            "relative-vtables" | "noexcept" => return None,
            "build-paths" if what.contains("=/checkout/") => {
                "build the standard library with the program (-Z build-std, nightly), whose C sources these are".to_string()
            }
            "build-paths" => what.replacen("compile with", "compile its C with", 1),
            "strip" if toolchain == Toolchain::Wasm => {
                "build with strip = true in the profile (keep a copy for debugging)".to_string()
            }
            "vague-linkage" | "visibility" if !what.starts_with("link with") => {
                "export less (#[no_mangle], #[export_name], and a dylib's public items are exported; a cdylib's are only the first two)".to_string()
            }
            _ => linker_option(what),
        };
        let why = match r.kind {
            "duplicates" => format!(
                "{} variables have a copy in several units",
                r.examples.len()
            ),
            _ => why.to_string(),
        };
        r.advice = if why.is_empty() {
            what
        } else {
            format!("{what}: {why}")
        };
        Some(r)
    }
}

/// Whether a unit is of one of the standard library's crates.
fn of_std(crates: &Crates, u: &Unit<'_>) -> bool {
    LIBRARY.contains(&u.name)
        || u.name == "compiler_builtins"
        || crates.by_id(u.id).is_some_and(|c| c.origin == Origin::Std)
}

/// The names of the objects an ELF image was linked of, by its symbol table
/// (`STT_FILE`).
fn files(image: &AnyImage<'_>) -> Vec<String> {
    let Some(elf) = image.elf() else {
        return Vec::new();
    };
    elf.symbols()
        .iter()
        .filter(|s| s.kind == turbonop_elf::SymbolType::FILE)
        .map(|s| String::from_utf8_lossy(s.name).into_owned())
        .collect()
}

/// Advice to link with an option, as rustc is given it.
fn linker_option(what: &str) -> String {
    let Some(rest) = what.strip_prefix("link with ") else {
        return what.to_string();
    };
    // (As the C compiler that links would be given it.)
    let end = rest.find(" (").unwrap_or(rest.len());
    let (option, more) = rest.split_at(end);
    let option = if option.starts_with("-Wl,") {
        option.to_string()
    } else {
        format!("-Wl,{}", option.replace(' ', ","))
    };
    let more = more
        .replace(" (or compile with -fno-semantic-interposition)", "")
        .replace(" (or compile with -fvisibility=hidden)", "");
    format!("build with -C link-arg={option}{more}")
}

/// Whether an ELF, Mach-O, or WebAssembly image has no symbol table (or
/// name section).
fn stripped(image: &AnyImage<'_>) -> Option<bool> {
    if let Some(elf) = image.elf() {
        let kept = |s: &turbonop_elf::Section<'_>| s.kind == turbonop_elf::SectionType::SYMTAB;
        return Some(!elf.sections().iter().any(kept));
    }
    if let Some(m) = image.wasm() {
        let kept = |s: &turbonop_wasm::Section<'_>| {
            s.id == turbonop_wasm::SECTION_CUSTOM && s.name == b"name"
        };
        return Some(!m.sections().iter().any(kept));
    }
    None
}

#[cfg(test)]
#[path = "cargo_profile_tests.rs"]
mod tests;
