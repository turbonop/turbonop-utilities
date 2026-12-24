//! The compilers and options an image's objects were built with.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;

use crate::toolchain::Environment;

/// An object's build, as its debug information records it.
#[derive(Clone, Debug, Default)]
pub struct Build {
    /// The object (module, or DWARF unit's name).
    pub object: String,
    /// The library it came from, if known.
    pub library: String,
    /// The compiler and its version.
    pub compiler: String,
    /// The options that matter, by name (`/GS`: `on`; `-O`: `2`).
    pub options: BTreeMap<String, String>,
    /// The command line it was built with (MSVC's arguments, from
    /// `LF_BUILDINFO`; or `DW_AT_producer`, with the switches recorded).
    pub command: String,
    /// The tool that built it (MSVC's `cl.exe` path).
    pub tool: String,
    /// The directory it was built in.
    pub cwd: String,
    /// Its source file.
    pub source: String,
    /// The PDB the compiler wrote (MSVC).
    pub pdb: String,
}

impl Build {
    /// Whether a compiler built it: not the linker, or an assembler.
    #[must_use]
    pub fn compiled(&self) -> bool {
        self.options
            .get("kind")
            .is_none_or(|kind| kind != "not compiled")
    }
}

/// The objects' builds, from the debug information every command finds
/// (a PDB's modules: S_COMPILE3, and the command line S_BUILDINFO names;
/// DWARF's units, a dSYM's or a debug map's objects', split units'
/// too), and a PDB's record of the link (`S_ENVBLOCK`).
///
/// # Errors
///
/// If the image or its debug information can't be read, or there is none.
pub fn read(
    path: &Path,
    debug: Option<&Path>,
    slice: turbonop_macho::SliceChoice,
) -> Result<(Vec<Build>, Environment), turbonop_program::Error> {
    let opened = turbonop_program::Opened::open_with(path, debug, slice)?;
    let info = opened.debug_info()?;
    let unread = turbonop_program::Error::format(opened.debug_path());
    if let Some(p) = info.pdb() {
        let linker = info
            .linker_info()
            .ok()
            .flatten()
            .map(|i| i.environment)
            .unwrap_or_default();
        return Ok((pdb_builds(p).map_err(unread)?, linker));
    }
    Ok((dwarf_builds(&info).map_err(unread)?, Vec::new()))
}

fn pdb_builds(pdb: &turbonop_pdb::Pdb<'_>) -> turbonop_core::Result<Vec<Build>> {
    use turbonop_codeview::symbols::Symbol;
    let dbi = pdb.dbi()?;
    let ids = pdb.ids().ok();
    let mut out = Vec::new();
    for m in dbi.modules() {
        let mut b = Build {
            object: String::from_utf8_lossy(m.name).into_owned(),
            library: String::from_utf8_lossy(m.object_name).into_owned(),
            ..Build::default()
        };
        if b.object == "* Linker *" {
            continue;
        }
        let Ok(Some(stream)) = pdb.module_stream(m) else {
            out.push(b);
            continue;
        };
        for rec in stream.symbols().take(64) {
            match rec.parse() {
                Ok(Symbol::Compile3 {
                    flags,
                    frontend,
                    backend,
                    version,
                    ..
                }) => {
                    // (Assemblers and tools leave the front end's version 0.)
                    let v = if frontend == [0; 4] {
                        backend
                    } else {
                        frontend
                    };
                    b.compiler = format!(
                        "{} {}.{}.{}.{}",
                        String::from_utf8_lossy(version),
                        v[0],
                        v[1],
                        v[2],
                        v[3]
                    );
                    let lang = flags & 0xFF;
                    b.options.insert(
                        "language".into(),
                        turbonop_debuginfo::codeview_language(lang).into(),
                    );
                    // What the linker made (import libraries' objects,
                    // resources) and assemblers aren't compiled: they have
                    // no compiler's options.
                    if matches!(lang, 3 | 7 | 8 | 9 | 20) {
                        b.options.insert("kind".into(), "not compiled".into());
                        break;
                    }
                    for (bit, name) in [
                        (13, "/GS"),
                        (10, "/LTCG"),
                        (18, "/GL PGO"),
                        (17, "/sdl"),
                        (14, "/hotpatch"),
                    ] {
                        b.options.insert(
                            name.into(),
                            if flags & (1 << bit) != 0 {
                                "on".into()
                            } else {
                                "off".into()
                            },
                        );
                    }
                }
                Ok(Symbol::BuildInfo { id }) => {
                    if let Some(ids) = &ids {
                        let info = turbonop_debuginfo::build_info(ids, id);
                        let [cwd, tool, source, pdb, cmd] = info.map(Option::unwrap_or_default);
                        b.cwd = cwd;
                        b.tool = tool;
                        b.source = source;
                        b.pdb = pdb;
                        if !cmd.is_empty() {
                            b.command = cmd.clone();
                            for (k, v) in msvc_switches(&cmd) {
                                b.options.insert(k, v);
                            }
                            // A switch the command line doesn't give is
                            // at cl's default.
                            for (k, v) in [
                                ("/guard:cf", "off"),
                                ("/guard:ehcont", "off"),
                                ("/Qspectre", "off"),
                                ("runtime library", "/MT"),
                                ("optimization", "/Od"),
                            ] {
                                b.options.entry(k.into()).or_insert_with(|| v.into());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        out.push(b);
    }
    Ok(out)
}

/// The options that matter of an MSVC command line, by name.
fn msvc_switches(cmd: &str) -> Vec<(String, String)> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for t in cmd.split_whitespace() {
        let t = t.trim_matches('"');
        let Some(s) = t.strip_prefix('-').or_else(|| t.strip_prefix('/')) else {
            continue;
        };
        let set = |out: &mut BTreeMap<String, String>, k: &str, v: &str| {
            out.insert(k.to_string(), v.to_string());
        };
        match s {
            "MD" | "MDd" | "MT" | "MTd" => set(&mut out, "runtime library", &format!("/{s}")),
            "GS" => set(&mut out, "/GS", "on"),
            "GS-" => set(&mut out, "/GS", "off"),
            "sdl" => set(&mut out, "/sdl", "on"),
            "sdl-" => set(&mut out, "/sdl", "off"),
            "GL" => set(&mut out, "/GL", "on"),
            "Qspectre" | "Qspectre-load" | "Qspectre-load-cf" => {
                set(&mut out, "/Qspectre", &format!("/{s}"));
            }
            "guard:cf" => set(&mut out, "/guard:cf", "on"),
            "guard:cf-" => set(&mut out, "/guard:cf", "off"),
            "guard:ehcont" => set(&mut out, "/guard:ehcont", "on"),
            "guard:xfg" => set(&mut out, "/guard:xfg", "on"),
            "EHsc" | "EHs" | "EHa" | "EHs-c-" | "EHsc-" => {
                set(&mut out, "exceptions", &format!("/{s}"));
            }
            "GR-" => set(&mut out, "/GR (RTTI)", "off"),
            "Od" | "O1" | "O2" | "Ox" => set(&mut out, "optimization", &format!("/{s}")),
            "Zc:wchar_t-" => set(&mut out, "/Zc:wchar_t", "off"),
            _ if s.starts_with("std:") => set(&mut out, "language standard", &format!("/{s}")),
            _ if s.starts_with("arch:") => set(&mut out, "/arch", &format!("/{s}")),
            _ if s.starts_with("D_ITERATOR_DEBUG_LEVEL=")
                || s.starts_with("D_HAS_ITERATOR_DEBUGGING=") =>
            {
                set(
                    &mut out,
                    "_ITERATOR_DEBUG_LEVEL",
                    s.split('=').nth(1).unwrap_or(""),
                );
            }
            _ if s.starts_with("D_DEBUG") => set(&mut out, "_DEBUG", "defined"),
            _ => {}
        }
    }
    out.into_iter().collect()
}

/// Each DWARF unit's build: its compiler, and the options it records
/// (GCC's `-grecord-gcc-switches` and clang's `-grecord-command-line`, in
/// `DW_AT_producer`; Apple's `DW_AT_APPLE_flags`; clang's
/// `-frecord-command-line`; see [`turbonop_debuginfo::options`]).
fn dwarf_builds(debug: &turbonop_debuginfo::DebugInfo<'_>) -> turbonop_core::Result<Vec<Build>> {
    let units = debug.compilands()?;
    let options = debug.compile_options()?;
    let mut out = Vec::new();
    for (c, o) in units.into_iter().zip(options) {
        let command: Vec<&str> = std::iter::once(o.compiler.as_str())
            .chain(o.args.iter().flatten().map(String::as_str))
            .filter(|w| !w.is_empty())
            .collect();
        let mut b = Build {
            object: if o.object.is_empty() {
                c.name
            } else {
                o.object.clone()
            },
            library: c.library,
            command: command.join(" "),
            compiler: o.compiler,
            cwd: o.directory,
            source: o.source,
            ..Build::default()
        };
        if !o.language.is_empty() {
            b.options.insert("language".into(), o.language);
        }
        for w in o.args.iter().flatten() {
            option(&mut b.options, w);
        }
        out.push(b);
    }
    Ok(out)
}

fn option(opts: &mut BTreeMap<String, String>, w: &str) {
    let w = w.trim_matches('"');
    let set = |opts: &mut BTreeMap<String, String>, k: &str, v: &str| {
        opts.insert(k.to_string(), v.to_string());
    };
    match w {
        _ if w.starts_with("-O") => set(opts, "optimization", w),
        "-fstack-protector"
        | "-fstack-protector-strong"
        | "-fstack-protector-all"
        | "-fno-stack-protector" => set(opts, "stack protector", w),
        "-fPIC" | "-fpic" | "-fPIE" | "-fpie" | "-fno-pic" | "-fno-PIC" | "-fno-pie" => {
            set(opts, "position independence", w);
        }
        _ if w.starts_with("-fcf-protection") => set(opts, "-fcf-protection", w),
        _ if w.starts_with("-mbranch-protection") => set(opts, "-mbranch-protection", w),
        _ if w.starts_with("-D_FORTIFY_SOURCE") || w.starts_with("-U_FORTIFY_SOURCE") => {
            set(opts, "_FORTIFY_SOURCE", w);
        }
        _ if w.starts_with("-D_GLIBCXX_ASSERTIONS") => set(opts, "_GLIBCXX_ASSERTIONS", w),
        "-fstack-clash-protection" | "-fno-stack-clash-protection" => {
            set(opts, "stack clash protection", w);
        }
        "-ftrivial-auto-var-init=zero" | "-ftrivial-auto-var-init=pattern" => {
            set(opts, "auto-var-init", w);
        }
        "-fno-exceptions" | "-fexceptions" => set(opts, "exceptions", w),
        "-fno-rtti" | "-frtti" => set(opts, "RTTI", w),
        _ if w.starts_with("-std=") => set(opts, "language standard", w),
        _ if w.starts_with("-march=") => set(opts, "-march", w),
        _ if w.starts_with("-g") && !w.starts_with("-grecord") => set(opts, "debug information", w),
        "-flto" | "-flto=thin" | "-flto=full" => set(opts, "LTO", w),
        _ if w.starts_with("-fsanitize=") => set(opts, "sanitizers", w),
        _ => {}
    }
}

/// For each option (and the compiler): its values, and the objects with
/// each, the most common first.
pub fn spread(builds: &[Build]) -> BTreeMap<String, Vec<(String, Vec<usize>)>> {
    let mut by: BTreeMap<String, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
    for (i, b) in builds.iter().enumerate() {
        if !b.compiler.is_empty() {
            by.entry("compiler".into())
                .or_default()
                .entry(b.compiler.clone())
                .or_default()
                .push(i);
        }
        let compiled = b.compiled();
        for (k, v) in &b.options {
            if k == "kind" || (!compiled && k != "language") {
                continue;
            }
            by.entry(k.clone())
                .or_default()
                .entry(v.clone())
                .or_default()
                .push(i);
        }
    }
    by.into_iter()
        .map(|(k, values)| {
            let mut v: Vec<(String, Vec<usize>)> = values.into_iter().collect();
            v.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
            (k, v)
        })
        .collect()
}

/// What it means that an image's objects differ in an option.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    /// They may not work together.
    Mismatch,
    /// The image as a whole is less protected.
    Weakens,
    /// Nothing more.
    Differs,
}

impl Severity {
    /// Its name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Severity::Mismatch => "mismatch",
            Severity::Weakens => "weakens",
            Severity::Differs => "differs",
        }
    }
}

/// What it means that objects differ in `option`.
#[must_use]
pub fn severity(option: &str) -> Severity {
    match option {
        "runtime library" | "_ITERATOR_DEBUG_LEVEL" | "_DEBUG" | "/Zc:wchar_t" | "exceptions" => {
            Severity::Mismatch
        }
        "/GS"
        | "stack protector"
        | "/guard:cf"
        | "/guard:ehcont"
        | "-fcf-protection"
        | "-mbranch-protection"
        | "/Qspectre"
        | "_FORTIFY_SOURCE"
        | "position independence"
        | "stack clash protection" => Severity::Weakens,
        _ => Severity::Differs,
    }
}
