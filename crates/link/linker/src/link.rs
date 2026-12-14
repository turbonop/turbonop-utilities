//! A link, from its configuration to the image written.

use std::path::PathBuf;
use std::sync::Arc;

use crate::ilk::{Ilk, kind};
use std::time::Instant;

use crate::config::{Config, PAGE, SectionAlign};
use crate::object::scn;
use crate::resolve::{self, LinkError};
use crate::write::Image;
use crate::{exports, implib, layout};

/// What a link did.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Errors and warnings, in order.
    pub diagnostics: Vec<LinkError>,
    /// Each phase's time (`/TIME`).
    pub times: Vec<(&'static str, std::time::Duration)>,
    /// Whether the image was written.
    pub written: bool,
    /// The files the link wrote (not its incremental state): removed if it
    /// then fails.
    pub files: Vec<PathBuf>,
    /// The process's exit code, if not the last fatal error's: a warning
    /// `/WX` made an error exits with the warning's number, as link.exe's.
    pub exit_code: Option<i32>,
    /// Lines to print before the diagnostics (a repro case's, as link.exe
    /// prints them as it goes: see [`crate::repro`]).
    pub messages: Vec<String>,
    /// Lines to print after them (a failed link's repro case,
    /// `/ONFAILREPRO`'s).
    pub messages_after: Vec<String>,
}

/// What `/WX` does with a warning it makes an error (`code`, reported
/// already): link.exe's LNK1218, and the image (`out`) not left behind: one
/// written, or the last link's, deleted. The process exits with `code`.
pub fn warning_as_error(out: Option<&std::path::Path>) -> LinkError {
    if let Some(p) = out {
        let _ = std::fs::remove_file(p);
    }
    LinkError {
        code: 1218,
        message: "stopped at a warning, since /WX makes warnings errors".to_owned(),
        warning: false,
        source: None,
    }
}

/// What the command line's input `path` is, by its first bytes.
fn input_kind(path: &str) -> resolve::InputKind {
    let mut head = [0u8; 32];
    let read = std::fs::File::open(path).and_then(|mut f| std::io::Read::read(&mut f, &mut head));
    match read {
        Ok(n) => resolve::identify(&head[..n]),
        // (Not found as named: a library on `LIB`'s path, by its
        // extension.)
        Err(_)
            if std::path::Path::new(path)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("lib")) =>
        {
            resolve::InputKind::Library
        }
        Err(_) => resolve::InputKind::Unknown,
    }
}

/// The output's path: `/OUT`, or the name of the first input that isn't a
/// library, with `.exe` (`.dll` for `/DLL`). None if every input is one.
pub fn output_path(c: &Config) -> Option<PathBuf> {
    if let Some(o) = c.image.as_ref().or(c.out.as_ref()) {
        return Some(o.clone());
    }
    let first = c
        .inputs
        .iter()
        .find(|p| input_kind(p) != resolve::InputKind::Library)?;
    let mut p = PathBuf::from(first);
    p.set_extension(
        if c.subsystem.is_some_and(crate::config::Subsystem::is_efi) {
            "efi"
        } else if c.driver.is_some() {
            "sys"
        } else if c.dll {
            "dll"
        } else {
            "exe"
        },
    );
    p.file_name().map(PathBuf::from)
}

/// `/ORDER:@file`'s order: each named function's section (file, section)
/// and its place in the file. A line is a name, a `;` starts a comment. A name nothing defines is LNK4037, one
/// whose section isn't a COMDAT LNK4065, as link.exe warns (and ignores
/// them).
fn function_order(
    r: &resolve::Resolved,
    file: &std::path::Path,
    diagnostics: &mut Vec<LinkError>,
) -> Result<turbonop_hash::Map<(u32, u32), u32>, String> {
    let text =
        std::fs::read(file).map_err(|e| format!("cannot open file '{}': {e}", file.display()))?;
    let text = crate::args::decode_text(&text);
    let mut order = turbonop_hash::Map::default();
    // (About the order file, as the command line names it.)
    let mut warn = |code, message| {
        let warning = LinkError::warning(code, message);
        diagnostics.push(warning.about_as_given(&file.display().to_string()));
    };
    let is_comdat = |(file, section): (u32, u32)| match &r.files[file as usize].kind {
        resolve::FileKind::Object { object, .. } => {
            object.sections[section as usize].comdat.is_some()
        }
        resolve::FileKind::Import { .. } => false,
    };
    // (A `;` starts a comment, wherever in its line it is.)
    let names = text
        .lines()
        .map(|l| l.split(';').next().unwrap_or(l).trim())
        .filter(|l| !l.is_empty());
    for name in names {
        // (x86's C names without their underscore; C++'s and fastcall's as
        // they are.)
        let name = match r.config.machine {
            Some(crate::config::Machine::X86) if !name.starts_with(['?', '@']) => {
                format!("_{name}")
            }
            _ => name.to_owned(),
        };
        let place = r.names.get(name.as_bytes()).and_then(|g| {
            let mut g = g;
            for _ in 0..64 {
                match r.globals[g as usize].def {
                    resolve::Def::Alias(t) => g = t,
                    resolve::Def::Section { file, section, .. } => return Some((file, section)),
                    _ => return None,
                }
            }
            None
        });
        match place {
            Some(p) if is_comdat(p) => {
                let n = crate::n32(order.len());
                order.entry(p).or_insert(n);
            }
            Some(_) => warn(
                4065,
                format!("'{name}' is listed in the order file, but can't be moved"),
            ),
            None => warn(
                4037,
                format!("'{name}' is listed in the order file, but isn't in the link"),
            ),
        }
    }
    Ok(order)
}

/// Whether a relink copies its unchanged modules' streams (and globals)
/// from the last PDB (see `crate::pdb::types`).
const COPY_MODULES: bool = true;

/// Links. The warnings `/IGNORE` names aren't reported. A repro case
/// asked for is made, whatever the link's outcome ([`crate::repro`]).
pub fn link(config: Config) -> Outcome {
    link_with(config, Box::new(crate::ltcg::Host::new()))
}

/// [`link`], the code of `/GL` objects generated by `ltcg`.
pub fn link_with(mut config: Config, ltcg: Box<dyn resolve::Ltcg>) -> Outcome {
    let path = output_path(&config);
    let repro = crate::repro::Plan::of(&mut config, path.as_deref());
    let mut before = Vec::new();
    if let Some(plan) = &repro {
        match plan.begin() {
            Ok(lines) => before = lines,
            Err((lines, e)) => {
                return Outcome {
                    diagnostics: vec![e],
                    messages: lines,
                    ..Outcome::default()
                };
            }
        }
        // (A full link, which reads every input, not a patch.)
        config.turbonop.patch = Some(false);
    }
    let mut out = link_checked(config, path.as_deref(), ltcg);
    if !out.written {
        for file in out.files.drain(..) {
            let _ = std::fs::remove_file(file);
        }
    }
    if let Some(plan) = &repro {
        let said = plan.finish(!out.written);
        before.extend(said.before);
        out.messages = before;
        out.messages_after = said.after;
        out.diagnostics.extend(said.diagnostics);
    }
    out
}

/// [`link`] without a repro case: `/IGNORE` and `/WX` applied (`path`: the
/// output's).
fn link_checked(
    config: Config,
    path: Option<&std::path::Path>,
    ltcg: Box<dyn resolve::Ltcg>,
) -> Outcome {
    let ignored = config.ignore_warnings.clone();
    // (`/WX`: kept to apply after.)
    let wx = config.clone();
    let mut out = link_reporting_all(config, ltcg);
    out.diagnostics
        .retain(|d| !(d.warning && ignored.contains(&d.code)));
    // (A warning `/WX` makes an error: LNK1218, no image, and the warning's
    // number the exit code.)
    if let Some(code) = out
        .diagnostics
        .iter()
        .find(|d| d.warning && d.code != LinkError::NOTE && wx.treats_as_error(d.code))
        .map(|d| d.code)
    {
        out.diagnostics.push(warning_as_error(path));
        out.written = false;
        out.exit_code = Some(i32::try_from(code).unwrap_or(1));
    }
    out
}

/// `/BASE:@file,key`: the base (and the largest size) the file gives the
/// key; the default base if it has none (LNK4198). Whether the link goes
/// on: not if the file can't be read (LNK1104).
fn read_base_file(config: &mut Config, diagnostics: &mut Vec<LinkError>) -> bool {
    let Some((file, key)) = config.base_file.clone() else {
        return true;
    };
    let Ok(text) = std::fs::read(&file) else {
        let message = format!("cannot open file '{}'", file.display());
        diagnostics.push(LinkError::error(1104, message));
        return false;
    };
    match base_from_file(&String::from_utf8_lossy(&text), &key) {
        Some((base, max)) => {
            config.base = Some(base);
            config.base_max = max.or(config.base_max);
        }
        None => {
            let message =
                format!("no line for '{key}' in the base address file; using the default base");
            let warning = LinkError::warning(4198, message);
            diagnostics.push(warning.about_as_given(&file.display().to_string()));
        }
    }
    true
}

/// How many files a link has for it to take a while: a tenth of a second.
const MANY_FILES: usize = 2000;

/// [`link`], every warning reported (`/IGNORE` not applied).
fn link_reporting_all(mut config: Config, ltcg: Box<dyn resolve::Ltcg>) -> Outcome {
    // (When the link began: an input written since can't be trusted by its
    // stamp alone.)
    let started = std::time::SystemTime::now();
    // (This link's identity, for its side files.)
    let link_id = crate::incremental::stable_id(&[
        &started
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
            .to_le_bytes(),
        &std::process::id().to_le_bytes(),
    ]);
    let mut out = Outcome::default();
    // The `.def` file (named in messages as given): read now (it sets
    // options), its messages said in the exports pass, first, as link.exe
    // reads it there: LNK1104 if it can't be read; its own (see
    // [`exports::parse_def`]), a fatal one ending the link there, after
    // the objects' own messages.
    let beside = output_path(&config);
    let mut def_messages = Vec::new();
    let def_name = config.def.as_ref().map(|d| d.display().to_string());
    if let (Some(def), Some(shown)) = (config.def.clone(), &def_name) {
        match std::fs::read(&def) {
            Err(_) => def_messages.push(LinkError::error(
                1104,
                format!("cannot open file '{shown}'"),
            )),
            Ok(b) => {
                let (d, messages) = exports::parse_def(&crate::args::decode_text(&b), shown);
                if messages.iter().all(|m| m.warning) {
                    exports::apply_def(&mut config, &d);
                }
                def_messages.extend(messages);
                config.def_contents = Some(b);
            }
        }
    }
    // (Said in the exports pass: the .def file's, then the command line's
    // /EXPORTs' own, then theirs given again.)
    let (def_repeated, options_repeated) = exports::settle(&mut config, def_name.as_deref());
    def_messages.extend(def_repeated);
    def_messages.append(&mut config.export_messages);
    def_messages.extend(options_repeated);
    config.export_messages = def_messages;
    let mut phase = Instant::now();
    let mut lap = |name: &'static str, out: &mut Outcome| {
        let now = Instant::now();
        out.times.push((name, now - phase));
        phase = now;
    };
    // No object to link (none given, or only libraries): link.exe's LNK4001,
    // and without /MACHINE, LNK4068 (x64, as no object says otherwise; with
    // resources alone too); the link goes on. (Not where /WHOLEARCHIVE takes
    // a library's objects.)
    let takes_whole =
        (config.whole_archive.iter()).any(|library| library.is_some() || !config.inputs.is_empty());
    let no_objects = config
        .inputs
        .iter()
        .all(|p| input_kind(p) == resolve::InputKind::Library);
    if no_objects {
        // (One that can't be opened is all link.exe says.)
        let directories = resolve::library_directories();
        let missing =
            |path: &&String| !resolve::find_input(path, &config.lib_paths, &directories).is_file();
        if let Some(path) = config.inputs.iter().find(missing) {
            out.diagnostics.push(LinkError::error(
                1181,
                format!("cannot open input file '{path}'"),
            ));
            return out;
        }
        if !takes_whole {
            out.diagnostics.push(LinkError::warning(
                4001,
                "only libraries given, no objects".to_owned(),
            ));
        }
    }
    if config.machine.is_none()
        && !takes_whole
        && config.inputs.iter().all(|p| {
            matches!(
                input_kind(p),
                resolve::InputKind::Library | resolve::InputKind::Resources
            )
        })
    {
        out.diagnostics.push(LinkError::warning(
            4068,
            "no /MACHINE given, and nothing to tell it from: X64 assumed".to_owned(),
        ));
    }
    // The output's name: `/OUT`'s, the `.def` file's, or the first object's;
    // the files beside it are named for the object, whatever the `.def` file
    // says.
    let path = match (beside, output_path(&config)) {
        (Some(beside), Some(path)) => {
            if path.file_stem() != beside.file_stem() {
                config.implib_inferred = config.implib.is_none();
                for (file, extension) in [
                    (&mut config.implib, "lib"),
                    (&mut config.pdb, "pdb"),
                    (&mut config.ilk, "ilk"),
                ] {
                    file.get_or_insert_with(|| beside.with_extension(extension));
                }
            }
            path
        }
        _ => {
            out.diagnostics.push(LinkError::error(
                1159,
                "the output file has no name: give /OUT".to_owned(),
            ));
            return out;
        }
    };
    config.image = Some(path.clone());
    // (An EXE of no objects has no entry point: LNK1561, as link.exe.)
    if no_objects && !config.dll && config.entry == crate::config::Entry::Inferred {
        out.diagnostics.push(LinkError {
            code: 1561,
            message: "no entry point: give /ENTRY".into(),
            warning: false,
            source: None,
        });
        return out;
    }
    if config.turbonop.incremental {
        config.count_files();
    }
    // (A patch relink, if it can: the changed objects alone linked into the
    // last image and PDB, in place.)
    // (Not with `/DEBUGTYPE:PDATA`: a patch doesn't make the PDB's copies
    // of the function table and unwind information again; nor with
    // `/PDBINJECT:MAPFILE`, whose map is the whole link's.)
    if config.turbonop.incremental
        && config.turbonop.patches()
        && config.debug != crate::config::Debug::None
        && !config.debug_pdata
        && !config.pdb_inject_map
    {
        let pdb = config
            .pdb
            .clone()
            .unwrap_or_else(|| path.with_extension("pdb"));
        crate::link_is_long();
        match crate::patch::relink(&config, &path, &pdb, started) {
            Ok(p) => {
                crate::tell(&format!(
                    "turbonop-link: incremental patch: done, {} objects",
                    p.changed
                ));
                out.diagnostics.extend(p.warnings);
                out.written = true;
                lap("patch", &mut out);
                return out;
            }
            Err(why) => crate::tell(&format!(
                "turbonop-link: incremental patch: not done: {why}"
            )),
        }
    }
    let options_base_file = config.base_file.is_some();
    if !read_base_file(&mut config, &mut out.diagnostics) {
        return out;
    }
    // `/STUB`: an MS-DOS program of at least a DOS header's 64 bytes, "MZ"
    // first (LNK1132); a header whose relocations start before 0x40 isn't
    // a full one (LNK4060). Each about the file, as given.
    if let Some(path) = config.stub.clone() {
        let shown = path.display().to_string();
        match std::fs::read(&path) {
            Err(_) => {
                out.diagnostics.push(LinkError {
                    source: Some(shown.clone()),
                    ..LinkError::error(1104, format!("cannot open file '{shown}'"))
                });
                return out;
            }
            Ok(b) if b.len() < 0x40 || !b.starts_with(b"MZ") => {
                out.diagnostics.push(LinkError {
                    source: Some(shown.clone()),
                    ..LinkError::error(
                        1132,
                        format!("not an MS-DOS program that can be the stub: '{shown}'"),
                    )
                });
                return out;
            }
            Ok(mut b) => {
                if u16::from_le_bytes([b[0x18], b[0x19]]) < 0x40 {
                    out.diagnostics.push(LinkError {
                        source: Some(shown.clone()),
                        ..LinkError::warning(
                            4060,
                            "the stub program's MS-DOS header is shorter than 64 bytes".to_owned(),
                        )
                    });
                }
                b.resize(b.len().next_multiple_of(8), 0);
                config.stub_image = Some(b);
            }
        }
    }
    // /GL objects: their code generated by the compiler's back end, as
    // symbols are resolved (docs/turbonop-link-c2.md).
    let resolved = resolve::resolve_with(config, Some(ltcg), &mut out.diagnostics);
    let Some(mut resolved) = resolved else {
        return out;
    };
    lap("resolve", &mut out);
    if resolved.files.len() >= MANY_FILES {
        crate::link_is_long();
    }
    // (What the objects' directives gave: the image's name, its base.)
    let path = output_path(&resolved.config).unwrap_or(path);
    if !options_base_file && !read_base_file(&mut resolved.config, &mut out.diagnostics) {
        return out;
    }
    // (A file of the PDB's name that is something else isn't written over.)
    let pdb_path = crate::pdb::pdb_path(&resolved, &path);
    if resolved.config.debug != crate::config::Debug::None && !crate::pdb::may_write_over(&pdb_path)
    {
        out.diagnostics.push(crate::pdb::cannot_write(&pdb_path));
        return out;
    }
    // A directive's `/SUBSYSTEM` version too low: LNK4010, the default
    // assumed (the command line's was said as the inputs were read).
    if let Some(m) = resolved.config.settle_subsystem_version() {
        out.diagnostics.push(LinkError::warning(4010, m));
    }
    // (A native image's checksum, which a patch doesn't keep: the subsystem
    // known only now, if a directive gave it.)
    if resolved.config.needs_checksum() {
        resolved.config.turbonop.incremental = false;
    }
    // `/MERGE`, carried out as link.exe does, with its diagnostics.
    let merges = crate::merge::plan(&resolved);
    out.diagnostics.extend(merges.diagnostics.iter().cloned());
    if merges.fatal {
        return out;
    }
    // (A library's member may ask for it, read since it was first checked.)
    if let Some(e) = crate::hot_patch::refused(&resolved.config) {
        out.diagnostics.push(e);
        return out;
    }
    // The options that say how the image is loaded, and its base, as
    // link.exe checks them.
    let mut said = crate::loading::check(&mut resolved.config, &path);
    if said.last().is_none_or(|e| e.warning) {
        said.extend(crate::base_address::check(&resolved.config));
    }
    let refused = said.last().is_some_and(|e| !e.warning);
    out.diagnostics.extend(said);
    if refused {
        return out;
    }
    // `/ALIGN` below a section's alignment: link.exe's LNK1164 about the
    // first such section in the image, by the inputs' order (its number in
    // its object).
    {
        let align = resolved.config.align.unwrap_or(0x1000);
        for file in &resolved.files {
            let resolve::FileKind::Object { object, .. } = &file.kind else {
                continue;
            };
            if object.largest_alignment <= align {
                continue;
            }
            if let Some((k, s)) = object
                .sections
                .iter()
                .enumerate()
                .find(|(_, s)| s.is_image(object) && s.alignment() > align)
            {
                out.diagnostics.push(
                    LinkError::error(
                        1164,
                        format!(
                            "section 0x{:X} is aligned to {}, more than /ALIGN allows",
                            k + 1,
                            s.alignment()
                        ),
                    )
                    .about(&file.name),
                );
                return out;
            }
        }
    }
    if let Some(e) = crate::load_config::refused(&resolved) {
        out.diagnostics.push(e);
        return out;
    }
    lap("checks before the layout", &mut out);
    out.times.extend(resolved.times.iter().copied());
    for line in &resolved.log {
        crate::tell(line);
    }

    let mut roots: Vec<u32> = resolved.entry.into_iter().collect();
    let machine = resolved.config.target_machine();
    let own = [
        machine.symbol(b"_load_config_used"),
        machine.symbol(b"_tls_used"),
    ];
    for name in resolved
        .config
        .includes
        .iter()
        .map(String::as_bytes)
        .chain(own.iter().map(Vec::as_slice))
    {
        if let Some(g) = resolved.names.get(name) {
            roots.push(g);
        }
    }
    for e in &resolved.config.exports {
        let name = exports::target(e);
        if let Some(g) = resolved.names.get(name.as_bytes()) {
            roots.push(g);
        }
    }
    let export_table = match export_table(
        &resolved.config,
        &resolved.names,
        &resolved.globals,
        &path,
        resolved.config.force_unresolved,
    ) {
        Ok(t) => t,
        Err(e) => {
            out.diagnostics.push(e);
            return out;
        }
    };
    // /SAFESEH (x86): an object not compatible with it, LNK2026 each (in
    // the order they were loaded), then LNK1281, as link.exe says them.
    if resolved.config.safe_seh == Some(true) && resolved.config.target_machine().is_x86() {
        let unsafe_objects: Vec<LinkError> = resolved
            .files
            .iter()
            .filter(|f| f.idata.is_none())
            .filter(|f| match &f.kind {
                resolve::FileKind::Object { object, .. } => !layout::safe_seh_compatible(object),
                resolve::FileKind::Import { .. } => false,
            })
            .map(|f| {
                LinkError::error(
                    2026,
                    "has no list of safe exception handlers, which /SAFESEH needs".to_owned(),
                )
                .about(&f.name)
            })
            .collect();
        if !unsafe_objects.is_empty() {
            out.diagnostics.extend(unsafe_objects);
            let mut e =
                LinkError::error(1281, "no image made: /SAFESEH can't be honored".to_owned());
            e.source = output_path(&resolved.config).map(|p| p.display().to_string());
            out.diagnostics.push(e);
            return out;
        }
    }
    let mut all = Vec::new();
    for (source, (name, data)) in resolved.resources.iter().enumerate() {
        match crate::resources::parse_res(data) {
            Ok(r) => all.extend(r.into_iter().map(|mut r| {
                r.source = crate::n32(source);
                r
            })),
            Err(m) => {
                out.diagnostics.push(LinkError {
                    code: 1123,
                    message: format!(
                        "can't turn this into an object, as it is damaged: {name}: {m}"
                    ),
                    warning: false,
                    source: None,
                });
                return out;
            }
        }
    }
    // The manifest: written beside the image, or one of its resources.
    let mut res_files = resolved.resources.len();
    let manifest = crate::manifest::make(&resolved.config, &path);
    if manifest.is_ok() {
        (out.files).extend(crate::manifest::side_by_side(&resolved.config, &path));
    }
    match manifest {
        Ok(Some(embedded)) => {
            res_files += 1;
            all.push(embedded);
        }
        Ok(None) => {}
        Err(e) => {
            out.diagnostics.push(e);
            return out;
        }
    }
    let resources = if res_files == 0 {
        None
    } else {
        match crate::resources::plan(all) {
            Ok(mut r) => {
                r.files_merged = crate::n32(res_files - 1);
                Some(r)
            }
            Err(m) => {
                out.diagnostics.push(LinkError {
                    code: 1123,
                    message: m,
                    warning: false,
                    source: None,
                });
                return out;
            }
        }
    };
    let order = match &resolved.config.order {
        Some(file) => match function_order(&resolved, file, &mut out.diagnostics) {
            Ok(o) => o,
            Err(m) => {
                out.diagnostics.push(LinkError {
                    code: 1104,
                    message: m,
                    warning: false,
                    source: None,
                });
                return out;
            }
        },
        None => turbonop_hash::Map::default(),
    };
    let debug = resolved.config.debug != crate::config::Debug::None;
    // (The `/NATVIS` and `/SOURCELINK` files, for the PDB.)
    let pdb_sources = if debug {
        match crate::pdb_sources::read(&resolved.config.pdb_sources) {
            Ok(read) => read,
            Err(e) => {
                out.diagnostics.push(e);
                return out;
            }
        }
    } else {
        Vec::new()
    };
    // (The incremental layout's state: its one file, `<out>.ilk`, mapped.)
    let state_file = resolved
        .config
        .turbonop
        .incremental
        .then(|| Arc::new(Ilk::open(&resolved.config.ilk_path(&path))));
    let state_ref = state_file.as_ref();
    // (The incremental layout's last GSI state, read while the image is
    // laid out.)
    let gsi_ahead = state_file
        .as_ref()
        .filter(|_| debug && pdb_path.is_file())
        .map(|f| {
            let (p, side) = (pdb_path.clone(), f.side(kind::GSI));
            std::thread::spawn(move || crate::incremental::load_gsi_beside(&p, &side))
        });
    #[allow(
        clippy::type_complexity,
        reason = "the identities, and the objects' hashes"
    )]
    // (If a patch relink could do this one: the last state, the changed
    // objects; for the patch's check.)
    let mut patch_plan: Option<(Box<crate::incremental::State>, Vec<usize>)> = None;
    let mut incremental_ids: Option<(
        Vec<crate::incremental::Id>,
        Option<crate::incremental::Contents>,
    )> = None;
    // The PDB's types begun at once, while the image is laid out (they
    // need only the inputs); then the image and the PDB, at once.
    // (The incremental layout's last PDB, if there is one; with the last
    // link's state, a relink: its types begun once it is pinned, knowing
    // which modules are copied, and so which objects take no part.)
    let last_pdb = resolved
        .config
        .turbonop
        .incremental
        .then_some(pdb_path.as_path())
        .filter(|p| p.is_file())
        // (One of another `/PDBPAGESIZE` is written anew.)
        .filter(|p| pdb_page_size(p) == Some(resolved.config.pdb_page_size));
    let relink = last_pdb.is_some() && state_file.as_ref().is_some_and(|f| f.has(kind::STATE));
    let resolved_ref = &resolved;
    let (layout, (bytes, problems, held), pdb, ilk, map_body) = std::thread::scope(|scope| {
        let mut types = (debug && !relink).then(|| {
            scope.spawn(move || crate::pdb::types(resolved_ref, last_pdb, &[], state_ref))
        });
        let mut layout =
            layout::layout(&resolved, &roots, export_table, resources, &order, &merges);
        if debug {
            layout.set_codeview_name(crate::pdb::image_pdb_name(&resolved, &pdb_path));
        }
        // (The incremental layout: pinned to the last link's, if it can be.)
        if let Some(f) = state_ref {
            let prepared =
                crate::incremental::prepare(&resolved, &mut layout, &f.side(kind::STATE), started);
            if let Some(m) = &prepared.message {
                crate::tell(m);
            }
            if debug && relink {
                // (The modules the same as the last link's copied, their
                // objects left out of the merge. Not for a repro case, which
                // needs every type server the objects name.)
                let copied = if COPY_MODULES && resolved_ref.config.reads.is_none() {
                    prepared.unchanged
                } else {
                    Vec::new()
                };
                types =
                    Some(scope.spawn(move || {
                        crate::pdb::types(resolved_ref, last_pdb, &copied, state_ref)
                    }));
            }
            patch_plan = prepared.patch;
            incremental_ids = Some((prepared.ids, prepared.contents));
        }
        lap("layout", &mut out);
        let blocks = Image::new(&resolved, &layout).base_relocations();
        layout.add_base_relocations(blocks);
        lap("base relocations", &mut out);
        let image = Image::new(&resolved, &layout);
        // (The incremental layout's state for the next link, encoded at
        // once with the image and the PDB; written last, once they are.)
        // (The map's body, made meanwhile: it needs only the layout. Its
        // header waits for the image, whose /Brepro stamp is its hash.)
        let wants_map = resolved.config.map.is_some();
        let (map_body, ((written, ilk), pdb)) = turbonop_par::join(
            || wants_map.then(|| image.map_body(&path)),
            || {
                turbonop_par::join(
                    || {
                        turbonop_par::join(
                            || {
                                let started = std::time::Instant::now();
                                let (bytes, problems) = image.write(resolved.entry);
                                if resolved.config.time_detail {
                                    crate::tell(&format!(
                                        "turbonop-link:   image written (in memory): {:.1} ms",
                                        started.elapsed().as_secs_f64() * 1000.0
                                    ));
                                }
                                let (bytes, held) = if problems.is_empty() {
                                    hold_image(&resolved, &layout, &path, bytes)
                                } else {
                                    (bytes, None)
                                };
                                if held.is_some() && resolved.config.time_detail {
                                    crate::tell(&format!(
                                        "turbonop-link:   image written (to its temporary): {:.1} ms",
                                        started.elapsed().as_secs_f64() * 1000.0
                                    ));
                                }
                                (bytes, problems, held)
                            },
                            || {
                                incremental_ids.as_ref().map(|ids| {
                                    // (Its steps timed, with /TIME+.)
                                    let timed = |what: &str, at: std::time::Instant| {
                                        if resolved.config.time_detail {
                                            crate::tell(&format!(
                                                "turbonop-link:   incremental, {what}: {:.1} ms",
                                                at.elapsed().as_secs_f64() * 1000.0
                                            ));
                                        }
                                    };
                                    // (Two at once: the state, made and encoded; and
                                    // the symbol table and the references, made and
                                    // written.)
                                    turbonop_par::join(
                                        || {
                                            let at = std::time::Instant::now();
                                            let mut state = crate::incremental::state(
                                                &resolved,
                                                &layout,
                                                &ids.0,
                                                ids.1.clone(),
                                                started,
                                            );
                                            state.link = link_id;
                                            timed("the state made", at);
                                            let at = std::time::Instant::now();
                                            let encoded = crate::incremental::encode(&state);
                                            timed("the state encoded", at);
                                            encoded
                                        },
                                        || {
                                            let at = std::time::Instant::now();
                                            // (Every global's place, for a patch.)
                                            let places: Vec<(
                                                &'static [u8],
                                                crate::incremental::SymbolPlace,
                                            )> = turbonop_par::map_range(
                                                resolved.globals.len(),
                                                4096,
                                                |g| {
                                                    let (target, stub) =
                                                        image.global_place(crate::n32(g));
                                                    (
                                                        resolved.globals[g].name,
                                                        crate::incremental::SymbolPlace {
                                                            target,
                                                            stub,
                                                        },
                                                    )
                                                },
                                            );
                                            let (relocator, stubs) = image.relocator();
                                            // (What each object refers to, for a
                                            // patch whose references change.)
                                            let refs = crate::incremental::References::of(
                                                &resolved, link_id,
                                            );
                                            timed(
                                                "the globals' places and the references made",
                                                at,
                                            );
                                            let at = std::time::Instant::now();
                                            // (Written now, while the PDB is made:
                                            // into the `.ilk`'s fresh pages, committed
                                            // with the rest at the end; until then
                                            // the last link's are read. The two at
                                            // once.)
                                            let saved = state_ref.map_or(Ok(()), |f| {
                                                let (syms, refs) =
                                                    turbonop_par::join(
                                                        || {
                                                            crate::incremental::save_syms(
                                                    &f.side(kind::SYMBOLS),
                                                    link_id,
                                                    relocator.base,
                                                    relocator.tls,
                                                    stubs,
                                                    &places,
                                                )
                                                .and_then(|()| {
                                                    f.side(kind::ALIASES).write(&[])?;
                                                    crate::incremental::add_aliases(
                                                        &f.side(kind::ALIASES),
                                                        &image.aliases(),
                                                    )
                                                })
                                                .map_err(|e| {
                                                    format!("turbonop-link: the symbol table: {e}")
                                                })
                                                        },
                                                        || {
                                                            crate::incremental::save_references(
                                                    &f.side(kind::REFERENCES),
                                                    &refs,
                                                )
                                                .map_err(|e| {
                                                    format!("turbonop-link: the references: {e}")
                                                })
                                                        },
                                                    );
                                                syms.and(refs)
                                            });
                                            timed("the symbol table and references saved", at);
                                            saved
                                        },
                                    )
                                })
                            },
                        )
                    },
                    || {
                        types.map(|t| {
                            let waited = std::time::Instant::now();
                            let mut work =
                                t.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
                            work.sources = pdb_sources;
                            if resolved.config.time_detail {
                                crate::tell(&format!(
                                    "pdb: waited for the types: {:.1} ms",
                                    waited.elapsed().as_secs_f64() * 1000.0
                                ));
                            }
                            let ahead = gsi_ahead.and_then(|h| h.join().ok()).flatten();
                            crate::pdb::build(
                                &resolved, &layout, &image, &pdb_path, work, ahead, state_ref,
                            )
                        })
                    },
                )
            },
        );
        drop(image);
        (layout, written, pdb, ilk, map_body)
    });
    if let Some(e) = crate::base_address::check_extent(&resolved.config, layout.image_size) {
        out.diagnostics.push(e);
        return out;
    }
    // A .CRT section in the image (not merged into .rdata, as the CRT's
    // directives merge it): LNK4210, about each object in it, in the
    // order of its contributions (its groups by name), as link.exe's.
    if let Some(crt) = layout.sections.iter().find(|s| s.name == b".CRT") {
        let mut said: Vec<u32> = Vec::new();
        for &c in &crt.chunks {
            if let crate::layout::ChunkKind::Input(f, _) = layout.chunks[c as usize].kind
                && !said.contains(&f)
            {
                said.push(f);
                out.diagnostics.push(LinkError {
                    code: 4210,
                    message: "has a .CRT section that stays in the image: its static constructors or destructors may never run"
                        .to_owned(),
                    warning: true,
                    source: Some(resolve::shown_name(&resolved.files[f as usize].name)),
                });
            }
        }
    }
    // `/DEPENDENTLOADFLAG`, or `/GUARD`'s tables (below), with no load
    // configuration to hold them: LNK4266 (the image is made, its tables
    // unreachable), but of an image Windows doesn't load.
    let has_load_config = resolved
        .names
        .get(&resolved.config.symbol(b"_load_config_used")[..])
        .is_some_and(|g| resolved.globals[g as usize].def != resolve::Def::Undefined);
    let lacks_load_config = !has_load_config && resolved.config.is_for_windows();
    let no_load_config = |option: &str| {
        LinkError::warning(
            4266,
            format!("no _load_config_used is defined, so Windows won't see the effect of {option}"),
        )
    };
    if lacks_load_config && resolved.config.dependent_load_flag.is_some_and(|f| f != 0) {
        out.diagnostics.push(no_load_config("/DEPENDENTLOADFLAG"));
    }
    // `/SECTION` naming a section the image hasn't: LNK4039. One the
    // image has, given a letter or an alignment link.exe doesn't take:
    // LNK1137, the link ends; aligned, but not a driver's: LNK4108; to more
    // than a page: LNK4226; SHARED
    // without WRITE: LNK4223.
    let mut shared_imports = false;
    for attributes in &resolved.config.sections {
        let name = attributes.name.as_bytes();
        // (Merged into another, as if it weren't.)
        let section = crate::merge::section_spoken_of(&merges, name)
            .map(|c| crate::merge::attributes_given(&resolved.config, name, c))
            .or_else(|| {
                let in_image = layout.sections.iter().find(|s| s.name == name);
                in_image
                    .filter(|_| name != b".reloc")
                    .map(|s| s.characteristics)
            });
        if let Some(characteristics) = section {
            let align = attributes.align;
            if align.is_some() && resolved.config.driver.is_none() {
                out.diagnostics.push(LinkError::warning(
                    4108,
                    "/SECTION sets an alignment, but this isn't a /DRIVER link: Windows may refuse to load the image".to_owned(),
                ));
            }
            // (Against `/ALIGN`'s, though an EFI ROM image's isn't that.)
            let least = resolved.config.align.unwrap_or(PAGE);
            if attributes.invalid || align.is_some_and(|a| !a.is_valid(least)) {
                out.diagnostics.push(LinkError {
                    code: 1137,
                    message: format!("/SECTION doesn't take '{}'", attributes.given),
                    warning: false,
                    source: None,
                });
                return out;
            }
            if let Some(SectionAlign::To(align)) = align
                && align > PAGE
            {
                let message = crate::config::alignment_past_a_page(align);
                out.diagnostics.push(LinkError::warning(4226, message));
            }
            if attributes.set & scn::MEM_SHARED == 0 {
                // (Nothing to say of it.)
            } else if characteristics & scn::MEM_WRITE != 0 {
                shared_imports |= name == b".idata";
            } else {
                out.diagnostics.push(LinkError {
                    code: 4223,
                    message: format!(
                        "section '{}' is to be shared (S) but not writable (W), so sharing it changes nothing",
                        attributes.name
                    ),
                    warning: true,
                    source: None,
                });
            }
        }
        if section.is_none() {
            out.diagnostics.push(LinkError {
                code: 4039,
                message: format!(
                    "/SECTION names '{}', which the image doesn't have",
                    attributes.name
                ),
                warning: true,
                source: None,
            });
        }
    }
    // The imports' section shared and writable (said though the image has
    // none of its own, or no imports): LNK4238.
    if shared_imports {
        out.diagnostics.push(LinkError::warning(
            4238,
            "/SECTION makes the imports' section shared and writable: processes would overwrite each other's import addresses"
                .to_owned(),
        ));
    }
    // (Said only if there is a function for the table.)
    if lacks_load_config && resolved.config.guard_tables() && !layout.guard.functions.is_empty() {
        out.diagnostics.push(no_load_config("/GUARD"));
    }
    // Guarded, with the import addresses in a `.rdata` that is more than
    // read (`/SECTION:.rdata,RW`): LNK4274, as link.exe 14.52 says it, of no
    // other section.
    if resolved.config.guard_tables()
        && layout.sections.iter().any(|s| {
            s.name == b".rdata"
                && s.characteristics & (scn::MEM_WRITE | scn::MEM_EXECUTE) != 0
                && s.chunks.iter().any(|&c| {
                    matches!(
                        layout.chunks[c as usize].kind,
                        crate::layout::ChunkKind::ImportAddresses(_)
                    )
                })
        })
    {
        out.diagnostics.push(LinkError::warning(
            4274,
            "section '.rdata' holds the import addresses and isn't read-only, which weakens /GUARD"
                .to_owned(),
        ));
    }
    // A shared, writable section with base relocations (each process would
    // relocate the one copy): LNK4092.
    for section in &layout.sections {
        if section.characteristics & (scn::MEM_SHARED | scn::MEM_WRITE)
            == scn::MEM_SHARED | scn::MEM_WRITE
            && layout.has_base_relocations(section)
        {
            out.diagnostics.push(LinkError::warning(
                4092,
                format!(
                    "section '{}' is shared and writable, but has addresses to relocate: processes loading the image at different bases would break each other's",
                    String::from_utf8_lossy(&section.name)
                ),
            ));
        }
    }
    // `/BASE`'s size: the image larger is link.exe's LNK4013.
    if let Some(max) = resolved.config.base_max
        && u64::from(layout.image_size) > max
    {
        out.diagnostics.push(LinkError {
            code: 4013,
            message: format!(
                "the image takes 0x{:X} bytes, more than /BASE allows: 0x{max:X}",
                layout.image_size
            ),
            warning: true,
            source: None,
        });
    }
    let mut bytes = bytes;
    let mut held = held;
    // (A patch relink, checked: the changed objects' sections relocated
    // from the last link's state alone, against what was written.)
    // (Not comparable where a changed object refers to a function a patch
    // added: the patch reaches it directly, this link through a stub.)
    let unstubbed = |syms: &crate::incremental::SymbolTable, image_now: &Image<'_>| {
        patch_plan.as_ref().is_some_and(|(_, changed)| {
            changed.iter().any(|&f| {
                let crate::resolve::FileKind::Object { object, .. } = &resolved.files[f].kind
                else {
                    return false;
                };
                object.symbols.iter().any(|sym| {
                    sym.is_external()
                        && syms
                            .place(sym.name(object))
                            .is_some_and(|p| p.stub.is_none())
                        && resolved
                            .names
                            .get(sym.name(object))
                            .is_some_and(|g| image_now.global_place(g).1.is_some())
                })
            })
        })
    };
    let slot_moved = |syms: &crate::incremental::SymbolTable, image_now: &Image<'_>| {
        patch_plan.as_ref().is_some_and(|(_, changed)| {
            changed.iter().any(|&f| {
                let crate::resolve::FileKind::Object { object, .. } = &resolved.files[f].kind
                else {
                    return false;
                };
                object.symbols.iter().any(|sym| {
                    sym.is_external()
                        && sym.name(object).starts_with(b"__imp_")
                        && syms.place(sym.name(object)).is_some_and(|p| {
                            resolved
                                .names
                                .get(sym.name(object))
                                .is_some_and(|g| image_now.global_place(g).0 != p.target)
                        })
                })
            })
        })
    };
    if let Some((last, changed)) = &patch_plan
        && resolved.config.turbonop.check_patch
        && let Some(f) = state_ref
        && let Some(syms) = crate::incremental::SymbolTable::open(&f.side(kind::SYMBOLS), last.link)
        && {
            let image_now = Image::new(&resolved, &layout);
            let not = unstubbed(&syms, &image_now);
            if not {
                crate::tell(
                    "turbonop-link: incremental patch check: not comparable (a function a patch added, reached without a stub)",
                );
            }
            // (Nor where an import's slot the changed objects reach is
            // elsewhere in this link's table than in the last image's: a
            // patch keeps the slots where they were, which may change
            // order within a DLL's table.)
            let moved = !not && slot_moved(&syms, &image_now);
            if moved {
                crate::tell(
                    "turbonop-link: incremental patch check: not comparable (an import's slot elsewhere in the table)",
                );
            }
            !not && !moved
        }
    {
        let patcher = crate::patch::Patcher::new(last, &syms);
        let (mut sections, mut differ) = (0usize, Vec::new());
        let image_now = Image::new(&resolved, &layout);
        let (mut debug_checked, mut debug_differ) = (0usize, 0usize);
        // (And the whole image: the last one, patched, against this one.)
        let mut patched = std::fs::read(&path).unwrap_or_default();
        for &f in changed {
            let file = &resolved.files[f];
            let crate::resolve::FileKind::Object { object, .. } = &file.kind else {
                continue;
            };
            let places = patcher.places(&file.name, object);
            for (s, sec) in object.sections.iter().enumerate() {
                // (Debug information, relocated as the PDB takes it.)
                if sec.name(object).starts_with(b".debug$S") {
                    debug_checked += 1;
                    let ours = patcher.relocated(object, &places, s);
                    if ours != image_now.relocated(crate::n32(f), crate::n32(s)) {
                        debug_differ += 1;
                    }
                    continue;
                }
                let Some(p) = places[s] else { continue };
                // (`.pdata`'s entries are sorted together after; data
                // with no bytes has none to write.)
                if sec.data(object).is_empty() || sec.name(object).starts_with(b".pdata") {
                    continue;
                }
                let Some(at) = layout.file_offset_of(p.rva).map(|a| a as usize) else {
                    continue;
                };
                sections += 1;
                let mut buf = vec![0u8; sec.data(object).len()];
                let same = patcher.section(object, &places, s, &mut buf).is_ok()
                    && bytes.get(at..at + buf.len()) == Some(&buf[..]);
                let _ = patcher.write_section(&mut patched, object, &places, s);
                if !same {
                    // (Where it first differs, and the relocation there:
                    // its symbol, the patch's bytes and the link's.)
                    let now = bytes.get(at..at + buf.len()).unwrap_or_default();
                    let first = buf.iter().zip(now).position(|(x, y)| x != y);
                    let detail = first.map_or_else(String::new, |i| {
                        let rel = sec.relocations(object).iter().find(|r| {
                            let o = r.virtual_address.get() as usize;
                            o <= i && i < o + 8
                        });
                        let what = rel
                            .and_then(|r| object.symbols.get(r.symbol_table_index.get() as usize))
                            .map_or_else(
                                || "no relocation".to_owned(),
                                |sym| String::from_utf8_lossy(sym.name(object)).into_owned(),
                            );
                        let end = (i + 8).min(buf.len()).min(now.len());
                        format!(
                            " (+{i:#x}: {what}; {:02x?} | {:02x?})",
                            &buf[i..end],
                            &now[i..end]
                        )
                    });
                    differ.push(format!(
                        "{}:{}{detail}",
                        file.name,
                        String::from_utf8_lossy(sec.name(object))
                    ));
                }
            }
        }
        // (The rest of a patch: the changed functions' `.pdata` entries,
        // the time stamps; the CodeView record as the PDB's step sets it.)
        let mut entries: Vec<[u8; 12]> = Vec::new();
        let mut owned: Vec<(u32, u32)> = Vec::new();
        for &f in changed {
            let file = &resolved.files[f];
            let crate::resolve::FileKind::Object { object, .. } = &file.kind else {
                continue;
            };
            let places = patcher.places(&file.name, object);
            for (s, sec) in object.sections.iter().enumerate() {
                if sec.characteristics & crate::object::scn::MEM_EXECUTE != 0
                    && let Some(p) = places[s]
                {
                    owned.push((p.rva, p.size));
                }
                if sec.name(object).starts_with(b".pdata") && places[s].is_some() {
                    let mut buf = vec![0u8; sec.data(object).len()];
                    if patcher.section(object, &places, s, &mut buf).is_ok() {
                        entries.extend(buf.as_chunks::<12>().0.iter().copied());
                    }
                }
            }
        }
        if let Some(p) = last.sections.iter().find(|s| s.name == b".pdata") {
            let range = p.file_offset as usize..(p.file_offset + p.virtual_size) as usize;
            if let Some(pdata) = patched.get_mut(range) {
                let _ = crate::patch::replace_pdata(pdata, &entries, &owned);
            }
        }
        if let Some(stamp) = bytes
            .get(0x3C..0x40)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
            .and_then(|pe| bytes.get(pe + 8..pe + 12))
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        {
            let _ = crate::patch::set_time_stamps(&mut patched, stamp);
        }
        if let Some(cv) = layout
            .chunks
            .iter()
            .find(|c| c.kind == crate::layout::ChunkKind::CodeView)
            .and_then(|c| {
                layout
                    .file_offset_of(c.rva)
                    .map(|a| (a as usize, c.size as usize))
            })
            && let (Some(src), true) = (bytes.get(cv.0..cv.0 + cv.1), patched.len() >= cv.0 + cv.1)
        {
            patched[cv.0..cv.0 + cv.1].copy_from_slice(src);
        }
        // (Where the patched image differs: each run of bytes, by section.)
        let mut runs: Vec<(usize, usize)> = Vec::new();
        if patched.len() == bytes.len() {
            let mut i = 0;
            while i < bytes.len() {
                if patched[i] == bytes[i] {
                    i += 1;
                    continue;
                }
                let start = i;
                while i < bytes.len() && patched[i] != bytes[i] {
                    i += 1;
                }
                runs.push((start, i - start));
            }
        }
        let section_at = |at: usize| -> String {
            let Some(sec) = layout.sections.iter().find(|s| {
                (s.file_offset as usize..(s.file_offset + s.raw_size) as usize).contains(&at)
            }) else {
                return "headers".to_owned();
            };
            let rva = sec.rva + crate::n32(at - sec.file_offset as usize);
            // (The chunk there: an input section's name, or the linker's.)
            let found = layout
                .chunks
                .iter()
                .find(|c| rva >= c.rva && rva < c.rva + c.size.max(1));
            let within = found.map_or(0, |c| rva - c.rva);
            let chunk = found.map_or_else(
                || "gap".to_owned(),
                |c| match c.kind {
                    crate::layout::ChunkKind::Input(f, x) => {
                        match &resolved.files[f as usize].kind {
                            crate::resolve::FileKind::Object { object, .. } => {
                                String::from_utf8_lossy(object.sections[x as usize].name(object))
                                    .into_owned()
                            }
                            crate::resolve::FileKind::Import { .. } => "import".to_owned(),
                        }
                    }
                    k => format!("{k:?}")
                        .split('(')
                        .next()
                        .unwrap_or_default()
                        .to_owned(),
                },
            );
            format!("{}/{chunk}+{within:#x}", String::from_utf8_lossy(&sec.name))
        };
        let image = if patched.len() == bytes.len() {
            format!(
                "{} runs differ{}",
                runs.len(),
                runs.iter()
                    .take(6)
                    .map(|&(at, n)| format!("; {} at {at:#x} ({n})", section_at(at)))
                    .collect::<String>()
            )
        } else {
            format!("{} bytes, not {}", patched.len(), bytes.len())
        };
        crate::tell(&format!(
            "turbonop-link: incremental patch check: {sections} sections, {} differ{}; the image patched: {image}; debug sections: {debug_checked}, {debug_differ} differ",
            differ.len(),
            differ
                .iter()
                .take(3)
                .map(|d| format!("; {d}"))
                .collect::<String>()
        ));
        // (And the PDB: the last one patched for the changed objects
        // alone, against this link's update, stream by stream.)
        if let Some(Ok(crate::pdb::BuiltPdb {
            written: crate::pdb::PdbOut::Updated(ours),
            ..
        })) = &pdb
        {
            let pch: Vec<usize> = resolved
                .files
                .iter()
                .enumerate()
                .filter(|(f, file)| {
                    !changed.contains(f)
                        && matches!(&file.kind, crate::resolve::FileKind::Object { object, .. }
                            if object.sections.iter().any(|s| s.name(object) == b".debug$P"))
                })
                .map(|(f, _)| f)
                .collect();
            let files: Vec<&crate::resolve::File> = changed
                .iter()
                .chain(&pch)
                .map(|&f| &resolved.files[f])
                .collect();
            let report = match crate::pdb::build_patch(
                &files,
                changed.len(),
                &patcher,
                &pdb_path,
                resolved
                    .config
                    .machine
                    .unwrap_or(crate::config::Machine::X64)
                    .coff()
                    .0,
                bytes
                    .get(0x3C..0x40)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
                    .and_then(|pe| bytes.get(pe + 8..pe + 12))
                    .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
                false,
                None,
                f,
                None,
                None,
                &resolved.config.pdb_maps,
                &resolved.config.pdb_sources,
            ) {
                Err(e) => format!("not made: {e}"),
                Ok(crate::pdb::BuiltPdb {
                    written: crate::pdb::PdbOut::Updated(patch),
                    warnings,
                    ..
                }) => {
                    let r = crate::patch::compare_updates(&pdb_path, ours, &patch);
                    if r == "the same" {
                        r
                    } else {
                        let warnings: Vec<String> = warnings.iter().map(LinkError::line).collect();
                        format!("{r} {}", warnings.join(" "))
                    }
                }
                Ok(_) => "not an update".to_owned(),
            };
            crate::tell(&format!(
                "turbonop-link: incremental patch check, the PDB: {report}"
            ));
        }
        drop(syms);
    }
    let image = Image::new(&resolved, &layout);
    // An object's `.pdata` entries out of order: LNK1223 (fatal, once the
    // map is written; under /Brepro its time stamp is then all ones, as
    // link.exe's, the image's hash never taken). (Found now: it reads the
    // inputs.)
    let unordered = image.unordered_function_table();
    out.diagnostics
        .extend(continuation_diagnostics(&resolved, &layout.guard));
    out.diagnostics.extend(
        layout
            .safe_seh_refused
            .map(|file| no_handlers_diagnostic(&resolved, file)),
    );
    lap("write (and PDB)", &mut out);
    let mut gsi_saving: Option<std::thread::JoinHandle<Result<(), String>>> = None;
    // What ends the link without an image: known before the PDB is put in
    // its place, so that the last link's two stay together.
    let exported_too_many = layout.exports.as_ref().is_some_and(|t| {
        // (The import library's objects, three and one per export, number at
        // most 65,535: past that link.exe fails (LNK1189), even with
        // /NOIMPLIB, and writes no image.)
        3 + t.directory.exports.iter().filter(|e| !e.private).count() > 0xFFFF
    });
    let refused = problems.iter().any(|p| p.code != 0 && !p.warning);
    // (A warning `/WX` makes an error: nothing is written.)
    let stops = |d: &LinkError| {
        d.warning
            && d.code != LinkError::NOTE
            && !resolved.config.ignore_warnings.contains(&d.code)
            && resolved.config.treats_as_error(d.code)
    };
    let locked = crate::output::cannot_replace(&path);
    let no_image = exported_too_many
        || unordered.is_some()
        || locked.is_some()
        || problems.iter().any(|p| !p.warning || stops(p))
        || out.diagnostics.iter().any(|d| !d.warning || stops(d));
    if let Some(pdb) = pdb {
        match pdb {
            Ok(crate::pdb::BuiltPdb { warnings, .. }) if no_image => {
                out.diagnostics.extend(warnings);
            }
            Ok(crate::pdb::BuiltPdb {
                mut written,
                file: pdb_file,
                warnings,
                hashes: record_hashes,
                module_globals,
                last,
                kept_globals,
                gsi,
                gsi_changes: _,
                servers: _,
            }) => {
                out.diagnostics.extend(warnings);
                // One GUID for both: with /Brepro the image's hash's (as
                // link.exe's), else the PDB's contents' (known once it is
                // written).
                let guid_at = codeview_guid_at(&layout);
                let (result, guid, age) = match &mut written {
                    crate::pdb::PdbOut::Whole(written) => {
                        if resolved.config.repro
                            && let Some(at) = guid_at
                        {
                            let mut guid = [0u8; 16];
                            match &mut held {
                                Some(h) => guid.copy_from_slice(&h.read(at..at + 16)),
                                None => guid.copy_from_slice(&bytes[at..at + 16]),
                            }
                            written.set_guid(guid);
                        }
                        let len = written.len();
                        // (Its streams written as they were made: the rest,
                        // then the file put in its place. Else by parts,
                        // unbuffered; where that can't be, through a
                        // mapping.)
                        let result = match &pdb_file {
                            Some(f) if written.written_ahead() => {
                                written.write_rest().and_then(|()| f.finish(len as u64))
                            }
                            // (One that can't be replaced, a debugger having it
                            // open: not written twice to find that out.)
                            _ => match crate::output::cannot_replace(&pdb_path) {
                                Some(e) => Err(e),
                                None => write_pdb_by_parts(&pdb_path, written).or_else(|_| {
                                    crate::output::write_by(&pdb_path, len, &mut |views| {
                                        written.write_into(views);
                                    })
                                }),
                            },
                        };
                        if !resolved.config.repro
                            && let Some(at) = guid_at
                        {
                            put(&mut held, &mut bytes, at, &written.guid);
                        }
                        // (Its age: the last PDB's next, if there was one.)
                        if let Some(at) = guid_at {
                            put(&mut held, &mut bytes, at + 16, &written.age.to_le_bytes());
                        }
                        (result, written.guid, written.age)
                    }
                    // (The last PDB updated in place: its GUID kept, its
                    // age the next.)
                    crate::pdb::PdbOut::Updated(u) => {
                        // (What the `.ilk` describes is written over.)
                        let begun = state_ref.map_or(Ok(()), |f| f.begin());
                        if let Some(at) = guid_at {
                            put(&mut held, &mut bytes, at, &u.guid);
                            put(&mut held, &mut bytes, at + 16, &u.age.to_le_bytes());
                        }
                        (
                            begun.and_then(|()| {
                                crate::output::write_updates(&pdb_path, u.len, &u.writes)
                            }),
                            u.guid,
                            u.age,
                        )
                    }
                };
                lap("PDB written: the file", &mut out);
                if result.is_err() {
                    out.diagnostics.push(crate::pdb::cannot_write(&pdb_path));
                } else {
                    match crate::stripped::write(&resolved.config, &pdb_path) {
                        Ok(stripped) => out.files.extend(stripped),
                        Err(e) => out.diagnostics.push(e),
                    }
                    out.files.push(pdb_path.clone());
                }
                // (Its records' hashes, and its modules' globals, for the
                // next incremental link.)
                if let Some(f) = state_ref {
                    let key = crate::incremental::PdbKey { guid, age };
                    let saved = crate::incremental::save_hashes(
                        &f.side(kind::HASHES),
                        key,
                        &record_hashes,
                        last,
                    );
                    lap("PDB written: records' hashes kept", &mut out);
                    let saved = saved.and_then(|()| {
                        crate::incremental::save_globals(
                            &f.side(kind::GLOBALS),
                            key,
                            &module_globals,
                            last.map(|(k, _)| k),
                            kept_globals,
                        )
                    });
                    // (The GSI state written meanwhile, on its own: waited for
                    // at the end.)
                    if let Some(g) = gsi {
                        let p = f.side(kind::GSI);
                        gsi_saving = Some(std::thread::spawn(move || {
                            crate::incremental::save_gsi(&p, key, &g)
                                .map_err(|e| format!("turbonop-link: the GSI's state: {e}"))
                        }));
                    }
                    if let Err(e) = saved {
                        crate::tell(&format!("turbonop-link: {}: {e}", pdb_path.display()));
                    }
                }
                lap("PDB written: hashes and globals kept", &mut out);
            }
            Err(wrong) => out.diagnostics.extend(wrong),
        }
    }
    if let Some(map) = &resolved.config.map
        && !no_image
    {
        let map_path = map.clone().unwrap_or_else(|| path.with_extension("map"));
        let mut text = if unordered.is_some() && resolved.config.repro {
            image.map_header_stamped(u32::MAX, &path)
        } else {
            image.map_header(&bytes, &path)
        };
        match &map_body {
            Some(body) => text.extend_from_slice(body),
            None => text.extend_from_slice(&image.map_body(&path)),
        }
        if let Err(e) = crate::output::write_whole(&map_path, &text) {
            out.diagnostics.push(LinkError {
                code: 1104,
                message: format!("cannot open file '{}': {e}", map_path.display()),
                warning: false,
                source: None,
            });
        } else {
            out.files.push(map_path);
        }
        lap("map", &mut out);
    }
    // (link.exe stops at the first fatal one.)
    if let Some(fatal) = problems.iter().find(|p| p.is_fatal()) {
        out.diagnostics.push(fatal.clone());
    } else {
        out.diagnostics.extend(problems);
    }
    if refused && out.diagnostics.last().is_none_or(|last| !last.is_fatal()) {
        out.diagnostics.push(LinkError::error(
            1165,
            "no image made, because of the relocation errors above".to_owned(),
        ));
    }
    if let Some(f) = unordered {
        out.diagnostics.push(LinkError {
            code: 1223,
            message: "the object's function table (.pdata) is damaged or out of order".to_owned(),
            warning: false,
            source: Some(resolved.files[f as usize].name.clone()),
        });
    }
    if exported_too_many {
        out.diagnostics.push(exports::too_many());
    }
    if out.diagnostics.iter().any(|d| !d.warning || stops(d)) {
        return out;
    }
    // The checksum, last (link.exe's `CheckSumMappedFile`).
    // (A held image's, updated as its words were.)
    if resolved.config.needs_checksum() && held.is_none() {
        let at = crate::write::checksum_offset(&bytes);
        let sum = crate::write::checksum(&bytes);
        bytes[at..at + 4].copy_from_slice(&sum.to_le_bytes());
    }
    // (In the incremental layout, the pages that changed alone.)
    let written = if let Some(e) = locked {
        Err(e)
    } else if let Some(h) = held {
        h.finish()
    } else if resolved.config.turbonop.incremental {
        crate::output::write_changed(&path, &bytes)
    } else {
        crate::output::write(&path, &bytes)
    };
    if let Err(e) = written {
        out.diagnostics.push(LinkError {
            code: 1104,
            message: format!("cannot open file '{}': {e}", path.display()),
            warning: false,
            source: None,
        });
        return out;
    }
    out.files.push(path.clone());
    lap("output", &mut out);
    // The import library, for a DLL (or anything exporting), and link.exe's
    // line about it, where its exports pass ended.
    if let Some(t) = &layout.exports {
        match write_export_files(&resolved.config, t, &path, &mut out.files) {
            Ok(note) => {
                let at = resolved.creating_library_at.min(out.diagnostics.len());
                let differs = export_object_out_differs(&resolved.config, &path);
                out.diagnostics
                    .splice(at..at, note.map(LinkError::note).into_iter().chain(differs));
                lap("import library and export object", &mut out);
            }
            Err(e) => {
                out.diagnostics.push(e);
                return out;
            }
        }
    }
    // The incremental layout's state, for the next link: last, so that it
    // never describes an image not written.
    if let Some((mut state, saved)) = ilk {
        let f = state_file.as_ref().expect("the incremental layout's");
        // (The image's stamp, as written: a patch patches only that image.)
        crate::incremental::set_image_stamp(&mut state, crate::incremental::stamp_of(&path));
        if let Err(e) = f.side(kind::STATE).write(&state) {
            crate::tell(&format!("turbonop-link: the incremental state: {e}"));
        }
        // (A state written whole: no overlay.)
        f.side(kind::OVERLAY).remove();
        // (The symbol table and references: written with the PDB.)
        if let Err(m) = saved {
            crate::tell(&m);
        }
        lap("incremental state", &mut out);
    }
    if let Some(h) = gsi_saving.take() {
        if let Ok(Err(m)) = h.join() {
            crate::tell(&m);
        }
        lap("GSI state written", &mut out);
    }
    // (All of the state the `.ilk`'s at once: its new directory, then its
    // superblock. Not if the image wasn't written: it's the last link's. Nor
    // if `/WX` makes an error of a warning: the next link, a full one, says
    // it again.)
    let warned = out.diagnostics.iter().any(|d| {
        d.warning
            && d.code != LinkError::NOTE
            && !resolved.config.ignore_warnings.contains(&d.code)
            && resolved.config.treats_as_error(d.code)
    });
    if let Some(f) = state_file.as_ref().filter(|_| !warned) {
        if let Err(e) = f.commit() {
            crate::tell(&format!(
                "turbonop-link: {}: {e}",
                resolved.config.ilk_path(&path).display()
            ));
        }
        lap(".ilk committed", &mut out);
    }
    out.written = true;
    out
}

/// Where the image's CodeView record's GUID is (its age after it), if it
/// has one.
fn codeview_guid_at(layout: &layout::Layout) -> Option<usize> {
    layout
        .chunks
        .iter()
        .find(|c| c.kind == crate::layout::ChunkKind::CodeView)
        .and_then(|c| layout.file_offset_of(c.rva + 4))
        .map(|at| at as usize)
}

/// A plain link's image (not the incremental layout's, which writes only
/// the pages that changed, and checks a patch against its bytes) written
/// at once, as it is made, while the PDB is still being made, and its
/// bytes freed: chrome.dll's 473 MB otherwise waited, held, for the PDB.
/// Its headers' start kept (the map's header reads its time stamp); and, to
/// be changed once the PDB is written, its PDB's GUID and age (see
/// [`output::Held`]). If it can't be written so, its bytes as they were.
fn hold_image(
    resolved: &resolve::Resolved,
    layout: &layout::Layout,
    path: &std::path::Path,
    bytes: Vec<u8>,
) -> (Vec<u8>, Option<crate::output::Held>) {
    if resolved.config.turbonop.incremental {
        return (bytes, None);
    }
    let keep = codeview_guid_at(layout).map(|at| at..at + 20);
    match crate::output::Held::write(path, &bytes, keep, resolved.config.needs_checksum()) {
        Ok(held) => {
            // (To the PE header's checksum, past its time stamp.)
            let headers = crate::write::checksum_offset(&bytes) + 4;
            (bytes[..headers].to_vec(), Some(held))
        }
        Err(_) => (bytes, None),
    }
}

/// `new` put at `at` in the image: its bytes', or its held pages'.
fn put(held: &mut Option<crate::output::Held>, bytes: &mut [u8], at: usize, new: &[u8]) {
    match held {
        Some(h) => h.patch(at, new),
        None => bytes[at..at + new.len()].copy_from_slice(new),
    }
}

/// The export directory's plan, if the image exports anything; with
/// `unresolved_too`, an export whose symbol is unresolved has none (its
/// target `u32::MAX`), for the import library and export object of a link
/// that failed.
pub(crate) fn export_table(
    config: &crate::config::Config,
    names: &crate::global_names::GlobalNames,
    globals: &[resolve::Global],
    path: &std::path::Path,
    unresolved_too: bool,
) -> Result<Option<exports::ExportTable>, LinkError> {
    // (A .def file makes one, its exports or none, as link.exe's.)
    if config.exports.is_empty() && config.def.is_none() {
        return Ok(None);
    }
    let list = exports::finish(&config.exports, &config.def_dropped_ordinals)?;
    let mut forwarders = Vec::with_capacity(list.len());
    let mut targets = Vec::with_capacity(list.len());
    for e in &list {
        let f = exports::forwarder(e).map(str::to_owned);
        let target = exports::target(e);
        targets.push(if f.is_some() {
            u32::MAX
        } else {
            match names.get(target.as_bytes()) {
                Some(g) if globals[g as usize].def != resolve::Def::Undefined => g,
                _ if unresolved_too => u32::MAX,
                _ => {
                    return Err(LinkError::error(
                        1120,
                        format!("undefined symbol {target} (an export)"),
                    ));
                }
            }
        });
        forwarders.push(f);
    }
    let dll_name = config.library_name.clone().unwrap_or_else(|| {
        path.file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
    });
    let directory = exports::plan(list, &dll_name, &forwarders, &config.def_dropped_ordinals);
    Ok(Some(exports::ExportTable {
        directory,
        forwarders,
        targets,
        dll_name,
    }))
}

/// link.exe's line about the import library and export object of the
/// image at `path` ("   Creating library ..."), if it makes either.
pub(crate) fn creating_library(
    c: &crate::config::Config,
    path: &std::path::Path,
) -> Option<String> {
    let lib_path = c
        .implib
        .clone()
        .unwrap_or_else(|| path.with_extension("lib"));
    match (!c.no_implib, !c.no_exp) {
        (true, true) => Some(format!(
            "   Creating library {} and object {}",
            lib_path.display(),
            lib_path.with_extension("exp").display()
        )),
        (true, false) => Some(format!("   Creating library {}", lib_path.display())),
        (false, true) => Some(format!(
            "   Creating object {}",
            lib_path.with_extension("exp").display()
        )),
        (false, false) => None,
    }
}

/// link.exe's LNK4070, said after its line about the import library: the
/// export object it makes names the .def file's `LIBRARY` or `NAME` (its
/// extension added) as its `/OUT:`, which, when it isn't the image's file
/// name (in any case), it ignores.
pub(crate) fn export_object_out_differs(
    c: &crate::config::Config,
    path: &std::path::Path,
) -> Option<LinkError> {
    let name = c.library_name.as_ref()?;
    let file = path.file_name()?.to_string_lossy();
    if name.eq_ignore_ascii_case(&file) {
        return None;
    }
    let exp = export_object_path(c, path);
    Some(
        LinkError::warning(
            4070,
            format!(
                "the export file was made for {name}, but the output is '{}'; its /OUT is not followed",
                path.display()
            ),
        )
        .about(&exp.display().to_string()),
    )
}

/// Where the export object of the image at `path` goes: beside its import
/// library.
pub(crate) fn export_object_path(
    c: &crate::config::Config,
    path: &std::path::Path,
) -> std::path::PathBuf {
    c.implib.as_deref().unwrap_or(path).with_extension("exp")
}

/// What `with` makes of what the export object of table `t`, for the image
/// at `path`, says besides the exports.
pub(crate) fn with_export_object<R>(
    c: &crate::config::Config,
    t: &exports::ExportTable,
    path: &std::path::Path,
    with: impl FnOnce(&crate::exp::Inputs<'_>) -> R,
) -> R {
    let directory = std::env::current_dir()
        .map(|d| d.display().to_string())
        .unwrap_or_default();
    let exe = std::env::current_exe()
        .map(|d| d.display().to_string())
        .unwrap_or_default();
    let def_path = c
        .def
        .as_ref()
        .map(|d| std::path::absolute(d).unwrap_or_else(|_| d.clone()));
    with(&crate::exp::Inputs {
        path: &export_object_path(c, path),
        dll_name: &t.dll_name,
        directives: c.def_directives.as_deref(),
        machine: c.machine.unwrap_or(crate::config::Machine::X64).coff(),
        def: def_path.as_deref().zip(c.def_contents.as_deref()),
        cwd: &directory,
        exe: &exe,
        ordinals_given: &ordinals_given(c),
    })
}

/// The exports given an ordinal (`@n`), by exported name: imported by it,
/// and so marked in the export object.
fn ordinals_given(c: &crate::config::Config) -> turbonop_hash::Set<&str> {
    c.exports
        .iter()
        .filter(|e| e.ordinal.is_some())
        .map(crate::exports::exported_name)
        .collect()
}

/// Writes the import library (unless /NOIMPLIB) and the export object
/// (unless /NOEXP) of export table `t`, for the image at `path`: link.exe's
/// line about them ("   Creating library ..."), or LNK1104. Each file
/// written is added to `files`.
pub(crate) fn write_export_files(
    c: &crate::config::Config,
    t: &exports::ExportTable,
    path: &std::path::Path,
    files: &mut Vec<PathBuf>,
) -> Result<Option<String>, LinkError> {
    let lib_path = c
        .implib
        .clone()
        .unwrap_or_else(|| path.with_extension("lib"));
    let machine = c.machine.unwrap_or(crate::config::Machine::X64);
    let mut hints = vec![0u16; t.directory.exports.len()];
    for (k, (_, i)) in t.directory.names.iter().enumerate() {
        hints[*i] = u16::try_from(k).unwrap_or(0);
    }
    // (Not with /NOIMPLIB; the export object still, as link.exe.)
    let lib = (!c.no_implib).then(|| {
        implib::write(
            &t.dll_name,
            machine.coff(),
            machine.is_64(),
            &t.directory.exports,
            &hints,
            &ordinals_given(c),
        )
    });
    if let Some(lib) = lib.transpose()? {
        if let Err(e) = crate::output::write_whole(&lib_path, &lib) {
            return Err(LinkError {
                code: 1104,
                message: format!("cannot open file '{}': {e}", lib_path.display()),
                warning: false,
                source: None,
            });
        }
        files.push(lib_path);
    }
    let note = creating_library(c, path);
    // The export object beside it (link.exe's .exp), unless /NOEXP.
    if !c.no_exp {
        let exp_path = export_object_path(c, path);
        let exp = with_export_object(c, t, path, |x| crate::exp::write(&t.directory, x));
        if let Err(e) = crate::output::write_whole(&exp_path, &exp) {
            return Err(LinkError {
                code: 1104,
                message: format!("cannot open file '{}': {e}", exp_path.display()),
                warning: false,
                source: None,
            });
        }
        files.push(exp_path);
    }
    Ok(note)
}

/// The base a file of bases (`/BASE:@file,key`) gives `key`: its first
/// line `key address [size]` (`;` starts a comment; the key in any case;
/// numbers as `strtoul` reads them), the address and the size.
pub fn base_from_file(text: &str, key: &str) -> Option<(u64, Option<u64>)> {
    text.lines().find_map(|line| {
        let line = line.split(';').next().unwrap_or_default();
        let mut words = line.split_whitespace();
        if !words.next()?.eq_ignore_ascii_case(key) {
            return None;
        }
        let base = crate::config::parse_number(words.next()?)?;
        Some((base, words.next().and_then(crate::config::parse_number)))
    })
}

/// The block size an MSF (a PDB) at `path` gives in its header (after the
/// 32-byte magic), if it can be read.
fn pdb_page_size(path: &std::path::Path) -> Option<u32> {
    use std::io::Read;
    let mut header = [0u8; 36];
    std::fs::File::open(path)
        .ok()?
        .read_exact(&mut header)
        .ok()?;
    turbonop_core::u32_le_at(&header, 32)
}

/// Writes the PDB `written` to `path` by parts, unbuffered (see
/// [`crate::output::PartWriter`]): its content's GUID, unless it was given
/// one, from the parts' hashes as they are written, and the parts it is in
/// written again.
fn write_pdb_by_parts(
    path: &std::path::Path,
    written: &mut turbonop_pdb_write::Written,
) -> std::io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    use turbonop_pdb_write::{GUID_UNIT, PART, part_hash};
    let writer = crate::output::PartWriter::create(path, written.len(), PART)?;
    let content = written.guid_from_content();
    let mut written_all = || -> std::io::Result<()> {
        let filler = written.filler();
        let hashes: Vec<AtomicU64> = (0..written.len().div_ceil(GUID_UNIT))
            .map(|_| AtomicU64::new(0))
            .collect();
        writer.write(None, &|i, dst| {
            filler.fill(i, dst);
            if content {
                for (k, unit) in dst.chunks(GUID_UNIT).enumerate() {
                    let u = i * (PART / GUID_UNIT) + k;
                    hashes[u].store(part_hash(u, unit), Ordering::Relaxed);
                }
            }
        })?;
        drop(filler);
        if content {
            let hashes: Vec<u64> = hashes.into_iter().map(AtomicU64::into_inner).collect();
            let again = written.set_content_guid(&hashes);
            let filler = written.filler();
            writer.write(Some(&again), &|i, dst| filler.fill(i, dst))?;
        }
        Ok(())
    };
    match written_all() {
        Ok(()) => writer.finish(),
        Err(e) => {
            writer.abandon();
            Err(e)
        }
    }
}

/// What is said of `file`'s load configuration when the image has
/// exception handlers and it doesn't refer to their table: LNK4239, or with
/// `/SAFESEH` LNK1280, as then no image is made.
fn no_handlers_diagnostic(resolved: &resolve::Resolved, file: u32) -> LinkError {
    let what = "its _load_config_used doesn't refer to __safe_se_handler_table and __safe_se_handler_count";
    let e = if resolved.config.safe_seh == Some(true) {
        LinkError::error(1280, format!("{what}, which /SAFESEH needs"))
    } else {
        LinkError::warning(
            4239,
            format!("{what}, so the image has no list of safe exception handlers"),
        )
    };
    e.about(&resolved.files[file as usize].name)
}

/// What `/GUARD:EHCONT` says of the objects not compiled for it: LNK4291 of
/// each whose table the linker makes out of its unwind information, LNK2047
/// of each it can't, for which no image is made (LNK1386), or with
/// `/FORCE:GUARDEHCONT` one whose table lacks them (LNK4088).
fn continuation_diagnostics(
    resolved: &resolve::Resolved,
    tables: &crate::guard::Tables,
) -> Vec<LinkError> {
    let of = |f: &u32, mut e: LinkError| {
        e.source = Some(resolved.files[*f as usize].name.clone());
        e
    };
    let mut out: Vec<LinkError> = tables
        .eh_perhaps
        .iter()
        .map(|f| {
            let message = "its `__except` blocks weren't compiled with /guard:ehcont, so every code address in their tables is allowed as an exception's continuation";
            of(f, LinkError::warning(4291, message.to_owned()))
        })
        .collect();
    if tables.eh_unknown.is_empty() {
        return out;
    }
    let forced = resolved.config.force_guard_ehcont;
    out.extend(tables.eh_unknown.iter().map(|f| {
        let message = "its exception handling wasn't compiled with /guard:ehcont, and where its exceptions continue can't be told".to_owned();
        let mut e = LinkError::error(2047, message);
        e.warning = forced;
        of(f, e)
    }));
    let mut last = if forced {
        LinkError::warning(
            4088,
            "the image is made in spite of the errors, as /FORCE asks; it may not work".to_owned(),
        )
    } else {
        LinkError::error(
            1386,
            "no image made, as the objects above need compiling with /guard:ehcont (or /FORCE:GUARDEHCONT here, and their exceptions may end the program)".to_owned(),
        )
    };
    last.source = output_path(&resolved.config).map(|p| p.display().to_string());
    out.push(last);
    out
}
