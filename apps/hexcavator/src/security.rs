//! `hexcavator security`: the exploit mitigations an image was built with (PE,
//! ELF, Mach-O), each on, off, or not applicable, with why; and, with
//! `-audit`, the compilers and options its objects were built with, from
//! its debug information (a PDB's S_COMPILE3 and build information; DWARF
//! units' DW_AT_producer), the objects that differ from the rest, and the
//! tools that linked it.
//!
//! Everything is read from the files; nothing is run. Every list read
//! from them is bounded by them.

use crate::options::{self, Arguments, OptionSpec, Outcome};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use turbonop_explore::Session;

use serde_json::{Value as Json, json};
use turbonop_hardening::builds::{self, Build, severity, spread};
use turbonop_hardening::{Check, toolchain};
use turbonop_mmap::Mmap;

pub(crate) const ABOUT: &str = "\
The exploit mitigations each image was built with: for PE images ASLR,
high-entropy ASLR, DEP, CFG, XFG, CET shadow stacks, EH continuation,
SafeSEH, /GS, and more; for ELF, PIE, RELRO, NX, stack canaries,
FORTIFY_SOURCE, CET (IBT, SHSTK), BTI and PAC, RPATH, text relocations;
for Mach-O, PIE, NX, canaries, ARC, pointer authentication (arm64e), the
code signature (hardened runtime, library validation, entitlements), and
encryption. Each is on, off, or n/a, with what says so.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::flag(
        &["audit"],
        "also the compilers and options its objects were built with (from the PDB's records, \
         or DWARF's units), the objects built differently from the rest, and the tools that \
         linked it (a PE image's linker version and its PDB's record of the link; ELF's \
         .comment; Mach-O's LC_BUILD_VERSION; WebAssembly's producers)",
    ),
    options::value(
        &["debug", "pdb"],
        "<path>",
        "its debug information (for --audit)",
    ),
    options::JSON,
];

#[derive(Default)]
struct Options {
    audit: bool,
    json: bool,
    pdb: Option<PathBuf>,
    files: Vec<String>,
}

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let slice = session.slice();
    let o = Options {
        audit: args.has("audit"),
        json: args.has("json"),
        pdb: args.path("debug"),
        files: args.rest.clone(),
    };
    if o.files.is_empty() {
        return Err(options::misused("no image given"));
    }
    let mut status = ExitCode::SUCCESS;
    let mut all = Vec::new();
    let mut text = String::new();
    for f in &o.files {
        match check(f, &o, slice) {
            Ok(report) => {
                if o.json {
                    all.push(report.json());
                } else {
                    report.text(&mut text);
                }
            }
            Err(e) => {
                ereport!("hexcavator security: {e}");
                status = ExitCode::from(options::FAILED);
            }
        }
    }
    let text = if o.json {
        let v = if all.len() == 1 {
            all.remove(0)
        } else {
            Json::Array(all)
        };
        format!("{v}\n")
    } else {
        text
    };
    if !crate::out::printed(text.as_bytes()) {
        return Err(options::Failure::Said);
    }
    Ok(status)
}

struct Report {
    pub path: String,
    pub format: &'static str,
    pub checks: Vec<Check>,
    pub builds: Option<Vec<Build>>,
    /// The record of the link: the image's own (see [`toolchain::recorded`]),
    /// and a PDB's (`S_ENVBLOCK`: `cwd`, `exe`, `pdb`, `cmd`).
    pub linker: Vec<(String, String)>,
    pub audit_note: Option<String>,
}

fn check(path: &str, o: &Options, slice: turbonop_macho::SliceChoice) -> Result<Report, String> {
    let map = Mmap::open(path).map_err(|e| format!("{path}: {e}"))?;
    let image =
        turbonop_image::AnyImage::parse_with(&map, slice).map_err(|e| format!("{path}: {e}"))?;
    let (format, checks) = turbonop_hardening::check(&image);
    let (builds, linker, audit_note) = if o.audit {
        let mut linker = toolchain::recorded(&image);
        match builds::read(Path::new(path), o.pdb.as_deref(), slice) {
            Ok((b, l)) => {
                linker.extend(l);
                (Some(b), linker, None)
            }
            Err(e) => (None, linker, Some(e)),
        }
    } else {
        (None, Vec::new(), None)
    };
    Ok(Report {
        path: path.to_string(),
        format,
        checks,
        builds,
        linker,
        audit_note,
    })
}

impl Report {
    fn text(&self, out: &mut String) {
        let _ = writeln!(out, "{}:", self.path);
        let w = self.checks.iter().map(|c| c.name.len()).max().unwrap_or(10);
        for ch in &self.checks {
            let _ = writeln!(
                out,
                "  {:<w$}  {:<7}  {}",
                ch.name,
                ch.state.word(),
                ch.detail
            );
        }
        if let Some(note) = &self.audit_note {
            let _ = writeln!(out, "\n  build options: {note}");
        }
        if let Some(builds) = &self.builds {
            audit_text(builds, out);
        }
        if !self.linker.is_empty() {
            let _ = writeln!(out, "\n  linked by:");
            let w = self.linker.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
            for (k, x) in &self.linker {
                let _ = writeln!(out, "    {k:<w$}  {x}");
            }
        }
        out.push('\n');
    }

    fn json(&self) -> Json {
        let checks: Vec<Json> = self
            .checks
            .iter()
            .map(|c| json!({ "name": c.name, "state": c.state.key(), "detail": c.detail }))
            .collect();
        let mut v = json!({ "path": self.path, "format": self.format, "checks": checks });
        if let Some(b) = &self.builds {
            v["audit"] = audit_json(b);
        }
        if !self.linker.is_empty() {
            let mut l = json!({});
            for (k, x) in &self.linker {
                // (A key twice, as Mach-O's tools of two commands: each.)
                l[k.as_str()] = match l.get(k.as_str()).and_then(Json::as_str) {
                    Some(was) if was != x => json!(format!("{was}; {x}")),
                    _ => json!(x),
                };
            }
            if v.get("audit").is_none() {
                v["audit"] = json!({});
            }
            v["audit"]["linker"] = l;
        }
        if let Some(n) = &self.audit_note {
            v["auditError"] = json!(n);
        }
        v
    }
}

fn audit_text(builds: &[Build], out: &mut String) {
    let _ = writeln!(out, "\n  {} objects with build records", builds.len());
    if builds.is_empty() {
        return;
    }
    let sp = spread(builds);
    // (Objects with no compiler record count for neither.)
    let compiled = builds
        .iter()
        .filter(|b| {
            !b.compiler.is_empty() && b.options.get("kind").is_none_or(|k| k != "not compiled")
        })
        .count();
    let tools = builds
        .iter()
        .filter(|b| b.options.get("kind").is_some_and(|k| k == "not compiled"))
        .count();
    if tools > 0 {
        let _ = writeln!(
            out,
            "  ({tools} of them the linker's or an assembler's, without compiler options)"
        );
    }
    let mut uniform = Vec::new();
    let rank = |k: &str| match severity(k) {
        "mismatch" => 0,
        "weakens" => 1,
        _ => 2,
    };
    let mut keys: Vec<&String> = sp.keys().collect();
    keys.sort_by_key(|k| (rank(k), k.as_str()));
    for k in keys {
        let values = &sp[k];
        let recorded = builds.iter().filter(|b| !b.compiler.is_empty()).count();
        let population = if k == "compiler" || k == "language" {
            recorded
        } else {
            compiled
        };
        let missing = population.saturating_sub(values.iter().map(|v| v.1.len()).sum::<usize>());
        if values.len() == 1 && missing == 0 {
            uniform.push(format!("{k}: {}", values[0].0));
            continue;
        }
        let _ = writeln!(out, "\n  {k} ({}):", severity(k));
        for (v, objs) in values {
            let _ = writeln!(
                out,
                "    {:<40} {:>6} objects{}",
                v,
                objs.len(),
                sample(builds, objs)
            );
        }
        if missing > 0 {
            let _ = writeln!(out, "    {:<40} {:>6} objects (not recorded)", "-", missing);
        }
    }
    if !uniform.is_empty() {
        let _ = writeln!(out, "\n  the same in every object:");
        for u in uniform {
            let _ = writeln!(out, "    {u}");
        }
    }
}

/// A few of the objects' names, for the rarer values.
fn sample(builds: &[Build], objs: &[usize]) -> String {
    if objs.len() > 3 {
        return String::new();
    }
    let names: Vec<&str> = objs
        .iter()
        .map(|&i| {
            let o = builds[i].object.as_str();
            o.rsplit(['/', '\\']).next().unwrap_or(o)
        })
        .collect();
    format!(": {}", names.join(", "))
}

fn audit_json(builds: &[Build]) -> Json {
    let sp = spread(builds);
    let options: Vec<Json> = sp
        .iter()
        .map(|(k, values)| {
            json!({
                "option": k,
                "severity": severity(k),
                "values": values.iter().map(|(v, objs)| json!({
                    "value": v,
                    "objects": objs.iter().map(|&i| builds[i].object.clone()).collect::<Vec<_>>(),
                    // (Each object's library, where it came from one.)
                    "libraries": objs.iter().map(|&i| builds[i].library.clone()).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    // Each object: what it was built from, with, and how.
    let list: Vec<Json> = builds
        .iter()
        .map(|b| {
            json!({
                "object": b.object,
                // (A module not from a library names its object twice.)
                "library": if b.library == b.object { "" } else { b.library.as_str() },
                "compiler": b.compiler,
                "language": b.options.get("language").cloned().unwrap_or_default(),
                "compiled": b.options.get("kind").is_none_or(|k| k != "not compiled"),
                "source": b.source,
                "cwd": b.cwd,
                "tool": b.tool,
                "pdb": b.pdb,
                "command": b.command,
                "options": b.options,
            })
        })
        .collect();
    json!({ "objects": builds.len(), "options": options, "builds": list })
}
