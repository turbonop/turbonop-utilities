//! `hexcavator diff`: what differs between two images, or two PDBs, and
//! why. The comparison is `turbonop_binary_diff`'s; this is its command
//! line and its output.

use std::path::PathBuf;
use std::process::ExitCode;

use turbonop_binary_diff::{Options, compare};

pub const USAGE: &str = "\
usage: hexcavator diff [options] <a> <b>

What differs between two images, or two PDBs (by their contents: given an
image and a PDB, each is compared with its kind). For images: the bytes
that differ and what holds them, then each structure, then the functions
and data by name. For PDBs: what they say, not their bytes (types compared
as graphs, so that renumbered records are the same; symbols without their
offsets).

options:
  -debug <path>   a's debug information (its PDB), for names (default: found
                  as every command finds it)
  -debug2 <path>  b's
  -map <path>     a's linker map (link.exe's /MAP, or turbonop-link's), for names
                  when there is no PDB
  -map2 <path>    b's
  -n <n>          differences listed in each part (default 20; 0: all)
  -only <parts>   only these parts (comma-separated: bytes, headers,
                  sections, directories, imports, exports, relocations,
                  exceptions, loadconfig, tls, resources, debug, coffgroups, rich,
                  functions; for ELF, Mach-O, and WebAssembly: bytes, headers,
                  sections, libraries, imports, exports, initializers,
                  functions, data; for PDBs: info, types, ids, modules,
                  contributions, sectionmap, symbols, lines, globals, publics,
                  names, debug)
  -json           as JSON

Exits with 0 if they are the same, 1 if not, 2 for an error.";

pub fn run(args: &[String], slice: turbonop_macho::SliceChoice) -> ExitCode {
    let mut paths = Vec::new();
    let mut o = Options {
        a: PathBuf::new(),
        b: PathBuf::new(),
        debug: [None, None],
        map: [None, None],
        rows: 20,
        only: None,
        equivalent: false,
    };
    let mut json = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut path = |slot: &mut Option<PathBuf>, name: &str| -> Result<(), ExitCode> {
            match it.next() {
                Some(p) => {
                    *slot = Some(PathBuf::from(p));
                    Ok(())
                }
                None => Err(usage(&format!("{name} needs a path"))),
            }
        };
        let r = match arg.as_str() {
            "-debug" | "/debug" | "-pdb" | "/pdb" => path(&mut o.debug[0], arg),
            "-debug2" | "/debug2" | "-pdb2" | "/pdb2" => path(&mut o.debug[1], arg),
            "-map" | "/map" => path(&mut o.map[0], arg),
            "-map2" | "/map2" => path(&mut o.map[1], arg),
            "-n" | "/n" => match it.next().and_then(|n| n.parse::<usize>().ok()) {
                Some(0) => {
                    o.rows = usize::MAX;
                    Ok(())
                }
                Some(n) => {
                    o.rows = n;
                    Ok(())
                }
                None => Err(usage("-n needs a number")),
            },
            "-only" | "/only" => match it.next() {
                Some(v) => {
                    o.only = Some(
                        v.split(',')
                            .map(|s| s.trim().to_ascii_lowercase())
                            .collect(),
                    );
                    Ok(())
                }
                None => Err(usage("-only needs a list of parts")),
            },
            "-json" | "/json" => {
                json = true;
                Ok(())
            }
            s if s.starts_with('-') && s.len() > 1 => Err(usage(&format!("unknown option '{s}'"))),
            s => {
                paths.push(PathBuf::from(s));
                Ok(())
            }
        };
        if let Err(code) = r {
            return code;
        }
    }
    let [a, b] = <[PathBuf; 2]>::try_from(paths).unwrap_or_default();
    if a.as_os_str().is_empty() || b.as_os_str().is_empty() {
        return usage("two files to compare are needed");
    }
    o.a = a;
    o.b = b;
    match compare(&o, slice) {
        Ok(report) => {
            let text = if json {
                format!(
                    "{}\n",
                    serde_json::to_string_pretty(&report.json(&o)).unwrap_or_default()
                )
            } else {
                report.text(&o)
            };
            let code = crate::out::print(text.as_bytes());
            if code != ExitCode::SUCCESS {
                return code;
            }
            if report.identical() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            ereport!("hexcavator diff: {e}");
            ExitCode::from(2)
        }
    }
}

fn usage(message: &str) -> ExitCode {
    crate::commands::misused("diff", message);
    ExitCode::from(2)
}
