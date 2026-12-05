//! turbonop-equivalence: whether two links of the same inputs are
//! equivalent (an incremental link and a full one), and the fuzzer that
//! proves an incremental linker by it.
//!
//!     turbonop-equivalence compare <full.exe> <incremental.exe> [--omissions none|link.exe|turbonop-link|turbonop-link-kept]
//!     turbonop-equivalence fuzz [--seed N] [--sequences N] [--steps N] [--units N]
//!         [--work DIR] [--linker PATH] [--incremental-linker PATH]
//!         [--omissions none|link.exe|turbonop-link|turbonop-link-kept] [--jobs N] [--shrink yes|no] [--replay plan.txt]
//!
//! `compare` compares the images and, beside each, its PDB. Exits 0 if
//! equivalent, 1 if not, 2 for an error. `fuzz` needs cl.exe and the
//! linkers' environment (a developer command prompt's).

use turbonop_global_alloc as _;

mod fuzz;
mod project;
mod verdict;

use std::path::PathBuf;
use std::process::ExitCode;

use verdict::Omissions;

const USAGE: &str = "usage:
  turbonop-equivalence compare <full.exe> <incremental.exe> [--omissions none|link.exe|turbonop-link|turbonop-link-kept]
  turbonop-equivalence fuzz [--seed N] [--sequences N] [--steps N] [--units N] [--work DIR]
      [--linker PATH] [--incremental-linker PATH] [--omissions none|link.exe|turbonop-link|turbonop-link-kept] [--jobs N]
      [--incremental-options \"...\"] [--compile-options \"...\"] [--link-options \"...\"]
      [--shrink yes|no] [--replay plan.txt]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("turbonop-equivalence: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Result<bool, String> {
    let (command, rest) = args.split_first().ok_or(USAGE)?;
    let mut paths = Vec::new();
    let mut values: std::collections::HashMap<&str, &str> = Default::default();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        if let Some(name) = a.strip_prefix("--") {
            let v = it.next().ok_or_else(|| format!("{a}: needs a value"))?;
            values.insert(name, v);
        } else {
            paths.push(PathBuf::from(a));
        }
    }
    let number = |name: &str, default: u64| -> Result<u64, String> {
        values.get(name).map_or(Ok(default), |v| {
            v.parse()
                .map_err(|_| format!("--{name}: not a number: {v}"))
        })
    };
    let count = |name: &str, default: usize| -> Result<usize, String> {
        let n = number(name, default as u64)?;
        usize::try_from(n).map_err(|_| format!("--{name}: too large: {n}"))
    };
    let omissions = |default| -> Result<Omissions, String> {
        values.get("omissions").map_or(Ok(default), |v| {
            Omissions::parse(v)
                .ok_or_else(|| format!("--omissions: none, link.exe or turbonop-link, not {v}"))
        })
    };
    match command.as_str() {
        "compare" => {
            let [a, b] = <[PathBuf; 2]>::try_from(paths).map_err(|_| USAGE.to_owned())?;
            let v = verdict::compare(&a, &b, omissions(Omissions::None)?)?;
            if v.equivalent {
                println!("equivalent");
            } else {
                print!("{}", v.text);
            }
            Ok(v.equivalent)
        }
        "fuzz" => {
            let linker = values
                .get("linker")
                .map_or_else(|| PathBuf::from("link.exe"), PathBuf::from);
            let incremental_linker = values
                .get("incremental-linker")
                .map_or_else(|| linker.clone(), PathBuf::from);
            let threads = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
            let s = fuzz::Settings {
                seed: number("seed", 1)?,
                sequences: count("sequences", 8)?,
                steps: count("steps", 20)?,
                units: count("units", 6)?,
                work: values.get("work").map_or_else(
                    || std::env::temp_dir().join("turbonop-equivalence"),
                    PathBuf::from,
                ),
                // (link.exe incrementally: its own omissions allowed; another
                // incremental linker, turbonop-link's.)
                omissions: omissions(if values.contains_key("incremental-linker") {
                    Omissions::TurbonopLink
                } else {
                    Omissions::LinkExe
                })?,
                linker,
                incremental_linker,
                incremental_options: values
                    .get("incremental-options")
                    .map(|v| v.split_whitespace().map(str::to_owned).collect())
                    .unwrap_or_default(),
                link_options: values
                    .get("link-options")
                    .map(|v| v.split_whitespace().map(str::to_owned).collect())
                    .unwrap_or_default(),
                compile_options: values
                    .get("compile-options")
                    .map(|v| v.split_whitespace().map(str::to_owned).collect())
                    .unwrap_or_default(),
                jobs: count("jobs", (threads / 2).max(1))?,
                shrink: match values.get("shrink").copied() {
                    None | Some("yes") => true,
                    Some("no") => false,
                    Some(v) => return Err(format!("--shrink: yes or no, not {v}")),
                },
            };
            match values.get("replay") {
                Some(plan) => fuzz::replay(&s, std::path::Path::new(plan)),
                None => fuzz::run(&s),
            }
        }
        _ => Err(USAGE.to_owned()),
    }
}
