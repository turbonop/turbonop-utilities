//! turbonop-equivalence: whether two links of the same inputs are
//! equivalent (an incremental link and a full one), and the fuzzer that
//! proves an incremental linker by it.
//!
//!     turbonop-equivalence compare <full.exe> <incremental.exe> [--omissions none|link.exe|turbonop-link|turbonop-link-kept]
//!     turbonop-equivalence fuzz [--seed N] [--sequences N] [--steps N] [--units N]
//!         [--library-units N|FRACTION] [--library-update rebuild|replace] [--librarian PATH]
//!         [--pch none|object|library] [--work DIR] [--linker PATH] [--incremental-linker PATH]
//!         [--omissions none|link.exe|turbonop-link|turbonop-link-kept] [--jobs N] [--shrink yes|no] [--replay plan.txt]
//!
//! `compare` compares the images and, beside each, its PDB. Exits 0 if
//! equivalent, 1 if not, 2 for an error. `fuzz` needs cl.exe, lib.exe
//! and the linkers' environment (a developer command prompt's).
//!
//! `--library-units` archives that many of the starting units (a count,
//! or with a point, a fraction of `--units`: `2`, `0.5`) in one or two
//! static libraries, linked after the objects (main reaches each). A
//! member compiled again: its library made again from all its members, in
//! their order (`--library-update rebuild`, the default, as MSBuild and
//! CMake do), or the member given to lib.exe with the library (`replace`,
//! a makefile's way: lib.exe moves the new member to the end).
//!
//! `--pch` compiles the units with a precompiled header (`shared.h`, made
//! by `pch.cpp` with `/Yc`, used with `/Yu`): its object linked as one of
//! the objects (`object`), or the first library's first member
//! (`library`, as LLVM's builds put theirs).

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
      [--library-units N|FRACTION] [--library-update rebuild|replace] [--librarian PATH]
      [--pch none|object|library] [--linker PATH] [--incremental-linker PATH] [--omissions none|link.exe|turbonop-link|turbonop-link-kept] [--jobs N]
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
            let units = count("units", 6)?;
            let s = fuzz::Settings {
                seed: number("seed", 1)?,
                sequences: count("sequences", 8)?,
                steps: count("steps", 20)?,
                units,
                library_units: match values.get("library-units") {
                    None => 0,
                    Some(v) => library_units(v, units)?,
                },
                librarian: values
                    .get("librarian")
                    .map_or_else(|| PathBuf::from("lib.exe"), PathBuf::from),
                library_update: match values.get("library-update") {
                    None => fuzz::LibraryUpdate::Rebuild,
                    Some(v) => fuzz::LibraryUpdate::parse(v)
                        .ok_or_else(|| format!("--library-update: rebuild or replace, not {v}"))?,
                },
                pch: match values.get("pch") {
                    None => fuzz::Pch::None,
                    Some(v) => fuzz::Pch::parse(v)
                        .ok_or_else(|| format!("--pch: none, object or library, not {v}"))?,
                },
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
                // (Many more sequences at once than cores: each runs its
                // steps one after another, and much of a step is waiting on
                // the processes it starts. 256 kept a 32-thread machine
                // busy.)
                jobs: count("jobs", threads * 8)?,
                shrink: match values.get("shrink").copied() {
                    None | Some("yes") => true,
                    Some("no") => false,
                    Some(v) => return Err(format!("--shrink: yes or no, not {v}")),
                },
                worker_out: values.get("worker-out").map(PathBuf::from),
                // (A worker's command line: this one's, but for what each
                // worker is given its own.)
                worker_args: {
                    let mut out = vec![command.clone()];
                    let mut it = rest.iter();
                    while let Some(a) = it.next() {
                        if matches!(
                            a.as_str(),
                            "--seed" | "--sequences" | "--jobs" | "--worker-out"
                        ) {
                            it.next();
                        } else {
                            out.push(a.clone());
                        }
                    }
                    out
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

/// `--library-units`: a count (`2`), or with a point, a fraction of the
/// `units` (`0.5`, rounded); at most `units`.
fn library_units(v: &str, units: usize) -> Result<usize, String> {
    let bad = || format!("--library-units: a count or a fraction from 0 to 1, not {v}");
    if let Some((whole, digits)) = v.split_once('.') {
        // (In integers: the fraction's digits over their power of ten.)
        if digits.len() > 9 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        let whole: u128 = if whole.is_empty() {
            0
        } else {
            whole.parse().map_err(|_| bad())?
        };
        let scale = 10u128.pow(u32::try_from(digits.len()).map_err(|_| bad())?);
        let part: u128 = if digits.is_empty() {
            0
        } else {
            digits.parse().map_err(|_| bad())?
        };
        let numerator = whole * scale + part;
        if numerator > scale {
            return Err(bad());
        }
        let n = u128::try_from(units).map_err(|_| bad())?;
        let rounded = (2 * n * numerator + scale) / (2 * scale);
        Ok(usize::try_from(rounded).map_err(|_| bad())?.min(units))
    } else {
        Ok(v.parse::<usize>().map_err(|_| bad())?.min(units))
    }
}

#[cfg(test)]
mod tests {
    use super::library_units;

    #[test]
    fn library_units_are_a_count_or_a_fraction() {
        assert_eq!(library_units("2", 6), Ok(2));
        assert_eq!(library_units("9", 6), Ok(6));
        assert_eq!(library_units("0.5", 6), Ok(3));
        assert_eq!(library_units("1.0", 6), Ok(6));
        assert_eq!(library_units("0.0", 6), Ok(0));
        assert_eq!(library_units(".25", 6), Ok(2));
        assert_eq!(library_units("0.33", 6), Ok(2));
        assert!(library_units("1.01", 6).is_err());
        assert!(library_units("0.-1", 6).is_err());
        assert!(library_units("1.5", 6).is_err());
        assert!(library_units("x", 6).is_err());
    }
}
