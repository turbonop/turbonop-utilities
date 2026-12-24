//! Compares two images, or two PDBs, for equivalence rather than sameness
//! ([`turbonop_binary_diff::Options::equivalent`]): two links of the same
//! inputs, laid out differently (an incremental link and a full one).
//!
//!     cargo run --release -p turbonop-binary-diff --example equiv -- <a> <b> [-n rows] [-only parts] [-debug a.pdb] [-debug2 b.pdb]
//!
//! Exits with 0 if they are equivalent, 1 if not, 2 for an error.

use turbonop_global_alloc as _;

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut paths = Vec::new();
    let mut rows = 20;
    let mut only = None;
    let mut debug: [Option<PathBuf>; 2] = [None, None];
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-n" => {
                rows = it
                    .next()
                    .and_then(|n| n.parse().ok())
                    .map_or(20, |n: usize| if n == 0 { usize::MAX } else { n });
            }
            "-only" => {
                only = it.next().map(|v| {
                    v.split(',')
                        .map(|p| p.trim().to_ascii_lowercase())
                        .collect()
                });
            }
            "-debug" => debug[0] = it.next().map(PathBuf::from),
            "-debug2" => debug[1] = it.next().map(PathBuf::from),
            p => paths.push(PathBuf::from(p)),
        }
    }
    let [a, b] = <[PathBuf; 2]>::try_from(paths).unwrap_or_default();
    if a.as_os_str().is_empty() || b.as_os_str().is_empty() {
        eprintln!("usage: equiv <a> <b> [-n rows] [-only parts] [-debug a.pdb] [-debug2 b.pdb]");
        return ExitCode::from(2);
    }
    let o = turbonop_binary_diff::Options {
        a,
        b,
        debug,
        map: [None, None],
        rows,
        only,
        equivalent: true,
    };
    match turbonop_binary_diff::compare(&o, turbonop_macho::SliceChoice::default()) {
        Ok(report) => {
            print!("{}", report.text(&o.a, &o.b));
            if report.identical() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("equiv: {e}");
            ExitCode::from(2)
        }
    }
}
