//! Prints what a data source says of every byte of a file, as `size` reports
//! count them: a line for each range, `F` (the file) or `M` (memory), its
//! start and end in hexadecimal, and its label, tab-separated.
//! `tools/bloaty/bytes.py` compares them with Bloaty's.
//!
//!     cargo run --release -p turbonop-program --example ranges -- <file> <source> [<debug file>]

use turbonop_global_alloc as _;

use std::io::Write as _;
use std::path::Path;

use turbonop_program::maps::{Counting, Files, maps_of};
use turbonop_size::sources::Source;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(file), Some(source)) = (args.first(), args.get(1).and_then(|s| Source::parse(s)))
    else {
        eprintln!("usage: ranges <file> <source> [<debug file>]");
        std::process::exit(2);
    };
    let files = Files {
        debug_file: args.get(2).map(Path::new),
        ..Files::of(Path::new(file))
    };
    let maps = match maps_of(&files, &[source], Counting::default(), Default::default()) {
        Ok(maps) => maps,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(3);
        }
    };
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for (domain, vm) in [("F", false), ("M", true)] {
        for e in maps.counted(0, vm).iter() {
            let label = maps.labels.name(e.label);
            let line = writeln!(out, "{domain}\t{:x}\t{:x}\t{label}", e.start, e.end);
            if line.is_err() {
                return;
            }
        }
    }
}
