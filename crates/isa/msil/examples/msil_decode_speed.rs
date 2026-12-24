//! Decoding throughput: every method body's IL in testdata/clr's
//! assemblies (and the assemblies given on the command line), decoded
//! instruction by instruction many times; the best of several rounds, in
//! nanoseconds per instruction.
//!
//! `cargo run --release -p turbonop-msil --example msil_decode_speed -- [reps] [assembly...]`

use std::time::Instant;

use turbonop_global_alloc as _;

fn bodies(paths: &[std::path::PathBuf]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for p in paths {
        let Ok(data) = std::fs::read(p) else { continue };
        let Ok(Some(image)) = turbonop_clr::CliImage::parse_bytes(&data) else {
            continue;
        };
        for (_, body) in image.method_bodies() {
            if let Ok(body) = body {
                out.push(body.code.to_vec());
            }
        }
    }
    out
}

fn main() {
    let mut args = std::env::args().skip(1);
    let reps: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(20);
    let root = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/clr"
    ));
    let mut paths = vec![
        root.join("Hello.exe"),
        root.join("Sample.dll"),
        root.join("Sample.Extra.netmodule"),
    ];
    paths.extend(args.map(Into::into));
    let bodies = bodies(&paths);
    let mut best = f64::MAX;
    let mut count = 0u64;
    for _ in 0..5 {
        let start = Instant::now();
        let mut n = 0u64;
        for _ in 0..reps {
            for b in &bodies {
                for (_, i) in turbonop_msil::instructions(b).flatten() {
                    n += 1;
                    std::hint::black_box(&i);
                }
            }
        }
        let ns = start.elapsed().as_nanos() as f64 / n as f64;
        best = best.min(ns);
        count = n / reps as u64;
    }
    println!(
        "{} bodies, {count} instructions: decode {best:.2} ns per instruction",
        bodies.len()
    );
}
