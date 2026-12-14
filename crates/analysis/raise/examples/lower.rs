//! Raises each COFF object given and writes it, lowered, into a directory
//! under its own name: for linking lowered objects (link equivalence).
//!
//!     cargo run --release -p turbonop-raise --example lower -- <out dir> <object>...

use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use turbonop_global_alloc as _;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((out, objects)) = args.split_first() else {
        eprintln!("usage: lower <out dir> <object>...");
        return ExitCode::from(2);
    };
    let mut failed = false;
    for object in objects {
        let path = Path::new(object);
        let result = std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|data| {
                let t = Instant::now();
                let module = turbonop_raise::coff::raise(&data).map_err(|e| e.to_string())?;
                let raised = t.elapsed();
                let t = Instant::now();
                let lowered = turbonop_raise::coff::lower(&module).map_err(|e| e.to_string())?;
                let lowered_in = t.elapsed();
                let name = path.file_name().ok_or("no file name")?;
                std::fs::write(Path::new(out).join(name), &lowered).map_err(|e| e.to_string())?;
                Ok((lowered == data, raised, lowered_in))
            });
        match result {
            Ok((same, raised, lowered)) => println!(
                "{object}: lowered{} (raised in {:.1} ms, lowered in {:.1} ms)",
                if same {
                    ", the same bytes"
                } else {
                    ", DIFFERENT bytes"
                },
                raised.as_secs_f64() * 1e3,
                lowered.as_secs_f64() * 1e3
            ),
            Err(e) => {
                eprintln!("{object}: {e}");
                failed = true;
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
