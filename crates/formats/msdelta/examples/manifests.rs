//! Expands every compressed manifest of a `WinSxS`, to compare with
//! `ApplyDeltaB`'s (tools/msdelta/check.py):
//!
//! ```text
//! cargo run --release -p turbonop-msdelta --example manifests -- <WinSxS\Manifests> <base manifest>
//! ```
//!
//! Prints each one's name, size, and CRC-32, or its error.

use turbonop_global_alloc as _;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, directory, base] = &args[..] else {
        eprintln!("usage: manifests <directory> <base manifest>");
        std::process::exit(2);
    };
    let base = std::fs::read(base).expect("the base manifest");
    let (mut count, mut time) = (0, std::time::Duration::ZERO);
    for entry in std::fs::read_dir(directory).expect("the directory") {
        let path = entry.expect("an entry").path();
        let Ok(data) = std::fs::read(&path) else {
            continue;
        };
        if !turbonop_msdelta::is_compressed_manifest(&data) {
            continue;
        }
        let start = std::time::Instant::now();
        let made = turbonop_msdelta::manifest(&data, &base, 1 << 26);
        time += start.elapsed();
        count += 1;
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        match made {
            Ok(m) => println!(
                "{name} {} {:08x}",
                m.len(),
                turbonop_core::crc32::checksum(&m)
            ),
            Err(e) => println!("{name} {e}"),
        }
    }
    eprintln!("{count} manifests in {time:.2?}");
}
