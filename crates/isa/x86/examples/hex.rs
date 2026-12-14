//! Decodes hex byte strings (64-bit mode unless `-32` or `-16`; for the
//! default features unless `-cpu=<features>`, as `Features::parse` reads
//! them) and prints each with its ISA set.
//!
//!     cargo run -p turbonop-x86 --example hex -- "d5 08 50" "62f4fc1801cb"
//!     cargo run -p turbonop-x86 --example hex -- -16 -cpu=8086 "0f" "60 05"

use turbonop_global_alloc as _;

use turbonop_x86::{Features, Mode, X86, decode_with, format};

fn main() {
    let mut mode = Mode::Bits64;
    let mut features = Features::default();
    let mut inputs = Vec::new();
    for a in std::env::args().skip(1) {
        if a == "-32" {
            mode = Mode::Bits32;
        } else if a == "-16" {
            mode = Mode::Bits16;
        } else if let Some(list) = a.strip_prefix("-cpu=") {
            features = match Features::parse(list) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(2);
                }
            };
        } else {
            inputs.push(a);
        }
    }
    let x86 = X86::new(mode, features);
    for a in &inputs {
        let hex: String = a.chars().filter(char::is_ascii_hexdigit).collect();
        let bytes: Vec<u8> = (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0))
            .collect();
        match decode_with(&bytes, &x86) {
            Ok(i) => println!(
                "{a:<36} {} [{}] {}",
                format::format(&i, 0),
                i.len(),
                i.isa_set().name()
            ),
            Err(e) => println!("{a:<36} <{e:?}>"),
        }
    }
}
