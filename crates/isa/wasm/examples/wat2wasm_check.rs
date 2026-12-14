//! The canonical encodings against wabt's `wat2wasm` (by hand: wabt
//! isn't a build dependency). Every opcode with representative immediates
//! (the round-trip tests'), each built again canonically from its
//! operands, is written as a text module of one function; `wat2wasm`
//! assembles each it can (its parser lacks some proposals: GC's types and
//! instructions, `throw_ref`, ...); each function's instruction must then
//! be the same bytes as ours.
//!
//! ```text
//! cargo run --release -p turbonop-wasm-isa --example wat2wasm_check -- write dir
//! for f in dir/*.wat; do wat2wasm --enable-all --no-check "$f" -o "${f%.wat}.wasm"; done
//! cargo run --release -p turbonop-wasm-isa --example wat2wasm_check -- compare dir
//! ```

#[path = "../tests/it/representative.rs"]
mod representative;

use std::collections::BTreeSet;
use std::fmt::Write as _;

use turbonop_global_alloc as _;
use turbonop_isa::{Encode, Isa, Numeric};
use turbonop_wasm_isa::code::{decode, locals};
use turbonop_wasm_isa::{Context, MachineInstruction, Wasm};

/// An instruction as a function: what comes before it (to open what it
/// continues), it, and what comes after (to close what it opens).
struct Case {
    before: &'static [&'static str],
    text: String,
    after: &'static [&'static str],
    bytes: Vec<u8>,
}

fn cases() -> Vec<Case> {
    let cx = Context::default();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for bytes in representative::every_instruction() {
        let Ok(i) = Wasm.decode(&cx, &bytes, 0) else {
            continue;
        };
        let m = Wasm.machine_instruction(&cx, &i, 0, &Numeric);
        let Ok(c) = MachineInstruction::new(m.opcode(), &m.operands()) else {
            continue;
        };
        let bytes = c.bytes().to_vec();
        if !seen.insert(bytes.clone()) {
            continue;
        }
        let Ok(canonical) = decode(&bytes) else {
            continue;
        };
        let (before, after): (&[&str], &[&str]) = match (c.opcode().prefix(), c.opcode().code()) {
            // block, loop, if, try, try_table: closed.
            (0, 0x02 | 0x03 | 0x04 | 0x06 | 0x1F) => (&[], &["end"]),
            // else: in an `if` (with something after it: wat2wasm drops
            // an empty one).
            (0, 0x05) => (&["if"], &["nop", "end"]),
            // catch, catch_all: in a `try`.
            (0, 0x07 | 0x19) => (&["try"], &["end"]),
            // delegate: ends a `try`.
            (0, 0x18) => (&["try"], &[]),
            // end: of a block.
            (0, 0x0B) => (&["block"], &[]),
            _ => (&[], &[]),
        };
        out.push(Case {
            before,
            text: canonical.to_string(),
            after,
            bytes,
        });
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cases = cases();
    match args.first().map(String::as_str) {
        Some("write") => {
            let dir = std::path::Path::new(&args[1]);
            std::fs::create_dir_all(dir).unwrap();
            for (k, c) in cases.iter().enumerate() {
                // (Block types by index: ones wat2wasm can't write inline.)
                let mut wat = String::from(
                    "(module
",
                );
                for _ in 0..130 {
                    wat.push_str(
                        "  (type (func (param i32 i64) (result f32 f64)))
",
                    );
                }
                wat.push_str(
                    "  (func
",
                );
                for b in c.before {
                    let _ = writeln!(wat, "    {b}");
                }
                let _ = writeln!(wat, "    {}", c.text);
                for a in c.after {
                    let _ = writeln!(wat, "    {a}");
                }
                wat.push_str(
                    "  )
)
",
                );
                std::fs::write(dir.join(format!("{k:04}.wat")), wat).unwrap();
            }
            println!("{} instructions written to {}", cases.len(), dir.display());
        }
        Some("compare") => {
            let dir = std::path::Path::new(&args[1]);
            let mut same = 0;
            let mut differ = 0;
            let mut unassembled = Vec::new();
            for (k, c) in cases.iter().enumerate() {
                let Ok(data) = std::fs::read(dir.join(format!("{k:04}.wasm"))) else {
                    unassembled.push(c.text.as_str());
                    continue;
                };
                let module = turbonop_wasm::Module::parse(&data).unwrap();
                let f = module.functions()[0];
                let (_, body) = module.body(&f).unwrap();
                let code = &body[locals(body).unwrap().code_start..];
                // Past what comes before it.
                let mut at = 0;
                for _ in c.before {
                    at += decode(&code[at..]).unwrap().len();
                }
                let theirs = decode(&code[at..]).map(|i| &code[at..at + i.len()]);
                if theirs == Ok(&c.bytes[..]) {
                    same += 1;
                } else {
                    differ += 1;
                    println!(
                        "{}: ours {:02x?}, wat2wasm's {:02x?}",
                        c.text,
                        c.bytes,
                        theirs.unwrap_or(&[])
                    );
                }
            }
            let names: BTreeSet<&str> = unassembled
                .iter()
                .map(|t| t.split(' ').next().unwrap_or(""))
                .collect();
            println!(
                "{same} the same, {differ} different; {} wat2wasm didn't assemble ({} mnemonics: {})",
                unassembled.len(),
                names.len(),
                names.into_iter().collect::<Vec<_>>().join(" ")
            );
        }
        _ => eprintln!("wat2wasm_check write <out.wat> | compare <wat2wasm's.wasm>"),
    }
}
