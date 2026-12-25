//! The bitcode fixtures' instructions (testdata/llvm-bitcode) in
//! turbonop-isa's vocabulary.

use turbonop_global_alloc as _;

use std::collections::BTreeMap;
use std::path::PathBuf;

use turbonop_llvm_ir::{IrOpcode, attributes, flow, table_targets};
use turbonop_llvm_module::{Bitcode, Opcode};

fn testdata(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/llvm-bitcode")
        .join(name)
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(testdata(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

const FIXTURES: &[&str] = &[
    "kinds.bc",
    "shapes-linux.bc",
    "shapes-windows.bc",
    "kinds-thin.bc",
    "every.bc",
    "embed-darwin.bc",
];

/// Every instruction of the fixtures in turbonop-isa's vocabulary: its
/// opcode's number dense and one per opcode, and its control flow what
/// its opcode is (terminators end blocks, or call and go on at a
/// successor), to blocks the body has.
#[test]
fn instructions_in_turbonop_isa_vocabulary() {
    use turbonop_isa::{FlowKind, Target};
    let mut numbers: BTreeMap<&str, u32> = BTreeMap::new();
    let mut transfers = 0;
    for file in FIXTURES {
        let data = read(file);
        let bc = Bitcode::parse(&data).unwrap();
        for m in &bc.modules {
            for b in &m.bodies {
                for (n, i) in b.instructions.iter().enumerate() {
                    let number = turbonop_isa::Opcode::index(IrOpcode(i.opcode));
                    assert!(number < <IrOpcode as turbonop_isa::Opcode>::COUNT);
                    let name = turbonop_isa::Opcode::mnemonic(IrOpcode(i.opcode));
                    assert_eq!(*numbers.entry(name).or_insert(number), number, "{name}");
                    let f = flow(b, n);
                    let resumes = f.kind == FlowKind::Call && f.target == Target::Table;
                    assert_eq!(
                        i.opcode.is_terminator(),
                        f.ends_block() || resumes,
                        "{file}: {name}"
                    );
                    let mut targets = Vec::new();
                    table_targets(b, n, &mut |t| targets.push(t));
                    match f.target {
                        Target::Direct(t) => {
                            assert!(t < b.blocks, "{file}: {name} to {t}");
                            transfers += 1;
                        }
                        Target::Table => {
                            assert!(!targets.is_empty(), "{file}: {name}");
                            assert!(targets.iter().all(|&t| t < b.blocks), "{file}: {name}");
                            transfers += 1;
                        }
                        _ => assert!(targets.is_empty()),
                    }
                    let atomic = attributes(i.opcode).contains(turbonop_isa::Attributes::ATOMIC);
                    assert_eq!(
                        atomic,
                        matches!(i.opcode, Opcode::AtomicCmpXchg | Opcode::AtomicRmw)
                    );
                }
                assert_eq!(
                    flow(b, b.instructions.len()),
                    turbonop_isa::ControlFlow::NEXT
                );
            }
        }
    }
    assert!(
        numbers.len() > 20 && transfers > 50,
        "{} {transfers}",
        numbers.len()
    );
}
