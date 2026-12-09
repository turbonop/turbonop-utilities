//! WebAssembly's code: function bodies disassembled and assembled back
//! (its branches are depths, not addresses: no labels), and code built.

use std::path::Path;

use turbonop_isa::{FunctionIndex, Isa, Numeric, Referent};
use turbonop_isa_code::{Code, assemble, disassemble};
use turbonop_wasm_isa::code::locals;
use turbonop_wasm_isa::{MachineInstruction, MachineOperand, Opcode, Wasm};

/// Every function body of testdata/wasm's modules, disassembled and
/// assembled: its bytes, exactly (each LEB128 at its width).
#[test]
fn corpus() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/wasm");
    let mut bodies = 0;
    for entry in std::fs::read_dir(&root).unwrap() {
        let path = entry.unwrap().path();
        if !matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("wasm" | "o")
        ) {
            continue;
        }
        let data = std::fs::read(&path).unwrap();
        let module = turbonop_wasm::Module::parse(&data).unwrap();
        for f in module.functions() {
            let Some((offset, body)) = module.body(&f) else {
                continue;
            };
            let Ok(l) = locals(body) else { continue };
            let code = &body[l.code_start..];
            let base = offset + l.code_start as u64;
            let cx = Wasm.context(code, base);
            let c = disassemble(&Wasm, &cx, code, base, 0, &Numeric);
            let s = assemble(&Wasm, &cx, &c, base, &Numeric).unwrap();
            assert_eq!(s.bytes, code, "{}", path.display());
            bodies += 1;
        }
    }
    assert!(bodies > 500);
}

/// Built: canonical encodings, a function's index its own number.
#[test]
fn built() {
    let op = |prefix, code| Opcode::new(prefix, code).unwrap();
    let mut code: Code<Wasm> = Code::new(0);
    code.push(MachineInstruction::new(op(0, 0x41), &[MachineOperand::Immediate(-200)]).unwrap());
    code.push(
        MachineInstruction::new(
            op(0, 0x10),
            &[Referent::Function(FunctionIndex(300)).into()],
        )
        .unwrap(),
    );
    code.push(MachineInstruction::new(op(0, 0x0B), &[]).unwrap());
    let s = assemble(&Wasm, &Default::default(), &code, 0, &Numeric).unwrap();
    assert_eq!(s.bytes, [0x41, 0xB8, 0x7E, 0x10, 0xAC, 0x02, 0x0B]);
    assert!(s.relocations.is_empty());
}
