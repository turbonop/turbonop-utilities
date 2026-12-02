//! The opcode table against System.Reflection.Emit's `OpCodes`
//! (testdata/clr/opcodes.txt, which tools/clr/ClrDump.cs writes): every
//! opcode's value, name, and operand type.

use turbonop_global_alloc as _;

use turbonop_cil::Opcode;

#[test]
fn opcodes_match_reflection_emit() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/clr/opcodes.txt");
    let theirs = std::fs::read_to_string(path).unwrap();
    let theirs: Vec<&str> = theirs.lines().collect();
    // (Reflection.Emit has no `no.`, 0xFE19.)
    let ours: Vec<String> = Opcode::all()
        .filter(|o| o.value() != 0xFE19)
        .map(|o| {
            format!(
                "0x{:04X} {} {}",
                o.value(),
                o.mnemonic(),
                o.operand().reflection_name()
            )
        })
        .collect();
    assert_eq!(ours, theirs);
}
