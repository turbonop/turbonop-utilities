//! Unit tests: each IR block and record kind, on streams written here
//! (with turbonop-llvm-bitcode's `Writer`); and hostile inputs (every fixture
//! truncated and corrupted).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use turbonop_llvm_bitcode::bitstream::{AbbrevOp, Writer};
use turbonop_llvm_bitcode::tables::*;

use crate::function::{Callee, Opcode, Operand};
use crate::ir::{
    AliasKind, Attribute, Bitcode, ConstantKind, Linkage, ThreadLocal, Visibility, sign_rotated,
};
use crate::metadata::MetadataNode;
use crate::types::{Type, TypeTable, llvm_name};

#[test]
fn only_ir_streams() {
    assert!(Bitcode::parse(b"BC\xC0\xDE").is_err());
    assert!(Bitcode::parse(b"DIAG\0\0\0\0").is_err());
}

#[test]
fn sign_rotation() {
    assert_eq!(sign_rotated(0), 0);
    assert_eq!(sign_rotated(2), 1);
    assert_eq!(sign_rotated(3), -1);
    assert_eq!(sign_rotated(1), i64::MIN);
    assert_eq!(sign_rotated(u64::MAX), -i64::MAX);
}

#[test]
fn names_as_llvm_writes_them() {
    assert_eq!(llvm_name('@', b"main"), "@main");
    assert_eq!(llvm_name('@', b"a.b$c-d_e"), "@\"a.b$c-d_e\"");
    assert_eq!(llvm_name('@', b"a.bc-d_e"), "@a.bc-d_e");
    assert_eq!(llvm_name('@', b"0x"), "@\"0x\"");
    assert_eq!(llvm_name('%', b"has space"), "%\"has space\"");
    assert_eq!(llvm_name('@', b"q\"\\\x01"), "@\"q\\22\\\\\\01\"");
}

// The IR, on modules written here.

/// A module (IDENTIFICATION, then MODULE: version, triple, data layout,
/// a type table of `types`, then `rest`).
fn module(version: u64, types: &[(u32, Vec<u64>)], rest: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut w = Writer::ir();
    w.enter_block(IDENTIFICATION_BLOCK_ID, 5);
    w.text(IDENTIFICATION_CODE_STRING, b"test");
    w.record(IDENTIFICATION_CODE_EPOCH, &[0]);
    w.end_block();
    w.enter_block(MODULE_BLOCK_ID, 3);
    w.record(MODULE_CODE_VERSION, &[version]);
    w.text(MODULE_CODE_TRIPLE, b"x86_64-unknown-linux-gnu");
    w.text(MODULE_CODE_DATALAYOUT, b"e-A5-P3");
    w.enter_block(TYPE_BLOCK_ID_NEW, 4);
    w.record(TYPE_CODE_NUMENTRY, &[types.len() as u64]);
    for (code, ops) in types {
        w.record(*code, ops);
    }
    w.end_block();
    rest(&mut w);
    w.end_block();
    w.finish()
}

fn text_ops(s: &[u8]) -> Vec<u64> {
    s.iter().map(|&b| u64::from(b)).collect()
}

#[test]
fn types_of_every_kind() {
    let data = module(
        2,
        &[
            (TYPE_CODE_INTEGER, vec![32]),
            (TYPE_CODE_OPAQUE_POINTER, vec![0]),
            (TYPE_CODE_OPAQUE_POINTER, vec![3]),
            (TYPE_CODE_FUNCTION, vec![1, 0, 1]),
            (TYPE_CODE_STRUCT_NAME, text_ops(b"struct.S")),
            // 4, which refers forward to 6.
            (TYPE_CODE_STRUCT_NAMED, vec![0, 0, 6]),
            (TYPE_CODE_STRUCT_ANON, vec![1, 0, 1]),
            (TYPE_CODE_ARRAY, vec![4, 0]),
            (TYPE_CODE_VECTOR, vec![4, 0, 1]),
            (TYPE_CODE_STRUCT_NAME, text_ops(b"spirv.Image")),
            (TYPE_CODE_TARGET_TYPE, vec![1, 0, 7, 8]),
            // 9: unnamed ("%0").
            (TYPE_CODE_OPAQUE, vec![0]),
            (TYPE_CODE_BYTE, vec![8]),
            (TYPE_CODE_HALF, vec![]),
            (TYPE_CODE_BFLOAT, vec![]),
            (TYPE_CODE_X86_FP80, vec![]),
            (TYPE_CODE_FP128, vec![]),
            (TYPE_CODE_PPC_FP128, vec![]),
            (TYPE_CODE_X86_AMX, vec![]),
            (TYPE_CODE_TOKEN, vec![]),
            (TYPE_CODE_METADATA, vec![]),
            (TYPE_CODE_LABEL, vec![]),
            (TYPE_CODE_VOID, vec![]),
            (TYPE_CODE_FUNCTION, vec![0, 20, 0, 0]),
            (TYPE_CODE_STRUCT_ANON, vec![0]),
            (99, vec![]),
        ],
        |_| {},
    );
    let bc = Bitcode::parse(&data).unwrap();
    let m = &bc.modules[0];
    let t = &m.types;
    let names: Vec<String> = (0..t.declared)
        .map(|i| t.name(u32::try_from(i).unwrap()))
        .collect();
    assert_eq!(
        names,
        [
            "i32",
            "ptr",
            "ptr addrspace(3)",
            "i32 (ptr, ...)",
            "%struct.S",
            "<{ i32, ptr }>",
            "[4 x i32]",
            "<vscale x 4 x i32>",
            "target(\"spirv.Image\", i32, 7, 8)",
            "%0",
            "b8",
            "half",
            "bfloat",
            "x86_fp80",
            "fp128",
            "ppc_fp128",
            "x86_amx",
            "token",
            "metadata",
            "label",
            "void",
            "void (i32, i32)",
            "{}",
            "<unknown type record 99>",
        ]
    );
    assert_eq!(t.body(4).unwrap(), "{ i32, [4 x i32] }");
    assert_eq!(t.body(9).unwrap(), "opaque");
    assert_eq!(t.body(0), None);
    assert_eq!(t.announced, Some(26));
    assert!(t.is_fp_or_fp_vector(11));
    assert!(!t.is_fp_or_fp_vector(7));
    assert_eq!(t.function(3), Some((0, &[1u32][..], true)));
    assert_eq!(t.contained(4, 1), Some(6));
    assert_eq!(t.contained(3, 0), Some(0));
    assert_eq!(m.program_address_space(), 3);
    assert_eq!(m.identification.as_ref().unwrap().producer, b"test");
    // A type that refers to itself is written without looping.
    let mut cyclic = TypeTable::default();
    cyclic.types.push(Type::Array { len: 1, element: 0 });
    assert!(cyclic.name(0).contains("..."));
}

/// The strtab-era module: globals named by a string table after it.
fn strtab_module(rest: impl FnOnce(&mut Writer), strtab: &[u8]) -> Vec<u8> {
    let mut data = module(
        2,
        &[
            // 0 i32, 1 ptr, 2 i32 (i32), 3 void, 4 void (ptr), 5 i1, 6 float.
            (TYPE_CODE_INTEGER, vec![32]),
            (TYPE_CODE_OPAQUE_POINTER, vec![0]),
            (TYPE_CODE_FUNCTION, vec![0, 0, 0]),
            (TYPE_CODE_VOID, vec![]),
            (TYPE_CODE_FUNCTION, vec![0, 3, 1]),
            (TYPE_CODE_INTEGER, vec![1]),
            (TYPE_CODE_FLOAT, vec![]),
        ],
        rest,
    );
    // The STRTAB block after the module.
    let mut w = Writer::new();
    w.enter_block(STRTAB_BLOCK_ID, 3);
    w.define_abbrev(&[AbbrevOp::Literal(u64::from(STRTAB_BLOB)), AbbrevOp::Blob]);
    w.fixed(4, 3);
    w.vbr(strtab.len() as u64, 6);
    w.align32();
    for &b in strtab {
        w.fixed(u64::from(b), 8);
    }
    w.align32();
    w.end_block();
    data.extend_from_slice(&w.finish());
    data
}

#[test]
fn globals_functions_aliases_and_comdats() {
    // Names in the string table: "c", "g", "f", "a", "i".
    let data = strtab_module(
        |w| {
            w.text(MODULE_CODE_SECTIONNAME, b".data.x");
            w.text(MODULE_CODE_GCNAME, b"shadow");
            w.record(
                MODULE_CODE_COMDAT,
                &[0, 1, u64::from(COMDAT_SELECTION_KIND_LARGEST)],
            );
            // @g: type i32, explicit|constant, no initializer, internal,
            // align 4, section 1, hidden (dropped: local), initialexec,
            // unnamed_addr, externally initialized, dllexport (dropped),
            // comdat 1, no attributes, dso_local.
            w.record(
                MODULE_CODE_GLOBALVAR,
                &[1, 1, 0, 3, 0, 3, 3, 1, 1, 3, 1, 1, 2, 1, 0, 1],
            );
            // @f: type 2, C, defined, weak_odr, no attributes, protected, gc 1.
            w.record(MODULE_CODE_FUNCTION, &[2, 1, 2, 0, 0, 17, 0, 0, 0, 2, 1]);
            // @a = alias i32 @g; @i = extern_weak ifunc ... @f.
            w.record(MODULE_CODE_ALIAS, &[3, 1, 0, 0, 0, 0, 1]);
            w.record(MODULE_CODE_IFUNC, &[4, 1, 2, 0, 1, 7]);
            w.record(MODULE_CODE_HASH, &[1, 2, 3, 4, 5]);
            w.record(MODULE_CODE_SOURCE_FILENAME, &[u64::from(b'x')]);
            // An unknown record and an unknown block: skipped.
            w.record(77, &[1, 2, 3]);
            w.enter_block(60, 2);
            w.record(1, &[]);
            w.end_block();
        },
        b"cgfai",
    );
    let bc = Bitcode::parse(&data).unwrap();
    let m = &bc.modules[0];
    assert!(m.errors.is_empty(), "{:?}", m.errors);
    assert_eq!(m.comdats.len(), 1);
    assert_eq!(&*m.comdats[0].name, b"c");
    assert_eq!(m.comdats[0].selection_name(), "largest");
    let g = &m.globals[0];
    assert_eq!(&*g.name, b"g");
    assert_eq!(g.linkage, Linkage::Internal);
    assert!(g.constant && g.is_declaration());
    assert_eq!(g.alignment, Some(4));
    assert_eq!(g.section.as_deref(), Some(&b".data.x"[..]));
    assert_eq!(g.visibility, Visibility::Default);
    assert_eq!(g.thread_local, ThreadLocal::InitialExec);
    assert_eq!(g.comdat, Some(0));
    assert!(g.externally_initialized && g.dso_local);
    let f = &m.functions[0];
    assert_eq!(
        (&*f.name, f.linkage, f.visibility),
        (&b"f"[..], Linkage::WeakOdr, Visibility::Protected)
    );
    assert_eq!(f.gc.as_deref(), Some(&b"shadow"[..]));
    assert!(!f.is_declaration);
    assert_eq!(f.body, None, "no body block");
    let a = &m.aliases[0];
    assert_eq!(
        (a.kind, &*a.name, a.target),
        (AliasKind::Alias, &b"a"[..], 0)
    );
    let i = &m.aliases[1];
    assert_eq!(
        (i.kind, &*i.name, i.target, i.linkage),
        (AliasKind::IFunc, &b"i"[..], 1, Linkage::ExternalWeak)
    );
    assert_eq!(m.hash, Some([1, 2, 3, 4, 5]));
    assert_eq!(m.source_filename, b"x");
    assert_eq!(m.value_name(1), Some(&b"f"[..]));
    assert_eq!(m.ir_name(3).as_deref(), Some("@i"));
    assert_eq!(m.types.name(m.value_types[0]), "ptr");
}

#[test]
fn short_and_out_of_range_records() {
    let data = strtab_module(
        |w| {
            // Too short, and named outside the string table.
            w.record(MODULE_CODE_GLOBALVAR, &[0, 1, 0]);
            w.record(MODULE_CODE_FUNCTION, &[0, 1, 2]);
            w.record(MODULE_CODE_ALIAS, &[0, 1]);
            w.record(MODULE_CODE_GLOBALVAR, &[100, 5, 0, 1, 0, 3, 0, 0]);
        },
        b"x",
    );
    let bc = Bitcode::parse(&data).unwrap();
    let m = &bc.modules[0];
    assert_eq!(m.errors.len(), 4);
    assert!(m.globals.is_empty() && m.functions.is_empty() && m.aliases.is_empty());
}

/// A module with `i32 @f(i32)` (its body written by `body`) and a
/// declared `void @h(ptr)`, and the constant `i32 2`.
fn function_module(body: impl FnOnce(&mut Writer)) -> Vec<u8> {
    strtab_module(
        |w| {
            w.record(MODULE_CODE_FUNCTION, &[0, 1, 2, 0, 0, 0, 0, 0, 0, 0]);
            w.record(MODULE_CODE_FUNCTION, &[1, 1, 4, 0, 1, 0, 0, 0, 0, 0]);
            w.enter_block(CONSTANTS_BLOCK_ID, 4);
            w.record(CST_CODE_SETTYPE, &[0]);
            w.record(CST_CODE_INTEGER, &[4]);
            w.end_block();
            w.enter_block(FUNCTION_BLOCK_ID, 4);
            body(w);
            w.end_block();
        },
        b"fh",
    )
}

#[test]
fn instructions_relative_ids_and_forward_references() {
    // Values: 0 @f, 1 @h, 2 the constant, 3 the argument; then the
    // instructions' from 4.
    let data = function_module(|w| {
        w.record(FUNC_CODE_DECLAREBLOCKS, &[2]);
        // %4 = add i32 %3, 2: relative 1 (3) and 2 (2).
        w.record(FUNC_CODE_INST_BINOP, &[1, 2, u64::from(BINOP_ADD)]);
        // %5 = mul i32 %6, %4: a forward reference (relative -1, as
        // unsigned) with its type, then 1 (4).
        w.record(
            FUNC_CODE_INST_BINOP,
            &[0xFFFF_FFFF, 0, 1, u64::from(BINOP_MUL)],
        );
        // %6 = icmp eq i32 %5, %4.
        w.record(FUNC_CODE_INST_CMP2, &[1, 2, 32]);
        // call void @h(ptr @f): explicit type 4, callee 1, argument 0.
        w.record(FUNC_CODE_INST_CALL, &[0, 1 << CALL_EXPLICIT_TYPE, 4, 6, 7]);
        // br i1 %6, label 1, label 1.
        w.record(FUNC_CODE_INST_BR, &[1, 1, 1]);
        w.record(FUNC_CODE_DEBUG_LOC, &[10, 3, 0, 0]);
        // %7 = phi i32 [%5, 0]: signed relative +2 (4), from 7.
        w.record(FUNC_CODE_INST_PHI, &[0, 4, 0]);
        // ret i32 %7.
        w.record(FUNC_CODE_INST_RET, &[1]);
        w.record(FUNC_CODE_DEBUG_LOC_AGAIN, &[]);
        // Unknown.
        w.record(200, &[1]);
    });
    let bc = Bitcode::parse(&data).unwrap();
    let m = &bc.modules[0];
    assert!(m.errors.is_empty(), "{:?}", m.errors);
    let b = &m.bodies[0];
    assert!(b.error.is_none(), "{:?}", b.error);
    assert_eq!(b.function, Some(0));
    assert_eq!(m.functions[0].body, Some(0));
    assert_eq!(b.first_local, 3);
    assert_eq!(b.arguments(), 1);
    let ops: Vec<Opcode> = b.instructions.iter().map(|i| i.opcode).collect();
    assert_eq!(
        ops,
        [
            Opcode::Add,
            Opcode::Mul,
            Opcode::ICmp,
            Opcode::Call,
            Opcode::Br,
            Opcode::Phi,
            Opcode::Ret
        ]
    );
    let values: Vec<Option<u32>> = b.instructions.iter().map(|i| i.value).collect();
    assert_eq!(
        values,
        [Some(4), Some(5), Some(6), None, None, Some(7), None]
    );
    assert_eq!(
        b.operands_of(&b.instructions[0]),
        [Operand::Value(3), Operand::Value(2)]
    );
    assert_eq!(
        b.operands_of(&b.instructions[1]),
        [Operand::Value(6), Operand::Value(4)]
    );
    assert_eq!(
        b.operands_of(&b.instructions[3]),
        [Operand::Value(1), Operand::Value(0)]
    );
    assert_eq!(
        b.operands_of(&b.instructions[4]),
        [Operand::Block(1), Operand::Block(1), Operand::Value(6)]
    );
    assert_eq!(
        b.operands_of(&b.instructions[5]),
        [Operand::Value(5), Operand::Block(0)]
    );
    assert_eq!(
        b.instructions[2].ty.map(|t| b.type_name(m, t)).as_deref(),
        Some("i1")
    );
    assert_eq!(b.instructions[4].debug_loc.unwrap().line, 10);
    assert_eq!(b.instructions[6].debug_loc.unwrap().column, 3);
    assert_eq!(
        b.instructions.iter().map(|i| i.block).collect::<Vec<_>>(),
        [0, 0, 0, 0, 0, 1, 1]
    );
    assert_eq!(b.blocks, 2);
    assert_eq!(b.unknown_records, 1);
    assert_eq!(b.calls.len(), 1);
    assert_eq!(b.calls[0].callee, Callee::Function(1));
    assert_eq!(b.callees(), [1]);
    assert_eq!(b.referenced_globals, [0, 1]);
    assert!(b.instruction_bits() > 0 && b.instruction_bits() < b.bits);
}

#[test]
fn fp_operators_and_casts() {
    // With a float argument: binary operators by their type.
    let data = strtab_module(
        |w| {
            // float (float): type 7.
            w.enter_block(TYPE_BLOCK_ID_NEW, 4);
            w.end_block();
            w.record(MODULE_CODE_FUNCTION, &[0, 1, 2, 0, 0, 0, 0, 0, 0, 0]);
            w.enter_block(FUNCTION_BLOCK_ID, 4);
            w.record(FUNC_CODE_DECLAREBLOCKS, &[1]);
            // %2 = sitofp i32 %1 to float; %3 = fadd float %2, %2;
            // %4 = fneg float %3; %5 = fcmp olt float %3, %4; %6 = srem.
            w.record(FUNC_CODE_INST_CAST, &[1, 6, u64::from(CAST_SITOFP)]);
            w.record(FUNC_CODE_INST_BINOP, &[1, 1, u64::from(BINOP_ADD)]);
            w.record(FUNC_CODE_INST_UNOP, &[1, u64::from(UNOP_FNEG)]);
            w.record(FUNC_CODE_INST_CMP2, &[2, 1, 4]);
            w.record(FUNC_CODE_INST_BINOP, &[3, 3, u64::from(BINOP_SREM)]);
            w.record(FUNC_CODE_INST_BINOP, &[5, 5, u64::from(BINOP_UDIV)]);
            w.record(FUNC_CODE_INST_RET, &[6]);
            w.end_block();
        },
        b"f",
    );
    let bc = Bitcode::parse(&data).unwrap();
    let b = &bc.modules[0].bodies[0];
    let ops: Vec<Opcode> = b.instructions.iter().map(|i| i.opcode).collect();
    assert_eq!(
        ops,
        [
            Opcode::SiToFp,
            Opcode::FAdd,
            Opcode::FNeg,
            Opcode::FCmp,
            Opcode::FRem,
            // udiv on a float: rejected as LLVM rejects it.
            Opcode::Invalid(FUNC_CODE_INST_BINOP),
            Opcode::Ret
        ]
    );
}

#[test]
fn absolute_value_ids_in_version_0() {
    let mut data = module(
        0,
        &[
            (TYPE_CODE_INTEGER, vec![32]),
            (TYPE_CODE_FUNCTION, vec![0, 0, 0]),
            (TYPE_CODE_POINTER, vec![1]),
        ],
        |w| {
            // A typed-pointer-era function record (type: pointer to the
            // function type), named by the value symbol table.
            w.record(MODULE_CODE_FUNCTION, &[2, 0, 0, 0, 0, 0, 0, 0]);
            w.enter_block(FUNCTION_BLOCK_ID, 4);
            w.record(FUNC_CODE_DECLAREBLOCKS, &[1]);
            // %2 = add i32 %1, %1 (absolute IDs).
            w.record(FUNC_CODE_INST_BINOP, &[1, 1, u64::from(BINOP_ADD)]);
            // %3 = call i32 @f(i32 %2): no explicit type: through @f's
            // pointer type.
            w.record(FUNC_CODE_INST_CALL, &[0, 0, 0, 2]);
            w.record(FUNC_CODE_INST_RET, &[3]);
            w.end_block();
            w.enter_block(VALUE_SYMTAB_BLOCK_ID, 4);
            w.record(VST_CODE_ENTRY, &[0, u64::from(b'f')]);
            w.end_block();
        },
    );
    data.extend_from_slice(&[0; 4]);
    let bc = Bitcode::parse(&data).unwrap();
    let m = &bc.modules[0];
    assert_eq!(&*m.functions[0].name, b"f");
    assert_eq!(m.functions[0].function_type, 1);
    let b = &m.bodies[0];
    let ops: Vec<Opcode> = b.instructions.iter().map(|i| i.opcode).collect();
    assert_eq!(ops, [Opcode::Add, Opcode::Call, Opcode::Ret]);
    assert_eq!(
        b.operands_of(&b.instructions[1]),
        [Operand::Value(0), Operand::Value(2)]
    );
    assert_eq!(b.instructions[1].value, Some(3));
    assert_eq!(b.calls[0].callee, Callee::Function(0));
}

#[test]
fn constants_of_every_kind() {
    let data = strtab_module(
        |w| {
            w.record(MODULE_CODE_GLOBALVAR, &[0, 1, 0, 2, 0, 0, 0, 0]);
            w.enter_block(CONSTANTS_BLOCK_ID, 4);
            // (The current type starts as i32.)
            w.record(CST_CODE_INTEGER, &[5]);
            w.record(CST_CODE_SETTYPE, &[1]);
            w.record(CST_CODE_NULL, &[]);
            w.record(CST_CODE_UNDEF, &[]);
            w.record(CST_CODE_POISON, &[]);
            w.record(CST_CODE_WIDE_INTEGER, &[1, 2]);
            w.record(CST_CODE_FLOAT, &[0x3F80_0000]);
            w.record(CST_CODE_AGGREGATE, &[0, 1]);
            w.text(CST_CODE_STRING, b"ab");
            w.text(CST_CODE_CSTRING, b"cd");
            w.record(CST_CODE_DATA, &[1, 2, 3]);
            w.record(CST_CODE_CE_BINOP, &[u64::from(BINOP_ADD), 1, 1, 3]);
            w.record(CST_CODE_CE_CAST, &[u64::from(CAST_PTRTOINT), 1, 0]);
            w.record(CST_CODE_CE_GEP, &[0, 1, 1, 0, 0, 1]);
            w.record(CST_CODE_CE_GEP_OLD, &[1, 0, 0, 1]);
            w.record(CST_CODE_CE_GEP_WITH_INRANGE, &[0, 1, 64, 0, 16, 1, 0]);
            w.record(CST_CODE_CE_SELECT, &[1, 2, 3]);
            w.record(CST_CODE_CE_EXTRACTELT, &[7, 1, 0, 1]);
            w.record(CST_CODE_CE_INSERTELT, &[1, 2, 0, 3]);
            w.record(CST_CODE_CE_SHUFFLEVEC, &[1, 2, 3]);
            w.record(CST_CODE_CE_CMP, &[0, 1, 2, 32]);
            w.record(CST_CODE_INLINEASM, &[2, 1, 3, 110, 111, 112, 2, 114, 44]);
            w.record(CST_CODE_INLINEASM_OLD, &[1, 1, 120, 0]);
            w.record(CST_CODE_BLOCKADDRESS, &[2, 0, 3]);
            w.record(CST_CODE_DSO_LOCAL_EQUIVALENT, &[1, 0]);
            w.record(CST_CODE_NO_CFI_VALUE, &[1, 0]);
            w.record(CST_CODE_PTRAUTH, &[0, 1, 2, 3]);
            w.record(CST_CODE_CE_UNOP, &[0, 6]);
            w.record(250, &[1]);
            w.end_block();
        },
        b"g",
    );
    let bc = Bitcode::parse(&data).unwrap();
    let m = &bc.modules[0];
    assert!(m.errors.is_empty(), "{:?}", m.errors);
    use ConstantKind as K;
    let kinds: Vec<&K> = m.constants.iter().map(|c| &c.kind).collect();
    assert_eq!(kinds.len(), 28);
    assert_eq!(*kinds[0], K::Integer(-2));
    assert_eq!(m.constants[0].ty, 0);
    assert_eq!(m.constants[1].ty, 1);
    assert_eq!(*kinds[1], K::Null);
    assert_eq!(*kinds[2], K::Undef);
    assert_eq!(*kinds[3], K::Poison);
    assert_eq!(*kinds[4], K::WideInteger(vec![1, 2]));
    assert_eq!(*kinds[5], K::Float(vec![0x3F80_0000]));
    assert_eq!(*kinds[6], K::Aggregate(vec![0, 1]));
    assert_eq!(*kinds[7], K::String(b"ab".to_vec()));
    assert_eq!(*kinds[8], K::CString(b"cd".to_vec()));
    assert_eq!(*kinds[9], K::Data(vec![1, 2, 3]));
    assert_eq!(
        *kinds[10],
        K::BinaryOp {
            op: 0,
            lhs: 1,
            rhs: 1,
            flags: 3
        }
    );
    assert_eq!(
        *kinds[11],
        K::Cast {
            op: CAST_PTRTOINT,
            from: 1,
            operand: 0
        }
    );
    assert_eq!(
        *kinds[12],
        K::GetElementPtr {
            source_type: Some(0),
            flags: 1,
            in_range: None,
            operands: vec![0, 1]
        }
    );
    assert_eq!(
        *kinds[13],
        K::GetElementPtr {
            source_type: None,
            flags: 0,
            in_range: None,
            operands: vec![0, 1]
        }
    );
    assert_eq!(
        *kinds[14],
        K::GetElementPtr {
            source_type: Some(0),
            flags: 1,
            in_range: Some((64, vec![0, 16])),
            operands: vec![0]
        }
    );
    assert_eq!(*kinds[15], K::Select([1, 2, 3]));
    assert_eq!(*kinds[16], K::ExtractElement([1, 1]));
    assert_eq!(*kinds[17], K::InsertElement([1, 2, 3]));
    assert_eq!(*kinds[18], K::ShuffleVector([1, 2, 3]));
    assert_eq!(
        *kinds[19],
        K::Compare {
            predicate: 32,
            lhs: 1,
            rhs: 2
        }
    );
    assert_eq!(
        *kinds[20],
        K::InlineAsm {
            function_type: Some(2),
            flags: 1,
            asm: b"nop".to_vec(),
            constraints: b"r,".to_vec()
        }
    );
    assert_eq!(
        *kinds[21],
        K::InlineAsm {
            function_type: None,
            flags: 1,
            asm: b"x".to_vec(),
            constraints: vec![]
        }
    );
    assert_eq!(
        *kinds[22],
        K::BlockAddress {
            function: 0,
            block: 3
        }
    );
    assert_eq!(*kinds[23], K::DsoLocalEquivalent(0));
    assert_eq!(*kinds[24], K::NoCfi(0));
    assert_eq!(*kinds[25], K::PtrAuth(vec![0, 1, 2, 3]));
    assert_eq!(*kinds[26], K::UnaryOp { op: 0, operand: 6 });
    // An unknown record is undef, and takes a value ID.
    assert_eq!(*kinds[27], K::Undef);
    assert_eq!(m.values.len(), 1 + 28);
    assert_eq!(m.constant(1).map(|c| &c.kind), Some(&K::Integer(-2)));
    assert_eq!(m.constants[24].operands(), [0]);
}

#[test]
fn attribute_groups_of_every_kind() {
    let mut rec = vec![1, 0xFFFF_FFFF];
    rec.extend([0, u64::from(ATTR_KIND_NO_INLINE)]);
    rec.extend([1, u64::from(ATTR_KIND_ALIGNMENT), 16]);
    rec.extend([3, u64::from(b'k'), 0]);
    rec.extend([4, u64::from(b'k'), 0, u64::from(b'v'), 0]);
    rec.extend([5, u64::from(ATTR_KIND_BY_VAL)]);
    rec.extend([6, u64::from(ATTR_KIND_STRUCT_RET), 0]);
    rec.extend([7, u64::from(ATTR_KIND_RANGE), 32, 0, 20]);
    rec.extend([7, u64::from(ATTR_KIND_RANGE), 128, (1 << 32) | 1, 5, 6]);
    rec.extend([8, u64::from(ATTR_KIND_INITIALIZES), 2, 64, 0, 8, 16, 24]);
    rec.extend([0, 9999]);
    let data = strtab_module(
        |w| {
            w.enter_block(PARAMATTR_GROUP_BLOCK_ID, 3);
            w.record(PARAMATTR_GRP_CODE_ENTRY, &rec);
            w.end_block();
            w.enter_block(PARAMATTR_BLOCK_ID, 3);
            w.record(PARAMATTR_CODE_ENTRY, &[1]);
            w.end_block();
        },
        b"",
    );
    let bc = Bitcode::parse(&data).unwrap();
    let m = &bc.modules[0];
    let g = &m.attribute_groups[0];
    assert_eq!((g.id, g.index), (1, 0xFFFF_FFFF));
    assert_eq!(
        g.attributes,
        [
            Attribute::Enum(ATTR_KIND_NO_INLINE),
            Attribute::Int(ATTR_KIND_ALIGNMENT, 16),
            Attribute::String(b"k".to_vec(), None),
            Attribute::String(b"k".to_vec(), Some(b"v".to_vec())),
            Attribute::Type(ATTR_KIND_BY_VAL, None),
            Attribute::Type(ATTR_KIND_STRUCT_RET, Some(0)),
            Attribute::Range(ATTR_KIND_RANGE, 32, vec![0, 20]),
            Attribute::Range(ATTR_KIND_RANGE, 128, vec![(1 << 32) | 1, 5, 6]),
            Attribute::RangeList(ATTR_KIND_INITIALIZES, 64, vec![0, 8, 16, 24]),
            Attribute::Enum(9999),
        ]
    );
    let names: Vec<String> = g.attributes.iter().map(|a| a.name().into_owned()).collect();
    assert_eq!(names[..2], ["noinline", "align"]);
    assert_eq!(names[9], "<attribute 9999>");
    assert_eq!(m.attribute_list(1).len(), 1);
    assert!(m.attribute_list(0).is_empty() && m.attribute_list(7).is_empty());
}

#[test]
fn metadata_records() {
    // Strings: lengths (VBR6, a bitstream) then characters.
    let mut lengths = Writer::new();
    for n in [4u64, 3, 1, 0] {
        lengths.vbr(n, 6);
    }
    let mut blob = lengths.finish();
    let offset = blob.len() as u64;
    blob.extend_from_slice(b"filedirf");
    let data = strtab_module(
        |w| {
            w.enter_block(METADATA_KIND_BLOCK_ID, 3);
            w.record(
                METADATA_KIND,
                &[0, u64::from(b'd'), u64::from(b'b'), u64::from(b'g')],
            );
            w.end_block();
            w.enter_block(METADATA_BLOCK_ID, 4);
            w.define_abbrev(&[
                AbbrevOp::Literal(u64::from(METADATA_STRINGS)),
                AbbrevOp::Vbr(6),
                AbbrevOp::Vbr(6),
                AbbrevOp::Blob,
            ]);
            w.fixed(4, 4);
            w.vbr(4, 6);
            w.vbr(offset, 6);
            w.vbr(blob.len() as u64, 6);
            w.align32();
            for &b in &blob {
                w.fixed(u64::from(b), 8);
            }
            w.align32();
            // 4: !DIFile("file", "dir"); 5: a tuple; 6: a value; 7: an old
            // string; 8: a defined !DISubprogram "f" at line 42.
            w.record(METADATA_FILE, &[0, 1, 2]);
            w.record(METADATA_NODE, &[5, 0]);
            w.record(METADATA_VALUE, &[0, 0]);
            w.text(METADATA_STRING_OLD, b"old");
            w.record(
                METADATA_SUBPROGRAM,
                &[
                    4 | 2 | 1,
                    0,
                    3,
                    0,
                    5,
                    42,
                    0,
                    0,
                    0,
                    8,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
            );
            w.text(METADATA_NAME, b"named");
            w.record(METADATA_NAMED_NODE, &[5]);
            w.record(METADATA_GLOBAL_DECL_ATTACHMENT, &[0, 0, 8]);
            w.record(METADATA_INDEX_OFFSET, &[1, 0]);
            // Unknown: no ID.
            w.record(120, &[1]);
            // 9: a compile unit (language 12, file !4, producer "file").
            w.record(
                METADATA_COMPILE_UNIT,
                &[1, 12, 5, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0],
            );
            w.end_block();
        },
        b"",
    );
    let bc = Bitcode::parse(&data).unwrap();
    let md = &bc.modules[0].metadata;
    assert_eq!(md.kind(b"dbg"), Some(0));
    assert_eq!(md.string(0), Some(&b"file"[..]));
    assert_eq!(md.string(3), Some(&b""[..]));
    let f = md.file(4).unwrap();
    assert_eq!((f.filename, f.directory), (&b"file"[..], &b"dir"[..]));
    assert_eq!(md.node(5), Some((METADATA_NODE, &[5, 0][..])));
    assert_eq!(md.get(6), Some(&MetadataNode::Value { ty: 0, value: 0 }));
    assert_eq!(md.string(7), Some(&b"old"[..]));
    let sp = md.subprogram(8).unwrap();
    assert_eq!((sp.name, sp.line, sp.definition), (&b"f"[..], 42, true));
    assert_eq!(sp.file.unwrap().filename, b"file");
    assert_eq!(md.named, [(b"named".to_vec(), vec![5])]);
    assert_eq!(md.global_attachments, [(0, vec![(0, 8)])]);
    assert_eq!(md.nodes.len(), 10);
    let cu = &md.compile_units()[0];
    assert_eq!(
        (cu.id, cu.language, cu.producer, cu.optimized),
        (9, 12, &b"file"[..], true)
    );
    assert_eq!(md.subprograms().len(), 1);
}

// Hostile inputs.

fn fixtures() -> Vec<(String, Vec<u8>)> {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/llvm-bitcode");
    let mut out: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| {
            let p = e.ok()?.path();
            let n = p.file_name()?.to_str()?.to_string();
            let text = n.ends_with(".txt") || n.ends_with(".ll") || n.ends_with(".md");
            (!text).then(|| (n, std::fs::read(&p).unwrap()))
        })
        .collect();
    out.sort();
    assert!(out.len() >= 14);
    out
}

/// Everything the crate reads from `data`, for a hostile input.
fn exercise(data: &[u8]) {
    for (_, b) in turbonop_llvm_bitcode::split(data) {
        exercise_bitcode(b);
    }
    exercise_bitcode(data);
}

fn exercise_bitcode(data: &[u8]) {
    let Ok(bc) = Bitcode::parse(data) else { return };
    for m in &bc.modules {
        let _ = (m.metadata.compile_units(), m.metadata.subprograms());
        for t in 0..m.types.len().min(4096) {
            let t = u32::try_from(t).unwrap();
            let _ = (m.types.name(t), m.types.body(t));
        }
        for g in &m.globals {
            let _ = m.ir_name(g.value);
        }
        for b in &m.bodies {
            let _ = (b.subprogram(m), b.callees(), b.metadata(m).files());
            for i in &b.instructions {
                let _ = (b.operands_of(i), i.ty.map(|t| b.type_name(m, t)));
            }
        }
    }
    if let Some(st) = bc.files[0].symtab {
        let _ = (st.symbols(), st.comdats(), st.dependent_libraries());
    }
}

#[test]
fn truncated_everywhere() {
    for (_, data) in fixtures() {
        // Every length near the start and end, and a spread between.
        let step = (data.len() / 40).max(1);
        let lens = (0..data.len().min(24))
            .chain((0..data.len()).step_by(step))
            .chain(data.len().saturating_sub(24)..data.len());
        for n in lens {
            exercise(&data[..n]);
        }
    }
}

#[test]
fn corrupted_everywhere() {
    // Deterministic: an xorshift's choice of bits flipped, bytes zeroed,
    // words set to all ones, bytes bumped, a few at a time.
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for (_, data) in fixtures() {
        let len = data.len() as u64;
        for _ in 0..30 {
            let mut d = data.clone();
            for _ in 0..1 + next() % 4 {
                let at = usize::try_from(next() % len).unwrap();
                match next() % 4 {
                    0 => d[at] ^= 1 << (next() % 8),
                    1 => d[at] = 0,
                    2 => {
                        let end = (at + 4).min(d.len());
                        d[at..end].fill(0xFF);
                    }
                    _ => d[at] = d[at].wrapping_add(1),
                }
            }
            exercise(&d);
        }
    }
}

#[test]
fn deep_nesting() {
    // Blocks nested far deeper than any real stream's: nothing recurses
    // to overflow the stack.
    let mut w = Writer::ir();
    for _ in 0..20_000 {
        w.enter_block(60, 2);
    }
    for _ in 0..20_000 {
        w.end_block();
    }
    let data = w.finish();
    // (Not a module: none.)
    assert!(Bitcode::parse(&data).unwrap().modules.is_empty());
}

#[test]
fn many_bodies_on_every_core() {
    // Enough function blocks (over 256 KB) to be read on every core: each
    // body belongs to its function and is read as on one.
    const N: u64 = 3000;
    let mut names = Vec::new();
    for i in 0..N {
        names.extend_from_slice(format!("f{i:05}").as_bytes());
    }
    let data = strtab_module(
        |w| {
            for i in 0..N {
                w.record(MODULE_CODE_FUNCTION, &[i * 6, 6, 2, 0, 0, 0, 0, 0, 0, 0]);
            }
            for i in 0..N {
                w.enter_block(FUNCTION_BLOCK_ID, 4);
                w.record(FUNC_CODE_DECLAREBLOCKS, &[1]);
                // i % 50 + 1 adds, each of the one before (the argument first).
                for _ in 0..i % 50 + 1 {
                    w.record(FUNC_CODE_INST_BINOP, &[1, 1, u64::from(BINOP_ADD)]);
                }
                w.record(FUNC_CODE_INST_RET, &[1]);
                // Padding records, to make the blocks large.
                for _ in 0..20 {
                    w.record(FUNC_CODE_DEBUG_LOC, &[1, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
                }
                w.end_block();
            }
        },
        &names,
    );
    assert!(data.len() > 256 * 1024, "{}", data.len());
    let bc = Bitcode::parse(&data).unwrap();
    let m = &bc.modules[0];
    assert_eq!(m.bodies.len(), usize::try_from(N).unwrap());
    for (i, b) in m.bodies.iter().enumerate() {
        assert_eq!(b.function, Some(i));
        assert_eq!(m.functions[i].body, Some(i));
        assert_eq!(b.instructions.len(), i % 50 + 2);
        let first = u32::try_from(N).unwrap() + 1;
        let last = b.instructions[b.instructions.len() - 2].value.unwrap();
        assert_eq!(last, first + u32::try_from(i % 50).unwrap());
        assert!(b.error.is_none());
    }
}

#[test]
fn circular_wide_types_have_bounded_names() {
    // (A fuzzer's find.) Literal structures of 50 elements that refer to
    // each other: their names would grow as 50^64.
    let mut t = TypeTable::default();
    t.types.push(Type::Struct {
        name: None,
        packed: false,
        elements: vec![1; 50],
        opaque: false,
    });
    t.types.push(Type::Array { len: 2, element: 0 });
    let name = t.name(0);
    // (What's open when the cap is reached still closes.)
    assert!(name.len() < 4 * crate::types::MAX_NAME, "{}", name.len());
    assert!(name.contains("..."));
}

#[test]
fn fuzzer_finds() {
    // Each an input the fuzzer found a panic with, kept in testdata.
    // fuzz-target-type.bin: an empty TYPE_CODE_TARGET_TYPE record.
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/llvm-bitcode");
    let data = std::fs::read(dir.join("fuzz-target-type.bin")).unwrap();
    exercise(&data);
    // And on its own: a target type with no operands.
    let data = module(2, &[(TYPE_CODE_TARGET_TYPE, vec![])], |_| {});
    let bc = Bitcode::parse(&data).unwrap();
    assert_eq!(bc.modules[0].types.name(0), "target(\"\")");
}
