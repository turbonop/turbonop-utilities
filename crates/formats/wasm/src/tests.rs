//! Hermetic tests: modules built in memory, and damaged.

use alloc::vec;
use alloc::vec::Vec;

use turbonop_core::leb128::write_unsigned;

use super::*;

fn section(id: u8, body: &[u8], out: &mut Vec<u8>) {
    out.push(id);
    write_unsigned(out, body.len() as u64);
    out.extend_from_slice(body);
}

/// Two functions (no imports), a data segment, and names for both.
fn sample() -> Vec<u8> {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(SECTION_TYPE, &[1, 0x60, 0, 0], &mut m);
    section(SECTION_FUNCTION, &[2, 0, 0], &mut m);
    section(SECTION_CODE, &[2, 2, 0, 0x0B, 3, 0, 0x01, 0x0B], &mut m);
    section(
        SECTION_DATA,
        &[1, 0, 0x41, 8, 0x0B, 3, b'a', b'b', b'c'],
        &mut m,
    );
    let mut names = vec![4];
    names.extend_from_slice(b"name");
    names.extend_from_slice(&[1, 9, 2, 0, 2, b'f', b'0', 1, 2, b'f', b'1']);
    names.extend_from_slice(&[9, 5, 1, 0, 2, b'd', b'0']);
    section(SECTION_CUSTOM, &names, &mut m);
    m
}

/// Function types as encoded, to the first of another kind.
#[test]
fn function_types() {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    let types = [
        5, 0x60, 0, 0, 0x60, 2, 0x7F, 0x7E, 1, 0x7D, 0x60, 1, 0x70, 0, 0x5F, 0, 0x60, 0, 0,
    ];
    section(SECTION_TYPE, &types, &mut m);
    let types = Module::parse(&m).unwrap().function_types();
    assert_eq!(
        types,
        [&[0, 0][..], &[2, 0x7F, 0x7E, 1, 0x7D], &[1, 0x70, 0]]
    );
    // One that is cut short, and none.
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(SECTION_TYPE, &[2, 0x60, 0, 0, 0x60, 3, 0x7F], &mut m);
    assert_eq!(Module::parse(&m).unwrap().function_types().len(), 1);
    assert!(
        Module::parse(b"\0asm\x01\0\0\0")
            .unwrap()
            .function_types()
            .is_empty()
    );
}

#[test]
fn parses_a_module() {
    let data = sample();
    let m = Module::parse(&data).unwrap();
    let ids: Vec<u8> = m.sections().iter().map(|s| s.id).collect();
    assert_eq!(ids, [1, 3, 10, 11, 0]);
    assert_eq!(m.sections()[2].name, b"Code");
    assert_eq!(m.sections()[4].name, b"name");
    let f = m.functions();
    assert_eq!(f.len(), 2);
    assert_eq!((f[0].index, f[0].size), (0, 3));
    assert_eq!((f[1].index, f[1].size), (1, 4));
    let d = m.data_segments();
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].size, 8);
    let n = m.names(NAME_FUNCTION);
    assert_eq!(
        n.iter().map(|n| n.name).collect::<Vec<_>>(),
        [&b"f0"[..], b"f1"]
    );
    assert_eq!(m.names(NAME_DATA_SEGMENT)[0].name, b"d0");
    assert_eq!(m.imported_functions(), 0);
    assert_eq!(m.source_mapping_url(), None);
}

#[test]
fn rejects_and_survives_damage() {
    assert!(Module::parse(b"\x7fELF").is_err());
    assert!(Module::parse(b"\0asm").is_err());
    let clean = sample();
    // An unknown section id ends the list.
    let mut d = clean.clone();
    d[8] = 99;
    assert!(Module::parse(&d).unwrap().sections().is_empty());
    for n in 0..clean.len() {
        if let Ok(m) = Module::parse(&clean[..n]) {
            let _ = (
                m.functions(),
                m.data_segments(),
                m.names(NAME_FUNCTION),
                m.imported_functions(),
            );
        }
    }
    for i in 0..clean.len() {
        for v in [0u8, 0xFF, 0x80, 0x7F] {
            let mut d = clean.clone();
            d[i] = v;
            if let Ok(m) = Module::parse(&d) {
                let _ = (
                    m.functions(),
                    m.data_segments(),
                    m.names(NAME_FUNCTION),
                    m.names(NAME_DATA_SEGMENT),
                    m.imported_functions(),
                    m.source_mapping_url(),
                );
            }
        }
    }
}

fn custom(name: &[u8], payload: &[u8], out: &mut Vec<u8>) {
    let mut body = Vec::new();
    write_unsigned(&mut body, name.len() as u64);
    body.extend_from_slice(name);
    body.extend_from_slice(payload);
    section(SECTION_CUSTOM, &body, out);
}

#[test]
fn debug_identities_and_object_files() {
    let mut data = sample();
    let m = Module::parse(&data).unwrap();
    assert_eq!((m.build_id(), m.external_debug_info()), (None, None));
    assert!(!m.is_object());
    custom(b"build_id", &[4, 0xDE, 0xAD, 0xBE, 0xEF], &mut data);
    custom(b"external_debug_info", b"\x0Amodule.dbg", &mut data);
    custom(b"linking", &[2], &mut data);
    let m = Module::parse(&data).unwrap();
    assert_eq!(m.build_id(), Some(&[0xDE, 0xAD, 0xBE, 0xEF][..]));
    assert_eq!(m.external_debug_info(), Some(&b"module.dbg"[..]));
    assert!(m.is_object());
    // A custom section's data follows its name; a standard one's is its
    // contents.
    let s = m.custom(b"build_id").unwrap();
    assert_eq!(s.data_offset, s.contents_offset + 9);
    let code = &m.sections()[2];
    assert_eq!(code.data_offset, code.contents_offset);
}

#[test]
fn memory64_defined_or_imported() {
    let module = |sections: &[(u8, &[u8])]| {
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        for (id, body) in sections {
            section(*id, body, &mut m);
        }
        m
    };
    // A memory of 1 page; with the memory64 flag, and without.
    let m32 = module(&[(SECTION_MEMORY, &[1, 0, 1])]);
    let m64 = module(&[(SECTION_MEMORY, &[1, 0x04, 1])]);
    assert!(!Module::parse(&m32).unwrap().is_memory64());
    assert!(Module::parse(&m64).unwrap().is_memory64());
    // Imported: a function first (skipped), then the memory.
    let import = |flags: u8| {
        let mut b = vec![2];
        b.extend_from_slice(&[1, b'e', 1, b'f', 0, 0]);
        b.extend_from_slice(&[1, b'e', 1, b'm', 2, flags, 1]);
        b
    };
    let i64 = module(&[(SECTION_IMPORT, &import(0x04))]);
    let i32 = module(&[(SECTION_IMPORT, &import(0))]);
    assert!(Module::parse(&i64).unwrap().is_memory64());
    assert!(!Module::parse(&i32).unwrap().is_memory64());
    // No memory at all, or a damaged import: 32-bit.
    assert!(!Module::parse(&sample()).unwrap().is_memory64());
    let damaged = module(&[(SECTION_IMPORT, &[5, 1, b'e'])]);
    assert!(!Module::parse(&damaged).unwrap().is_memory64());
}

/// A dynamically linked module's `dylink.0`: its needed libraries (the
/// `WASM_DYLINK_NEEDED` subsection), past the others (its memory info).
#[test]
fn needed_libraries() {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    let mut body = vec![8];
    body.extend_from_slice(b"dylink.0");
    // WASM_DYLINK_MEM_INFO (1): four zeros.
    body.extend_from_slice(&[1, 4, 0, 0, 0, 0]);
    // WASM_DYLINK_NEEDED (2): libfoo.so, libbar.so.
    let mut needed = vec![2];
    for lib in [&b"libfoo.so"[..], b"libbar.so"] {
        write_unsigned(&mut needed, lib.len() as u64);
        needed.extend_from_slice(lib);
    }
    body.push(2);
    write_unsigned(&mut body, needed.len() as u64);
    body.extend_from_slice(&needed);
    section(SECTION_CUSTOM, &body, &mut m);
    let module = Module::parse(&m).unwrap();
    assert_eq!(module.needed(), [&b"libfoo.so"[..], b"libbar.so"]);
    // (None without the section.)
    assert!(Module::parse(&sample()).unwrap().needed().is_empty());
}

/// Globals: their index after the imported ones, types (a reference
/// type's heap type read past), mutability, and initializers; and every
/// kind of import counted.
#[test]
fn globals_and_imports() {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    let mut imports = vec![4];
    for (kind, rest) in [
        // A function (type 0), a table (a nullable reference to type 0,
        // limits 1..), a memory (limits 1), and a global (i32, const).
        (0u8, vec![0u8]),
        (1, vec![0x63, 0x00, 0, 1]),
        (2, vec![0, 1]),
        (3, vec![0x7F, 0]),
    ] {
        imports.extend_from_slice(&[1, b'm', 1, b'x', kind]);
        imports.extend_from_slice(&rest);
    }
    section(SECTION_IMPORT, &imports, &mut m);
    let mut globals = vec![5];
    // i32 const 1024 (mutable), i64 const -1, global.get 0, f32 const,
    // v128 const.
    globals.extend_from_slice(&[0x7F, 1, 0x41, 0x80, 0x08, 0x0B]);
    globals.extend_from_slice(&[0x7E, 0, 0x42, 0x7F, 0x0B]);
    globals.extend_from_slice(&[0x7F, 0, 0x23, 0, 0x0B]);
    globals.extend_from_slice(&[0x7D, 0, 0x43, 0, 0, 0x80, 0x3F, 0x0B]);
    globals.extend_from_slice(&[0x7B, 0, 0xFD, 12]);
    globals.extend_from_slice(&[0; 16]);
    globals.push(0x0B);
    section(SECTION_GLOBAL, &globals, &mut m);
    let module = Module::parse(&m).unwrap();
    assert_eq!(module.imported_functions(), 1);
    assert_eq!(module.imported_globals(), 1);
    // (Each named, past a table of references to a type of the module's.)
    let named: Vec<_> = module
        .imports()
        .iter()
        .map(|i| (i.kind, i.type_index))
        .collect();
    assert_eq!(named, [(0, Some(0)), (1, None), (2, None), (3, None)]);
    let g = module.globals();
    let got: Vec<(u32, u8, bool, Init)> = g
        .iter()
        .map(|g| (g.index, g.value_type, g.mutable, g.init))
        .collect();
    assert_eq!(
        got,
        [
            (1, 0x7F, true, Init::I32(1024)),
            (2, 0x7E, false, Init::I64(-1)),
            (3, 0x7F, false, Init::Global(0)),
            (4, 0x7D, false, Init::Other),
            (5, 0x7B, false, Init::Other),
        ]
    );
    // Damaged: whatever was read before the damage.
    for n in 0..m.len() {
        if let Ok(module) = Module::parse(&m[..n]) {
            let _ = module.globals();
        }
    }
}

/// The types of the functions a module defines, and its memories' and
/// tables' limits; each list ends where it is cut short.
#[test]
fn limits_and_type_indices() {
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(SECTION_FUNCTION, &[3, 0, 2, 0x81, 1], &mut m);
    section(SECTION_TABLE, &[2, 0x70, 0, 4, 0x70, 1, 1, 9], &mut m);
    section(SECTION_MEMORY, &[2, 0, 2, 3, 1, 0x80, 1], &mut m);
    let module = Module::parse(&m).unwrap();
    assert_eq!(module.function_type_indices(), [0, 2, 129]);
    let limits = |flags, minimum, maximum| Limits {
        flags,
        minimum,
        maximum,
    };
    assert_eq!(module.tables(), [limits(0, 4, None), limits(1, 1, Some(9))]);
    assert_eq!(
        module.memories(),
        [limits(0, 2, None), limits(3, 1, Some(128))]
    );
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(SECTION_FUNCTION, &[3, 0], &mut m);
    section(SECTION_MEMORY, &[2, 0, 2, 1, 1], &mut m);
    let module = Module::parse(&m).unwrap();
    assert_eq!(module.function_type_indices(), [0]);
    assert_eq!(module.memories(), [limits(0, 2, None)]);
    assert!(module.tables().is_empty());
}
