//! Which sections `/OPT:ICF` folds.

use crate::common::{Section, Symbol, associative, at_rva, code, coff, n32, rel32, run, scratch};

/// An x64 object: `main` (`lea rax, [x]` for each of `names`, then `ret`),
/// and per name a COMDAT (any) 8-byte `.rdata` section, `name` its symbol,
/// holding `main`'s address: pairs of identical data, told apart by name.
fn data_pairs(names: &[&str]) -> Vec<u8> {
    let count = 1 + names.len();
    let main = n32(2 * count); // after the section symbols and their aux
    let mut strings: Vec<u8> = Vec::new();
    let mut name8 = |n: &str| -> [u8; 8] {
        let mut r = [0u8; 8];
        if n.len() <= 8 {
            r[..n.len()].copy_from_slice(n.as_bytes());
        } else {
            r[4..].copy_from_slice(&(4 + n32(strings.len())).to_le_bytes());
            strings.extend_from_slice(n.as_bytes());
            strings.push(0);
        }
        r
    };
    let mut text = Vec::new();
    let mut text_relocations = Vec::new();
    for i in 0..names.len() {
        text.extend_from_slice(&[0x48, 0x8D, 0x05, 0, 0, 0, 0]);
        text_relocations.push((n32(7 * i + 3), main + 1 + n32(i), 4u16));
    }
    text.push(0xC3);
    // (name, characteristics, contents, relocations, COMDAT selection)
    let mut sections = vec![(b".text$mn", 0x6050_0020u32, text, text_relocations, 0u8)];
    for _ in names {
        sections.push((
            b".rdata\0\0",
            0x4040_1040,
            vec![0; 8],
            vec![(0, main, 1)],
            2,
        ));
    }
    let mut records = Vec::new();
    for (k, (name, _, data, relocations, selection)) in sections.iter().enumerate() {
        records.extend_from_slice(&name8(
            std::str::from_utf8(&name[..])
                .unwrap()
                .trim_end_matches('\0'),
        ));
        records.extend_from_slice(&0u32.to_le_bytes());
        records.extend_from_slice(&i16::try_from(k + 1).unwrap().to_le_bytes());
        records.extend_from_slice(&[0, 0, 3, 1]);
        records.extend_from_slice(&n32(data.len()).to_le_bytes());
        records.extend_from_slice(&u16::try_from(relocations.len()).unwrap().to_le_bytes());
        records.extend_from_slice(&[0; 8]);
        records.push(*selection);
        records.extend_from_slice(&[0; 3]);
    }
    let symbol_names: Vec<&str> = std::iter::once("main")
        .chain(names.iter().copied())
        .collect();
    for (k, n) in symbol_names.iter().enumerate() {
        records.extend_from_slice(&name8(n));
        records.extend_from_slice(&0u32.to_le_bytes());
        records.extend_from_slice(&i16::try_from(k + 1).unwrap().to_le_bytes());
        records.extend_from_slice(&[0, 0, 2, 0]);
    }
    let headers = 20 + 40 * count;
    let mut body = Vec::new();
    let mut section_headers = Vec::new();
    for (name, chars, data, relocations, _) in &sections {
        let data_at = headers + body.len();
        body.extend_from_slice(data);
        let relocations_at = headers + body.len();
        for (at, symbol, kind) in relocations {
            body.extend_from_slice(&at.to_le_bytes());
            body.extend_from_slice(&symbol.to_le_bytes());
            body.extend_from_slice(&kind.to_le_bytes());
        }
        section_headers.extend_from_slice(&name[..]);
        for v in [0, 0, n32(data.len()), n32(data_at), n32(relocations_at), 0] {
            section_headers.extend_from_slice(&v.to_le_bytes());
        }
        section_headers.extend_from_slice(&u16::try_from(relocations.len()).unwrap().to_le_bytes());
        section_headers.extend_from_slice(&0u16.to_le_bytes());
        section_headers.extend_from_slice(&chars.to_le_bytes());
    }
    let mut o = Vec::new();
    o.extend_from_slice(&0x8664u16.to_le_bytes());
    o.extend_from_slice(&u16::try_from(count).unwrap().to_le_bytes());
    o.extend_from_slice(&0u32.to_le_bytes());
    o.extend_from_slice(&n32(headers + body.len()).to_le_bytes());
    o.extend_from_slice(&(main + n32(symbol_names.len())).to_le_bytes());
    o.extend_from_slice(&[0; 4]);
    o.extend_from_slice(&section_headers);
    o.extend_from_slice(&body);
    o.extend_from_slice(&records);
    o.extend_from_slice(&(4 + n32(strings.len())).to_le_bytes());
    o.extend_from_slice(&strings);
    o
}

/// /OPT:ICF folds identical vtables (`??_7`), and no other read-only data,
/// however identical: not vbtables (`??_8`), RTTI (`??_R`), or constants.
#[test]
fn only_vtables_fold_among_data() {
    let dir = scratch("icf-data");
    let names = [
        "??_7A@@6B@",
        "??_7B@@6B@",
        "??_8A@@7B@",
        "??_8B@@7B@",
        "??_R4A@@6B@",
        "??_R4B@@6B@",
        "?x@@3QBHB",
        "?y@@3QBHB",
    ];
    std::fs::write(dir.join("d.obj"), data_pairs(&names)).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/OPT:REF,ICF",
            "d.obj",
        ],
    )
    .expect("links");
    let code = at_rva(&image, 0x1000, 7 * names.len());
    let at: Vec<u32> = (0..names.len())
        .map(|i| rel32(code, 0x1000, 7 * i + 3))
        .collect();
    assert_eq!(at[0], at[1], "the vtables fold");
    for pair in at[2..].chunks(2) {
        assert_ne!(pair[0], pair[1], "the rest don't");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// /OPT:ICF compares a function's calls to itself as any other call, by
/// what they fold to: `a` and `b`, the same bytes, each calling `a` then
/// `b` (`a` itself first, `b` itself second), fold. (LLVM's traceBitCast
/// and traceGEP in clang, with and without /DEBUG.)
#[test]
fn calls_to_itself_fold_by_class() {
    let dir = scratch("icf-self");
    let calls = [0xE8, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0xC3];
    // (Symbols 6, 7, 8: main, a, b.)
    let both = [(1, 7, 4), (6, 8, 4)];
    let sections = [
        code(&calls, &both, false),
        code(&calls, &both, true),
        code(&calls, &both, true),
    ];
    let symbols = [
        Symbol("main", 0, 1, 0x20, 2),
        Symbol("a", 0, 2, 0x20, 2),
        Symbol("b", 0, 3, 0x20, 2),
    ];
    std::fs::write(dir.join("o.obj"), coff(&sections, &symbols)).unwrap();
    let image = run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/OPT:REF,ICF",
            "o.obj",
        ],
    )
    .expect("links");
    let code = at_rva(&image, 0x1000, 11).to_vec();
    assert_eq!(
        rel32(&code, 0x1000, 1),
        rel32(&code, 0x1000, 6),
        "a and b fold"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Links `objects` (each a file name and its contents; the first's first
/// section `main`, calling `a` at 1 and `b` at 6) with /OPT:REF,ICF and
/// `options`: whether `a` and `b` folded.
fn a_and_b_fold(name: &str, objects: &[(&str, Vec<u8>)], options: &[&str]) -> bool {
    let dir = scratch(name);
    let mut words = vec![
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/OPT:REF,ICF",
    ];
    words.extend_from_slice(options);
    for (file, contents) in objects {
        std::fs::write(dir.join(file), contents).unwrap();
        words.push(file);
    }
    let image = run(&dir, &words).expect("links");
    let code = at_rva(&image, 0x1000, 10).to_vec();
    let _ = std::fs::remove_dir_all(&dir);
    rel32(&code, 0x1000, 1) == rel32(&code, 0x1000, 6)
}

/// `main`, calling symbols `a` and `b` (symbol indices).
fn calls_a_and_b(a: u32, b: u32) -> Section {
    code(
        &[0xE8, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, a, 4), (6, b, 4)],
        false,
    )
}

/// Under /DEBUG, /OPT:ICF folds only functions with as many associative
/// debug sections (`.debug$S`, `.debug$T`, `.debug$F`), whatever is in
/// them: link.exe keeps std's `Error::provide`, a `ret` with a `.debug$S`,
/// apart from the allocator shim's `ret`, which has none. Without /DEBUG
/// they don't count.
#[test]
fn under_debug_functions_fold_only_with_as_many_debug_sections() {
    const DEBUG: u32 = 0x4210_0040;
    let symbols = [
        Symbol("main", 0, 1, 0x20, 2),
        Symbol("a", 0, 2, 0x20, 2),
        Symbol("b", 0, 3, 0x20, 2),
    ];
    // (a with `a_debug` debug sections, b with `b_debug` named `b_name`,
    // of `b_size` bytes.)
    let object = |a_debug: usize, b_debug: usize, b_name: &'static str, b_size: usize| {
        let n = 3 + a_debug + b_debug;
        let first = 2 * u32::try_from(n).unwrap();
        let mut sections = vec![
            calls_a_and_b(first + 1, first + 2),
            code(&[0xC3], &[], true),
            code(&[0xC3], &[], true),
        ];
        for _ in 0..a_debug {
            sections.push(associative(".debug$S", DEBUG, &[4, 0, 0, 0], 2));
        }
        for _ in 0..b_debug {
            let mut data = vec![0; b_size];
            data[0] = 4;
            sections.push(associative(b_name, DEBUG, &data, 3));
        }
        vec![("o.obj", coff(&sections, &symbols))]
    };
    let debug = ["/DEBUG"];
    assert!(
        !a_and_b_fold("icf-debug-1", &object(1, 0, ".debug$S", 4), &debug),
        "one with debug information, one without: apart"
    );
    assert!(
        a_and_b_fold("icf-debug-2", &object(1, 0, ".debug$S", 4), &[]),
        "but without /DEBUG, they fold"
    );
    assert!(
        a_and_b_fold("icf-debug-3", &object(1, 1, ".debug$S", 12), &debug),
        "one each, different contents: fold"
    );
    assert!(
        a_and_b_fold("icf-debug-4", &object(1, 1, ".debug$T", 4), &debug),
        "a .debug$T counts as a .debug$S does"
    );
    assert!(
        !a_and_b_fold("icf-debug-5", &object(1, 2, ".debug$S", 4), &debug),
        "one against two: apart"
    );
}

/// /OPT:ICF compares relocations by the type of the symbol the referring
/// object names: a call through a function symbol (type 0x20) and a call
/// through a symbol of no type stay apart, though both name the same
/// function. (std's drop glue for `ThreadInit` calls its own
/// `Arc<Inner>::drop_slow`; procupine's copy calls it as rustc writes an
/// undefined symbol, of no type.)
#[test]
fn calls_differ_by_the_symbol_type_the_caller_names() {
    // o.obj: main, a (calling c), c; p.obj: b (calling c, undefined, of
    // type `ty`).
    let call = [0xE8, 0, 0, 0, 0, 0xC3];
    let o = coff(
        &[
            calls_a_and_b(7, 8),
            code(&call, &[(1, 9, 4)], true),
            code(&[0xC3, 0xCC], &[], true),
        ],
        &[
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("a", 0, 2, 0x20, 2),
            Symbol("b", 0, 0, 0x20, 2),
            Symbol("c", 0, 3, 0x20, 2),
        ],
    );
    let p = |ty: u16| {
        coff(
            &[code(&call, &[(1, 3, 4)], true)],
            &[Symbol("b", 0, 1, 0x20, 2), Symbol("c", 0, 0, ty, 2)],
        )
    };
    assert!(
        a_and_b_fold(
            "icf-type-1",
            &[("o.obj", o.clone()), ("p.obj", p(0x20))],
            &[]
        ),
        "both through function symbols: fold"
    );
    assert!(
        !a_and_b_fold("icf-type-2", &[("o.obj", o), ("p.obj", p(0))], &[]),
        "one through a function symbol, one through a symbol of no type: apart"
    );
}

/// /OPT:ICF never folds a function with an associative section other than
/// code, unwind data (`.xdata`, `.pdata`), debug information and a C++ EH
/// `FuncInfo` (read-only data defining a `$cppxdata$` symbol; or a `??_7`
/// one): two identical functions each with an identical associative
/// `.rdata` that defines no symbol (LLVM's jump tables: rustc's
/// `decode_error_kind`) or one named otherwise stay apart, and so do ones
/// with writable data; with `.xdata` instead, or with the `.rdata`
/// defining `$cppxdata$`, they fold.
#[test]
fn functions_with_associative_data_fold_only_with_a_funcinfo() {
    let object = |name: &'static str, characteristics: u32, label: Option<&'static str>| {
        let mut symbols = vec![
            Symbol("main", 0, 1, 0x20, 2),
            Symbol("a", 0, 2, 0x20, 2),
            Symbol("b", 0, 3, 0x20, 2),
        ];
        if let Some(label) = label {
            symbols.push(Symbol(&label[..label.len() - 1], 0, 4, 0, 3));
            symbols.push(Symbol(label, 0, 5, 0, 3));
        }
        coff(
            &[
                calls_a_and_b(11, 12),
                code(&[0xC3], &[], true),
                code(&[0xC3], &[], true),
                associative(name, characteristics, &[1, 2, 3, 4], 2),
                associative(name, characteristics, &[1, 2, 3, 4], 3),
            ],
            &symbols,
        )
    };
    let cases = [
        (".rdata", 0x4030_0040, None, false, "with .rdata: apart"),
        (
            ".rdata",
            0x4030_0040,
            Some("$ip2state$bb"),
            false,
            "with .rdata defining another name: apart",
        ),
        (".data", 0xC030_0040, None, false, "with .data: apart"),
        (
            ".rdata",
            0x4030_0040,
            Some("$cppxdata$bb"),
            true,
            "with .rdata defining $cppxdata$: fold",
        ),
        (".xdata", 0x4030_0040, None, true, "with .xdata: fold"),
    ];
    for (i, (name, characteristics, label, folds, what)) in cases.into_iter().enumerate() {
        assert_eq!(
            a_and_b_fold(
                &format!("icf-assoc-{i}"),
                &[("o.obj", object(name, characteristics, label))],
                &[]
            ),
            folds,
            "{what}"
        );
    }
}
