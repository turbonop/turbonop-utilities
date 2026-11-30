//! The symbol tables (`irsymtab`) of the bitcode fixtures in
//! testdata/bitcode (see tools/bitcode/build.cmd) against llvm-lto2's
//! `dump-symtab` (`<file>.symtab.txt`, written by tools/bitcode/oracle.py).

use turbonop_global_alloc as _;

use std::path::PathBuf;

use turbonop_bitcode::symtab::flags;
use turbonop_bitcode::{Symtab, read_symtab};

fn read(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/bitcode")
        .join(name);
    std::fs::read(path).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn symtab_text(st: &Symtab<'_>) -> String {
    let s = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let mut out = String::new();
    out += &format!("version: {}\n", st.version().unwrap());
    if st.version() == Some(4) {
        out += &format!("producer: {}\n", s(st.producer()));
    }
    let triple = s(st.target_triple());
    out += &format!("target triple: {triple}\n");
    out += &format!("source filename: {}\n", s(st.source_filename()));
    let coff = triple.contains("windows") || triple.contains("win32");
    let macho = triple.contains("apple") || triple.contains("darwin") || triple.contains("macos");
    let wasm = triple.starts_with("wasm");
    if coff {
        out += &format!("linker opts: {}\n", s(st.coff_linker_opts()));
    } else if !macho && !wasm {
        out += "dependent libraries:";
        for l in st.dependent_libraries() {
            out += &format!(" \"{}\"", s(l));
        }
        out += "\n";
    }
    let comdats = st.comdats();
    for sym in st.symbols() {
        if !sym.has(flags::GLOBAL) || sym.has(flags::FORMAT_SPECIFIC) {
            continue;
        }
        out.push(match sym.visibility() {
            1 => 'H',
            2 => 'P',
            _ => 'D',
        });
        for (c, f) in [
            ('U', flags::UNDEFINED),
            ('C', flags::COMMON),
            ('W', flags::WEAK),
            ('I', flags::INDIRECT),
            ('O', flags::MAY_OMIT),
            ('T', flags::TLS),
            ('X', flags::EXECUTABLE),
        ] {
            out.push(if sym.has(f) { c } else { '-' });
        }
        out += &format!(" {}\n", s(sym.name));
        if sym.has(flags::COMMON) {
            out += &format!(
                "         size {} align {}\n",
                sym.common_size, sym.common_align
            );
        }
        if let Some(c) = sym.comdat {
            let c = comdats[c as usize];
            let kind =
                ["any", "exactmatch", "largest", "nodeduplicate", "samesize"][c.selection as usize];
            out += &format!("         comdat {kind} {}\n", s(c.name));
        }
        if coff && sym.has(flags::WEAK) && sym.has(flags::INDIRECT) {
            out += &format!("         fallback {}\n", s(sym.coff_weak_fallback));
        }
        if !sym.section.is_empty() {
            out += &format!("         section {}\n", s(sym.section));
        }
    }
    out += "\n";
    out
}

#[test]
fn symtabs_match_llvm_lto2() {
    for file in ["kinds-thin.bc", "every.bc", "embed-darwin.bc"] {
        let data = read(file);
        let st = read_symtab(&data).unwrap().expect(file);
        let want = String::from_utf8(read(&format!("{file}.symtab.txt"))).unwrap();
        assert_eq!(symtab_text(&st), want, "{file}");
    }
}
