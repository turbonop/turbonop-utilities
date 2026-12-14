//! The model's goldens: every object in testdata/elf/model (built by
//! tools/elf/model.sh with GCC, GNU as, and clang, for every machine the
//! model reads) is read, written back the same, byte for byte, and its
//! model dumped (`<object>.model.txt`) and laid out afresh
//! (`<object>.relaid`, which reads back to the same model) as the goldens
//! beside it say.
//!
//! The goldens were checked against llvm-readobj (LLVM 24) when written:
//! each section's header, symbol, relocation (its type's name too), and
//! group, of the object and of its fresh layout (but offsets), by a
//! private script. `UPDATE_GOLDEN=1` writes them anew.

use turbonop_global_alloc as _;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use turbonop_elf::{SectionType, SymbolBinding, SymbolType, SymbolVisibility};
use turbonop_elf_object::{Data, Object, SymbolId};

fn fixtures() -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/elf/model");
    let mut out: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("testdata/elf/model")
        .map(|e| e.expect("an entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "o"))
        .collect();
    out.sort();
    out
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).escape_debug().to_string()
}

/// The model, as text: the header; each section's header and contents
/// (bytes by their length and CRC-32; symbols, relocations, and groups
/// entry by entry).
fn dump(o: &Object<'_>) -> String {
    let mut s = String::new();
    let h = &o.header;
    let machine = h.machine;
    let _ = writeln!(
        s,
        "header class={:?} endian={:?} type={} machine={} version={} entry={:#x} flags={:#x} shstrndx={}",
        o.class(),
        o.endian(),
        h.kind.value(),
        machine.name().unwrap_or("?"),
        h.version,
        h.entry,
        h.flags,
        o.shstrndx
    );
    for (i, x) in o.sections.iter().enumerate() {
        let _ = writeln!(
            s,
            "section {i} {:?} name@{} type={} flags={:#x} addr={:#x} link={} info={} align={} entsize={}",
            text(&x.name),
            x.name_offset,
            x.kind
                .name(machine)
                .map_or_else(|| format!("{:#x}", x.kind.0), str::to_string),
            x.flags,
            x.addr,
            x.link,
            x.info,
            x.addralign,
            x.entsize
        );
        match &x.data {
            Data::Bytes(b) => {
                let _ = writeln!(
                    s,
                    "  bytes {} crc32={:08x}",
                    b.len(),
                    turbonop_core::crc32::checksum(b)
                );
            }
            Data::NoBits => {
                let _ = writeln!(s, "  nobits {}", x.nobits_size);
            }
            Data::Symbols(symbols) => {
                for (k, y) in symbols.iter().enumerate() {
                    let _ = writeln!(
                        s,
                        "  symbol {k} {:?} name@{} value={:#x} size={} bind={} type={} visibility={} other={:#x} shndx={}{}",
                        text(&y.name),
                        y.name_offset,
                        y.value,
                        y.size,
                        binding(y.bind()),
                        kind(y.kind()),
                        visibility(y.visibility()),
                        y.other,
                        y.shndx,
                        if y.xindex { " xindex" } else { "" }
                    );
                }
            }
            Data::Relocations(rs) => {
                let addends = matches!(x.kind, SectionType::RELA | SectionType::CREL);
                for r in rs {
                    let kind = o.relocation_type(r);
                    let symbol = o.relocation_symbol(r);
                    let _ = writeln!(
                        s,
                        "  relocation offset={:#x} type={} ({kind}) symbol={}{}",
                        r.offset,
                        turbonop_elf::relocation_name(machine, kind).unwrap_or_default(),
                        symbol.0,
                        if addends {
                            format!(" addend={}", r.addend)
                        } else {
                            String::new()
                        }
                    );
                }
            }
            Data::Group(g) => {
                let members: Vec<String> = g.members.iter().map(|m| m.0.to_string()).collect();
                let signature = o
                    .symbol(SymbolId(x.info))
                    .map_or(String::new(), |y| text(&y.name));
                let _ = writeln!(
                    s,
                    "  group flags={:#x} signature={signature:?} members={}",
                    g.flags,
                    members.join(",")
                );
            }
            Data::SymtabShndx => {
                let _ = writeln!(s, "  extended section indexes");
            }
        }
    }
    s
}

fn binding(b: SymbolBinding) -> String {
    match b {
        SymbolBinding::LOCAL => "LOCAL".into(),
        SymbolBinding::GLOBAL => "GLOBAL".into(),
        SymbolBinding::WEAK => "WEAK".into(),
        other => other.0.to_string(),
    }
}

fn kind(t: SymbolType) -> String {
    match t {
        SymbolType::NOTYPE => "NOTYPE".into(),
        SymbolType::OBJECT => "OBJECT".into(),
        SymbolType::FUNC => "FUNC".into(),
        SymbolType::SECTION => "SECTION".into(),
        SymbolType::FILE => "FILE".into(),
        SymbolType::COMMON => "COMMON".into(),
        SymbolType::TLS => "TLS".into(),
        other => other.0.to_string(),
    }
}

fn visibility(v: SymbolVisibility) -> String {
    match v {
        SymbolVisibility::DEFAULT => "DEFAULT".into(),
        SymbolVisibility::INTERNAL => "INTERNAL".into(),
        SymbolVisibility::HIDDEN => "HIDDEN".into(),
        SymbolVisibility::PROTECTED => "PROTECTED".into(),
        other => other.0.to_string(),
    }
}

/// `path` with `extension` added.
fn beside(path: &Path, extension: &str) -> PathBuf {
    PathBuf::from(format!("{}.{extension}", path.display()))
}

/// Compares `got` with the golden at `path` (or writes it, with
/// `UPDATE_GOLDEN`), adding to the failures.
fn golden(path: &Path, got: &[u8], failures: &mut Vec<String>) {
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(path, got).expect("writing a golden");
        return;
    }
    match std::fs::read(path) {
        Ok(want) if want == got => {}
        Ok(_) => failures.push(format!("{}: differs", path.display())),
        Err(e) => failures.push(format!("{}: {e}", path.display())),
    }
}

/// A dump without what a fresh layout changes: where names are, and the
/// string tables' bytes.
fn without_layout(t: &str) -> String {
    let mut strings = false;
    t.lines()
        .map(|l| {
            if l.starts_with("section ") {
                strings = l.contains(" type=SHT_STRTAB ");
            }
            l.split(' ')
                .filter(|w| !w.starts_with("name@") && !(strings && w.starts_with("crc32=")))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn every_fixture_as_its_goldens_say() {
    let fixtures = fixtures();
    assert!(fixtures.len() >= 20, "{} fixtures", fixtures.len());
    let mut failures = Vec::new();
    for path in &fixtures {
        let name = path.display().to_string();
        let data = std::fs::read(path).expect("a fixture");
        let o = Object::parse(&data).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(o.keeps_layout(), "{name}");
        assert!(
            o.write().expect("written") == data,
            "{name}: written back differently"
        );
        let text = dump(&o);
        golden(&beside(path, "model.txt"), text.as_bytes(), &mut failures);
        let mut fresh = o.clone();
        fresh.forget_layout();
        let relaid = fresh
            .write()
            .unwrap_or_else(|e| panic!("{name}: laid out afresh: {e}"));
        golden(&beside(path, "relaid"), &relaid, &mut failures);
        // (The fresh layout is the same model, but for where names are.)
        let back = Object::parse(&relaid).unwrap_or_else(|e| panic!("{name}: relaid: {e}"));
        assert_eq!(
            without_layout(&dump(&back)),
            without_layout(&text),
            "{name}: relaid, read back"
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
