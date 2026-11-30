//! The model's goldens: every object in testdata/macho/model (built by
//! tools/macho/model.sh with clang for x86-64, ARM64, arm64_32, i386, and
//! ARMv7, from this crate's corpus sources) is read, written back the same,
//! byte for byte, and its model dumped (`<object>.model.txt`) and laid out
//! afresh (`<object>.relaid`, which reads back to the same model) as the
//! goldens beside it say.
//!
//! The goldens were checked against llvm-readobj (LLVM 24) when written:
//! the header, each section's header, relocation (its type's name too), and
//! symbol, of the object and of its fresh layout (but offsets), by a
//! private script. `UPDATE_GOLDEN=1` writes them anew.

use turbonop_global_alloc as _;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use turbonop_macho_object::{Command, Contents, Object};

fn fixtures() -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/macho/model");
    let mut out: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("testdata/macho/model")
        .map(|e| e.expect("an entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "o"))
        .collect();
    out.sort();
    out
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).escape_debug().to_string()
}

/// A 16-byte name field, to its first NUL.
fn name16(field: &[u8; 16]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(16);
    text(&field[..end])
}

fn bytes(b: &[u8]) -> String {
    format!(
        "bytes {} crc32={:08x}",
        b.len(),
        turbonop_core::crc32::checksum(b)
    )
}

/// The model, as text: the header; each load command (a segment's
/// sections with their contents by length and CRC-32, and relocations
/// entry by entry); the symbols, and the indirect symbols.
fn dump(o: &Object<'_>) -> String {
    let mut s = String::new();
    let h = &o.header;
    let cpu = h.cputype;
    let _ = writeln!(
        s,
        "header magic={:#x} endian={:?} cpu={} ({:#x}) subtype={:#x} type={} flags={:#x} reserved={}",
        h.magic,
        h.endian,
        cpu.name().unwrap_or("?"),
        cpu.0,
        h.cpusubtype.0,
        h.filetype.name().unwrap_or("?"),
        h.flags,
        h.reserved
    );
    for c in &o.commands {
        match c {
            Command::Segment(g) => {
                let _ = writeln!(
                    s,
                    "segment {:?} vmaddr={:#x} maxprot={:#x} initprot={:#x} flags={:#x}",
                    name16(&g.segname),
                    g.vmaddr,
                    g.maxprot,
                    g.initprot,
                    g.flags
                );
                for x in &g.sections {
                    let _ = writeln!(
                        s,
                        "  section {:?},{:?} addr={:#x} align={} type={} flags={:#x} reserved={},{},{} {}",
                        name16(&x.segname),
                        name16(&x.sectname),
                        x.addr,
                        x.align,
                        x.kind().name().unwrap_or("?"),
                        x.flags,
                        x.reserved1,
                        x.reserved2,
                        x.reserved3,
                        match &x.contents {
                            Contents::Bytes(b) => bytes(b),
                            Contents::Zerofill(n) => format!("zerofill {n}"),
                        }
                    );
                    for r in &x.relocations {
                        let _ = writeln!(
                            s,
                            "    relocation address={:#x} {} pcrel={} length={} type={} ({})",
                            r.address,
                            match r.value {
                                Some(v) => format!("scattered value={v:#x}"),
                                None if r.external => format!("symbol={}", r.symbolnum),
                                None => format!("section={}", r.symbolnum),
                            },
                            u8::from(r.pcrel),
                            r.length,
                            turbonop_macho::relocation_name(cpu, r.kind).unwrap_or("?"),
                            r.kind
                        );
                    }
                }
            }
            Command::Symtab => {
                let _ = writeln!(s, "symtab");
            }
            Command::Dysymtab(d) => {
                let _ = writeln!(
                    s,
                    "dysymtab locals={}+{} external={}+{} undefined={}+{}",
                    d.ilocalsym, d.nlocalsym, d.iextdefsym, d.nextdefsym, d.iundefsym, d.nundefsym
                );
            }
            Command::LinkeditData { cmd, data } => {
                let _ = writeln!(s, "command {:#x} {}", cmd.0, bytes(data));
            }
            Command::Other { cmd, body } => {
                let _ = writeln!(s, "command {:#x} {}", cmd.0, bytes(body));
            }
        }
    }
    for (k, y) in o.symbols.iter().enumerate() {
        let _ = writeln!(
            s,
            "symbol {k} {:?} name@{} type={:#04x} sect={} desc={:#06x} value={:#x}{}",
            text(&y.name),
            y.name_offset,
            y.n_type,
            y.n_sect,
            y.n_desc,
            y.n_value,
            y.indirect
                .as_ref()
                .map_or(String::new(), |i| format!(" indirect={:?}", text(i)))
        );
    }
    if !o.indirect_symbols.is_empty() {
        let list: Vec<String> = o
            .indirect_symbols
            .iter()
            .map(|i| format!("{i:#x}"))
            .collect();
        let _ = writeln!(s, "indirect symbols {}", list.join(","));
    }
    s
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

/// A dump without what a fresh layout changes: where names are in the
/// string table.
fn without_layout(t: &str) -> String {
    t.lines()
        .map(|l| {
            l.split(' ')
                .filter(|w| !w.starts_with("name@"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn every_fixture_as_its_goldens_say() {
    let fixtures = fixtures();
    assert!(fixtures.len() >= 15, "{} fixtures", fixtures.len());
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
