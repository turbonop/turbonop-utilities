//! Equivalence ([`Options::equivalent`]) on link.exe's two links of one
//! program (testdata/binary-diff/incremental, made by
//! tools/binary-diff/incremental/build.cmd): `/INCREMENTAL` (stubs, slack)
//! against `/INCREMENTAL:NO`. They compare equivalent but for what link.exe
//! leaves out of an incremental image; and each mutation of the
//! incremental image, as a fault in a linker could make it, is caught.

use super::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/binary-diff/incremental")
        .join(name)
}

/// The full link against `inc` (an incremental image, perhaps mutated),
/// for equivalence.
fn compare_to(inc: &Path) -> Report {
    let o = Options {
        a: data("full.exe"),
        b: inc.to_path_buf(),
        debug: [Some(data("full.pdb")), Some(data("inc.pdb"))],
        map: [None, None],
        rows: usize::MAX,
        only: None,
        equivalent: true,
    };
    compare(&o, turbonop_macho::SliceChoice::default()).unwrap()
}

/// Each part's count of differences, those that have any.
fn differences(r: &Report) -> BTreeMap<&'static str, usize> {
    r.parts
        .iter()
        .filter(|p| p.differences > 0)
        .map(|p| (p.key, p.differences))
        .collect()
}

/// What link.exe leaves out of an incremental image: volatile metadata
/// (the load configuration's pointer, its base relocation, and
/// `__volatile_metadata`) and the POGO debug entry. (Its COFF groups, which
/// say where each group lies, aren't compared.)
fn baseline() -> BTreeMap<&'static str, usize> {
    [
        ("relocations", 2),
        ("loadconfig", 1),
        ("debug", 1),
        ("data", 1),
    ]
    .into_iter()
    .collect()
}

#[test]
fn link_exes_incremental_image_is_equivalent_to_its_full_one() {
    let r = compare_to(&data("inc.exe"));
    assert_eq!(differences(&r), baseline(), "{}", r.text(&opts()));
    let data = r.parts.iter().find(|p| p.key == "data").unwrap();
    assert_eq!(data.lines, ["__volatile_metadata: only in a"]);
}

fn opts() -> Options {
    Options {
        a: data("full.exe"),
        b: data("inc.exe"),
        debug: [None, None],
        map: [None, None],
        rows: usize::MAX,
        only: None,
        equivalent: true,
    }
}

/// The incremental image: its bytes, and what its PDB names.
struct Inc {
    bytes: Vec<u8>,
    names: names::Names,
    base: u64,
    sections: Vec<(u32, u32, u32)>,
}

impl Inc {
    fn read() -> Inc {
        let bytes = std::fs::read(data("inc.exe")).unwrap();
        let pe = turbonop_pe_image::ImageFile::parse(&bytes).unwrap();
        let base = pe.optional_header().image_base().0;
        let sections: Vec<(u32, u32, u32)> = pe
            .sections()
            .iter()
            .map(|s| {
                (
                    s.virtual_address.get(),
                    s.virtual_size.get().max(s.size_of_raw_data.get()),
                    s.pointer_to_raw_data.get(),
                )
            })
            .collect();
        let spans: Vec<(u64, u64)> = sections.iter().map(|s| (s.0.into(), s.1.into())).collect();
        let opened = turbonop_program::Opened::open_or_infer(
            &data("inc.exe"),
            Some(&data("inc.pdb")),
            turbonop_macho::SliceChoice::default(),
        )
        .unwrap();
        let names = names::of_program(&opened.program().unwrap(), false, &spans).unwrap();
        Inc {
            bytes,
            names,
            base,
            sections,
        }
    }

    /// The RVA and size of the name that starts with `prefix`.
    fn named(&self, prefix: &str) -> (u32, u32) {
        let n = self
            .names
            .list
            .iter()
            .find(|n| n.name.starts_with(prefix))
            .unwrap_or_else(|| panic!("no name starting {prefix}"));
        (n.address.try_into().unwrap(), n.size.try_into().unwrap())
    }

    /// The file offset of `rva`.
    fn at(&self, rva: u32) -> usize {
        let s = self
            .sections
            .iter()
            .find(|s| rva >= s.0 && rva < s.0 + s.1)
            .unwrap();
        (s.2 + (rva - s.0)) as usize
    }

    /// The offset of `pattern` in the bytes of `rva`..`rva + size`.
    fn find(&self, rva: u32, size: u32, pattern: &[u8]) -> usize {
        let from = self.at(rva);
        let range = &self.bytes[from..from + size as usize];
        from + range
            .windows(pattern.len())
            .position(|w| w == pattern)
            .unwrap_or_else(|| panic!("{pattern:02x?} not found"))
    }

    fn u32_at(&self, off: usize) -> u32 {
        u32::from_le_bytes(self.bytes[off..off + 4].try_into().unwrap())
    }

    /// The stub that jumps to `target` (an incremental link's).
    fn stub_to(&self, target: u32) -> u32 {
        let (start, size, raw) = self.sections[0];
        (start..start + size - 5)
            .find(|&rva| {
                let o = (raw + (rva - start)) as usize;
                self.bytes[o] == 0xE9
                    && i64::from(rva) + 5 + i64::from(self.u32_at(o + 1) as i32)
                        == i64::from(target)
            })
            .expect("a stub to the target")
    }

    /// Compares the full link with these bytes (written beside the test's
    /// others, in a directory of its own).
    fn compare(&self, test: &str) -> Report {
        let dir = std::env::temp_dir().join(format!(
            "turbonop-binary-diff-{test}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("inc.exe");
        std::fs::write(&p, &self.bytes).unwrap();
        let r = compare_to(&p);
        let _ = std::fs::remove_dir_all(&dir);
        r
    }
}

/// Whether the report finds more than link.exe's own omissions, in part
/// `part`, saying so of `what` (the mutated thing's name, or a part of it).
fn caught(r: &Report, part: &str, what: &str) -> bool {
    let b = baseline();
    r.parts.iter().any(|p| {
        p.key == part
            && p.differences > b.get(p.key).copied().unwrap_or(0)
            && p.lines.iter().any(|l| l.contains(what))
    })
}

#[test]
fn a_changed_constant_is_caught() {
    let mut inc = Inc::read();
    let (rva, size) = inc.named("classify(");
    // `case 4: return 53` returning 54.
    let at = inc.find(rva, size, &[0xB8, 0x35, 0x00, 0x00, 0x00]);
    inc.bytes[at + 1] = 0x36;
    assert!(caught(&inc.compare("constant"), "functions", "classify("));
}

#[test]
fn a_swapped_switch_table_entry_is_caught() {
    let mut inc = Inc::read();
    let (rva, size) = inc.named("classify(");
    // The table after the code: consecutive RVAs into classify.
    let from = inc.at(rva);
    let inside = |v: u32| v > rva && v < rva + size;
    let at = (from..from + size as usize - 8)
        .find(|&o| {
            inside(inc.u32_at(o)) && inside(inc.u32_at(o + 4)) && inc.u32_at(o) != inc.u32_at(o + 4)
        })
        .expect("classify's jump table");
    let (x, y) = (inc.u32_at(at), inc.u32_at(at + 4));
    inc.bytes[at..at + 4].copy_from_slice(&y.to_le_bytes());
    inc.bytes[at + 4..at + 8].copy_from_slice(&x.to_le_bytes());
    assert!(caught(&inc.compare("switch"), "functions", "classify("));
}

#[test]
fn a_call_to_a_function_of_the_same_code_is_caught() {
    let mut inc = Inc::read();
    let (twin_a, _) = inc.named("twin_a(");
    let (twin_b, _) = inc.named("twin_b(");
    let (stub_a, stub_b) = (inc.stub_to(twin_a), inc.stub_to(twin_b));
    let (rva, size) = inc.named("shared_all(");
    // shared_all's call of twin_b (through its stub), sent to twin_a's.
    let from = inc.at(rva);
    let at = (from..from + size as usize - 5)
        .find(|&o| {
            let here = rva + u32::try_from(o - from).unwrap();
            inc.bytes[o] == 0xE8
                && i64::from(here) + 5 + i64::from(inc.u32_at(o + 1) as i32) == i64::from(stub_b)
        })
        .expect("shared_all's call of twin_b");
    let here = rva + u32::try_from(at - from).unwrap();
    let rel = i32::try_from(i64::from(stub_a) - i64::from(here) - 5).unwrap();
    inc.bytes[at + 1..at + 5].copy_from_slice(&rel.to_le_bytes());
    assert!(caught(&inc.compare("retarget"), "functions", "shared_all("));
}

#[test]
fn a_thread_locals_offset_changed_is_caught() {
    let mut inc = Inc::read();
    let pe = turbonop_pe_image::ImageFile::parse(&inc.bytes).unwrap();
    let start = u32::try_from(pe.tls().unwrap().start_of_raw_data.0 - inc.base).unwrap();
    let (first, _) = inc.named("int tl_first");
    let (second, _) = inc.named("int tl_second");
    let (rva, size) = inc.named("tls_mix(");
    // tls_mix's offset of tl_second, made tl_first's.
    let at = inc.find(rva, size, &(second - start).to_le_bytes());
    inc.bytes[at..at + 4].copy_from_slice(&(first - start).to_le_bytes());
    assert!(caught(&inc.compare("tls"), "functions", "tls_mix("));
}

#[test]
fn a_changed_vtable_slot_is_caught() {
    let mut inc = Inc::read();
    let (vtable, _) = inc.named("Derived::`vftable'");
    let (twin_a, _) = inc.named("twin_a(");
    // Derived's first slot (its destructor) made twin_a's address.
    let at = inc.at(vtable);
    inc.bytes[at..at + 8].copy_from_slice(&(inc.base + u64::from(twin_a)).to_le_bytes());
    assert!(caught(&inc.compare("vtable"), "data", "Derived::`vftable'"));
}

#[test]
fn a_dropped_base_relocation_is_caught() {
    let mut inc = Inc::read();
    let pe = turbonop_pe_image::ImageFile::parse(&inc.bytes).unwrap();
    let dir = pe
        .data_directory(turbonop_pe_image::directory::BASERELOC)
        .unwrap();
    let (rva, size) = (dir.virtual_address.get(), dir.size.get());
    // The first DIR64 entry of the first block made padding (ABSOLUTE).
    let at = inc.at(rva) + 8;
    let entries = (size as usize - 8) / 2;
    let e = (0..entries)
        .map(|i| at + 2 * i)
        .find(|&o| inc.bytes[o + 1] >> 4 == 10)
        .expect("a DIR64 relocation");
    inc.bytes[e] = 0;
    inc.bytes[e + 1] = 0;
    assert!(caught(&inc.compare("reloc"), "relocations", ": 1 | 0"));
}

/// The two links' PDBs compare equivalent but for `__volatile_metadata`
/// (link.exe leaves it out of incremental links): addresses as section
/// contributions, LF_UDT_MOD_SRC_LINE without its module, the linker's own
/// module (trampolines, COFF groups) and the section map not compared.
#[test]
fn link_exes_incremental_pdb_is_equivalent_to_its_full_one() {
    let o = Options {
        a: data("full.pdb"),
        b: data("inc.pdb"),
        debug: [None, None],
        map: [None, None],
        rows: usize::MAX,
        only: None,
        equivalent: true,
    };
    let r = compare(&o, turbonop_macho::SliceChoice::default()).unwrap();
    let want: BTreeMap<&'static str, usize> =
        [("globals", 2), ("publics", 2)].into_iter().collect();
    assert_eq!(differences(&r), want, "{}", r.text(&o));
    for part in r.parts.iter().filter(|p| p.differences > 0) {
        assert!(
            part.lines.iter().all(|l| l.contains("__volatile_metadata")),
            "{:?}",
            part.lines
        );
    }
}

/// The full link's PDB against the incremental one's bytes, mutated by
/// `change`, for equivalence (written in a directory of the test's own).
fn compare_pdb(test: &str, change: impl FnOnce(&mut Vec<u8>)) -> Report {
    let mut bytes = std::fs::read(data("inc.pdb")).unwrap();
    change(&mut bytes);
    let dir = std::env::temp_dir().join(format!(
        "turbonop-binary-diff-pdb-{test}-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("inc.pdb");
    std::fs::write(&p, &bytes).unwrap();
    let o = Options {
        a: data("full.pdb"),
        b: p,
        debug: [None, None],
        map: [None, None],
        rows: usize::MAX,
        only: None,
        equivalent: true,
    };
    let r = compare(&o, turbonop_macho::SliceChoice::default()).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// The start of each record in `bytes` of kind `kinds` whose name, `fixed`
/// bytes past its kind, starts with `name` (records are found by their
/// names, wherever the PDB's pages put them).
fn records_named(bytes: &[u8], kinds: &[u16], fixed: usize, name: &[u8]) -> Vec<usize> {
    bytes
        .windows(name.len())
        .enumerate()
        .filter(|(_, w)| *w == name)
        .filter_map(|(at, _)| at.checked_sub(fixed + 2))
        .filter(|&kind| kinds.contains(&u16::from_le_bytes([bytes[kind], bytes[kind + 1]])))
        .collect()
}

/// Whether the PDB report finds more than link.exe's own omissions, in
/// part `part`, saying so of `what`.
fn pdb_caught(r: &Report, part: &str, what: &str) -> bool {
    r.parts.iter().any(|p| {
        p.key == part
            && p.lines
                .iter()
                .any(|l| l.contains(what) && !l.contains("__volatile_metadata"))
    })
}

#[test]
fn a_procedures_moved_address_in_a_module_is_caught() {
    let r = compare_pdb("proc", |bytes| {
        // S_GPROC32 / S_GPROC32_ID: 35 bytes of fields, then the name; the
        // offset 7 bytes before it.
        let at = records_named(bytes, &[0x1110, 0x1147], 35, b"classify\0");
        assert!(!at.is_empty(), "classify's S_GPROC32");
        for kind in at {
            let off = kind + 2 + 35 - 7;
            let v = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) + 1;
            bytes[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
    });
    assert!(pdb_caught(&r, "symbols", "classify"), "{}", r.text(&opts()));
}

#[test]
fn a_publics_moved_address_is_caught() {
    let r = compare_pdb("public", |bytes| {
        // S_PUB32: flags, offset, section, then the name.
        let at = records_named(bytes, &[0x110E], 10, b"?classify@@");
        assert!(!at.is_empty(), "classify's S_PUB32");
        for kind in at {
            let off = kind + 2 + 4;
            let v = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) + 16;
            bytes[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
    });
    assert!(pdb_caught(&r, "publics", "classify"), "{}", r.text(&opts()));
}
