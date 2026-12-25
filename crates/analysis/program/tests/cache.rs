//! Programs kept in memory: opened again, the same model and symbols (not
//! built again); with their files changed, built again.
//!
//! (A program of its own: what other tests open would push this one's out
//! of the memory, which is the process's.)

use turbonop_global_alloc as _;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use turbonop_image::ImageView as _;
use turbonop_program::{Opened, cache};
use turbonop_references::fingerprint::Mode;

fn bin(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/sizebench/bin")
        .join(name)
}

/// Where `path`'s program's symbols, model, references, and fingerprints
/// are; and its symbols' names.
fn built(path: &Path, pdb: &Path) -> ([usize; 4], usize, Vec<String>) {
    let o = Opened::open(path, Some(pdb)).unwrap();
    let p = o.program().unwrap();
    let s = p.symbols().unwrap();
    let m: *const _ = p.model().unwrap();
    let x: *const _ = Arc::as_ptr(p.references().unwrap());
    let f: *const _ = Arc::as_ptr(&p.fingerprints(Mode::Same).unwrap());
    let i: *const _ = Arc::as_ptr(&p.fingerprints(Mode::Foldable).unwrap());
    let names = s.iter().map(|s| s.name.clone()).collect();
    (
        [m as usize, x as usize, f as usize, i as usize],
        s.as_ptr() as usize,
        names,
    )
}

/// A test program without its symbol table: the section, no more one.
fn stripped(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata");
    let mut data = std::fs::read(path.join(name)).unwrap();
    let at = {
        let image = turbonop_image::AnyImage::parse(&data).unwrap();
        let elf = image.elf().unwrap();
        let symtab = turbonop_elf::SectionType::SYMTAB;
        let table = elf.sections().iter().find(|s| s.kind == symtab).unwrap();
        let h = elf.header();
        usize::try_from(h.shoff).unwrap() + table.index * usize::from(h.shentsize) + 4
    };
    data[at..at + 4].copy_from_slice(&0x6000_1234u32.to_le_bytes()); // (Of no meaning.)
    data
}

/// Whether `leaf` and `doubled` of [`stripped`]'s `mixed-fixed` are T32, once
/// its symbols are known.
fn t32(path: &Path) -> [bool; 2] {
    let slice = turbonop_macho::SliceChoice::Host;
    let opened = Opened::open_or_infer(path, None, slice).unwrap();
    let program = opened.program().unwrap();
    program.symbols().unwrap();
    let thumb = turbonop_image::ThumbCode::of(&program.image);
    [0x202b8, 0x202c0].map(|at| thumb.at(at))
}

#[test]
fn kept_until_the_files_change() {
    let dir = std::env::temp_dir().join(format!("turbonop-kept-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (image, pdb) = (dir.join("app.dll"), dir.join("app.pdb"));
    let put = |which: &str| {
        std::fs::copy(
            bin(&format!("CppTestCases_BasicDiffObjects{which}.dll")),
            &image,
        )
        .unwrap();
        std::fs::copy(
            bin(&format!("CppTestCases_BasicDiffObjects{which}.pdb")),
            &pdb,
        )
        .unwrap();
    };
    put("Before");

    // Not kept unless asked.
    let a = built(&image, &pdb);
    let b = built(&image, &pdb);
    assert_eq!(a.2, b.2);

    cache::keep_in_memory(true);
    let first = built(&image, &pdb);
    let again = built(&image, &pdb);
    assert_eq!(first, again);

    // What refers to data nothing names is read once, whatever address is
    // asked about.
    let opened =
        turbonop_program::Opened::open_or_infer(&image, None, turbonop_macho::SliceChoice::Host)
            .unwrap();
    let graph = |rva: u64| {
        let program = opened.program().unwrap();
        let base = program.image.image_base();
        let datum = program.datum_at(base + rva, None, 256, None).unwrap();
        assert_eq!(datum.kind, None, "{rva:#x}");
        program.references_to(&datum).unwrap().0
    };
    let program = opened.program().unwrap();
    let sections = &program.model().unwrap().sections;
    let data = sections.iter().find(|s| s.name == ".rdata").unwrap();
    let mut unnamed = (data.addr..data.addr + data.size.vm)
        .step_by(8)
        .filter(|&at| program.symbol_around(at).unwrap().is_none());
    let two = [unnamed.next().unwrap(), unnamed.last().unwrap()];
    assert_ne!(two[0], two[1]);
    assert!(Arc::ptr_eq(&graph(two[0]), &graph(two[1])));
    drop(program);
    drop(opened);

    // Rebuilt: read again.
    put("After");
    let changed = built(&image, &pdb);
    assert_ne!(changed.2, first.2);
    assert_eq!(built(&image, &pdb), changed);

    // Which of a stripped 32-bit ARM program's code is T32 (two of `mixed`'s
    // functions), which finding its functions says, is known with them: once
    // built, then kept in memory, and in an index file.
    let arm = dir.join("mixed");
    std::fs::write(&arm, stripped("arm32/mixed-fixed")).unwrap();
    assert_eq!(t32(&arm), [true, false]);
    assert_eq!(t32(&arm), [true, false]);
    cache::keep_in_memory(false);
    let index = dir.join("index");
    std::fs::create_dir(&index).unwrap();
    cache::set_file(Some(index));
    assert_eq!(t32(&arm), [true, false]);
    assert_eq!(t32(&arm), [true, false]);
    cache::set_file(None);

    // Off: forgotten.
    cache::keep_in_memory(false);
    let off = built(&image, &pdb);
    assert_eq!(off.2, changed.2);
    // (Another test may have saved its index just now.)
    let _ = std::fs::remove_dir_all(&dir);
}
