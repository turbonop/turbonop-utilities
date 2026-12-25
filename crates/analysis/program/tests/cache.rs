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

    // Off: forgotten.
    cache::keep_in_memory(false);
    let off = built(&image, &pdb);
    assert_eq!(off.2, changed.2);
    std::fs::remove_dir_all(&dir).unwrap();
}
