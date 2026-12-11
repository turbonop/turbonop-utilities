//! Exception-handling tables decoded to values and encoded back, byte for
//! byte: every FH3 `FuncInfo`, FH4 `FuncInfo4`, and SEH scope table (and
//! the tables they name) that testdata's PE images, COFF objects, and
//! libraries' members reach through `.pdata`; and their IP-to-state maps
//! and scope tables rebuilt for shuffled code (see [`super::eh_corpus`]).
//!
//! (The same over any directories, such as the MSVC and UCRT libraries:
//! the `eh_round_trip` example.)

use std::path::PathBuf;

use super::eh_corpus::{check, walk};

#[test]
fn testdata_eh_tables_round_trip() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../testdata");
    let mut files = Vec::new();
    walk(&root, &mut files);
    // (Not the fuzzer's damaged inputs.)
    files.retain(|p| !p.components().any(|c| c.as_os_str() == "fuzz"));
    let counts = check(&files);
    println!("{counts:#?}");
    assert!(
        counts.mismatches.is_empty(),
        "{} differences; the first: {:#?}",
        counts.mismatches.len(),
        &counts.mismatches[..counts.mismatches.len().min(10)]
    );
    assert!(counts.unsupported.is_empty(), "{:#?}", counts.unsupported);
}
