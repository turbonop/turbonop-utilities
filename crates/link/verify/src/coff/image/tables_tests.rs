//! The tables of a fixture program, changed here.

use super::*;
use crate::coff::image::program::{Label, priority};

fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/turbonop-lib")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn an_unwind_entry_ending_at_0_is_read_without_overflow() {
    let mut image = fixture("link-1.exe");
    let pdb = fixture("link-1.pdb");
    // The first `.pdata` entry's end (its second word) made 0.
    let at = {
        let pe = turbonop_pe_image::ImageFile::parse(&image).unwrap();
        let exceptions = pe
            .data_directory(turbonop_pe_image::directory::EXCEPTION)
            .unwrap();
        pe.rva_to_offset(Rva(exceptions.virtual_address.get()))
            .unwrap() as usize
    };
    image[at + 4..at + 8].fill(0);
    let mut p = Linked::read(&image, &pdb, "the program").unwrap();
    // A lone label at 0, from which the end's last byte (0 - 1) is the
    // farthest an address can be.
    p.labels = vec![Label {
        rva: 0,
        priority: priority::PUBLIC,
        name: b"zero"[..].into(),
        renamed: false,
    }];
    let ends: Vec<String> = unwinds(&p).into_iter().map(|u| u.end).collect();
    assert!(ends.iter().any(|e| e == "zero+0xffffffff"), "{ends:?}");
}
