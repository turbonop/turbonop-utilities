//! Android's packages: their compiled XML, resource tables, and signing
//! blocks, and what the archives of bytecode hold.

use std::path::Path;

use turbonop_android::{Document, Manifest, Table, signing};
use turbonop_debuginfo::bytecode_backend::BytecodeInfo;
use turbonop_image::BytecodeKind;

use crate::Scratch;

pub(crate) fn is_package(_: &Path, d: &[u8]) -> bool {
    BytecodeKind::of(d).is_some_and(|k| k.is_archive() || k == BytecodeKind::RuntimeImage)
}

/// Archives of bytecode: every entry's data as each of Android's formats,
/// as it is and damaged (what is compressed is only read if it is whole);
/// the signing block; every byte one part's; `info`, `size`, `symbols`, `signature`,
/// `resources`, `dump`.
pub(crate) fn android(data: &[u8], s: &Scratch) {
    formats(data);
    if let Ok(a) = turbonop_zip::Archive::parse(data) {
        for e in a.entries() {
            if let Ok(raw) = a.raw_data(e) {
                formats(raw);
            }
            let _ = a.read_start(e, 4096);
            let name = e.name();
            let is_known = [".xml", ".arsc", ".pb"].iter().any(|x| name.ends_with(x));
            if is_known && let Ok(whole) = a.read(e) {
                formats(&whole);
                // (A few bytes of it others, as the input has it.)
                let mut damaged = whole.into_owned();
                for by in data.chunks(97).take(16) {
                    let sum = by.iter().fold(7usize, |n, &b| {
                        n.wrapping_mul(31).wrapping_add(usize::from(b))
                    });
                    if let Some(at) = sum.checked_rem(damaged.len()) {
                        damaged[at] ^= u8::try_from(sum >> 8 & 0xFF).unwrap_or(1) | 1;
                        formats(&damaged);
                    }
                }
            }
        }
        let start = a.central_directory().start;
        if let Ok(Some(block)) = signing::SigningBlock::find(data, start) {
            for p in &block.parts {
                let _ = block.signers(p.id);
            }
        }
    }
    parts(data);
    let f = s.file("input-android.bin", data);
    for command in ["info", "size", "symbols", "signature"] {
        crate::hexcavator(&[command, &f]);
    }
    crate::hexcavator(&["resources", "--all", &f]);
    crate::hexcavator(&["dump", "/all", &f]);
}

fn formats(data: &[u8]) {
    let _ = turbonop_android::proto_table::listed(data);
    let _ = turbonop_android::proto_table::spans(data);
    let table = Table::parse(data).ok();
    if let Some(t) = &table {
        let _ = t.render();
        for p in &t.packages {
            for of in p.type_ids() {
                let _ = t.listed(p, of).count();
            }
        }
    }
    let documents = [
        Document::parse(data),
        Document::parse_proto(data),
        Document::parse_text(data),
    ];
    for d in documents.iter().flatten() {
        let _ = d.render();
        let _ = d.to_xml(&turbonop_android::Names::default());
        let _ = Manifest::of(d, table.as_ref());
    }
}

/// Every byte of the file is one part's.
fn parts(data: &[u8]) {
    let Ok(info) = BytecodeInfo::parse(data) else {
        return;
    };
    let mut at = 0;
    for p in &info.contents().parts {
        assert_eq!(p.addr, at, "a gap, or two parts of one byte");
        at += p.size;
    }
    assert_eq!(at, data.len() as u64, "not every byte");
    for m in info.contents().methods.iter().take(1 << 12) {
        info.body(m);
    }
    info.references();
}
