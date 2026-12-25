//! Damaged packages: the fixtures' parts with bytes changed and cut short,
//! read through every reader and writer. Any result is fine but a panic
//! (or a hang).

use turbonop_android::signing::{self, SigningBlock};
use turbonop_android::{Document, Manifest, Table};
use turbonop_zip::Archive;

use crate::testdata;

/// xorshift64*: deterministic, so a failure reproduces.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let v = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 16;
        usize::try_from(v % n as u64).unwrap()
    }
}

fn walk(data: &[u8]) {
    if let Ok(d) = Document::parse(data) {
        let _ = (d.render(), Manifest::of(&d, None));
    }
    let _ = Document::parse_text(data);
    if let Ok(d) = Document::parse_proto(data) {
        let _ = (d.render(), Manifest::of(&d, None));
    }
    let _ = turbonop_android::proto_table::listed(data);
    let _ = turbonop_android::proto_table::spans(data);
    if let Ok(t) = Table::parse(data) {
        let _ = t.render();
    }
}

#[test]
fn damaged_files_never_panic() {
    let read = |apk: &str, name: &str| {
        let data = std::fs::read(testdata(apk)).unwrap();
        let archive = Archive::parse(&data).unwrap();
        archive.read_by_name(name).unwrap().unwrap().into_owned()
    };
    let files = [
        read("debug.apk", "AndroidManifest.xml"),
        read("debug.apk", "resources.arsc"),
        read("sparse.apk", "resources.arsc"),
        read("compact.apk", "resources.arsc"),
        read("app.aab", "base/manifest/AndroidManifest.xml"),
        read("app.aab", "base/resources.pb"),
    ];
    let mut rng = Rng(0x5EED);
    for file in &files {
        for _ in 0..1500 {
            let mut data = file.clone();
            for _ in 0..=rng.below(4) {
                let at = rng.below(data.len());
                data[at] = [0, 0xFF, 0x7F, 0x80, 1, 0x10][rng.below(6)];
            }
            if rng.below(4) == 0 {
                data.truncate(rng.below(data.len()));
            }
            walk(&data);
        }
    }
}

#[test]
fn damaged_signing_blocks_never_panic() {
    let whole = std::fs::read(testdata("rsa.apk")).unwrap();
    let end = Archive::parse(&whole).unwrap().central_directory().start;
    let start = signing::range(&whole, end).unwrap().start;
    let block = &whole[usize::try_from(start).unwrap()..usize::try_from(end).unwrap()];
    let mut rng = Rng(0x5EED);
    for _ in 0..5000 {
        let mut data = block.to_vec();
        for _ in 0..=rng.below(3) {
            let at = rng.below(data.len());
            data[at] = [0, 0xFF, 0x7F, 0x80, 1, 4][rng.below(6)];
        }
        if let Ok(Some(b)) = SigningBlock::find(&data, data.len() as u64) {
            for id in [signing::id::V2, signing::id::V3] {
                let _ = b.signers(id);
            }
        }
    }
}

/// Elements within elements, however deep, need no stack.
#[test]
fn deep_documents_are_read() {
    let mut data: Vec<u8> = Vec::new();
    // (Nested outward: each time, an element whose child is what was.)
    for _ in 0..2000 {
        let wrap = |field: u8, inner: &[u8]| {
            let mut out = vec![field << 3 | 2];
            let mut n = inner.len();
            while n >= 0x80 {
                out.push(u8::try_from(n & 0x7F).unwrap() | 0x80);
                n >>= 7;
            }
            out.push(u8::try_from(n).unwrap());
            out.extend_from_slice(inner);
            out
        };
        let mut element = wrap(3, b"e");
        if !data.is_empty() {
            element.extend(wrap(5, &data));
        }
        data = wrap(1, &element);
    }
    let d = Document::parse_proto(&data).unwrap();
    assert_eq!(d.elements().count(), 2000);
    assert_eq!(d.elements().last().unwrap().0, 1999);
    let _ = d.render();
}
