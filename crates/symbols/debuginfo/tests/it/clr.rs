//! .NET assemblies' debug information: their metadata, with a portable PDB
//! (a file's, or one in the image).

use turbonop_debuginfo::clr_backend::{ClrInfo, embedded_pdb};
use turbonop_debuginfo::{DebugInfo, Place};
use turbonop_pe_image::ImageFile;

fn fixture(name: &str) -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testdata/clr/");
    std::fs::read(format!("{path}{name}")).unwrap()
}

/// `image`, its debug directory's checksum entry (type 19) one of an
/// embedded PDB: `payload`, put after the image.
fn with_embedded(mut image: Vec<u8>, payload: &[u8]) -> Vec<u8> {
    let entry = {
        let pe = ImageFile::parse(&image).unwrap();
        let entries = pe.debug_directories().unwrap();
        let checksum = entries.iter().find(|d| d.kind.get() == 19).unwrap();
        std::ptr::from_ref(checksum).addr() - image.as_ptr().addr()
    };
    let at = u32::try_from(image.len()).unwrap();
    image.extend_from_slice(payload);
    let mut put = |offset: usize, v: u32| {
        image[entry + offset..entry + offset + 4].copy_from_slice(&v.to_le_bytes());
    };
    put(12, 17);
    put(16, u32::try_from(payload.len()).unwrap());
    put(24, at);
    image
}

/// `pdb` as the compiler embeds one, in one stored block.
fn payload(pdb: &[u8]) -> Vec<u8> {
    let len = u16::try_from(pdb.len()).unwrap();
    let mut out = b"MPDB".to_vec();
    out.extend(u32::from(len).to_le_bytes());
    out.push(1);
    out.extend(len.to_le_bytes());
    out.extend((!len).to_le_bytes());
    out.extend(pdb);
    out
}

#[test]
fn an_embedded_pdb_is_its_file() {
    let pdb = fixture("Sample.pdb");
    let image = with_embedded(fixture("Sample.dll"), &payload(&pdb));
    let pe = ImageFile::parse(&image).unwrap();
    assert_eq!(embedded_pdb(&pe).as_deref(), Some(&pdb[..]));
    // One cut short, or of another size than it says, is none.
    for damaged in [
        &payload(&pdb)[..40],
        b"MPDB",
        b"",
        b"MPDB\xFF\xFF\xFF\xFF\x03\0",
    ] {
        let image = with_embedded(fixture("Sample.dll"), damaged);
        assert!(embedded_pdb(&ImageFile::parse(&image).unwrap()).is_none());
    }
    let mut wrong = payload(&pdb);
    wrong[4] ^= 1;
    let image = with_embedded(fixture("Sample.dll"), &wrong);
    assert!(embedded_pdb(&ImageFile::parse(&image).unwrap()).is_none());
}

#[test]
fn lines_cover_methods_from_their_headers() {
    let (image, pdb) = (fixture("Sample.dll"), fixture("Sample.pdb"));
    let pe = ImageFile::parse(&image).unwrap();
    let clr = ClrInfo::parse(&pdb).unwrap().join(&pe).unwrap();
    let methods: Vec<_> = clr.methods().to_vec();
    let debug = DebugInfo::Clr(Box::new(clr));
    let lines = debug.source_lines().unwrap();
    assert!(lines.files[0].ends_with("Sample.cs"), "{:?}", lines.files);
    assert!(lines.spans.is_sorted_by_key(|s| s.addr));
    let mut with_lines = 0;
    for m in &methods {
        let within =
            |s: &&turbonop_debuginfo::LineSpan| s.addr >= m.addr && s.addr < m.addr + m.size;
        let Some(first) = lines.spans.iter().find(within) else {
            continue;
        };
        with_lines += 1;
        assert_eq!(first.addr, m.addr);
        let frames = debug.locator().frames(m.addr);
        assert_eq!(frames[0].line, first.line);
    }
    assert!(with_lines > 20, "{with_lines}");
}

#[test]
fn variables_are_in_slots() {
    let (image, pdb) = (fixture("Sample.dll"), fixture("Sample.pdb"));
    let pe = ImageFile::parse(&image).unwrap();
    let clr = ClrInfo::parse(&pdb).unwrap().join(&pe).unwrap();
    let rid = (1..200)
        .find(|&m| clr.names().method(m) == Some("Sample.Code::Exceptions(int32)"))
        .unwrap();
    let method = *clr.methods().iter().find(|m| m.rid == rid).unwrap();
    let debug = DebugInfo::Clr(Box::new(clr));
    let found = debug.variables(None, method.addr).unwrap().unwrap();
    let slot = |param| {
        let v = found.variables.iter().find(|v| v.param == param).unwrap();
        (v.type_name.as_deref(), v.ranges[0].place.clone())
    };
    assert_eq!(
        slot(true),
        (
            Some("int32"),
            Place::Slot {
                slot: 0,
                param: true
            }
        )
    );
    assert_eq!(
        slot(false),
        (
            Some("string"),
            Place::Slot {
                slot: 0,
                param: false
            }
        )
    );
}

/// A mixed image's native method: its code isn't taken for IL.
#[test]
fn a_native_method_has_no_il() {
    let mut image = fixture("Sample.dll");
    // (`Exceptions`' row of MethodDef: its RVA, and then its flags.)
    let row = [0xF0, 0x21, 0, 0, 0, 0];
    let at = image.windows(6).position(|w| w == row).unwrap();
    let methods = |image: &[u8]| {
        let pe = ImageFile::parse(image).unwrap();
        let clr = ClrInfo::of_image(&pe).unwrap();
        clr.methods().iter().map(|m| m.addr).collect::<Vec<_>>()
    };
    assert!(methods(&image).contains(&0x21F0));
    image[at + 4] = 1;
    assert!(!methods(&image).contains(&0x21F0));
}

#[test]
fn damage_never_panics() {
    let (image, pdb) = (fixture("Sample.dll"), fixture("Sample.pdb"));
    let ask = |image: &[u8], pdb: &[u8]| {
        let Ok(pe) = ImageFile::parse(image) else {
            return;
        };
        let joined = ClrInfo::parse(pdb).and_then(|p| p.join(&pe));
        let Ok(clr) = joined.or_else(|_| ClrInfo::of_image(&pe)) else {
            return;
        };
        let at: Vec<u64> = clr.methods().iter().map(|m| m.addr).collect();
        let debug = DebugInfo::Clr(Box::new(clr));
        let _ = (debug.source_lines(), debug.layouts(), debug.symbols());
        let _ = (debug.compilands(), debug.contributions());
        for a in at {
            let _ = debug.variables(None, a);
            let _ = debug.locator().frames(a);
        }
    };
    // (The metadata's root and tables, then all of it, in steps.)
    for i in (0x268..image.len()).step_by(37) {
        let mut damaged = image.clone();
        damaged[i] = !damaged[i];
        ask(&damaged, &pdb);
    }
    for i in (0..pdb.len()).step_by(41) {
        let mut damaged = pdb.clone();
        damaged[i] ^= 0xFF;
        ask(&image, &damaged);
        ask(&image, &pdb[..i]);
    }
}
