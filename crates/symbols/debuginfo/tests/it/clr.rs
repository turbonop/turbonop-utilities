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

/// `image`, its metadata `metadata`: put after its last section's data.
fn with_metadata(mut image: Vec<u8>, metadata: &[u8]) -> Vec<u8> {
    let (section, start, address, cli) = {
        let pe = ImageFile::parse(&image).unwrap();
        let last = pe.sections().last().unwrap();
        let section = std::ptr::from_ref(last).addr() - image.as_ptr().addr();
        let cli = pe.data_directory(14).unwrap().virtual_address.get();
        let cli = pe.bytes_at_rva(turbonop_core::Rva(cli), 16).unwrap();
        (
            section,
            last.pointer_to_raw_data.get(),
            last.virtual_address.get(),
            cli.as_ptr().addr() - image.as_ptr().addr(),
        )
    };
    let at = u32::try_from(image.len()).unwrap() - start;
    image.extend_from_slice(metadata);
    let size = u32::try_from(image.len()).unwrap() - start;
    let mut put = |offset: usize, v: u32| {
        image[offset..offset + 4].copy_from_slice(&v.to_le_bytes());
    };
    // (Its sizes in memory and in the file; the CLI header's metadata.)
    put(section + 8, size);
    put(section + 16, size);
    put(cli + 8, address + at);
    put(cli + 12, u32::try_from(metadata.len()).unwrap());
    image
}

/// Metadata of `count` classes of one name, and nothing else.
fn many_classes(count: u32) -> Vec<u8> {
    const STRINGS: &[u8; 4] = b"\0T\0\0";
    let mut tables = vec![0, 0, 0, 0, 2, 0, 0, 1];
    // (Module, and TypeDef.)
    tables.extend(0b101u64.to_le_bytes());
    tables.extend(0u64.to_le_bytes());
    tables.extend(1u32.to_le_bytes());
    tables.extend(count.to_le_bytes());
    tables.extend([0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
    for _ in 0..count {
        // (Flags; name, namespace; base; first field and method.)
        tables.extend([0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0]);
    }
    tables.resize(tables.len().next_multiple_of(4), 0);
    let mut out = b"BSJB\x01\0\x01\0\0\0\0\0\x0C\0\0\0v4.0.30319\0\0\0\0\x02\0".to_vec();
    let first = u32::try_from(out.len() + 12 + 20).unwrap();
    let len = u32::try_from(tables.len()).unwrap();
    out.extend([first, len].map(u32::to_le_bytes).concat());
    out.extend(b"#~\0\0");
    out.extend([first + len, 4].map(u32::to_le_bytes).concat());
    out.extend(b"#Strings\0\0\0\0");
    out.extend(tables);
    out.extend(STRINGS);
    out
}

/// The layouts of a large assembly's types, read on every core, want their
/// names, which are read on every core too, once: a thread that read them
/// could wait for itself, for ever.
#[test]
fn layouts_that_want_names_end() {
    let image = with_metadata(fixture("Sample.dll"), &many_classes(6000));
    let (done, ended) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for _ in 0..200 {
            let pe = ImageFile::parse(&image).unwrap();
            let debug = DebugInfo::Clr(Box::new(ClrInfo::of_image(&pe).unwrap()));
            // (All but `<Module>`, the first.)
            assert_eq!(debug.layouts().unwrap().len(), 5999);
        }
        done.send(()).unwrap();
    });
    ended
        .recv_timeout(std::time::Duration::from_mins(2))
        .expect("the layouts, in time");
}

/// A source file's text in the PDB, and where the others are.
#[test]
fn embedded_sources() {
    let pdb = fixture("Debugging.pdb");
    let debug = DebugInfo::parse(&pdb).unwrap();
    let path = r"R:\tools\clr\Debugging.cs";
    assert_eq!(debug.embedded_sources(), [path]);
    let text = debug.embedded_source(path).unwrap();
    let source = include_str!("../../../../../tools/clr/Debugging.cs");
    assert_eq!(String::from_utf8(text).unwrap(), source.replace('\r', ""));
    assert_eq!(
        debug.embedded_source(r"R:\tools\clr\Debugging.Linked.cs"),
        None
    );
    assert_eq!(debug.source_links().len(), 1);
    // One without them.
    let pdb = fixture("Sample.pdb");
    let debug = DebugInfo::parse(&pdb).unwrap();
    assert!(debug.embedded_sources().is_empty() && debug.source_links().is_empty());
}

/// A Windows PDB's source links: the linker's streams `sourcelink$1` and so
/// on. (This one has only the empty one that ends them, so the natvis files
/// that it has are said to be links.)
#[test]
fn a_windows_pdb_s_source_links() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/sizebench/bin/"
    );
    let mut pdb =
        std::fs::read(format!("{path}sizebenchv2_analysisengine_tests_rust.pdb")).unwrap();
    assert!(DebugInfo::parse(&pdb).unwrap().source_links().is_empty());
    let (is, said) = (b"/src/files/c:", b"sourcelink$9\0");
    let places: Vec<usize> = (0..pdb.len() - is.len())
        .filter(|&at| pdb[at..].starts_with(is))
        .collect();
    for at in places {
        pdb[at..at + said.len()].copy_from_slice(said);
    }
    let links = DebugInfo::parse(&pdb).unwrap().source_links();
    assert!(!links.is_empty());
    for link in links {
        let text = String::from_utf8_lossy(&link);
        assert!(text.contains("<AutoVisualizer"), "{text}");
    }
}

/// Everything a PDB says of a program's methods: each one's name, its lines
/// (offset, size, file, line), and its variables (name, type, scope), each
/// offset from the method's start.
type Said = Vec<(String, Vec<(u64, u64, String, u32)>, Vec<Local>)>;
type Local = (String, String, u64, u64);

fn said(image: &[u8], pdb: &[u8]) -> Said {
    let pe = ImageFile::parse(image).unwrap();
    let metadata = ClrInfo::of_image(&pe).unwrap();
    let methods = metadata.methods().to_vec();
    let names = metadata.names().clone();
    let debug = match DebugInfo::parse(pdb).unwrap() {
        DebugInfo::Clr(clr) => DebugInfo::Clr(Box::new(clr.join(&pe).unwrap())),
        DebugInfo::Pdb(pdb) => DebugInfo::Clr(Box::new(metadata.with_windows_pdb(pdb))),
        _ => panic!("not a PDB"),
    };
    let ids = turbonop_image::AnyImage::parse(image).unwrap();
    let ids = turbonop_image::ImageView::debug_ids(&ids);
    assert!(ids.iter().any(|id| debug.matches(id)));
    let lines = debug.source_lines().unwrap();
    let of = |m: &turbonop_debuginfo::clr_backend::Method| {
        let its = lines.spans.iter();
        let its = its.filter(|s| s.addr >= m.addr && s.addr < m.addr + m.size);
        let its = its.map(|s| {
            let file = &lines.files[s.file as usize];
            (s.addr - m.addr, s.size, file.clone(), s.line)
        });
        let variables = debug.variables(None, m.addr).unwrap().unwrap().variables;
        let mut locals: Vec<Local> = Vec::new();
        for v in variables {
            let (start, end) = (v.ranges[0].start - m.addr, v.ranges[0].end - m.addr);
            locals.push((v.name, v.type_name.unwrap(), start, end));
        }
        locals.sort();
        (names.method(m.rid).unwrap().into(), its.collect(), locals)
    };
    methods.iter().map(of).collect()
}

/// A program compiled with a Windows PDB (`-debug:full`) and with a portable
/// one: each says the same of its lines and locals.
#[test]
fn a_windows_pdb_says_what_a_portable_one_does() {
    let portable = said(&fixture("Debugging.dll"), &fixture("Debugging.pdb"));
    let windows = said(
        &fixture("Windows/Debugging.dll"),
        &fixture("Windows/Debugging.pdb"),
    );
    assert_eq!(portable.len(), windows.len());
    for (p, w) in portable.iter().zip(&windows) {
        assert_eq!(p, w);
    }
    assert!(windows.iter().map(|m| m.1.len()).sum::<usize>() > 40);
    let late = windows
        .iter()
        .flat_map(|m| &m.2)
        .any(|l| l.0 == "late" && l.1 == "object");
    assert!(late, "{windows:#?}");
}

/// One of another build is not its PDB; and one damaged is read, or not,
/// without panicking.
#[test]
fn a_damaged_windows_pdb_of_a_program() {
    let (image, pdb) = (
        fixture("Windows/Debugging.dll"),
        fixture("Windows/Debugging.pdb"),
    );
    let pe = ImageFile::parse(&image).unwrap();
    for i in (0..pdb.len()).step_by(37) {
        let mut damaged = pdb.clone();
        damaged[i] ^= 0xFF;
        let Ok(DebugInfo::Pdb(p)) = DebugInfo::parse(&damaged) else {
            continue;
        };
        let clr = ClrInfo::of_image(&pe).unwrap().with_windows_pdb(p);
        let addresses: Vec<u64> = clr.methods().iter().map(|m| m.addr).collect();
        let debug = DebugInfo::Clr(Box::new(clr));
        let _ = debug.source_lines();
        for at in addresses {
            let _ = debug.variables(None, at);
        }
    }
}
