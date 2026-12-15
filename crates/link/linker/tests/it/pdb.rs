//! The PDB: its modules, publics, contributions and injected files.

use crate::common::{
    Section, Sym, Symbol, archive, at_rva, calling, code, codeview, coff, coff_for, coff_groups,
    contribution_crcs, debug_link, debug_s, defining, delay_inputs, directory, import, import_for,
    incremental_link, injected_sources, input, linked_apart, main_returning, n32, object,
    output_lines, patched_apart, publics_of, run, run_warning, run_with_warnings, scratch,
    sections, source_links, u16_at, u32_at, with_checksums, write_aged, write_all,
};

/// A link that writes over a PDB already there makes it that PDB's next
/// age, as link.exe does: the age is the old one's and one (in the image's
/// CodeView record and in the PDB), and the GUID stays the old PDB's; with
/// /Brepro the GUID is the image's hash still (the age isn't in it), the
/// same as a link without the old PDB. (link.exe 14.52: ages 1, 2, 3 for
/// three links of the same command line, with or without /Brepro.)
#[test]
fn a_pdb_written_over_is_its_next_age() {
    let dir = scratch("pdb-age");
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    for repro in [false, true] {
        let _ = std::fs::remove_file(dir.join("out.pdb"));
        let mut words = vec![
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DEBUG",
        ];
        if repro {
            words.push("/Brepro");
        }
        words.push("main.obj");
        let ids: Vec<([u8; 16], u32)> = (0..3)
            .map(|_| codeview(&run(&dir, &words).expect("links")))
            .collect();
        assert_eq!(ids.iter().map(|i| i.1).collect::<Vec<_>>(), [1, 2, 3]);
        assert!(ids.iter().all(|i| i.0 == ids[0].0), "{ids:x?}");
        let data = std::fs::read(dir.join("out.pdb")).unwrap();
        let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
        assert_eq!((pdb.info().guid(), pdb.info().age()), ids[2]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A DLL's name's contribution in the PDB is as long as its import
/// descriptor's object has it: rustc's import libraries don't pad one to an
/// even size, as lib.exe's do (link.exe 14.52's, the same).
#[test]
fn a_dlls_names_contribution_is_its_objects() {
    let dir = scratch("dll-name-size");
    let main = object(
        &[0xFF, 0x15, 0, 0, 0, 0, 0xC3],
        &[(2, 1, 4)],
        &[Sym("main", 1), Sym("__imp_f", 0)],
    );
    std::fs::write(dir.join("main.obj"), main).unwrap();
    for name in [&b"xx.dll\0"[..], b"xx.dll\0\0"] {
        let idata = |name, characteristics, data: &[u8]| Section {
            name,
            characteristics,
            data: data.to_vec(),
            relocations: Vec::new(),
            comdat: None,
        };
        let descriptor = coff(
            &[
                idata(".idata$2", 0xC030_0040, &[0; 20]),
                idata(".idata$6", 0xC020_0040, name),
            ],
            &[Symbol("__IMPORT_DESCRIPTOR_xx", 0, 1, 0, 2)],
        );
        let library = archive(&[
            ("xx.dll", descriptor, &["__IMPORT_DESCRIPTOR_xx"]),
            ("xx.dll", import("xx.dll", "f", 0), &["f", "__imp_f"]),
        ]);
        write_aged(&dir.join("xx.lib"), &library);
        assert!(!patched_apart(&dir, &debug_link(&["main.obj", "xx.lib"])));
        let data = std::fs::read(dir.join("out.pdb")).unwrap();
        let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
        let dbi = pdb.dbi().unwrap();
        let named = |c: &&turbonop_pdb::dbi::SectionContrib| c.characteristics.get() == 0xC020_0040;
        let contributions = dbi.section_contribs().unwrap();
        let sizes: Vec<i32> = contributions
            .iter()
            .filter(named)
            .map(|c| c.size.get())
            .collect();
        assert_eq!(sizes, [i32::try_from(name.len()).unwrap()]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A PDB's module's symbol records: each one's kind and contents.
fn module_records(pdb: &turbonop_pdb::Pdb<'_>, module: usize) -> Vec<(u16, Vec<u8>)> {
    let dbi = pdb.dbi().unwrap();
    let stream = pdb.module_stream(&dbi.modules()[module]).unwrap();
    let stream = stream.expect("its stream");
    let b = stream.symbol_bytes();
    let mut records = Vec::new();
    let mut at = 0usize;
    while at + 4 <= b.len() {
        let end = at + 2 + usize::from(u16_at(b, at));
        records.push((u16_at(b, at + 2), b[at + 4..end].to_vec()));
        at = end;
    }
    records
}

/// The export object (the `.exp`) is a module of the PDB, as link.exe
/// 14.52 links it into the image: after the objects loaded before the
/// exports were looked up, before an import's modules. It has an `S_EXPORT`
/// for each export, by its name (its ordinal; 1 `CONSTANT`, 2 `DATA`, 4
/// `PRIVATE`, 8 `NONAME`, 0x10 an ordinal given, 0x20 a forwarder; the
/// symbol's name, a forwarder's own), the `.def` file as its source, and
/// the export directory. (`__guard_flags` is no public, if nothing but the
/// linker knows it.)
#[test]
fn the_export_object_is_a_module_of_the_pdb() {
    let dir = scratch("export-module");
    let symbols = [Sym("main", 1), Sym("other", 1)];
    std::fs::write(dir.join("main.obj"), object(&[0xC3], &[], &symbols)).unwrap();
    let def = dir.join("x.def");
    std::fs::write(
        &def,
        "EXPORTS\n e=main CONSTANT\n d=other @9 NONAME DATA\n c=main PRIVATE\n b=x.other\n a=main @4\n",
    )
    .unwrap();
    let link = |more: &[&str]| {
        let mut words = vec!["/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE"];
        words.extend(["/DEBUG", "main.obj"]);
        words.extend(more);
        run_warning(&[4087, 4216], &dir, &words).expect("links");
        std::fs::read(dir.join("out.pdb")).unwrap()
    };
    let names = |pdb: &turbonop_pdb::Pdb<'_>| -> Vec<Vec<u8>> {
        let dbi = pdb.dbi().unwrap();
        dbi.modules().iter().map(|m| m.name.to_vec()).collect()
    };
    let path = |name: &str| {
        let path = std::path::absolute(dir.join(name)).unwrap();
        path.display().to_string().into_bytes()
    };

    let data = link(&[&format!("/DEF:{}", def.display())]);
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let linker = b"* Linker *".to_vec();
    assert_eq!(
        names(&pdb),
        [path("main.obj"), path("out.exp"), linker.clone()]
    );
    let records = module_records(&pdb, 1);
    let kinds: Vec<u16> = records.iter().map(|r| r.0).collect();
    assert_eq!(kinds[..3], [0x1101, 0x113C, 0x113D]);
    let exports: Vec<(u16, u16, String)> = records[3..]
        .iter()
        .map(|(kind, b)| {
            assert_eq!(*kind, 0x1138);
            let name = b[4..].split(|&b| b == 0).next().unwrap();
            let name = String::from_utf8_lossy(name).into_owned();
            (u16_at(b, 0), u16_at(b, 2), name)
        })
        .collect();
    let of = |ordinal, flags, name: &str| (ordinal, flags, name.to_owned());
    assert_eq!(
        exports,
        [
            of(4, 0x10, "main"),
            of(5, 0x20, "b"),
            of(6, 4, "main"),
            of(9, 0x1A, "other"),
            of(7, 1, "main"),
        ]
    );
    let dbi = pdb.dbi().unwrap();
    let files: Vec<Vec<u8>> = dbi
        .module_files(1)
        .unwrap()
        .iter()
        .map(|f| f.to_vec())
        .collect();
    assert_eq!(files, [path("x.def")]);
    let image = std::fs::read(dir.join("out.img")).unwrap();
    let mine: Vec<u32> = dbi
        .section_contribs()
        .unwrap()
        .iter()
        .filter(|c| c.module_index.get() == 1)
        .map(|c| n32(usize::try_from(c.size.get()).unwrap()))
        .collect();
    assert_eq!(mine, [directory(&image, 0).1]);
    let publics = publics_of(&dir.join("out.pdb"));
    assert!(
        publics.iter().all(|p| p.0 != "__guard_flags"),
        "{publics:?}"
    );

    // With /NOEXP too; without exports, none.
    let data = link(&["/EXPORT:main", "/NOEXP"]);
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    assert_eq!(names(&pdb).len(), 3);
    let data = link(&[]);
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    assert_eq!(names(&pdb), [path("main.obj"), linker]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `* Linker *` lists the image's COFF groups (`S_COFFGROUP`) as the
/// image's own list has them, as link.exe 14.52 does: the linker's own
/// too (`.edata`, `.rdata$voltmd`), each up to the next one's start; and
/// those whose sections are all empty, which the image's list hasn't.
#[test]
fn the_linkers_coff_groups_are_the_images() {
    let dir = scratch("linker-groups");
    let guard = Section {
        name: ".gfids$y",
        characteristics: 0x4030_0040,
        data: vec![0; 4],
        relocations: Vec::new(),
        comdat: None,
    };
    std::fs::write(
        dir.join("main.obj"),
        coff(
            &[code(&[0xC3], &[], false), guard],
            &[Symbol("main", 0, 1, 0x20, 2)],
        ),
    )
    .unwrap();
    let image = run_warning(
        &[4216],
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DEBUG",
            "/EXPORT:main",
            "main.obj",
        ],
    )
    .expect("links");
    let data = std::fs::read(dir.join("out.pdb")).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let starts: Vec<u32> = sections(&image).iter().map(|s| s.2).collect();
    let last = pdb.dbi().unwrap().modules().len() - 1;
    let mut characteristics = Vec::new();
    let groups: Vec<(u32, u32, String)> = module_records(&pdb, last)
        .iter()
        .filter(|r| r.0 == 0x1137)
        .map(|(_, b)| {
            let name = b[14..].split(|&b| b == 0).next().unwrap();
            let name = String::from_utf8_lossy(name).into_owned();
            characteristics.push((name.clone(), u32_at(b, 4)));
            let section = usize::from(u16_at(b, 12)) - 1;
            (starts[section] + u32_at(b, 8), u32_at(b, 0), name)
        })
        .collect();
    let (empty, groups): (Vec<_>, Vec<_>) = groups.into_iter().partition(|g| g.1 == 0);
    assert_eq!(groups, coff_groups(&image));
    let empty: Vec<&str> = empty.iter().map(|g| g.2.as_str()).collect();
    assert_eq!(empty, [".gfids$y"]);
    for (name, expected) in [(".edata", 0x4000_0040), (".rdata$voltmd", 0x4000_0040)] {
        let found = characteristics.iter().find(|c| c.0 == name);
        assert_eq!(found.map(|c| c.1), Some(expected), "{name}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/PDBINJECT:MAPFILE`: the map (as `/MAP` writes it) in the PDB, its
/// `/CompressedMapFile` stream: a 32-byte header (`SLPM`, 1, 1 (zstd), 32,
/// the frame's size and the map's, u64 each), then a zstd frame; with
/// `/MAP` or without (link.exe 14.52's).
#[test]
fn the_map_is_injected_into_the_pdb() {
    let dir = scratch("pdbinject");
    delay_inputs(&dir);
    let link = |more: &[&str]| {
        let mut words = vec![
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DELAYLOAD:X.DLL",
            "/DEBUG",
        ];
        words.extend_from_slice(more);
        words.extend(["main.obj", "x.lib", "delay.lib"]);
        let (image, _) = run_with_warnings(&dir, &words);
        image.expect("links");
        let data = std::fs::read(dir.join("out.pdb")).unwrap();
        let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
        pdb.info()
            .named_stream("/CompressedMapFile")
            .map(|i| pdb.msf().stream(i).unwrap().to_vec())
    };
    assert!(link(&[]).is_none());
    let map = format!("/MAP:{}", input(&dir, "out.map"));
    let stream = link(&["/PDBINJECT:MAPFILE", &map]).expect("the stream");
    assert_eq!(&stream[..4], b"SLPM");
    let word = |o: usize| u32_at(&stream, o);
    assert_eq!((word(4), word(8), word(12)), (1, 1, 32));
    let size = |o: usize| u64::from_le_bytes(stream[o..o + 8].try_into().unwrap());
    assert_eq!(size(16), (stream.len() - 32) as u64);
    let mut text = Vec::new();
    std::io::Read::read_to_end(
        &mut ruzstd::decoding::StreamingDecoder::new(&stream[32..]).unwrap(),
        &mut text,
    )
    .unwrap();
    assert_eq!(size(24), text.len() as u64);
    assert_eq!(text, std::fs::read(dir.join("out.map")).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Section contributions' data CRCs, as link.exe 14.52 writes them.
/// Without /OPT:ICF: the checksum each input section's definition gives,
/// whatever its bytes are (an assembler's gives 0). With /OPT:ICF, what ICF hashed: the object's own
/// `.chks64` entry's low half if it has one, else for code and unwind data
/// that may fold the first four bytes of their SHA-256, and 0 for the rest
/// (a function's exception table among them).
#[test]
fn contribution_crcs_are_link_exes() {
    let dir = scratch("crcs");
    let section = |name: &'static str, characteristics: u32, len: usize, seed: u8| Section {
        name,
        characteristics,
        data: (0..len)
            .map(|i| seed.wrapping_add(u8::try_from(i % 251).unwrap()))
            .collect(),
        relocations: Vec::new(),
        comdat: None,
    };
    let rdata = 0x4030_0040;
    // main (a COMDAT), its unwind data and exception table, and a constant.
    let mut text = code(&[0xC3; 16], &[], true);
    text.data[0] = 0x90;
    let mut unwind = section(".xdata", rdata, 12, 1);
    unwind.comdat = Some((5, 1));
    let mut table = section(".rdata", rdata, 28, 2);
    table.comdat = Some((5, 1));
    let constant = section(".rdata", rdata, 20, 3);
    let main = [text, unwind, table, constant];
    let main_sums = [0x1111_0000, 0x1222_0000, 0x1333_0000, 0x1444_0000];
    std::fs::write(
        dir.join("main.obj"),
        with_checksums(coff(&main, &[Symbol("main", 0, 1, 0x20, 2)]), &main_sums),
    )
    .unwrap();
    // A compiler's object with its checksums (.chks64: each section's 8
    // bytes, its own last).
    let mut checked = vec![
        code(&[0xCC; 24], &[], true),
        section(".rdata", rdata, 36, 4),
        section(".chks64", 0x0000_0A00, 24, 0),
    ];
    checked[2].data = [0x1111_2222_3333_4444u64, 0x5555_6666_7777_8888, 0]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    std::fs::write(
        dir.join("checked.obj"),
        with_checksums(
            coff(&checked, &[Symbol("helper", 0, 1, 0x20, 2)]),
            &[0x2111_0000, 0x2222_0000],
        ),
    )
    .unwrap();
    // An assembler's (MASM 14's @comp.id).
    let masm = [section(".text$mn", 0x6050_0020, 40, 5)];
    std::fs::write(
        dir.join("masm.obj"),
        coff(
            &masm,
            &[
                Symbol("@comp.id", 0x0103_0000, -1, 0, 3),
                Symbol("asm", 0, 1, 0x20, 2),
            ],
        ),
    )
    .unwrap();
    let sha = |s: &Section| {
        use sha2::Digest;
        let h = sha2::Sha256::digest(&s.data);
        u32::from_le_bytes([h[0], h[1], h[2], h[3]])
    };
    let link = |icf: &str| {
        run(
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "/DEBUG",
                "/OPT:NOREF",
                icf,
                "main.obj",
                "checked.obj",
                "masm.obj",
            ],
        )
        .expect("links");
        contribution_crcs(&dir.join("out.pdb"))
    };
    let mut want = vec![
        (16, main_sums[0]),
        (12, main_sums[1]),
        (28, main_sums[2]),
        (20, main_sums[3]),
        (24, 0x2111_0000),
        (36, 0x2222_0000),
        (40, 0),
    ];
    want.sort_unstable();
    let plain = link("/OPT:NOICF");
    for w in &want {
        assert!(plain.contains(w), "{w:x?} in {plain:x?}");
    }
    let mut want = vec![
        (16, sha(&main[0])),
        (12, sha(&main[1])),
        (28, 0),
        (20, 0),
        (24, 0x3333_4444),
        (36, 0x7777_8888),
        (40, 0),
    ];
    want.sort_unstable();
    let folded = link("/OPT:ICF");
    for w in &want {
        assert!(folded.contains(w), "{w:x?} in {folded:x?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The `/NATVIS` files, in the PDB as link.exe 14.52 puts them there: each
/// an injected source (`/src/headerblock`'s entry: its name as given, its
/// virtual name that in lower case, the PDB's CRC-32 of it and its size;
/// its bytes in `/src/files/<virtual name>`), and each a source file of
/// `* Linker *` by its full path, with its SHA-256. One that can't be read
/// is LNK1104.
#[test]
fn natvis_files_are_in_the_pdb_as_link_exes() {
    let dir = scratch("natvis");
    let main = [code(&[0xC3], &[], false)];
    std::fs::write(
        dir.join("main.obj"),
        coff(&main, &[Symbol("main", 0, 1, 0x20, 2)]),
    )
    .unwrap();
    let files = [
        ("One.natvis", &b"<AutoVisualizer/>"[..]),
        ("two.natvis", b"<two/>"),
    ];
    for (n, b) in files {
        std::fs::write(dir.join(n), b).unwrap();
    }
    let full = |n: &str| {
        std::path::absolute(dir.join(n))
            .unwrap()
            .display()
            .to_string()
    };
    // (The second with slashes, as rustc gives them: its virtual name has
    // backslashes.)
    let given = |n: &str| match n {
        "two.natvis" => full(n).replace('\\', "/"),
        _ => full(n),
    };
    let flags: Vec<String> = files
        .iter()
        .map(|f| format!("/NATVIS:{}", given(f.0)))
        .collect();
    let mut words = vec![
        "/NODEFAULTLIB",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/DEBUG",
    ];
    words.extend(flags.iter().map(String::as_str));
    words.push("main.obj");
    run(&dir, &words).expect("links");
    let (sources, checksums) = injected_sources(&dir.join("out.pdb"));
    let mut want: Vec<_> = files
        .iter()
        .map(|&(n, b)| {
            (
                given(n),
                full(n).to_lowercase().replace('/', "\\"),
                turbonop_core::crc32::update(0, b),
                n32(b.len()),
                b.to_vec(),
            )
        })
        .collect();
    want.sort();
    assert_eq!(sources, want);
    let want: Vec<_> = files
        .iter()
        .map(|&(n, b)| {
            use sha2::Digest;
            (full(n), 3, sha2::Sha256::digest(b).to_vec())
        })
        .collect();
    assert_eq!(checksums, want);
    // (One that isn't there.)
    let missing = format!("/NATVIS:{}", full("missing.natvis"));
    assert_eq!(
        run(
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "/DEBUG",
                &missing,
                "main.obj"
            ]
        ),
        Err(vec![1104])
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An import library's descriptor objects (its DLL's descriptor, the null
/// descriptor, the null thunk: three objects of one name in one library)
/// are one module, as link.exe 14.52 makes them: where the first was
/// loaded, named for the DLL, its records theirs one after another (C11's
/// `S_OBJNAME_ST` and `S_COMPILE2_ST` written as `S_OBJNAME` and
/// `S_COMPILE2`). It has the import tables' pieces those objects made
/// (the directory entry, the null one, the tables' terminators, the DLL's
/// name); `Import:` has each import's entries, hint/name and thunk.
#[test]
fn an_import_librarys_descriptor_objects_are_one_module() {
    let root = scratch("descriptors");
    let (dll, exe) = (root.join("dll"), root.join("exe"));
    std::fs::create_dir_all(&dll).unwrap();
    std::fs::create_dir_all(&exe).unwrap();
    let syms = [Sym("zeta", 1), Sym("alpha", 1)];
    std::fs::write(dll.join("f.obj"), object(&[0xC3], &[], &syms)).unwrap();
    run(
        &dll,
        &[
            "/NODEFAULTLIB",
            "/NOENTRY",
            "/DLL",
            "/EXPORT:zeta",
            "/EXPORT:alpha",
            "f.obj",
        ],
    )
    .expect("the DLL links");
    std::fs::copy(dll.join("out.lib"), exe.join("x.lib")).unwrap();
    std::fs::write(
        exe.join("main.obj"),
        calling(&["zeta".to_owned(), "alpha".to_owned()]),
    )
    .unwrap();
    run(
        &exe,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DEBUG",
            "main.obj",
            "x.lib",
        ],
    )
    .expect("links");
    let data = std::fs::read(exe.join("out.pdb")).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let dbi = pdb.dbi().unwrap();
    let names: Vec<&[u8]> = dbi.modules().iter().map(|m| m.name).collect();
    let main = std::path::absolute(exe.join("main.obj")).unwrap();
    assert_eq!(
        names,
        [
            main.display().to_string().as_bytes(),
            b"out.img",
            b"Import:out.img",
            b"* Linker *"
        ]
    );
    let module = &dbi.modules()[1];
    let s = pdb.module_stream(module).unwrap().expect("its stream");
    let b = s.symbol_bytes();
    let mut kinds = Vec::new();
    let mut at = 0usize;
    while at + 4 <= b.len() {
        kinds.push(u16_at(b, at + 2));
        at += 2 + usize::from(u16_at(b, at));
    }
    assert_eq!(kinds, [0x1101, 0x1116, 0x1101, 0x1116, 0x1101, 0x1116]);
    assert!(b.windows(8).any(|w| w == b"out.img\0"), "S_OBJNAME's name");
    // (Each module's contributions: size and characteristics.)
    let of = |m: u16| {
        let mut v: Vec<(i32, u32)> = dbi
            .section_contribs()
            .unwrap()
            .iter()
            .filter(|c| c.module_index.get() == m)
            .map(|c| (c.size.get(), c.characteristics.get()))
            .collect();
        v.sort_unstable();
        v
    };
    assert_eq!(
        of(1),
        [
            (8, 0xC020_0040),
            (8, 0xC040_0040),
            (8, 0xC040_0040),
            (20, 0xC030_0040),
            (20, 0xC030_0040)
        ]
    );
    assert_eq!(
        of(2),
        [
            (6, 0x6010_1020),
            (6, 0x6010_1020),
            (8, 0xC020_1040),
            (8, 0xC020_1040),
            (8, 0xC040_1040),
            (8, 0xC040_1040),
            (8, 0xC040_1040),
            (8, 0xC040_1040)
        ]
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// `/PDBPAGESIZE`, as link.exe's: the PDB's block size (its MSF header's,
/// after the 32-byte magic); 4096 without it. The PDB's streams are the
/// same at every size (but for its signature and GUID, and the command
/// line), `/DEBUGTYPE:FIXUP`'s too. The stripped PDB (`/PDBSTRIPPED`) is in blocks of 4096 bytes
/// whatever it says, as link.exe 14.52's.
#[test]
fn pdb_page_size_is_the_pdbs_block_size() {
    const INFORMATION: usize = 1;
    const SIGNATURE_AND_GUID: std::ops::Range<usize> = 4..28;
    let dir = scratch("pdbpagesize");
    std::fs::write(dir.join("main.obj"), defining("main")).unwrap();
    // (Each stream, the option's text in it blanked: the linker's module
    // has the command line.)
    type Streams = Vec<Option<Vec<u8>>>;
    let streams = |pdb: &[u8], option: Option<&str>| -> Streams {
        let msf = turbonop_pdb::Msf::parse(pdb).unwrap();
        let mut streams: Vec<_> = (0..n32(msf.stream_count()))
            .map(|i| msf.stream(i).ok().map(|s| s.to_vec()))
            .collect();
        streams[INFORMATION].as_mut().unwrap()[SIGNATURE_AND_GUID].fill(0);
        let text = option.unwrap_or_default().as_bytes();
        for s in streams.iter_mut().flatten().filter(|_| !text.is_empty()) {
            while let Some(at) = s.windows(text.len()).position(|w| w == text) {
                s[at..at + text.len()].fill(b'#');
            }
        }
        streams
    };
    // (By the option's length, which the linker's module's length is of.)
    let mut first: std::collections::HashMap<usize, (Streams, Streams)> =
        std::collections::HashMap::new();
    for (option, size) in [
        (None, 4096u32),
        (Some("/PDBPAGESIZE:8192"), 8192),
        (Some("/PDBPAGESIZE:16384"), 16384),
        (Some("/PDBPAGESIZE:32768"), 32768),
        (Some("/PDBPAGESIZE:4096"), 4096),
    ] {
        // (Written anew each time: an old PDB of another size isn't
        // updated.)
        let _ = std::fs::remove_file(dir.join("out.pdb"));
        let mut words = vec![
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DEBUG",
            "/DEBUGTYPE:CV,FIXUP",
            "/PDBSTRIPPED",
        ];
        words.extend(option);
        words.push("main.obj");
        run(&dir, &words).expect("links");
        let pdb = std::fs::read(dir.join("out.pdb")).unwrap();
        assert_eq!(u32_at(&pdb, 32), size, "{option:?}");
        assert_eq!(pdb.len() % usize::try_from(size).unwrap(), 0, "{option:?}");
        let stripped = std::fs::read(dir.join("out.stripped.pdb")).unwrap();
        assert_eq!(u32_at(&stripped, 32), 4096, "{option:?}: stripped");
        let both = (streams(&pdb, option), streams(&stripped, option));
        match first.get(&option.map_or(0, str::len)) {
            None => {
                first.insert(option.map_or(0, str::len), both);
            }
            Some(f) => {
                for (which, a, b) in [("full", &f.0, &both.0), ("stripped", &f.1, &both.1)] {
                    assert_eq!(a.len(), b.len(), "{option:?}: the {which} PDB's streams");
                    let differ = a.iter().zip(b).position(|(x, y)| x != y);
                    assert_eq!(differ, None, "{option:?}: the {which} PDB's stream");
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The PDB's publics as link.exe 14.52 lists them: a function's flag by its
/// symbol's type alone (a label in code has none, nor an alias of one), a
/// common's and an absolute symbol's too; no function override's name or
/// its default's; what the linker defines, where it is.
#[test]
fn publics_are_link_exes() {
    let dir = scratch("publics");
    let data = Section {
        name: ".data",
        characteristics: 0xC030_0040,
        data: vec![0; 32],
        relocations: vec![(0, 6, 1), (8, 7, 1), (16, 8, 1), (24, 9, 1)],
        comdat: None,
    };
    let directives = Section {
        name: ".drectve",
        characteristics: 0x0010_0A00,
        data: b" /ALTERNATENAME:to_code=main /ALTERNATENAME:to_label=label".to_vec(),
        relocations: Vec::new(),
        comdat: None,
    };
    std::fs::write(
        dir.join("main.obj"),
        coff(
            &[code(&[0xC3; 32], &[], false), data, directives],
            &[
                Symbol("to_code", 0, 0, 0, 2),
                Symbol("to_label", 0, 0, 0x20, 2),
                Symbol("__guard_flags", 0, 0, 0, 2),
                Symbol("__guard_fids_table", 0, 0, 0, 2),
                Symbol("main", 0, 1, 0x20, 2),
                Symbol("label", 8, 1, 0, 2),
                Symbol("f_$fo_default$", 12, 1, 0x20, 2),
                Symbol("g$fo_default$", 13, 1, 0x20, 2),
                Symbol("absolute", 0x1234, -1, 0, 2),
                Symbol("absolute_function", 0x77, -1, 0x20, 2),
                Symbol("common_function", 16, 0, 0x20, 2),
            ],
        ),
    )
    .unwrap();
    run(
        &dir,
        &[
            "/NODEFAULTLIB",
            "/ENTRY:main",
            "/SUBSYSTEM:CONSOLE",
            "/DEBUG",
            "main.obj",
        ],
    )
    .expect("links");
    let publics = publics_of(&dir.join("out.pdb"));
    let absolute = publics
        .iter()
        .find(|p| p.0 == "absolute")
        .expect("absolute")
        .1;
    let of = |name: &str, segment, offset, flags| (name.to_owned(), segment, offset, flags);
    assert_eq!(
        publics,
        [
            of("__guard_fids_table", absolute, 0, 0),
            of("__guard_flags", absolute, 0, 0),
            of("absolute", absolute, 0x1234, 0),
            of("absolute_function", absolute, 0x77, 2),
            of("common_function", 3, 0x20, 2),
            of("g$fo_default$", 1, 13, 2),
            of("label", 1, 8, 0),
            of("main", 1, 0, 2),
            of("to_code", 1, 0, 2),
            of("to_label", 1, 8, 0),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The import tables in the PDB are where they are in the image: an x86
/// address table's entries and its end (`\x7f<dll>_NULL_THUNK_DATA`) are 4
/// bytes each, and each `__IMPORT_DESCRIPTOR_<dll>` is that DLL's entry in
/// the directory. Nor are the base relocations a contribution.
#[test]
fn import_tables_in_the_pdb_are_the_images() {
    for (machine, pointer) in [(0x14Cu16, 4u32), (0x8664, 8)] {
        let dir = scratch(&format!("import-publics-{machine:x}"));
        let x86 = machine == 0x14C;
        let kind = if x86 { 6 } else { 1 };
        let names: [&'static str; 3] = if x86 {
            ["__imp__one", "__imp__two", "__imp__three"]
        } else {
            ["__imp_one", "__imp_two", "__imp_three"]
        };
        let data = Section {
            name: ".data",
            characteristics: 0xC030_0040,
            data: vec![0; 24],
            relocations: (0..3).map(|k| (8 * k, 5 + k, kind)).collect(),
            comdat: None,
        };
        let main = coff_for(
            machine,
            &[code(&[0xC3], &[], false), data],
            &[
                Symbol(if x86 { "_main" } else { "main" }, 0, 1, 0x20, 2),
                Symbol(names[0], 0, 0, 0, 2),
                Symbol(names[1], 0, 0, 0, 2),
                Symbol(names[2], 0, 0, 0, 2),
            ],
        );
        let symbol = |name: &str| {
            if x86 {
                format!("_{name}")
            } else {
                name.to_owned()
            }
        };
        write_all(
            &dir,
            &[
                ("main.obj", main),
                // (zz.dll's first, so first in the directory.)
                ("one.obj", import_for(machine, "zz.dll", &symbol("one"), 0)),
                ("two.obj", import_for(machine, "aa.dll", &symbol("two"), 0)),
                (
                    "three.obj",
                    import_for(machine, "aa.dll", &symbol("three"), 0),
                ),
            ],
        );
        let image = run(
            &dir,
            &[
                "/NODEFAULTLIB",
                "/ENTRY:main",
                "/SUBSYSTEM:CONSOLE",
                "/DEBUG",
                "main.obj",
                "one.obj",
                "two.obj",
                "three.obj",
            ],
        )
        .expect("links");
        let sections = sections(&image);
        let publics = publics_of(&dir.join("out.pdb"));
        let rva = |name: &str| {
            let p = publics.iter().find(|p| p.0 == name).expect(name);
            sections[usize::from(p.1) - 1].2 + p.2
        };
        for (dll, imports) in [("zz", 1), ("aa", 2)] {
            let entry = rva(&format!("__IMPORT_DESCRIPTOR_{dll}"));
            let entry = at_rva(&image, entry, 20);
            let name = at_rva(&image, u32_at(entry, 12), 7);
            assert_eq!(name, format!("{dll}.dll\0").as_bytes());
            let end = rva(&format!("\x7f{dll}_NULL_THUNK_DATA"));
            assert_eq!(end, u32_at(entry, 16) + pointer * imports, "{dll}");
        }
        assert_eq!(at_rva(&image, rva("__NULL_IMPORT_DESCRIPTOR"), 20), [0; 20]);
        // The contributions: three entries in each table, and their ends.
        let data = std::fs::read(dir.join("out.pdb")).unwrap();
        let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
        let contributions = pdb.dbi().unwrap().section_contribs().unwrap();
        let align = if pointer == 8 {
            0x0040_0000
        } else {
            0x0030_0000
        };
        let entries = contributions
            .iter()
            .filter(|c| c.characteristics.get() == 0xC000_1040 | align)
            .filter(|c| c.size.get() == pointer.cast_signed());
        assert_eq!(entries.count(), 6);
        let relocated = sections.iter().position(|s| s.0 == ".reloc").unwrap() + 1;
        assert!(
            contributions
                .iter()
                .all(|c| usize::from(c.section.get()) != relocated)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The `/SOURCELINK` files, in the PDB as link.exe 14.52 puts them there:
/// each a stream, `sourcelink$1` and so on, and one more, empty; each a
/// source file of `* Linker *`, with its SHA-256, in the command line's
/// order among `/NATVIS`'s. One that can't be read is LNK1104, an empty
/// one LNK1136, a `/NATVIS` file's error the first; without `/DEBUG` they
/// aren't read.
#[test]
fn source_links_are_in_the_pdb_as_link_exes() {
    let dir = scratch("sourcelink");
    std::fs::write(dir.join("main.obj"), main_returning(0x90)).unwrap();
    let full = |n: &str| {
        let path = std::path::absolute(dir.join(n)).unwrap();
        path.display().to_string()
    };
    let files = [
        ("SOURCELINK", "one.json", &b"{\"documents\":{}}"[..]),
        ("NATVIS", "a.natvis", b"<a/>"),
        ("SOURCELINK", "two.json", b"not JSON"),
    ];
    for (_, name, bytes) in files {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
    let flags: Vec<String> = files
        .iter()
        .map(|(option, name, _)| format!("/{option}:{}", full(name)))
        .collect();
    let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
    run(&dir, &debug_link(&[&flags[..], &["main.obj"]].concat())).expect("links");
    let pdb = dir.join("out.pdb");
    assert_eq!(
        source_links(&pdb),
        [files[0].2.to_vec(), files[2].2.to_vec(), Vec::new()]
    );
    let (injected, checksums) = injected_sources(&pdb);
    assert_eq!(injected.len(), 1, "the /NATVIS file's alone");
    let want = files.map(|(_, name, bytes)| {
        use sha2::Digest;
        (full(name), 3, sha2::Sha256::digest(bytes).to_vec())
    });
    assert_eq!(checksums, want);

    std::fs::write(dir.join("empty"), []).unwrap();
    let link = |n: &str| format!("/SOURCELINK:{}", full(n));
    let visualizer = |n: &str| format!("/NATVIS:{}", full(n));
    let (missing, empty) = (link("missing"), link("empty"));
    let (missing_natvis, empty_natvis) = (visualizer("missing"), visualizer("empty"));
    for (words, code) in [
        (&[&missing][..], 1104),
        (&[&empty], 1136),
        (&[&empty_natvis], 1136),
        (&[&empty, &missing_natvis], 1104),
    ] {
        let words: Vec<&str> = words.iter().map(|w| w.as_str()).collect();
        let words = debug_link(&[&words[..], &["main.obj"]].concat());
        assert_eq!(run(&dir, &words), Err(vec![code]), "{words:?}");
    }
    let no_debug = ["/NODEFAULTLIB", "/ENTRY:main", &missing, "main.obj"];
    run(&dir, &no_debug).expect("links: without /DEBUG the file isn't read");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `/PDBSTRIPPED`, as link.exe 14.52's: a PDB of the same GUID and age,
/// beside the PDB if not named (`out.stripped.pdb`), of the publics, the
/// modules and, of their symbols, the local functions without their types;
/// no types, source files or source link. A file there that is no PDB is
/// LNK1201, the PDB itself LNK1212; without `/DEBUG` there is none.
#[test]
fn a_stripped_pdb_has_no_private_symbols() {
    let dir = scratch("stripped");
    // main, and a local function, each with its symbol (S_GPROC32,
    // S_LPROC32), of type 0x1003 (no types: LF_... are none's here).
    let proc = |kind: u16, offset: u32, name: &str| {
        let mut b = kind.to_le_bytes().to_vec();
        for v in [0, 0, 0, 1, 0, 0, 0x74, offset] {
            b.extend_from_slice(&u32::to_le_bytes(v));
        }
        b.extend_from_slice(&[0, 0, 0]); // segment, flags
        b.extend_from_slice(name.as_bytes());
        b.push(0);
        b.resize((b.len() + 2).next_multiple_of(4) - 2, 0);
        let mut record = u16::try_from(b.len()).unwrap().to_le_bytes().to_vec();
        record.extend(b);
        record.extend([2, 0, 6, 0]); // S_END
        record
    };
    let mut symbols = proc(0x1110, 0, "main");
    let local_at = n32(symbols.len());
    symbols.extend(proc(0x110F, 1, "local"));
    // (The section's own contents begin 12 bytes in; each record's offset
    // and section are 32 and 36 bytes in it.)
    let main_symbol = 4;
    let relocations: Vec<(u32, u32, u16)> = [0, local_at]
        .iter()
        .flat_map(|at| [(at + 44, main_symbol, 0x0B), (at + 48, main_symbol, 0x0A)])
        .collect();
    let object = coff(
        &[
            code(&[0xC3, 0xC3], &[], true),
            debug_s(&[(0xF1, symbols)], 1, &relocations),
        ],
        &[Symbol("main", 0, 1, 0x20, 2)],
    );
    std::fs::write(dir.join("main.obj"), object).unwrap();
    std::fs::write(dir.join("a.json"), "{}").unwrap();
    let source_link = format!("/SOURCELINK:{}", dir.join("a.json").display());
    run(
        &dir,
        &debug_link(&["/PDBSTRIPPED", &source_link, "main.obj"]),
    )
    .expect("links");
    let full = std::fs::read(dir.join("out.pdb")).unwrap();
    let full = turbonop_pdb::Pdb::parse(&full).unwrap();
    let stripped = std::fs::read(dir.join("out.stripped.pdb")).unwrap();
    let stripped = turbonop_pdb::Pdb::parse(&stripped).unwrap();
    assert_eq!(stripped.info().guid(), full.info().guid());
    assert_eq!(stripped.info().age(), full.info().age());
    assert!(source_links(&dir.join("out.stripped.pdb")).is_empty());
    let (f, s) = (full.dbi().unwrap(), stripped.dbi().unwrap());
    let names = |modules: &[turbonop_pdb::dbi::Module<'_>]| -> Vec<Vec<u8>> {
        modules.iter().map(|m| m.name.to_vec()).collect()
    };
    assert_eq!(names(f.modules()), names(s.modules()));
    let count = full.publics().unwrap().address_map().len();
    assert_eq!(stripped.publics().unwrap().address_map().len(), count);
    for m in s.modules() {
        let stream = stripped.module_stream(m).unwrap();
        if !m.name.ends_with(b"main.obj") {
            assert!(stream.is_none(), "{:?}", String::from_utf8_lossy(m.name));
            continue;
        }
        let stream = stream.expect("its local function");
        let symbols = stream.symbol_bytes();
        let kinds: Vec<u16> = turbonop_pdb_write::gsi::records(symbols)
            .map(|r| u16_at(r, 2))
            .collect();
        assert_eq!(kinds, [0x110F, 6], "S_LPROC32, S_END");
        let first = turbonop_pdb_write::gsi::records(symbols).next().unwrap();
        assert_eq!(u32_at(first, 28), 0, "its type");
        assert_eq!((u32_at(first, 32), u16_at(first, 36)), (1, 1), "its place");
        assert!(first[39..].starts_with(b"local\0"));
        assert_eq!(stream.subsections().count(), 0, "no lines or checksums");
    }
    // (By name; over what isn't a PDB; over the PDB; and without /DEBUG.)
    let path = |n: &str| dir.join(n).display().to_string();
    let named = format!("/PDBSTRIPPED:{}", path("named.pdb"));
    run(&dir, &debug_link(&[&named, "main.obj"])).expect("links");
    run(&dir, &debug_link(&[&named, "main.obj"])).expect("links over a PDB");
    std::fs::write(dir.join("named.pdb"), "text").unwrap();
    let words = debug_link(&[&named, "main.obj"]);
    assert_eq!(run(&dir, &words), Err(vec![1201]));
    assert_eq!(std::fs::read(dir.join("named.pdb")).unwrap(), b"text");
    let same = format!("/PDBSTRIPPED:{}", path("out.pdb"));
    let words = debug_link(&[&same, "main.obj"]);
    assert_eq!(run(&dir, &words), Err(vec![1212]));
    std::fs::remove_file(dir.join("out.stripped.pdb")).unwrap();
    let no_debug = ["/NODEFAULTLIB", "/ENTRY:main", "/PDBSTRIPPED", "main.obj"];
    run(&dir, &no_debug).expect("links");
    assert!(!dir.join("out.stripped.pdb").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A DLL's imports from two libraries are two `Import:` modules' (link.exe
/// 14.52), in the libraries' order: each has every import's records, with
/// its thunk's or without one, and its tables' entries, name and thunk for
/// contributions. An import a patch adds is its library's module's too.
#[test]
fn a_dlls_imports_are_their_librarys_modules() {
    let dir = scratch("import-libraries");
    for (library, names) in [("b.lib", &["g", "k"][..]), ("a.lib", &["f", "h"])] {
        let imp: Vec<String> = names.iter().map(|n| format!("__imp_{n}")).collect();
        let defines: Vec<[&str; 2]> = names.iter().zip(&imp).map(|(n, i)| [*n, &i[..]]).collect();
        let members: Vec<(&str, Vec<u8>, &[&str])> = names
            .iter()
            .zip(&defines)
            .map(|(n, defines)| ("x.dll", import_for(0x8664, "x.dll", n, 0), &defines[..]))
            .collect();
        write_aged(&dir.join(library), &archive(&members));
    }
    // (main calls each of `calls`, by its thunk or through its pointer.)
    let main = |calls: &[&'static str]| {
        let mut bytes = Vec::new();
        let mut relocations = Vec::new();
        let mut symbols = vec![Symbol("main", 0, 1, 0x20, 2)];
        for &name in calls {
            let by_pointer = name.starts_with("__imp_");
            bytes.extend_from_slice(if by_pointer { &[0xFF, 0x15] } else { &[0xE8] });
            relocations.push((n32(bytes.len()), 2 + n32(symbols.len()), 4));
            bytes.extend_from_slice(&[0; 4]);
            symbols.push(Symbol(name, 0, 0, if by_pointer { 0 } else { 0x20 }, 2));
        }
        bytes.resize(0x40, 0xC3);
        coff(&[code(&bytes, &relocations, false)], &symbols)
    };
    // (Each `Import:` module's library, records' names and thunks, and how
    // many contributions it has.)
    let modules = || -> Vec<(String, usize, Vec<String>, usize)> {
        let data = std::fs::read(dir.join("out.pdb")).unwrap();
        let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
        let dbi = pdb.dbi().unwrap();
        let contributions = dbi.section_contribs().unwrap();
        let all = dbi.modules().iter().enumerate();
        all.filter(|(_, m)| m.name == b"Import:x.dll")
            .map(|(i, m)| {
                let stream = pdb.module_stream(m).unwrap().unwrap();
                let records: Vec<&[u8]> =
                    turbonop_pdb_write::gsi::records(stream.symbol_bytes()).collect();
                let of = |kind: u16| records.iter().filter(move |r| u16_at(r, 2) == kind);
                let thunk = |r: &&[u8]| {
                    let name = r[25..].split(|&b| b == 0).next().unwrap();
                    String::from_utf8_lossy(name).into_owned()
                };
                let library = String::from_utf8_lossy(m.object_name).into_owned();
                let library = library.rsplit(['/', '\\']).next().unwrap().to_owned();
                let objects = of(0x1101).count(); // S_OBJNAME
                let thunks = of(0x1102).map(thunk).collect(); // S_THUNK32
                let mine = contributions.iter();
                let mine = mine.filter(|c| usize::from(c.module_index.get()) == i);
                (library, objects, thunks, mine.count())
            })
            .collect()
    };
    let module = |library: &str, imports: usize, thunks: &[&str]| {
        let names: Vec<String> = thunks.iter().map(|&t| t.to_owned()).collect();
        let contributions = 3 * imports + names.len();
        (library.to_owned(), imports, names, contributions)
    };
    std::fs::write(dir.join("main.obj"), main(&["f", "__imp_h", "__imp_g"])).unwrap();
    let words = debug_link(&["/OPT:REF", "main.obj", "b.lib", "a.lib"]);
    assert!(!patched_apart(&dir, &words));
    let full = [module("b.lib", 1, &[]), module("a.lib", 2, &["f"])];
    assert_eq!(modules(), full);

    // (A library an object asks for is searched after the command line's,
    // and its module is after theirs.)
    let directive = Section {
        name: ".drectve",
        characteristics: 0x0010_0A00,
        data: b" /DEFAULTLIB:a.lib ".to_vec(),
        relocations: Vec::new(),
        comdat: None,
    };
    std::fs::write(dir.join("asks.obj"), coff(&[directive], &[])).unwrap();
    let here = format!("/LIBPATH:{}", dir.display());
    let words = debug_link(&["/OPT:REF", &here, "asks.obj", "main.obj", "b.lib"]);
    assert_eq!(words[0], "/NODEFAULTLIB");
    assert!(!patched_apart(&dir, &words[1..]));
    assert_eq!(modules(), full);

    let words = incremental_link(&["main.obj", "b.lib", "a.lib"]);
    for (calls, patched, expected) in [
        (
            &["f", "__imp_g"][..],
            false,
            [module("b.lib", 1, &["g"]), module("a.lib", 1, &["f"])],
        ),
        (
            &["f", "__imp_g", "__imp_k"],
            true,
            [module("b.lib", 2, &["g", "k"]), module("a.lib", 1, &["f"])],
        ),
        (
            &["f", "__imp_g", "__imp_k", "__imp_h"],
            true,
            [
                module("b.lib", 2, &["g", "k"]),
                module("a.lib", 2, &["f", "h"]),
            ],
        ),
    ] {
        std::fs::write(dir.join("main.obj"), main(calls)).unwrap();
        let said = linked_apart(&dir, &words);
        assert!(said.contains("errors=[]"), "{said}");
        assert_eq!(said.contains("patch=true"), patched, "{calls:?}: {said}");
        assert_eq!(modules(), expected, "{calls:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A delay-loaded DLL's imports are `Import:` modules as others are (link.exe
/// 14.52): each import's code and table entries its library's module's; the
/// DLL's own pieces the first import's that loaded, though `/OPT:REF`
/// discards it (then the tail merge comes before the first import kept). x64
/// has an import's own thunk before its `__imp_load_`, x86 after it. The
/// helper is in the image only while a delay-loaded import is, and a guarded
/// function only x64's.
#[test]
fn a_delay_loaded_dlls_pieces_are_its_first_imports_modules() {
    for x86 in [false, true] {
        let dir = scratch(if x86 {
            "delay-modules-x86"
        } else {
            "delay-modules"
        });
        let machine = if x86 { 0x14C } else { 0x8664 };
        let (call, through) = if x86 { (0x14, 6) } else { (4, 4) };
        let [main, dead, f, imp_f, g, imp_g, h, imp_h, helper] = if x86 {
            [
                "_main",
                "_dead",
                "_f",
                "__imp__f",
                "_g",
                "__imp__g",
                "_h",
                "__imp__h",
                "___delayLoadHelper2@8",
            ]
        } else {
            [
                "main",
                "dead",
                "f",
                "__imp_f",
                "g",
                "__imp_g",
                "h",
                "__imp_h",
                "__delayLoadHelper2",
            ]
        };
        // (`dead`, which nothing calls, loads f; the helper is a COMDAT.)
        let made = [
            code(&[0xFF, 0x15, 0, 0, 0, 0, 0xC3], &[(2, 6, through)], true),
            code(&[0x0F, 0x0B, 0xC3], &[], true),
        ];
        let symbols = [
            Symbol(dead, 0, 1, 0x20, 2),
            Symbol(helper, 0, 2, 0x20, 2),
            Symbol(imp_f, 0, 0, 0, 2),
        ];
        let object = coff_for(machine, &made, &symbols);
        std::fs::write(dir.join("dead.obj"), object).unwrap();
        // (main calls g itself, and h through its pointer.)
        let calls = [0xE8, 0, 0, 0, 0, 0xFF, 0x15, 0, 0, 0, 0, 0xC3];
        let calls = code(&calls, &[(1, 3, call), (7, 4, through)], false);
        let symbols = [
            Symbol(main, 0, 1, 0x20, 2),
            Symbol(g, 0, 0, 0x20, 2),
            Symbol(imp_h, 0, 0, 0, 2),
        ];
        let object = coff_for(machine, &[calls], &symbols);
        std::fs::write(dir.join("main.obj"), object).unwrap();
        let object = coff_for(machine, &[code(&[0xC3], &[], false)], &symbols[..1]);
        std::fs::write(dir.join("none.obj"), object).unwrap();
        let library = |imports: &[(&str, [&str; 2])]| {
            let members: Vec<(&str, Vec<u8>, &[&str])> = imports
                .iter()
                .map(|(n, defines)| ("x.dll", import_for(machine, "x.dll", n, 0), &defines[..]))
                .collect();
            archive(&members)
        };
        std::fs::write(dir.join("a.lib"), library(&[(f, [f, imp_f])])).unwrap();
        let b = library(&[(g, [g, imp_g]), (h, [h, imp_h])]);
        std::fs::write(dir.join("b.lib"), b).unwrap();

        // (The `Import:` modules' libraries, thunks (in the records' order)
        // and contributions' count; and the image.)
        let link = |objects: &[&str]| {
            let mut words = debug_link(&["/OPT:REF", "/GUARD:CF", "/DELAYLOAD:x.dll"]);
            words.extend_from_slice(objects);
            words.extend(["a.lib", "b.lib"]);
            let image = run_warning(&[4266], &dir, &words).expect("links");
            let data = std::fs::read(dir.join("out.pdb")).unwrap();
            let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
            let dbi = pdb.dbi().unwrap();
            let contributions = dbi.section_contribs().unwrap();
            let mut modules = Vec::new();
            for (i, m) in dbi.modules().iter().enumerate() {
                if m.name != b"Import:x.dll" {
                    continue;
                }
                let stream = pdb.module_stream(m).unwrap().unwrap();
                let thunks: Vec<(String, u32)> =
                    turbonop_pdb_write::gsi::records(stream.symbol_bytes())
                        .filter(|r| u16_at(r, 2) == 0x1102) // S_THUNK32
                        .map(|r| {
                            let name = r[25..].split(|&b| b == 0).next().unwrap();
                            (String::from_utf8_lossy(name).into_owned(), u32_at(r, 16))
                        })
                        .collect();
                let library = String::from_utf8_lossy(m.object_name).into_owned();
                let library = library.rsplit(['/', '\\']).next().unwrap().to_owned();
                let mine = contributions.iter();
                let mine = mine.filter(|c| usize::from(c.module_index.get()) == i);
                modules.push((library, thunks, mine.count()));
            }
            (image, modules)
        };
        let names = |thunks: &[(String, u32)]| -> Vec<String> {
            thunks.iter().map(|t| t.0.clone()).collect()
        };
        let helpers = |image: &[u8]| {
            let text = sections(image)
                .into_iter()
                .find(|s| s.0 == ".text")
                .unwrap();
            let code = at_rva(image, text.2, text.1 as usize).to_vec();
            let at = code.windows(3).position(|w| w == [0x0F, 0x0B, 0xC3]);
            at.map(|at| text.2 + n32(at))
        };

        let (image, modules) = link(&["dead.obj", "main.obj"]);
        // (The DLL's: the tail merge, its name, module handle, descriptor,
        // the null descriptor, the three tables' ends; x64's unwind data.
        // An import's: its code, three entries, its hint and name.)
        let [(a, first, dlls), (b, rest, others)] = &modules[..] else {
            panic!("{modules:?}");
        };
        assert_eq!((&a[..], &b[..]), ("a.lib", "b.lib"));
        assert_eq!(names(first), ["__tailMerge_x_dll"]);
        assert_eq!((*dlls, *others), (if x86 { 8 } else { 9 }, 6 + 5));
        let order = if x86 {
            ["__imp_load_h", "__imp_load_g", "g"]
        } else {
            ["__imp_load_h", "g", "__imp_load_g"]
        };
        assert_eq!(names(rest), order);
        // (In the image: the tail merge, g's as in the records, h's.)
        let placed = [first[0].1, rest[1].1, rest[2].1, rest[0].1];
        assert!(placed.is_sorted(), "{placed:?}");
        let helper = helpers(&image).expect("the helper");
        let groups = coff_groups(&image);
        let gfids = groups.iter().find(|g| g.2 == ".gfids").expect(".gfids");
        let guarded = at_rva(&image, gfids.0, gfids.1 as usize).chunks(4);
        let guarded = guarded.map(|e| u32_at(e, 0)).any(|e| e == helper);
        assert_eq!(guarded, !x86, "the helper guarded");

        // (Nothing delay-loaded is used: the import has its records, and
        // the helper isn't there.)
        let (image, modules) = link(&["dead.obj", "none.obj"]);
        assert_eq!(modules, [("a.lib".to_owned(), Vec::new(), 0)]);
        assert_eq!(helpers(&image), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// An object's damaged debug information, as link.exe takes it: what comes
/// before the damage is in the PDB, with LNK4209; scopes that don't end end
/// the link (LNK1103).
#[test]
fn damaged_debug_information_is_said() {
    let dir = scratch("damaged-debug");
    let typedef = |name: &[u8; 4]| {
        let mut record = vec![10, 0, 0x08, 0x11, 0x74, 0, 0, 0];
        record.extend_from_slice(name);
        record
    };
    let link = |name: &str, sections: Vec<Section>| -> (Vec<String>, Vec<String>) {
        let mut all = vec![code(&[0xC3], &[], true)];
        all.extend(sections);
        let file = format!("{name}.obj");
        let object = coff(&all, &[Symbol("main", 0, 1, 0x20, 2)]);
        std::fs::write(dir.join(&file), object).unwrap();
        let _ = std::fs::remove_file(dir.join("out.pdb"));
        let lines = output_lines(&dir, &debug_link(&[&file]));
        let typedefs = std::fs::read(dir.join("out.pdb")).map_or(Vec::new(), |pdb| {
            let pdb = turbonop_pdb::Pdb::parse(&pdb).unwrap();
            turbonop_pdb_write::gsi::records(pdb.symbol_records())
                .filter(|r| u16_at(r, 2) == 0x1108)
                .map(|r| String::from_utf8_lossy(turbonop_pdb_write::gsi::name_of(r)).into_owned())
                .collect()
        });
        (lines, typedefs)
    };
    let symbols = |records: &[&[u8]]| debug_s(&[(0xF1, records.concat())], 1, &[]);
    let (one, two) = (typedef(b"one\0"), typedef(b"two\0"));
    let cut = [200, 0, 0x08, 0x11, 0x74, 0, 0, 0, b'n', b'o', 0, 0];
    let (said, typedefs) = link("record", vec![symbols(&[&one, &cut]), symbols(&[&two])]);
    assert!(
        said.len() == 1 && said[0].starts_with("record.obj : warning LNK4209: "),
        "{said:?}"
    );
    assert_eq!(typedefs, ["one", "two"]);
    let mut short = symbols(&[&one]);
    short.data.extend_from_slice(&[0xF1, 0, 0, 0, 50, 0, 0, 0]);
    let (said, typedefs) = link("subsection", vec![short]);
    assert!(said.len() == 1 && said[0].contains("LNK4209"), "{said:?}");
    assert_eq!(typedefs, ["one"]);
    let mut types = symbols(&[]);
    types.name = ".debug$T";
    types.data = vec![9, 0, 0, 0];
    let (said, typedefs) = link("types", vec![types, symbols(&[&one])]);
    assert!(said.len() == 1 && said[0].contains("LNK4209"), "{said:?}");
    assert!(typedefs.is_empty(), "{typedefs:?}");
    let end = [2, 0, 6, 0];
    // (With many types, still being written into the PDB when the link
    // ends: its temporary file is gone all the same.)
    let pointers = |n: u32| {
        (0..n).flat_map(|i| {
            let to = if i == 0 { 0x74 } else { 0x1000 + i - 1 };
            [0x1002_000A, to, 0x0001_000C]
                .map(u32::to_le_bytes)
                .concat()
        })
    };
    let mut types = symbols(&[]);
    types.name = ".debug$T";
    types.data = 4u32
        .to_le_bytes()
        .into_iter()
        .chain(pointers(200_000))
        .collect();
    let (said, _) = link("scopes", vec![types, symbols(&[&end])]);
    assert!(
        said.len() == 1 && said[0].starts_with("scopes.obj : fatal error LNK1103: "),
        "{said:?}"
    );
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.contains("tmp"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    let _ = std::fs::remove_dir_all(&dir);
}
