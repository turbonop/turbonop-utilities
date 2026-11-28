//! Mach-O members: archived as the tool turbolib stands in for archives
//! them unless folding is asked for (`--fold=identical` is experimental for
//! Mach-O; see the plan's Phase 7).

use super::*;
use std::borrow::Cow;
use turbonop_macho_object::consts::{
    CPU_TYPE_ARM64, MH_MAGIC_64, MH_OBJECT, N_EXT, N_PEXT, N_SECT, S_ATTR_DEBUG,
    S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS,
};
use turbonop_macho_object::{
    Command, Contents, Endian, Header, MH_SUBSECTIONS_VIA_SYMBOLS, Object, Relocation, Section,
    Segment, Symbol, name_field, reloc,
};

const RET: [u8; 4] = [0xC0, 0x03, 0x5F, 0xD6];
const BL: [u8; 4] = [0x00, 0x00, 0x00, 0x94];
const N_WEAK_DEF: u16 = 0x80;

fn sym(name: &str, n_type: u8, n_desc: u16, n_value: u64) -> Symbol<'static> {
    Symbol {
        name: Cow::Owned(name.as_bytes().to_vec()),
        name_offset: 0,
        n_type,
        n_sect: 1,
        n_desc,
        n_value,
        indirect: None,
    }
}

/// An arm64 object: `strong`, calling the weak `_inl` that follows it,
/// each with an unwind entry: two such objects have a copy to fold.
fn object(strong: &str) -> Vec<u8> {
    let mut text = Vec::new();
    text.extend_from_slice(&BL);
    text.extend_from_slice(&RET);
    let inl_at = text.len() as u64;
    text.extend_from_slice(&[RET, RET].concat());
    let size = text.len() as u64;
    let mut cu = Vec::new();
    for (start, len) in [(0u64, inl_at), (inl_at, size - inl_at)] {
        cu.extend_from_slice(&start.to_le_bytes());
        cu.extend_from_slice(&u32::try_from(len).unwrap().to_le_bytes());
        cu.extend_from_slice(&0x0400_0000u32.to_le_bytes());
        cu.extend_from_slice(&[0; 16]);
    }
    let section = |name: &[u8], seg: &[u8], align, flags, bytes, relocations| Section {
        sectname: name_field(name),
        segname: name_field(seg),
        addr: 0,
        align,
        flags,
        reserved1: 0,
        reserved2: 0,
        reserved3: 0,
        contents: Contents::Bytes(Cow::Owned(bytes)),
        relocations,
    };
    let text_sec = section(
        b"__text",
        b"__TEXT",
        2,
        S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
        text,
        vec![Relocation {
            address: 0,
            symbolnum: 1,
            pcrel: true,
            length: 2,
            external: true,
            kind: reloc::arm64::BRANCH26,
            value: None,
        }],
    );
    let cu_sec = section(
        b"__compact_unwind",
        b"__LD",
        3,
        S_ATTR_DEBUG,
        cu,
        vec![
            Relocation::plain(32, 1, false, 0, 3),
            Relocation::plain(0, 1, false, 0, 3),
        ],
    );
    let header = Header {
        magic: MH_MAGIC_64,
        endian: Endian::Little,
        cputype: CPU_TYPE_ARM64,
        cpusubtype: 0,
        filetype: MH_OBJECT,
        flags: MH_SUBSECTIONS_VIA_SYMBOLS,
        reserved: 0,
    };
    let seg = Segment {
        segname: name_field(b""),
        vmaddr: 0,
        maxprot: 7,
        initprot: 7,
        flags: 0,
        sections: vec![text_sec, cu_sec],
    };
    let mut o = Object::new(
        header,
        vec![
            Command::Segment(seg),
            Command::Symtab,
            Command::Dysymtab(Default::default()),
        ],
    );
    o.symbols = vec![
        sym(strong, N_SECT | N_EXT, 0, 0),
        sym("_inl", N_SECT | N_EXT | N_PEXT, N_WEAK_DEF, inl_at),
    ];
    assert!(o.assign_addresses().is_empty());
    o.update_dysymtab();
    o.write().unwrap()
}

fn macho_fixture(name: &str) -> PathBuf {
    let dir = fixture(name);
    std::fs::write(dir.join("a.o"), object("_a")).unwrap();
    std::fs::write(dir.join("b.o"), object("_b")).unwrap();
    dir
}

fn libtool(dir: &Path, line: &str, options: Option<&str>) -> Outcome {
    let env = Env {
        cwd: dir.to_path_buf(),
        tz: Some("UTC0".into()),
        turbolib_options: options.map(String::from),
        ..Env::default()
    };
    let words: Vec<String> = line.split_whitespace().map(String::from).collect();
    super::super::super::libtool::run("llvm-libtool-darwin", &words, &env)
}

/// The members' names and bytes.
fn members(path: &Path) -> Vec<(String, Vec<u8>)> {
    let data = std::fs::read(path).unwrap();
    let a = Archive::parse(&data).unwrap();
    a.files()
        .map(|m| {
            (
                String::from_utf8_lossy(&m.name).into_owned(),
                m.data.to_vec(),
            )
        })
        .collect()
}

/// By default, under every personality that takes Mach-O members, nothing
/// folds: the members are the inputs, byte for byte, as `llvm-ar` and
/// `llvm-libtool-darwin` write them. `--fold=identical` (on the command
/// line or in `TURBOLIB_OPTIONS`) still folds.
#[test]
fn macho_is_not_folded_by_default() {
    let dir = macho_fixture("macho-default");
    let a = std::fs::read(dir.join("a.o")).unwrap();
    let b = std::fs::read(dir.join("b.o")).unwrap();
    let plain = vec![("a.o".to_string(), a), ("b.o".to_string(), b)];

    assert_eq!(ar(Flavor::LlvmAr, &dir, "qc x.a a.o b.o").exit, 0);
    assert_eq!(members(&dir.join("x.a")), plain);
    assert_eq!(ar(Flavor::LlvmRanlib, &dir, "x.a").exit, 0);
    assert_eq!(members(&dir.join("x.a")), plain);
    assert_eq!(ar(Flavor::LlvmAr, &dir, "rcs y.a a.o b.o").exit, 0);
    assert_eq!(members(&dir.join("y.a")), plain);
    // (GNU ar's personality refuses Mach-O members: their index isn't
    // modeled for it.)
    let o = libtool(&dir, "-static -o t.a a.o b.o", None);
    assert_eq!(o.exit, 0, "{}", o.stderr);
    assert_eq!(members(&dir.join("t.a")), plain);
    // `--fold=none` is the same archive.
    let o = libtool(&dir, "-static -o n.a a.o b.o", Some("--fold=none"));
    assert_eq!(o.exit, 0, "{}", o.stderr);
    assert_eq!(
        std::fs::read(dir.join("n.a")).unwrap(),
        std::fs::read(dir.join("t.a")).unwrap()
    );

    // Asked for, it folds: a synthesized member holds `_inl`.
    let o = libtool(&dir, "-static -o f.a --fold=identical a.o b.o", None);
    assert_eq!(o.exit, 0, "{}", o.stderr);
    assert_eq!(members(&dir.join("f.a")).len(), 3);
    // (From TURBOLIB_OPTIONS too; the anchors' names are salted with the
    // archive's, so the bytes differ.)
    let o = libtool(&dir, "-static -o e.a a.o b.o", Some("--fold=identical"));
    assert_eq!(o.exit, 0, "{}", o.stderr);
    assert_eq!(members(&dir.join("e.a")).len(), 3);
    assert_eq!(
        ar(Flavor::LlvmAr, &dir, "qc --fold=identical z.a a.o b.o").exit,
        0
    );
    assert_eq!(members(&dir.join("z.a")).len(), 3);
    let _ = std::fs::remove_dir_all(&dir);
}
