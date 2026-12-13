//! External absolute symbols define names, as link.exe's do: a PCH
//! object's `__@@_PchSym_...` (cl's `/Yc` object, turbonop-lib's
//! precompiled-types member) is one, which its users refer to. Static
//! absolute symbols (`@feat.00`, `@comp.id`) aren't in the link's symbol
//! table. (Issue #151: a library's types member, loaded for its PCH
//! symbol, left the symbol undefined.)

use turbonop_linker::object::Object;
use turbonop_linker::resolve::{self, Def};
use turbonop_linker::{args, config};

const PCH_SYMBOL: &str = "__@@_PchSym_turbonop_0123456789abcdef";

fn n32(n: usize) -> u32 {
    u32::try_from(n).unwrap()
}

/// A symbol: its name, section number (1 the object's `.text`, 0
/// undefined, -1 absolute), value, and storage class (2 external, 3
/// static).
pub(crate) struct Sym<'a>(pub &'a str, pub i16, pub u32, pub u8);

/// An x64 object of one `.text` section (`text`, a REL32 relocation at
/// each `(offset, symbol index)`) and the symbols `syms`.
pub(crate) fn object(text: &[u8], relocations: &[(u32, u32)], syms: &[Sym<'_>]) -> Vec<u8> {
    let mut strings = Vec::new();
    let mut records = Vec::new();
    for Sym(name, section, value, class) in syms {
        let n = name.as_bytes();
        if n.len() <= 8 {
            let mut short = [0u8; 8];
            short[..n.len()].copy_from_slice(n);
            records.extend_from_slice(&short);
        } else {
            records.extend_from_slice(&[0; 4]);
            records.extend_from_slice(&(4 + n32(strings.len())).to_le_bytes());
            strings.extend_from_slice(n);
            strings.push(0);
        }
        records.extend_from_slice(&value.to_le_bytes());
        records.extend_from_slice(&section.to_le_bytes());
        records.extend_from_slice(&0u16.to_le_bytes());
        records.push(*class);
        records.push(0);
    }
    let text_at = 20 + 40;
    let relocations_at = text_at + text.len();
    let symbols_at = relocations_at + 10 * relocations.len();
    let mut o = Vec::new();
    o.extend_from_slice(&0x8664u16.to_le_bytes());
    o.extend_from_slice(&1u16.to_le_bytes());
    o.extend_from_slice(&0u32.to_le_bytes());
    o.extend_from_slice(&n32(symbols_at).to_le_bytes());
    o.extend_from_slice(&n32(syms.len()).to_le_bytes());
    o.extend_from_slice(&[0; 4]);
    o.extend_from_slice(b".text\0\0\0");
    let relocs_at = if relocations.is_empty() {
        0
    } else {
        n32(relocations_at)
    };
    for v in [0u32, 0, n32(text.len()), n32(text_at), relocs_at, 0] {
        o.extend_from_slice(&v.to_le_bytes());
    }
    o.extend_from_slice(&u16::try_from(relocations.len()).unwrap().to_le_bytes());
    o.extend_from_slice(&0u16.to_le_bytes());
    o.extend_from_slice(&0x6050_0020u32.to_le_bytes());
    o.extend_from_slice(text);
    for &(at, symbol) in relocations {
        o.extend_from_slice(&at.to_le_bytes());
        o.extend_from_slice(&symbol.to_le_bytes());
        o.extend_from_slice(&4u16.to_le_bytes());
    }
    o.extend_from_slice(&records);
    o.extend_from_slice(&(4 + n32(strings.len())).to_le_bytes());
    o.extend_from_slice(&strings);
    o
}

/// An archive of `members` (short names, each indexed for the names
/// given), with both linker members.
pub(crate) fn archive(members: &[(&str, &[u8], &[&str])]) -> Vec<u8> {
    let header = |name: &str, size: usize| {
        format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 0, 0, 0, 644).into_bytes()
    };
    let symbols: Vec<(usize, &str)> = members
        .iter()
        .enumerate()
        .flat_map(|(i, (_, _, names))| names.iter().map(move |n| (i, *n)))
        .collect();
    let names_size: usize = symbols.iter().map(|(_, n)| n.len() + 1).sum();
    let first_size = 4 + 4 * symbols.len() + names_size;
    let second_size = 4 + 4 * members.len() + 4 + 2 * symbols.len() + names_size;
    let pad = |n: usize| n + (n & 1);
    let mut at = 8 + 60 + pad(first_size) + 60 + pad(second_size);
    let mut offsets = Vec::new();
    for (_, data, _) in members {
        offsets.push(n32(at));
        at += 60 + pad(data.len());
    }
    let mut a = b"!<arch>\n".to_vec();
    a.extend(header("/", first_size));
    a.extend_from_slice(&n32(symbols.len()).to_be_bytes());
    for (i, _) in &symbols {
        a.extend_from_slice(&offsets[*i].to_be_bytes());
    }
    for (_, n) in &symbols {
        a.extend_from_slice(n.as_bytes());
        a.push(0);
    }
    if a.len() % 2 == 1 {
        a.push(b'\n');
    }
    let mut sorted = symbols.clone();
    sorted.sort_by(|x, y| x.1.cmp(y.1));
    a.extend(header("/", second_size));
    a.extend_from_slice(&n32(members.len()).to_le_bytes());
    for o in &offsets {
        a.extend_from_slice(&o.to_le_bytes());
    }
    a.extend_from_slice(&n32(sorted.len()).to_le_bytes());
    for (i, _) in &sorted {
        a.extend_from_slice(&(u16::try_from(*i).unwrap() + 1).to_le_bytes());
    }
    for (_, n) in &sorted {
        a.extend_from_slice(n.as_bytes());
        a.push(0);
    }
    if a.len() % 2 == 1 {
        a.push(b'\n');
    }
    for (name, data, _) in members {
        a.extend(header(&format!("{name}/"), data.len()));
        a.extend_from_slice(data);
        if a.len() % 2 == 1 {
            a.push(b'\n');
        }
    }
    a
}

/// The PCH object: an external absolute PCH symbol beside a static
/// absolute `@feat.00`.
fn pch_object() -> Vec<u8> {
    object(
        &[0xC3],
        &[],
        &[
            Sym("@feat.00", -1, 0x8001_0190, 3),
            Sym(PCH_SYMBOL, -1, 0, 2),
        ],
    )
}

#[test]
fn an_absolute_symbol_is_external_by_its_storage_class() {
    let bytes: &'static [u8] = Box::leak(pch_object().into_boxed_slice());
    let object = Object::parse(bytes).expect("a valid COFF object");
    let find = |n: &str| {
        object
            .symbols
            .iter()
            .find(|s| s.name(&object) == n.as_bytes())
            .unwrap()
    };
    assert!(find(PCH_SYMBOL).is_external());
    assert!(!find("@feat.00").is_external());
}

/// A library's PCH users refer to the PCH symbol; the search loads the
/// types member for it, and its absolute definition resolves it.
#[test]
fn a_librarys_pch_symbol_is_resolved_by_its_absolute_definition() {
    let dir = std::env::temp_dir().join(format!("turbonop-link-absolute-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // main calls a; a's member refers to the PCH symbol (no relocation,
    // as a /Yu object's reference is).
    let main = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1)],
        &[Sym("main", 1, 0, 2), Sym("a", 0, 0, 2)],
    );
    let user = object(&[0xC3], &[], &[Sym("a", 1, 0, 2), Sym(PCH_SYMBOL, 0, 0, 2)]);
    let types = pch_object();
    let lib = archive(&[
        ("a.obj", &user, &["a"]),
        ("types.obj", &types, &[PCH_SYMBOL]),
    ]);
    std::fs::write(dir.join("main.obj"), main).unwrap();
    std::fs::write(dir.join("compact.lib"), &lib).unwrap();
    let p = |f: &str| dir.join(f).display().to_string();
    let argv = ["/ENTRY:main", "/SUBSYSTEM:CONSOLE", "/NODEFAULTLIB"].map(str::to_owned);
    let words = args::command_line(argv, None, None, &|f| std::fs::read(f)).unwrap();
    let mut diags = Vec::new();
    let mut config = config::parse(&words, &mut diags);
    config.inputs = ["main.obj", "compact.lib"].map(p).to_vec();
    let mut errors = Vec::new();
    let resolved = resolve::resolve(config, &mut errors).unwrap_or_else(|| panic!("{errors:?}"));
    assert!(errors.iter().all(|e| e.warning), "{errors:?}");
    let g = resolved.names.get(PCH_SYMBOL.as_bytes()).unwrap();
    assert_eq!(resolved.globals[g as usize].def, Def::Absolute(0));
    // @feat.00 stays out of the symbol table.
    assert!(!resolved.names.contains_key(&b"@feat.00"[..]));
    let _ = std::fs::remove_dir_all(&dir);
}
