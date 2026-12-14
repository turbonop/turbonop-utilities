//! External absolute symbols define names, as link.exe's do: a PCH
//! object's `__@@_PchSym_...` (cl's `/Yc` object, turbonop-lib's
//! precompiled-types member) is one, which its users refer to. Static
//! absolute symbols (`@feat.00`, `@comp.id`) aren't in the link's symbol
//! table. (Issue #151: a library's types member, loaded for its PCH
//! symbol, left the symbol undefined.)

use turbonop_linker::object::Object;
use turbonop_linker::resolve::{self, Def};
use turbonop_linker::{args, config};

use crate::common::{Typed, archive, object_typed};

const PCH_SYMBOL: &str = "__@@_PchSym_turbonop_0123456789abcdef";

/// A symbol: its name, section number (1 the object's `.text`, 0
/// undefined, -1 absolute), value, and storage class (2 external, 3
/// static).
pub(crate) struct Sym<'a>(pub &'a str, pub i16, pub u32, pub u8);

/// An x64 object of one `.text` section (`text`, a REL32 relocation at
/// each `(offset, symbol index)`) and the symbols `syms`.
pub(crate) fn object(text: &[u8], relocations: &[(u32, u32)], syms: &[Sym<'_>]) -> Vec<u8> {
    let relocations: Vec<_> = relocations
        .iter()
        .map(|&(at, symbol)| (at, symbol, 4))
        .collect();
    let syms: Vec<_> = syms
        .iter()
        .map(|&Sym(name, section, value, class)| Typed {
            name,
            section,
            value,
            ty: 0,
            class,
        })
        .collect();
    object_typed(text, &relocations, &syms)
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
    assert!(errors.iter().all(|e| !e.is_error()), "{errors:?}");
    let g = resolved.names.get(PCH_SYMBOL.as_bytes()).unwrap();
    assert_eq!(resolved.globals[g as usize].def, Def::Absolute(0));
    // @feat.00 stays out of the symbol table.
    assert!(!resolved.names.contains_key(&b"@feat.00"[..]));
    let _ = std::fs::remove_dir_all(&dir);
}
