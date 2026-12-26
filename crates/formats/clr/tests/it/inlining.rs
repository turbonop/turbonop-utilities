//! What ReadyToRun images say was inlined into which of their methods,
//! against what the methods' IL calls: a method can only have been inlined
//! into one that calls it, or that calls one inlined into it that does.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use turbonop_clr::r2r::inlining::inlined;
use turbonop_clr::r2r::names::Namer;
use turbonop_clr::r2r::section;
use turbonop_clr::r2r::signature::{Method, Module};
use turbonop_clr::tables::{MethodSpecRow, TableId};
use turbonop_clr::{CliImage, Metadata, Token};
use turbonop_core::Rva;

fn read(name: &str) -> Vec<u8> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    std::fs::read(root.join("../../../testdata/clr").join(name)).unwrap()
}

/// The name of the method `token` is, of any type, without its own.
fn simple_name(md: &Metadata<'_>, namer: &Namer<'_, '_>, token: Token) -> Option<String> {
    let token = match token.table()? {
        TableId::MethodSpec => {
            let row: MethodSpecRow = md.row(token.rid())?;
            row.method.token_or_null()
        }
        _ => token,
    };
    let parts = namer.method_parts(&Method::of(Module(0), token))?;
    // (`Ns.IFace<X>.Name` is a type's own of an interface's `Name`; and a
    // generic one's parameters follow it: `Name<T>`.)
    let last = parts.name.rsplit('.').next()?;
    let own = last.rfind('<').filter(|&at| at > 0 && last.ends_with('>'));
    let last = own.map_or(last, |at| &last[..at]);
    Some(last.to_string())
}

/// How many methods are said to be inlined into others, and how many of
/// those neither the other nor what is inlined into it calls.
fn pairs(data: &[u8]) -> (usize, Vec<String>) {
    let cli = CliImage::parse_bytes(data).unwrap().unwrap();
    let image = cli.native_image().unwrap().unwrap();
    let md = cli.metadata();
    let namer = Namer::new(&image, Some(md));
    let mut calls: HashMap<Token, HashSet<String>> = HashMap::new();
    for (rid, body) in cli.method_bodies() {
        let tokens = turbonop_msil::instructions(body.unwrap().code)
            .flatten()
            .filter_map(|(_, i)| match i.operand() {
                turbonop_msil::Operand::Token(t) => Some(Token(t)),
                _ => None,
            });
        let names = tokens.filter_map(|t| simple_name(md, &namer, t)).collect();
        calls.insert(Token::new(TableId::MethodDef, rid), names);
    }
    let mut into: HashMap<Token, Vec<Token>> = HashMap::new();
    let mut native: HashSet<Token> = HashSet::new();
    native.extend(image.methods().iter().map(|m| m.method.token.token));
    let list = inlined(&image).unwrap();
    for i in &list {
        for inliner in &i.inliners {
            let (what, whole) = (i.inlinee.token.token, inliner.token.token);
            // It has native code for something to be inlined into.
            assert!(native.contains(&whole), "{whole:?}");
            into.entry(whole).or_default().push(what);
        }
    }
    let mut unknown = Vec::new();
    for (whole, inlinees) in &into {
        for what in inlinees {
            let name = simple_name(md, &namer, *what).unwrap();
            let callers = inlinees.iter().filter(|i| *i != what).chain([whole]);
            let called = callers
                .filter_map(|c| calls.get(c))
                .any(|c| c.contains(&name));
            if !called {
                let name = |t| namer.method(&Method::of(Module(0), t));
                unknown.push(format!("{} <- {}", name(*what), name(*whole)));
            }
        }
    }
    (into.values().map(Vec::len).sum(), unknown)
}

#[test]
fn what_is_inlined_is_called() {
    for (name, count) in [
        ("crossgen/x64-windows.dll", 4),
        ("crossgen/x86-windows.dll", 4),
        ("crossgen/arm64-windows.dll", 4),
        ("crossgen/x64-linux.dll", 4),
        ("crossgen/arm-linux.dll", 4),
        ("crossgen/arm64-osx.dll", 4),
        ("crossgen/Trim.dll", 32),
    ] {
        assert_eq!(pairs(&read(name)), (count, Vec::new()), "{name}");
    }
}

/// The list with its bytes changed: it is read, or an error.
#[test]
fn damaged_ones_never_panic() {
    let data = read("crossgen/Trim.dll");
    let cli = CliImage::parse_bytes(&data).unwrap().unwrap();
    let header = cli.native_image().unwrap().unwrap().header().clone();
    let its = header.section(section::CROSS_MODULE_INLINE_INFO).unwrap();
    let list = cli.pe().bytes_at_rva(Rva(its.rva), its.size).unwrap();
    let start = data.windows(list.len()).position(|w| w == list).unwrap();
    let flags = data.windows(4).position(|w| w == b"RTR\0").unwrap() + 8;
    for at in start..start + list.len() {
        for value in 0..=u8::MAX {
            let mut d = data.clone();
            d[at] = value;
            // (Of one assembly, and of several.)
            for of in [d[flags], d[flags] ^ 0x40] {
                d[flags] = of;
                let cli = CliImage::parse_bytes(&d).unwrap().unwrap();
                if let Some(image) = cli.native_image().unwrap() {
                    let _ = inlined(&image);
                }
            }
        }
    }
}

/// Images named by `R2R_IMAGES` (separated by `;`), checked the same way.
#[test]
#[ignore = "needs images"]
fn of_other_images() {
    let paths = std::env::var("R2R_IMAGES").unwrap();
    for path in paths.split(';') {
        let (count, unknown) = pairs(&std::fs::read(path).unwrap());
        println!("{count} pairs, {} not called", unknown.len());
        for u in unknown.iter().take(12) {
            println!("  {u}");
        }
    }
}
