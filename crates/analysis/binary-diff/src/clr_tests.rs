//! .NET assemblies' IL, compared by what its tokens name: two rows of a
//! table (or two strings) of a fixture exchanged, as another build could
//! number them, with the tokens that name them changed to match, or not.

use super::*;
use std::path::{Path, PathBuf};

use turbonop_clr::tables::{FieldRVARow, MethodDefRow, TableId};
use turbonop_clr::{CliImage, Token};
use turbonop_msil::Operand;

fn sample() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/clr/Sample.dll")
}

/// Where `part`, a slice of `whole`, is in it.
fn at(whole: &[u8], part: &[u8]) -> usize {
    part.as_ptr().addr() - whole.as_ptr().addr()
}

/// Each token in the IL of `cli`'s methods: the method's row, where the
/// token is in the file, and it.
fn tokens(data: &[u8], cli: &CliImage<'_>) -> Vec<(u32, usize, Token)> {
    let mut out = Vec::new();
    for (rid, _) in cli.metadata().tables().iter::<MethodDefRow>() {
        let Ok(Some(body)) = cli.method_body(rid) else {
            continue;
        };
        for (offset, i) in turbonop_msil::instructions(body.code).flatten() {
            if let Operand::Token(token) = i.operand() {
                // (The last thing in its instruction.)
                let end = offset as usize + i.len() as usize;
                out.push((rid, at(data, body.code) + end - 4, Token(token)));
            }
        }
    }
    out
}

/// How the methods of `Sample.dll` and of `other` compare.
fn functions(name: &str, other: &[u8]) -> Part {
    part("functions", name, other)
}

/// The part `key` of `Sample.dll`'s comparison with `other`.
fn part(key: &str, name: &str, other: &[u8]) -> Part {
    let dir = std::env::temp_dir().join(format!("turbonop-il-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let b = dir.join("Sample.dll");
    std::fs::write(&b, other).unwrap();
    let o = Options {
        a: sample(),
        b,
        debug: [None, None],
        map: [None, None],
        rows: usize::MAX,
        only: Some(vec![key.into()]),
        equivalent: false,
    };
    let r = compare(&o, turbonop_macho::SliceChoice::default());
    std::fs::remove_dir_all(&dir).unwrap();
    r.unwrap().parts.into_iter().next().unwrap()
}

/// `data` with the MemberRef rows `i` and `j` exchanged; and the tokens
/// that name them, if `tokens_too`. The rows of the methods whose IL names
/// either.
fn exchanged(data: &[u8], (i, j): (u32, u32), tokens_too: bool) -> (Vec<u8>, Vec<u32>) {
    let cli = CliImage::parse_bytes(data).unwrap().unwrap();
    let mut out = data.to_vec();
    let row = |rid| {
        let row = cli.metadata().tables().raw_row(TableId::MemberRef, rid);
        row.unwrap()
    };
    let (x, y) = (row(i), row(j));
    out[at(data, x)..][..x.len()].copy_from_slice(y);
    out[at(data, y)..][..y.len()].copy_from_slice(x);
    let [ti, tj] = [i, j].map(|rid| Token::new(TableId::MemberRef, rid));
    let mut methods = Vec::new();
    for (method, place, token) in tokens(data, &cli) {
        let other = match token {
            t if t == ti => tj,
            t if t == tj => ti,
            _ => continue,
        };
        if tokens_too {
            out[place..place + 4].copy_from_slice(&other.0.to_le_bytes());
        }
        methods.push(method);
    }
    methods.sort_unstable();
    methods.dedup();
    (out, methods)
}

/// Two MemberRef rows that IL names, and that name different things.
fn two_members(data: &[u8]) -> (u32, u32) {
    let cli = CliImage::parse_bytes(data).unwrap().unwrap();
    let mut rows: Vec<u32> = tokens(data, &cli)
        .iter()
        .filter(|t| t.2.table() == Some(TableId::MemberRef))
        .map(|t| t.2.rid())
        .collect();
    rows.sort_unstable();
    rows.dedup();
    let (i, j) = (rows[0], *rows.last().unwrap());
    let text = |rid| {
        let token = Token::new(TableId::MemberRef, rid);
        cli.metadata().token_text(token, true).unwrap()
    };
    assert_ne!(text(i), text(j));
    (i, j)
}

#[test]
fn a_method_whose_tokens_were_renumbered_is_the_same() {
    let data = std::fs::read(sample()).unwrap();
    let (other, methods) = exchanged(&data, two_members(&data), true);
    assert!(!methods.is_empty() && other != data);
    let p = functions("renumbered", &other);
    assert_eq!(p.differences, 0, "{:?}", p.lines);
    let moved = format!(
        "{} differ only where they refer to what moved",
        methods.len()
    );
    let said = p.summary.join("\n");
    assert!(said.contains(&moved), "{said}");
}

#[test]
fn a_method_whose_tokens_mean_something_else_differs() {
    let data = std::fs::read(sample()).unwrap();
    // The same IL, byte for byte: the rows it names became others'.
    let (other, methods) = exchanged(&data, two_members(&data), false);
    let p = functions("exchanged", &other);
    assert_eq!(p.differences, methods.len(), "{:?}", p.lines);
    assert!(
        p.lines.iter().all(|l| l.contains("; names method ")),
        "{:?}",
        p.lines
    );
}

#[test]
fn a_string_is_what_it_says_not_where_it_is() {
    let data = std::fs::read(sample()).unwrap();
    let cli = CliImage::parse_bytes(&data).unwrap().unwrap();
    // `Exceptions` has "filtered" and "caught"; one's place for the other's.
    let text = |t: Token| cli.metadata().token_text(t, true);
    let all = tokens(&data, &cli);
    let find = |s: &str| {
        let quoted = format!("\"{s}\"");
        *all.iter()
            .find(|t| text(t.2).as_deref() == Some(quoted.as_str()))
            .unwrap()
    };
    let (filtered, caught) = (find("filtered"), find("caught"));
    let mut other = data.clone();
    other[filtered.1..filtered.1 + 4].copy_from_slice(&caught.2.0.to_le_bytes());
    let p = functions("string", &other);
    assert_eq!(p.differences, 1, "{:?}", p.lines);
    let line = &p.lines[0];
    assert!(
        line.starts_with("Sample.Code::Exceptions(int32): contents differ"),
        "{line}"
    );
    assert!(
        line.ends_with("; names \"filtered\" | \"caught\")"),
        "{line}"
    );
}

#[test]
fn a_fields_data_is_data() {
    let data = std::fs::read(sample()).unwrap();
    let cli = CliImage::parse_bytes(&data).unwrap().unwrap();
    let field = cli
        .metadata()
        .tables()
        .iter::<FieldRVARow>()
        .next()
        .unwrap();
    let mut other = data.clone();
    // (In the file, `.text` is at 0x200; in memory, at 0x2000.)
    other[field.1.rva as usize - 0x2000 + 0x200] ^= 1;
    let p = part("data", "data", &other);
    assert_eq!(p.differences, 1, "{:?}", p.lines);
    assert!(p.lines[0].starts_with("<PrivateImplementationDetails>::"));
    let p = functions("data-functions", &other);
    assert_eq!(p.differences, 0, "{:?}", p.lines);
}

#[test]
fn damaged_metadata_never_panics() {
    let data = std::fs::read(sample()).unwrap();
    let cli = CliImage::parse_bytes(&data).unwrap().unwrap();
    // A token of no row: it can't be told what it names.
    let (_, place, _) = tokens(&data, &cli)[0];
    let mut other = data.clone();
    other[place..place + 4].copy_from_slice(&0x0AFF_FFFFu32.to_le_bytes());
    let p = functions("no-row", &other);
    let said = p.summary.join("\n");
    assert!(
        said.contains(" 1 where they refer to what only one image names"),
        "{said}"
    );
}
