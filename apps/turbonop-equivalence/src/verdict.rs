//! Whether two links of the same inputs are equivalent: the image and the
//! PDB compared ([`turbonop_binary_diff::Options::equivalent`]), and what
//! the incremental linker is known to leave out allowed for.

use std::path::{Path, PathBuf};

use turbonop_binary_diff::{Options, Part, Report};

/// What the incremental linker is known to do differently from a full
/// link (leave out, or keep), allowed for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Omissions {
    /// Nothing: every difference is one.
    None,
    /// link.exe's, in an incremental link:
    /// - volatile metadata left out (the load configuration's pointer, its
    ///   base relocation, `__volatile_metadata` in the image and the PDB's
    ///   globals and publics);
    /// - the POGO debug entry left out (so its COFF groups);
    /// - once it has relinked: a new function's id record (LF_FUNC_ID,
    ///   LF_MFUNC_ID) left out of the PDB's IPI; an import no longer called
    ///   kept (its slot, thunk, and hint/name entry), or a whole DLL no
    ///   longer called (its descriptor and modules too); and the name of a
    ///   DLL's import address table terminator left where a new import's
    ///   slot now is;
    /// - with its DLLs reordered (a new import's DLL first): the import
    ///   descriptors' modules (whose library's `__NULL_IMPORT_DESCRIPTOR`
    ///   is the terminator, and so which module is which of a library's).
    LinkExe,
    /// turbonop-link's, in its incremental layout: type and id records
    /// nothing refers to kept (so that each keeps its index from one link
    /// to the next), and the strings they name in `/names`, only in the
    /// incremental PDB; its source lines (`LF_UDT_MOD_SRC_LINE`) left out
    /// for now, and so the strings only they name; its function table's
    /// pieces among the contributions (a full link, as link.exe, lists
    /// none: the table is sorted); and a DLL's imports in
    /// another order (its import address table's slots: their publics
    /// elsewhere in the same DLL's table). (A reference to such a record
    /// instead of the right one is still a difference: in the symbols or
    /// records that hold it.) The DLLs' order is not allowed to differ:
    /// the loader loads them in that order.
    TurbonopLink,
    /// turbonop-link's, and anything only in the incremental image: what
    /// an incremental link keeps that a full link with /OPT:REF leaves out
    /// (code and data a patch left unreferenced, and what goes with it).
    TurbonopLinkKept,
}

impl Omissions {
    pub fn parse(s: &str) -> Option<Omissions> {
        match s {
            "none" => Some(Omissions::None),
            "link.exe" | "link" => Some(Omissions::LinkExe),
            "turbonop-link" => Some(Omissions::TurbonopLink),
            "turbonop-link-kept" => Some(Omissions::TurbonopLinkKept),
            _ => None,
        }
    }

    /// Whether `line`, one of part `key`'s, is a difference this allows
    /// (see [`Context`]).
    fn allows(self, key: &str, line: &str, c: &Context) -> bool {
        match self {
            Omissions::None => return false,
            Omissions::TurbonopLinkKept
                if line.contains("only in b") || line.contains(" more times in b") =>
            {
                return true;
            }
            Omissions::TurbonopLink | Omissions::TurbonopLinkKept => {
                return (matches!(key, "types" | "ids") && line.starts_with("only in b: "))
                    || (key == "ids"
                        && line.starts_with("only in a: ")
                        && line.contains(" LF_UDT_MOD_SRC_LINE "))
                    || (key == "contributions" && function_table_piece_only_in_b(line))
                    || (key == "publics" && c.slots_moved.iter().any(|l| l == line))
                    // (`/names` strings matter through what refers to them,
                    // compared by name: checksums, file statics. Source
                    // lines, which name some, are left out for now.)
                    || (key == "names" && line.starts_with("string only in "));
            }
            Omissions::LinkExe => {}
        }
        let (kept, reordered) = (&c.functions, c.reordered);
        // (A kept DLL's: anything of its modules, descriptor, terminator,
        // or name.)
        let of_kept_dll = c.dlls.iter().any(|d| {
            let stem = d
                .strip_suffix(".dll")
                .or_else(|| d.strip_suffix(".DLL"))
                .unwrap_or(d);
            let only_b = line.contains("only in b") || line.contains(" more times in b");
            (only_b
                && (line.contains(&format!("Import:{d} ("))
                    || line.contains(&format!("[{d} ("))
                    || line.starts_with(&format!("{d} ("))
                    || line.contains(&format!(": {d} ("))
                    || line.contains(&format!("__IMPORT_DESCRIPTOR_{stem} "))
                    || line.contains(&format!("{stem}_NULL_THUNK_DATA"))
                    || line == format!("`string': \"{d}\": only in b")))
                || line == format!("{d} is only in b")
        });
        if of_kept_dll {
            return true;
        }
        // (An import descriptor's module: `X.dll (...lib)`.)
        let descriptor = |l: &str| {
            reordered
                && (l.contains("#0xc0300040.00000000.0x14")
                    || l.contains("__IMPORT_DESCRIPTOR_")
                    || l.contains("__NULL_IMPORT_DESCRIPTOR")
                    || (l
                        .split_once(".dll (")
                        .is_some_and(|(m, _)| !m.contains(' '))
                        && (l.contains(": symbol only in ") || l.contains(" more times in "))
                        && (l.contains(" S_COMPILE2 ") || l.contains(" S_OBJNAME "))))
        };
        if matches!(key, "contributions" | "symbols" | "publics") && descriptor(line) {
            return true;
        }
        let kept_name = |name: &str| {
            kept.iter().any(|f| {
                name == f
                    || name.strip_prefix("__imp_") == Some(f.as_str())
                    || name
                        .strip_prefix("`string': \"")
                        .and_then(|n| n.strip_suffix('"'))
                        == Some(f.as_str())
            })
        };
        match key {
            "relocations" => {
                line.starts_with("[PE Directory] Load Config+0x100 (type 10): 1 | 0")
                    || one_relocation_fewer(line)
            }
            "loadconfig" => {
                line.starts_with("VolatileMetadataPointer:") && line.ends_with("| 0x0 (0)")
            }
            "debug" => line
                .strip_prefix("entries: ")
                .and_then(|e| e.split_once(" | "))
                .is_some_and(|(a, b)| a.replace(", POGO", "") == b),
            "coffgroups" => line == "only a has them",
            "imports" => imported_only_in_b(line).is_some(),
            "functions" | "data" => {
                line == "__volatile_metadata: only in a"
                    || (line.starts_with("folded in b only: __imp_")
                        && line.contains("_NULL_THUNK_DATA"))
                    || line.contains("_NULL_THUNK_DATA: size ")
                    || line.strip_suffix(": only in b").is_some_and(kept_name)
            }
            "ids" => {
                line.starts_with("only in a: ")
                    && (line.contains(" LF_FUNC_ID ") || line.contains(" LF_MFUNC_ID "))
            }
            // (A kept import's in the PDB: its import module's
            // contributions and symbols, only in the incremental one.)
            "contributions" => {
                !kept.is_empty()
                    && (line.starts_with("contribution only in b: [Import:")
                        || (line.starts_with("contribution ")
                            && line.contains(" more times in b: [Import:")))
            }
            "symbols" => {
                !kept.is_empty()
                    && line.starts_with("Import:")
                    && (line.contains(": symbol only in b: ")
                        || line.contains(" more times in b: "))
            }
            "globals" => line.contains("__volatile_metadata"),
            "publics" => {
                line.contains("__volatile_metadata")
                    || line.contains("_NULL_THUNK_DATA at ")
                    || line
                        .strip_prefix("public only in b: ")
                        .and_then(|l| l.split_once(" at "))
                        .is_some_and(|(name, _)| kept_name(name))
            }
            _ => false,
        }
    }
}

/// Whether a contributions' line is of one only in b that can be an
/// object's `.pdata`: read-only data aligned to 4, of whole 12-byte entries.
fn function_table_piece_only_in_b(l: &str) -> bool {
    let only = l.starts_with("contribution only in b: ") || l.contains(" more times in b: ");
    let field = |name: &str| {
        let (_, rest) = l.rsplit_once(name)?;
        let digits = rest.split(' ').next()?.strip_prefix("0x")?;
        u32::from_str_radix(digits, 16).ok()
    };
    // (A COMDAT or not.)
    let data = matches!(field(" chars "), Some(0x4030_0040 | 0x4030_1040));
    only && data && field(" size ").is_some_and(|n| n != 0 && n % 12 == 0)
}

/// `N relocations in P pages | N-1 in Q`.
fn one_relocation_fewer(l: &str) -> bool {
    let Some((a, b)) = l.split_once(" | ") else {
        return false;
    };
    let n = |s: &str| s.split(' ').next().and_then(|n| n.parse::<u64>().ok());
    a.contains(" relocations in ") && matches!((n(a), n(b)), (Some(x), Some(y)) if y + 1 == x)
}

/// The function of `DLL: F (hint N) only in b`.
fn imported_only_in_b(l: &str) -> Option<&str> {
    let (_, rest) = l.split_once(": ")?;
    let rest = rest.strip_suffix(" only in b")?;
    Some(rest.split_once(" (hint ").map_or(rest, |(f, _)| f))
}

/// One comparison's result: whether equivalent, and if not, the report.
pub struct Verdict {
    pub equivalent: bool,
    /// The reports' text, those that found more than the omissions.
    pub text: String,
}

/// The PDB beside `image`, if there is one.
pub fn pdb_of(image: &Path) -> Option<PathBuf> {
    let p = image.with_extension("pdb");
    p.exists().then_some(p)
}

fn options(a: &Path, b: &Path, debug: [Option<PathBuf>; 2]) -> Options {
    Options {
        a: a.to_path_buf(),
        b: b.to_path_buf(),
        debug,
        map: [None, None],
        rows: usize::MAX,
        only: None,
        equivalent: true,
    }
}

/// What the image report says the incremental linker kept or reordered,
/// for judging both reports.
#[derive(Default)]
struct Context {
    /// The functions imported only by the incremental image (by name).
    functions: Vec<String>,
    /// The DLLs only the incremental image imports.
    dlls: Vec<String>,
    /// Whether its DLLs are in another order.
    reordered: bool,
    /// The PDB publics' lines of import address table slots in another
    /// place in the same DLL's table: a public only in one at the same
    /// place but for the offset as the other's.
    slots_moved: Vec<String>,
}

impl Context {
    fn of(image: &Report, pdb: Option<&Report>) -> Context {
        let imports = || image.parts.iter().filter(|p| p.key == "imports");
        let dlls: Vec<String> = imports()
            .flat_map(|p| &p.lines)
            .filter_map(|l| l.strip_suffix(" is only in b"))
            .map(str::to_owned)
            .collect();
        let mut functions = kept_imports(image);
        // (A kept DLL's functions: the publics of its import module, only
        // in the incremental PDB.)
        for p in pdb
            .iter()
            .flat_map(|r| &r.parts)
            .filter(|p| p.key == "publics")
        {
            for l in &p.lines {
                if let Some((name, at)) = l
                    .strip_prefix("public only in b: ")
                    .and_then(|l| l.split_once(" at "))
                    && dlls
                        .iter()
                        .any(|d| at.starts_with(&format!("[Import:{d} (")))
                {
                    functions.push(name.strip_prefix("__imp_").unwrap_or(name).to_owned());
                }
            }
        }
        Context {
            functions,
            dlls,
            reordered: reordered(image),
            slots_moved: pdb.map(slots_moved).unwrap_or_default(),
        }
    }
}

/// The publics' lines (see [`Context::slots_moved`]) of `__imp_` names
/// only in a at one place and only in b at the same place but for its
/// offset (`at [contribution]+offset`): the same DLL's table.
fn slots_moved(pdb: &Report) -> Vec<String> {
    let lines: Vec<&String> = pdb
        .parts
        .iter()
        .filter(|p| p.key == "publics")
        .flat_map(|p| &p.lines)
        .collect();
    // (A line's name and its place without the offset.)
    let parse = |l: &str, side: &str| -> Option<(String, String)> {
        let (name, at) = l
            .strip_prefix(&format!("public only in {side}: "))?
            .split_once(" at ")?;
        if !name.starts_with("__imp_") {
            return None;
        }
        let place = at.rsplit_once("]+").map_or(at, |(p, _)| p);
        Some((name.to_owned(), place.to_owned()))
    };
    let a: Vec<((String, String), &String)> = lines
        .iter()
        .filter_map(|l| Some((parse(l, "a")?, *l)))
        .collect();
    let b: Vec<((String, String), &String)> = lines
        .iter()
        .filter_map(|l| Some((parse(l, "b")?, *l)))
        .collect();
    let mut out = Vec::new();
    for (k, la) in &a {
        if let Some((_, lb)) = b.iter().find(|(kb, _)| kb == k) {
            out.push((*la).clone());
            out.push((*lb).clone());
        }
    }
    out
}

/// Whether the image report notes its DLLs in another order.
fn reordered(report: &Report) -> bool {
    report
        .parts
        .iter()
        .filter(|p| p.key == "imports")
        .any(|p| p.summary.iter().any(|l| l.starts_with("DLLs: ")))
}

/// The imports only the incremental image has (see [`Omissions::LinkExe`]).
fn kept_imports(report: &Report) -> Vec<String> {
    report
        .parts
        .iter()
        .filter(|p| p.key == "imports")
        .flat_map(|p| p.lines.iter().filter_map(|l| imported_only_in_b(l)))
        .map(str::to_owned)
        .collect()
}

/// Whether `report` finds more than `omit` allows: in each part, its
/// differences more than the lines it allows. Every line is kept: see
/// [`compare`].
fn differs(report: &Report, omit: Omissions, c: &Context) -> bool {
    report
        .parts
        .iter()
        .any(|p: &Part| p.differences > p.lines.iter().filter(|l| omit.allows(p.key, l, c)).count())
}

/// Compares the full link `a` with the incremental `b` (images, and their
/// PDBs if each has one).
pub fn compare(a: &Path, b: &Path, omit: Omissions) -> Result<Verdict, String> {
    let pdbs = [pdb_of(a), pdb_of(b)];
    let mut text = String::new();
    let mut equivalent = true;
    // (Every line kept, to judge them all.)
    let oi = options(a, b, pdbs.clone());
    let image = turbonop_binary_diff::compare(&oi, turbonop_macho::SliceChoice::default())?;
    let pdb = match &pdbs {
        [Some(pa), Some(pb)] => {
            let o = options(pa, pb, [None, None]);
            let r = turbonop_binary_diff::compare(&o, turbonop_macho::SliceChoice::default())?;
            Some((o, r))
        }
        _ => None,
    };
    let c = Context::of(&image, pdb.as_ref().map(|(_, r)| r));
    // (turbonop-link's DLLs in the full link's order: the loader loads
    // them so. link.exe's incremental links may reorder them.)
    let order_matters = matches!(omit, Omissions::TurbonopLink | Omissions::TurbonopLinkKept);
    if differs(&image, omit, &c) || (order_matters && c.reordered) {
        equivalent = false;
        text.push_str(&image.text(a, b));
    }
    if let Some((o, r)) = &pdb
        && differs(r, omit, &c)
    {
        equivalent = false;
        text.push_str(&r.text(&o.a, &o.b));
    }
    Ok(Verdict { equivalent, text })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What only a full link's PDB has (types' source lines), and only an
    /// incremental one's (the function table's pieces): allowed, and no
    /// more than that.
    #[test]
    fn turbonop_links_omissions_are_allowed() {
        let allowed =
            |key: &str, line: &str| Omissions::TurbonopLink.allows(key, line, &Context::default());
        let line = "LF_UDT_MOD_SRC_LINE LF_STRUCTURE S at a.h:1 (module 1)";
        assert!(allowed("ids", &format!("only in a: 0x10e9 {line}")));
        assert!(!allowed("ids", "only in a: 0x10e9 LF_FUNC_ID f"));
        let piece = |how: &str, size: u32, chars: &str| {
            format!("contribution {how}: [a.obj]+0x0 size {size:#x} chars {chars} data crc 0x1")
        };
        for (how, size, chars, is_allowed) in [
            ("only in b", 12, "0x40301040", true),
            ("2 more times in b", 36, "0x40300040", true),
            ("only in a", 12, "0x40301040", false),
            ("only in b", 16, "0x40301040", false),
            ("only in b", 12, "0x60501020", false),
        ] {
            let line = piece(how, size, chars);
            assert_eq!(allowed("contributions", &line), is_allowed, "{line}");
        }
    }
}
