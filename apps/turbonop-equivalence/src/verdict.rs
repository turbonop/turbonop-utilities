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
    ///   kept (its slot, thunk, and hint/name entry); and the name of a
    ///   DLL's import address table terminator left where a new import's
    ///   slot now is;
    /// - with its DLLs reordered (a new import's DLL first): the import
    ///   descriptors' modules (whose library's `__NULL_IMPORT_DESCRIPTOR`
    ///   is the terminator, and so which module is which of a library's).
    LinkExe,
}

impl Omissions {
    pub fn parse(s: &str) -> Option<Omissions> {
        match s {
            "none" => Some(Omissions::None),
            "link.exe" | "link" => Some(Omissions::LinkExe),
            _ => None,
        }
    }

    /// Whether `line`, one of part `key`'s, is a difference this allows;
    /// `kept` the imports only the incremental image has, `reordered`
    /// whether its DLLs are in another order.
    fn allows(self, key: &str, line: &str, kept: &[String], reordered: bool) -> bool {
        if self == Omissions::None {
            return false;
        }
        // (An import descriptor's module: `X.dll (...lib)`.)
        let descriptor = |l: &str| {
            reordered
                && (l.contains("#0xc0300040.00000000.0x14")
                    || l.contains("__IMPORT_DESCRIPTOR_")
                    || l.contains("__NULL_IMPORT_DESCRIPTOR")
                    || (l.split_once(".dll (").is_some_and(|(m, _)| !m.contains(' '))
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
                    || name.strip_prefix("`string': \"").and_then(|n| n.strip_suffix('"')) == Some(f.as_str())
            })
        };
        match key {
            "relocations" => {
                line.starts_with("[PE Directory] Load Config+0x100 (type 10): 1 | 0")
                    || one_relocation_fewer(line)
            }
            "loadconfig" => line.starts_with("VolatileMetadataPointer:") && line.ends_with("| 0x0 (0)"),
            "debug" => line
                .strip_prefix("entries: ")
                .and_then(|e| e.split_once(" | "))
                .is_some_and(|(a, b)| a.replace(", POGO", "") == b),
            "coffgroups" => line == "only a has them",
            "imports" => imported_only_in_b(line).is_some(),
            "functions" => {
                line == "__volatile_metadata: only in a"
                    || (line.starts_with("folded in b only: __imp_") && line.contains("_NULL_THUNK_DATA"))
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
                        || (line.starts_with("contribution ") && line.contains(" more times in b: [Import:")))
            }
            "symbols" => {
                !kept.is_empty()
                    && line.starts_with("Import:")
                    && (line.contains(": symbol only in b: ") || line.contains(" more times in b: "))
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
/// differences more than the lines it allows (`kept`: the imports only
/// the incremental image has). Every line is kept: see [`compare`].
fn differs(report: &Report, omit: Omissions, kept: &[String], reordered: bool) -> bool {
    report.parts.iter().any(|p: &Part| {
        p.differences
            > p.lines
                .iter()
                .filter(|l| omit.allows(p.key, l, kept, reordered))
                .count()
    })
}

/// Compares the full link `a` with the incremental `b` (images, and their
/// PDBs if each has one).
pub fn compare(a: &Path, b: &Path, omit: Omissions) -> Result<Verdict, String> {
    let pdbs = [pdb_of(a), pdb_of(b)];
    let mut text = String::new();
    let mut equivalent = true;
    // (Every line kept, to judge them all.)
    let o = options(a, b, pdbs.clone());
    let r = turbonop_binary_diff::compare(&o, turbonop_macho::SliceChoice::default())?;
    let (kept, moved) = (kept_imports(&r), reordered(&r));
    if differs(&r, omit, &kept, moved) {
        equivalent = false;
        text.push_str(&r.text(&o));
    }
    if let [Some(pa), Some(pb)] = pdbs {
        let o = options(&pa, &pb, [None, None]);
        let r = turbonop_binary_diff::compare(&o, turbonop_macho::SliceChoice::default())?;
        if differs(&r, omit, &kept, moved) {
            equivalent = false;
            text.push_str(&r.text(&o));
        }
    }
    Ok(Verdict { equivalent, text })
}
