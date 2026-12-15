//! The options of what the link does: exports, optimizations, the manifest,
//! link-time code generation.

use super::super::export::Export;
use super::super::problem::OptionProblem;
use super::super::values::{parse_number, warning_numbers, words};
use super::super::{Config, Manifest};
use super::given::Given;
use crate::diagnostic::{Code, Diagnostic};
use crate::options::LinkOption;

/// `/EXPORT`. (link.exe's LNK1161 and LNK1119 are fatal; LNK4051 for each
/// value with an extra delimiter; said in the exports pass.)
pub(super) fn export(c: &mut Config, given: &mut Given<'_>) {
    if let Some(v) = given.need() {
        if Export::extra_delimiter(&v) {
            c.unsaid.exports.push(Diagnostic::warning(
                Code::EXTRA_COMMA,
                "/EXPORT has a comma too many",
            ));
        }
        match Export::parse_spec(&v) {
            Ok(e) => c.exports.push(e),
            Err(e) => c.unsaid.exports.push(e),
        }
    }
}

/// `/OPT`. (`ICF`'s iterations: `ICF=n`, what follows ignored, or the next
/// word.)
pub(super) fn opt(c: &mut Config, given: &mut Given<'_>) {
    let words = words(given.need().as_deref());
    let mut words = words.iter().map(String::as_str).peekable();
    while let Some(p) = words.next() {
        match p {
            "ref" => c.opt_ref = Some(true),
            "noref" => c.opt_ref = Some(false),
            "icf" => {
                c.opt_icf = Some(true);
                if let Some(n) = words.peek().and_then(|w| parse_number(w)) {
                    c.icf_iterations = Some(n);
                    words.next();
                }
            }
            "noicf" => c.opt_icf = Some(false),
            "lbr" => c.opt_lbr = Some(true),
            "nolbr" => c.opt_lbr = Some(false),
            // Windows 98's alignment; nothing now.
            "win98" | "nowin98" => {}
            _ => match p.strip_prefix("icf=").and_then(parse_number) {
                Some(n) => {
                    c.opt_icf = Some(true);
                    c.icf_iterations = Some(n);
                    if words.next().is_some() {
                        given.extra();
                    }
                    return;
                }
                None => return given.bad(),
            },
        }
    }
}

/// `/FORCE`.
pub(super) fn force(c: &mut Config, given: &mut Given<'_>) {
    if given.value.is_none() {
        c.force_multiple = true;
        c.force_unresolved = true;
        return;
    }
    for word in words(given.value) {
        match word.as_str() {
            "multiple" => c.force_multiple = true,
            "unresolved" => c.force_unresolved = true,
            // (Not a plain /FORCE's: link.exe 14.52's.)
            "guardehcont" => c.force_guard_ehcont = true,
            "pgorepro" => given.push(OptionProblem::Ignored(given.text())),
            _ => return given.bad(),
        }
    }
}

/// `/MANIFEST`.
pub(super) fn manifest(c: &mut Config, given: &mut Given<'_>) {
    let value = given.value.map(str::to_ascii_lowercase);
    let Some(value) = value else {
        c.manifest = Manifest::SideBySide;
        return;
    };
    if value == "no" {
        c.manifest = Manifest::No;
        return;
    }
    let mut parts = value.split(',');
    if parts.next() != Some("embed") {
        return given.bad();
    }
    let mut id = None;
    for p in parts {
        let number = p.strip_prefix("id=").and_then(parse_number);
        match number.and_then(|n| u16::try_from(n).ok()) {
            Some(n) if id.is_none() => id = Some(n),
            _ => return given.bad(),
        }
    }
    c.manifest = Manifest::Embed { id };
}

/// `/WX`.
pub(super) fn warnings_as_errors(c: &mut Config, given: &mut Given<'_>) {
    match given.value {
        None => c.warnings_as_errors = Some(Vec::new()),
        Some(v) if v.eq_ignore_ascii_case("no") => c.warnings_as_errors = None,
        Some(_) => {
            if let Some(list) = warnings(given) {
                c.warnings_as_errors = Some(list);
            }
        }
    }
}

/// The warnings' numbers that the value lists.
pub(super) fn warnings(given: &mut Given<'_>) -> Option<Vec<Code>> {
    match warning_numbers(given.value.unwrap_or_default()) {
        Ok(list) => return Some(list),
        Err(true) => given.missing(),
        Err(false) => given.bad_number(),
    }
    None
}

/// `/LTCG`, and the options that imply it.
pub(super) fn ltcg(c: &mut Config, given: &mut Given<'_>) {
    let v = given.value.map(str::to_ascii_lowercase);
    // (`/LTCG`'s values; another, LNK1117.)
    let known = matches!(
        v.as_deref(),
        None | Some(
            "off"
                | "status"
                | "nostatus"
                | "incremental"
                | "pginstrument"
                | "pgoptimize"
                | "pgupdate"
        )
    );
    if given.option == LinkOption::Ltcg && !known {
        return given.bad();
    }
    c.ltcg = given.option != LinkOption::Ltcg || v.as_deref() != Some("off");
    // (Plain LTCG is done; incremental LTCG, PGO, and each object's
    // code by itself, as `OFF` has it, aren't yet.)
    let plain = given.option == LinkOption::Ltcg
        && matches!(v.as_deref(), None | Some("status" | "nostatus"));
    if !plain {
        c.unsaid.ltcg.push(given.text());
    }
}

/// The type library resource IDs `/TLBID` takes.
const TLB_IDS: std::ops::RangeInclusive<u32> = 1..=0xFFFF;

/// The thread counts `/CGTHREADS` takes.
const CODE_GENERATION_THREADS: std::ops::RangeInclusive<u32> = 1..=64;

/// The back end's threads when `/CGTHREADS` gives none it takes.
const DEFAULT_CODE_GENERATION_THREADS: u32 = 4;

/// Options otherwise ignored whose values link.exe checks; and
/// `/PDBPAGESIZE`.
pub(super) fn checked_number(c: &mut Config, given: &mut Given<'_>) {
    let (first, more) = given.first();
    let Some(n) = parse_number(first) else {
        return given.bad_number();
    };
    #[allow(clippy::cast_possible_truncation)]
    let truncated = n as u32;
    match given.option {
        LinkOption::TlbId if !TLB_IDS.contains(&truncated) => given.push(OptionProblem::warning(
            Code::BAD_TLB_ID,
            format!("/TLBID can't be {truncated}; using the default"),
        )),
        LinkOption::CgThreads if !CODE_GENERATION_THREADS.contains(&truncated) => {
            given.push(OptionProblem::warning(
                Code::BAD_THREAD_COUNT,
                format!(
                    "/CGTHREADS takes {} to {} threads, not {truncated}; using {DEFAULT_CODE_GENERATION_THREADS}",
                    CODE_GENERATION_THREADS.start(),
                    CODE_GENERATION_THREADS.end()
                ),
            ));
        }
        LinkOption::CgThreads => c.back_end_switches.push(format!("-cgthreads{truncated}")),
        LinkOption::PdbPageSize if !turbonop_pdb::msf::LINK_BLOCK_SIZES.contains(&truncated) => {
            return given.push(OptionProblem::error(
                Code::BAD_PDB_PAGE_SIZE,
                format!(
                    "/PDBPAGESIZE can't be 0x{truncated:08X}: choose 4096, 8192, 16384 or 32768"
                ),
            ));
        }
        LinkOption::PdbPageSize if more => given.extra(),
        LinkOption::PdbPageSize => {
            c.pdb_page_size = truncated;
            return;
        }
        _ => {}
    }
    given.push(OptionProblem::Ignored(given.text()));
}
