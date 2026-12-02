//! `turbolib verify`: whether a rewritten static library is equivalent to
//! the original, read from the two libraries alone.
//!
//! The rewritten library may differ from the original only as turbolib's
//! folding does (see `docs/turbolib.md`, "How it works"): COMDAT units move
//! out of original members into synthesized members, the symbols they
//! defined become alias weak externals whose default is [`alias_default`]
//! (or undefined, under `--pull=relaxed`), and each member that gave units away refers to the anchor of each
//! synthesized member holding them. What is checked:
//!
//! - **Members.** Every original member is still there, under its name,
//!   in the same relative order. Every added member is a synthesized one:
//!   a COFF object that defines an anchor (a symbol whose name starts with
//!   [`member::RENAMED`], or a precompiled-types member's [`PCH_SYMBOL`],
//!   and that names no original symbol), wherever it is placed.
//! - **Passed-through members** (import objects, `/GL` objects, anything
//!   unrecognized) are byte-identical.
//! - **Definitions.** Every external the original defines is still
//!   defined by some member, with the same kind (code, data, ...; COMDAT
//!   selection). A weak external doesn't count. The only new definitions
//!   are anchors.
//! - **Each original member**, against itself: its directives, its
//!   sections outside COMDATs (except debug sections, side tables, and
//!   `.chks64`), and its environment are unchanged; each COMDAT it keeps is
//!   unchanged; each it lost was foldable (not `NODUPLICATES`) and is held,
//!   in its environment, by a synthesized member whose anchor the member
//!   refers to. Each symbol it defined is still defined, or (moved) now an
//!   alias weak external whose default is [`alias_default`] and that a
//!   synthesized member it anchors defines, or undefined and defined
//!   elsewhere. Its undefined symbols are the original's
//!   plus the moved ones and anchors; its weak externals the original's
//!   plus the moved ones. Its side-table entries (`/guard` tables,
//!   `.sxdata`, `.voltbl`) are each still its own or a synthesized
//!   member's it refers to.
//! - **Synthesized members.** Every COMDAT one holds is identical
//!   (fingerprints, see [`member`]) to a copy some original member held in
//!   the same environment, and no COMDAT is in two synthesized members.
//!   Each symbol a synthesized member refers to is one the original
//!   library defines or refers to.
//! - **The archive index**, of both libraries: it names every external
//!   definition and alias weak external (as `lib.exe` indexes them), each
//!   name sending to the first member in archive order that has it, and the
//!   two linker members agree. A synthesized member's names other than its
//!   anchors may go unlisted (as under `--pull=preserve`, so the index
//!   names the original definers), and [`LEGACY_ALIAS_DEFAULT`] is never
//!   listed. Under
//!   `--pull=preserve`, every symbol of the original's index sends to the
//!   same member as in the original, whatever that member does when it is
//!   loaded (the engine keeps each moved name defined in its member, as an
//!   alias, so that nothing about which members a link loads changes).
//!   Nothing here follows references: that a link loads the same members
//!   in the same order is what `tools/turbolib/loads` measures.
//!
//! - **Libraries folded before** ([`LEGACY_ALIAS_DEFAULT`]): a library an
//!   earlier turbolib folded is accepted in its own form (every alias's
//!   default [`LEGACY_ALIAS_DEFAULT`]), and, folded again, in the new form:
//!   the input members' records of the old default become undefined
//!   references to [`alias_default`]. A library with aliases of both
//!   defaults fails: link.exe refuses two weak externals of one name with
//!   different defaults (LNK1227).
//!
//! - **Types** (under [`Depth::Full`](crate::Depth::Full)): each original
//!   member whose type records changed (shared types) reads the same
//!   through them: every `.debug$S` it keeps names the same records, by
//!   structure, through whatever PCH object it names, as before (see
//!   [`types`]). Its original may name a PCH object outside the library
//!   (`--pch`), which [`verify_with`] is given.
//!
//! What it can't prove: anything else about debug information (see
//! `compare-images`), and anything a linker does beyond loading members
//! by the index and choosing among COMDAT copies, which the plan's spikes
//! measured.

pub mod index;
pub mod member;
pub mod pch;
mod types;

/// The default of the alias weak externals that keep moved symbols defined
/// in their original members (as `turbonop_fold::coff::rewrite::alias_default`
/// writes it): `__ImageBase` (`___ImageBase` for x86), which both linkers
/// define in every image, so that no member defines it.
pub fn alias_default(machine: Machine) -> &'static [u8] {
    if machine == Machine::I386 {
        b"___ImageBase"
    } else {
        b"__ImageBase"
    }
}

/// The aliases' default in libraries an earlier turbolib folded: each
/// synthesized member defined it, as the absolute 0 (which made `lib.exe`
/// warn LNK4006 combining them). The index never lists it.
pub const LEGACY_ALIAS_DEFAULT: &[u8] = b"__turbolib$alias";

/// Whether `name` is an alias default, of either form.
fn is_alias_default(name: &[u8], machine: Machine) -> bool {
    name == alias_default(machine) || name == LEGACY_ALIAS_DEFAULT
}

/// Whether the rewritten member's weak external `r` is the original's `o`:
/// the same, or an alias of a library folded before whose default is now
/// in the new form.
fn same_weak(o: &member::Weak<'_>, r: &member::Weak<'_>, machine: Machine) -> bool {
    o == r
        || (o.name == r.name
            && o.search == r.search
            && o.search == turbonop_coff::weak_search::ALIAS
            && o.alternate == LEGACY_ALIAS_DEFAULT
            && r.alternate == alias_default(machine))
}

/// The start of a precompiled-types member's symbol (`--precomp=library`),
/// which the members that share its types refer to as they do to anchors.
pub const PCH_SYMBOL: &[u8] = b"__@@_PchSym_turbolib_";

use turbonop_coff::{ComdatSelection, Machine};

use std::borrow::Cow;

use turbonop_archive::Archive;
use turbonop_hash::{Map, Set};

use crate::hash::H128;
use crate::report::{Report, show};
use crate::shard::Sharded;
use crate::{Fold, Options, Pull};
use index::Index;
use member::{Body, Class, Coff, Kind, RENAMED, canonical, starts_with_ignore_case};

/// How [`member`] reads members for a check of `options`.
fn reading<'s>(options: &Options<'s>) -> member::Reading<'s> {
    member::Reading {
        sections: options.sections,
        structural: options.locals,
        contents: options.contents(),
        largest_as_any: options.moved_names == turbonop_fold::MovedNames::Copies,
    }
}

/// One member of a library.
struct Member<'a> {
    name: Cow<'a, [u8]>,
    offset: u64,
    data: &'a [u8],
    body: Body<'a>,
}

/// A library, read.
struct Library<'a> {
    members: Vec<Member<'a>>,
    index: Index<'a>,
    /// Each member's position, by its header's offset.
    by_offset: Map<u64, usize>,
}

impl<'a> Library<'a> {
    /// Reads `files`, each on a core (the largest first), with `archive`'s
    /// index.
    fn read(archive: &Archive<'a>, files: Files<'a>, reading: member::Reading<'_>) -> Self {
        Library::read_with(index::read(archive), files, reading)
    }

    /// Reads `files`, each on a core (the largest first), with `index`.
    fn read_with(index: Index<'a>, files: Files<'a>, reading: member::Reading<'_>) -> Self {
        let bodies = turbonop_par::map_costed(
            files.len(),
            |i| files[i].2.len() as u64,
            |i| member::read_as(files[i].2, reading),
        );
        let members: Vec<Member<'a>> = files
            .into_iter()
            .zip(bodies)
            .map(|((name, offset, data), body)| Member {
                name,
                offset,
                data,
                body,
            })
            .collect();
        let by_offset = members
            .iter()
            .enumerate()
            .map(|(i, m)| (m.offset, i))
            .collect();
        Library {
            members,
            index,
            by_offset,
        }
    }

    fn name(&self, i: usize) -> String {
        format!("{} (member {i})", show(&self.members[i].name))
    }
}

/// A library's members: name, header offset, data.
type Files<'a> = Vec<(Cow<'a, [u8]>, u64, &'a [u8])>;

fn open<'a>(data: &'a [u8], what: &str) -> Result<(Archive<'a>, Files<'a>), String> {
    if !Archive::is_archive(data) {
        return Err(format!("{what}: not an archive"));
    }
    let archive = Archive::parse(data).map_err(|e| format!("{what}: {e}"))?;
    if archive.is_thin() {
        return Err(format!("{what}: a thin archive (not read)"));
    }
    let files = archive
        .files()
        .map(|m| (m.name, m.header_offset, m.data))
        .collect();
    Ok((archive, files))
}

/// Checks that `rewritten` is equivalent to `original` (see the module's
/// documentation), reading every member on every core.
pub fn verify(original: &[u8], rewritten: &[u8], options: &Options) -> Result<Report, String> {
    verify_with(original, rewritten, options, &[])
}

/// [`verify`], with the PCH objects outside the library that folding was
/// given (`--pch`): `pch_files`, each an object or an archive of them.
/// Under [`Depth::Full`](crate::Depth::Full), the members whose types
/// changed are read through them (see [`types`]).
pub fn verify_with(
    original: &[u8],
    rewritten: &[u8],
    options: &Options,
    pch_files: &[&[u8]],
) -> Result<Report, String> {
    let (oa, of) = open(original, "the original library")?;
    let o = Read(Library::read(&oa, of, reading(options)));
    let r = read_rewritten(rewritten, options)?;
    Ok(compare_with(&o, &r, options, pch_files))
}

/// One member of a library laid out but not written: its name, its
/// header's offset, and its bytes.
pub type LaidOut<'a> = (Cow<'a, [u8]>, u64, &'a [u8]);

/// [`verify`], with the original library as a writer laid it out, never
/// written in one piece: `head` is its start (the signature, the linker
/// members, and the long names, as `turbonop_archive::coff::Layout::head`
/// gives it), and `members` each member's name, header offset, and bytes.
/// turbolib's own check of what it wrote, against the library it would
/// have written without folding.
pub fn verify_laid_out(
    head: &[u8],
    members: Vec<LaidOut<'_>>,
    rewritten: &[u8],
    options: &Options,
) -> Result<Report, String> {
    let o = read_laid_out(head, members, options)?;
    let r = read_rewritten(rewritten, options)?;
    Ok(compare(&o, &r, options))
}

/// A library read for a check: each member's names, units, and
/// fingerprints, borrowed from its bytes. [`verify_laid_out`] in steps,
/// for a caller that reads the original while it writes the rewritten
/// library.
pub struct Read<'a>(Library<'a>);

/// The original library, as for [`verify_laid_out`], read.
pub fn read_laid_out<'a>(
    head: &'a [u8],
    members: Vec<LaidOut<'a>>,
    options: &Options,
) -> Result<Read<'a>, String> {
    let (oa, _) = open(head, "the original library")?;
    Ok(Read(Library::read(&oa, members, reading(options))))
}

/// The original library, as for [`read_laid_out`], but never laid out as
/// one archive (it may be larger than an archive can be, past 4 GiB): each
/// member's name and bytes, in archive order; and its index, each name with
/// the member (its position) it is listed for, in the first linker
/// member's order (`ec`: the library has an `/<ECSYMBOLS>/` too, whose
/// names aren't among them). The second linker member is taken to be the
/// same names sorted, as a writer makes it. Each member's position stands
/// for its header's offset, which nothing compares across libraries.
pub fn read_unlaid<'a>(
    members: Vec<(Cow<'a, [u8]>, &'a [u8])>,
    index: Vec<(&'a [u8], usize)>,
    ec: bool,
    options: &Options,
) -> Read<'a> {
    let first: Vec<(&'a [u8], u64)> = index.into_iter().map(|(n, m)| (n, m as u64)).collect();
    let mut second = first.clone();
    second.sort_by(|a, b| a.0.cmp(b.0));
    let index = Index {
        first,
        second: Some(second),
        ec,
        damaged: false,
    };
    let files = members
        .into_iter()
        .enumerate()
        .map(|(i, (name, data))| (name, i as u64, data))
        .collect();
    Read(Library::read_with(index, files, reading(options)))
}

/// The rewritten library, read.
pub fn read_rewritten<'a>(rewritten: &'a [u8], options: &Options) -> Result<Read<'a>, String> {
    let (ra, rf) = open(rewritten, "the rewritten library")?;
    Ok(Read(Library::read(&ra, rf, reading(options))))
}

/// Checks that `rewritten` is equivalent to `original` (both read with
/// `options`).
pub fn compare(original: &Read<'_>, rewritten: &Read<'_>, options: &Options) -> Report {
    compare_with(original, rewritten, options, &[])
}

/// [`compare`], with the PCH objects outside the library (as for
/// [`verify_with`]).
pub fn compare_with(
    original: &Read<'_>,
    rewritten: &Read<'_>,
    options: &Options,
    pch_files: &[&[u8]],
) -> Report {
    check(&original.0, &rewritten.0, options, pch_files)
}

/// The pairing of the two libraries' members.
struct Pairing {
    /// For each original member, its rewritten counterpart.
    of_original: Vec<Option<usize>>,
    /// For each rewritten member, its original counterpart.
    of_rewritten: Vec<Option<usize>>,
}

/// Pairs each original member with the next rewritten member of its name,
/// in order: the original's names must be a subsequence of the
/// rewritten's.
fn pair(o: &Library<'_>, r: &Library<'_>) -> Pairing {
    let mut p = Pairing {
        of_original: vec![None; o.members.len()],
        of_rewritten: vec![None; r.members.len()],
    };
    let mut next = 0;
    for (i, m) in o.members.iter().enumerate() {
        if let Some(k) = r.members[next..].iter().position(|x| x.name == m.name) {
            p.of_original[i] = Some(next + k);
            p.of_rewritten[next + k] = Some(i);
            next += k + 1;
        }
    }
    p
}

/// The names each member puts in the archive index, by member: a COFF
/// object's external definitions; an import object's symbols; and, for
/// a member that isn't read, the names `original_index` gives its
/// counterpart.
fn indexed<'s>(
    lib: &'s Library<'_>,
    counterpart: impl Fn(usize) -> Option<usize>,
    original: &'s Library<'_>,
) -> Vec<Indexed<'s>> {
    // The original index's names, by member.
    let mut by_member: Vec<Vec<&[u8]>> = vec![Vec::new(); original.members.len()];
    for &(name, offset) in original.index.entries() {
        if let Some(&i) = original.by_offset.get(&offset) {
            by_member[i].push(name);
        }
    }
    lib.members
        .iter()
        .enumerate()
        .map(|(i, m)| match &m.body {
            Body::Coff(c) => c
                .definitions
                .iter()
                .filter(|d| *d.name != *LEGACY_ALIAS_DEFAULT)
                .map(|d| (Cow::Borrowed(d.name), d.kind))
                .collect(),
            Body::Import(names) => names
                .iter()
                .map(|n| {
                    (
                        Cow::Borrowed(&**n),
                        Kind {
                            class: Class::Import,
                            selection: ComdatSelection(0),
                        },
                    )
                })
                .collect(),
            Body::Ltcg | Body::Other(_) => counterpart(i)
                .map(|k| {
                    by_member[k]
                        .iter()
                        .map(|n| {
                            (
                                Cow::Borrowed(*n),
                                Kind {
                                    class: Class::Indexed,
                                    selection: ComdatSelection(0),
                                },
                            )
                        })
                        .collect()
                })
                .unwrap_or_default(),
        })
        .collect()
}

/// A unit's key by name under `--fold=select-any`: its canonical leader
/// name, selection, and environment.
fn name_key(u: &member::Unit, environment: u128) -> u128 {
    let mut h = H128::new();
    h.bytes(canonical(u.leader));
    h.u64(u64::from(u.selection.0));
    h.u128(environment);
    h.finish()
}

/// The names a member puts in the index, with their kinds.
type Indexed<'s> = Vec<(Cow<'s, [u8]>, Kind)>;

/// Each name's definitions in a library: (member, kind), in member order.
type Definitions<'s> = Sharded<&'s [u8], Vec<(usize, Kind)>>;

fn definitions<'s>(indexed: &'s [Indexed<'s>]) -> Definitions<'s> {
    Sharded::build(
        indexed,
        |i, list, out| out.extend(list.iter().map(|(n, k)| (&**n, (i, *k)))),
        |m: &mut Map<&'s [u8], Vec<(usize, Kind)>>, name, d| m.entry(name).or_default().push(d),
    )
}

/// What the whole libraries say, for the members' checks.
struct Facts<'s> {
    /// Every name the rewritten library defines, with its definers.
    defined: &'s Definitions<'s>,
    /// The synthesized members that define each anchor.
    anchor_of: Map<&'s [u8], usize>,
    /// The synthesized members holding each unit key (and its leader).
    holders: Map<u128, (&'s [u8], Vec<usize>)>,
    /// Under select-any, the synthesized members holding a copy of each
    /// name key, with the copy's size and checksum.
    by_name: Map<u128, Vec<(usize, u32, u32)>>,
    options: Options<'s>,
    /// Every original unit key.
    original_units: Sharded<u128, ()>,
    /// Every name an original member defines or refers to.
    original_names: Sharded<&'s [u8], ()>,
    /// The synthesized members that define each name.
    synthesized_definitions: Map<&'s [u8], Vec<usize>>,
    /// turbolib's precompiled-types members in the rewritten library that
    /// hold types alone (they define their PCH symbols and nothing else,
    /// and have no side effects, so loading one resolves no other name),
    /// by their PCH symbols.
    types_members: Map<&'s [u8], usize>,
    /// Each synthesized member's references (undefined and weak) but those
    /// to renamed copies, PCH symbols, and anchors: under preserve, each
    /// is a name every member anchoring it had.
    foreign: Map<usize, Vec<&'s [u8]>>,
}

/// Findings made in parallel, to be reported in a fixed order: (the
/// name they are about, category, example).
type Findings = Vec<(Vec<u8>, &'static str, String)>;

fn report_sorted(mut findings: Findings, report: &mut Report) {
    findings.sort();
    for (_, category, example) in findings {
        report.fail(category, || example);
    }
}

fn check(o: &Library<'_>, r: &Library<'_>, options: &Options, pch_files: &[&[u8]]) -> Report {
    let mut report = Report::new();
    if !options.contents() {
        report.unchecked(
            "contents of COMDATs and of sections outside them (verify=links: their names, characteristics, sizes, and recorded checksums compared, not their bytes or relocations)",
            || "every COFF member's".into(),
        );
    }
    report.checked("original members", o.members.len() as u64);
    report.checked("rewritten members", r.members.len() as u64);
    for (lib, which) in [(o, "original"), (r, "rewritten")] {
        if lib.index.ec {
            report.unchecked("ARM64EC symbol tables (/<ECSYMBOLS>/)", || {
                format!("the {which} library has one")
            });
        }
        if lib.index.damaged {
            report.fail("archive indexes that can't be read in full", || {
                format!("the {which} library's")
            });
        }
    }
    let p = pair(o, r);
    let oi = indexed(o, Some, o);
    let ri = indexed(r, |j| p.of_rewritten[j], o);
    let (o_defs, r_defs) = turbonop_par::join(|| definitions(&oi), || definitions(&ri));
    report.checked("names the original defines", o_defs.len() as u64);

    // Members: missing, out of order, added.
    let added: Vec<usize> = (0..r.members.len())
        .filter(|&j| p.of_rewritten[j].is_none())
        .collect();
    let added_names: Set<&[u8]> = added.iter().map(|&j| &*r.members[j].name).collect();
    for (i, m) in o.members.iter().enumerate() {
        if p.of_original[i].is_none() {
            if added_names.contains(&*m.name) {
                report.fail("original members out of order", || o.name(i));
            } else {
                report.fail("original members missing", || o.name(i));
            }
        }
    }
    // (A precompiled-types member's symbol, under --precomp=library, is
    // one too: each member that shares its types refers to it.)
    let is_anchor = |name: &[u8]| {
        (name.starts_with(RENAMED) || name.starts_with(PCH_SYMBOL))
            && name != LEGACY_ALIAS_DEFAULT
            && !o_defs.contains(&canonical(name))
    };
    // turbolib's state (`previous=`): an object that defines and refers
    // to nothing, and so is never listed in the index or loaded.
    let is_state = |j: usize| {
        r.members[j].name.starts_with(b"turbolib-state-")
            && r.members[j].body.coff().is_some_and(|c| {
                c.definitions.is_empty()
                    && c.undefined.is_empty()
                    && c.weak.is_empty()
                    && c.directives.is_empty()
                    && !c.side_effects
            })
    };
    let mut synthesized = Vec::new();
    let mut states = 0;
    for &j in &added {
        let anchored = r.members[j]
            .body
            .coff()
            .is_some_and(|c| c.definitions.iter().any(|d| is_anchor(d.name)));
        if anchored {
            synthesized.push(j);
        } else if is_state(j) {
            states += 1;
        } else {
            report.fail("added members that aren't synthesized (no anchor)", || {
                format!("{}: {}", r.name(j), r.members[j].body.describe())
            });
        }
    }
    report.checked("synthesized members", synthesized.len() as u64);
    if states > 0 {
        report.checked("state members (previous=)", states);
    }
    // One alias default across the library: of the old form or the new,
    // not both (link.exe's LNK1227 for a name with both).
    let forms = turbonop_par::map(&r.members, 64, |m| {
        let Some(c) = m.body.coff() else {
            return (false, false);
        };
        let aliases = c
            .weak
            .iter()
            .filter(|w| w.search == turbonop_coff::weak_search::ALIAS);
        let mut form = (false, false);
        for w in aliases {
            form.0 |= w.alternate == LEGACY_ALIAS_DEFAULT;
            form.1 |= w.alternate == alias_default(c.machine);
        }
        form
    });
    let old_form = forms.iter().position(|f| f.0);
    let new_form = forms.iter().position(|f| f.1);
    if let (Some(i), Some(j)) = (old_form, new_form) {
        report.fail(
            "aliases of both defaults, __turbolib$alias and __ImageBase (LNK1227)",
            || format!("{} and {}", r.name(i), r.name(j)),
        );
    }

    // Definitions across each library, shard by shard.
    let found = turbonop_par::map_balanced(o_defs.shards(), 1, |shard| {
        let mut f = Findings::new();
        for (name, was) in shard {
            let Some(now) = r_defs.get(name) else {
                f.push((
                    name.to_vec(),
                    "symbols the original defines that no member defines",
                    show(name),
                ));
                continue;
            };
            if let Some((_, k)) = was.iter().find(|(_, k)| !now.iter().any(|(_, n)| n == k)) {
                let kinds: Vec<String> = now.iter().map(|(_, k)| k.describe()).collect();
                f.push((
                    name.to_vec(),
                    "symbols no longer defined with their kind",
                    format!(
                        "{}: was {}, now {}",
                        show(name),
                        k.describe(),
                        kinds.join("; ")
                    ),
                ));
            }
        }
        f
    });
    report_sorted(found.into_iter().flatten().collect(), &mut report);
    let found = turbonop_par::map_balanced(r_defs.shards(), 1, |shard| {
        let mut f = Findings::new();
        for name in shard.keys() {
            // (A precompiled-types member's symbol is new, as anchors are,
            // and so is the old alias default, which a library folded
            // before defines in every synthesized member.)
            if o_defs.contains(name)
                || name.starts_with(PCH_SYMBOL)
                || is_anchor(name)
                || *name == LEGACY_ALIAS_DEFAULT
            {
                continue;
            }
            f.push((
                name.to_vec(),
                "symbols defined that the original doesn't define",
                show(name),
            ));
        }
        f
    });
    report_sorted(found.into_iter().flatten().collect(), &mut report);

    // Facts for the members' checks.
    let coffs: Vec<Option<&Coff>> = o.members.iter().map(|m| m.body.coff()).collect();
    let (original_units, original_names) = turbonop_par::join(
        || {
            Sharded::build(
                &coffs,
                |_, c, out| {
                    if let Some(c) = c {
                        out.extend(c.units.iter().map(|u| (u.key, ())));
                    }
                },
                |m, k, ()| {
                    m.insert(k, ());
                },
            )
        },
        || {
            Sharded::build(
                &o.members,
                |i, m, out| {
                    if let Some(c) = m.body.coff() {
                        out.extend(c.undefined.iter().map(|n| (&**n, ())));
                        out.extend(c.weak.iter().map(|w| (w.name, ())));
                        // `/INCLUDE` names it refers to too: a PCH user's
                        // PCH object's symbol, which synthesized members
                        // holding its units refer to.
                        out.extend(
                            c.directives
                                .iter()
                                .filter(|d| {
                                    starts_with_ignore_case(d, b"/include:")
                                        || starts_with_ignore_case(d, b"-include:")
                                })
                                .map(|d| (&d[9..], ())),
                        );
                    }
                    out.extend(oi[i].iter().map(|(n, _)| (&**n, ())));
                },
                |m, k, ()| {
                    m.insert(k, ());
                },
            )
        },
    );
    let mut facts = Facts {
        defined: &r_defs,
        anchor_of: Map::default(),
        holders: Map::default(),
        by_name: Map::default(),
        options: *options,
        original_units,
        original_names,
        synthesized_definitions: Map::default(),
        types_members: r
            .members
            .iter()
            .enumerate()
            .filter_map(|(j, m)| {
                let c = m.body.coff()?;
                let types_alone = c.pch.is_some()
                    && pch::names_turbolib_pch(&m.name)
                    && !c.side_effects
                    && !c.definitions.is_empty()
                    && c.definitions.iter().all(|d| d.name.starts_with(PCH_SYMBOL));
                types_alone.then(|| c.definitions.iter().map(move |d| (d.name, j)))
            })
            .flatten()
            .collect(),
        foreign: Map::default(),
    };
    for &j in &synthesized {
        let Some(c) = r.members[j].body.coff() else {
            continue;
        };
        for d in &c.definitions {
            if is_anchor(d.name) {
                facts.anchor_of.insert(d.name, j);
            }
            facts
                .synthesized_definitions
                .entry(d.name)
                .or_default()
                .push(j);
        }
        facts.foreign.insert(
            j,
            c.undefined
                .iter()
                .copied()
                .chain(c.weak.iter().map(|w| w.name))
                // (Nor the alias default, which the linkers define: a
                // reference to it loads nothing.)
                .filter(|n| {
                    !n.starts_with(RENAMED)
                        && !n.starts_with(PCH_SYMBOL)
                        && !is_anchor(n)
                        && *n != alias_default(c.machine)
                })
                .collect(),
        );
        for u in &c.units {
            facts
                .holders
                .entry(u.key)
                .or_insert_with(|| (u.leader, Vec::new()))
                .1
                .push(j);
            if options.fold == Fold::SelectAny && !u.local {
                facts
                    .by_name
                    .entry(name_key(u, c.environment))
                    .or_default()
                    .push((j, u.size, u.checksum));
            }
        }
    }

    // Each original member against its counterpart, and each synthesized
    // member, in parallel.
    let pairs: Vec<(usize, usize)> = p
        .of_original
        .iter()
        .enumerate()
        .filter_map(|(i, j)| j.map(|j| (i, j)))
        .collect();
    let reports = turbonop_par::map_costed(
        pairs.len(),
        |k| o.members[pairs[k].0].data.len() as u64,
        |k| {
            let (i, j) = pairs[k];
            let mut rep = Report::new();
            check_member(o, r, i, j, &facts, &mut rep);
            rep
        },
    );
    for rep in reports {
        report.merge(rep);
    }
    let reports = turbonop_par::map_balanced(&synthesized, 4, |&j| {
        let mut rep = Report::new();
        check_synthesized(r, j, &facts, &mut rep);
        rep
    });
    for rep in reports {
        report.merge(rep);
    }
    // No unit in two synthesized members (but copies of local units, under
    // --locals=copy: each synthesized member that reaches one has its own).
    let local_keys: Set<u128> = if options.locals {
        synthesized
            .iter()
            .filter_map(|&j| r.members[j].body.coff())
            .flat_map(|c| c.units.iter().filter(|u| u.local).map(|u| u.key))
            .collect()
    } else {
        Set::default()
    };
    let mut twice: Vec<&(&[u8], Vec<usize>)> = facts
        .holders
        .iter()
        // (Copies from two compilers' members, in two synthesized members
        // that each name their own compiler, as turbolib keeps them apart.)
        .filter(|(k, (_, h))| {
            let mut compilers: Vec<u128> = h
                .iter()
                .map(|&j| r.members[j].body.coff().map_or(0, |c| c.compiler))
                .collect();
            compilers.sort_unstable();
            compilers.windows(2).any(|w| w[0] == w[1]) && !local_keys.contains(k)
        })
        .map(|(_, h)| h)
        .collect();
    twice.sort_unstable_by(|a, b| (&a.1, a.0).cmp(&(&b.1, b.0)));
    for (leader, holders) in twice {
        report.fail("COMDATs held by more than one synthesized member", || {
            let held = holders
                .iter()
                .map(|&j| r.name(j))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{}: {held}", show(leader))
        });
    }

    // The archive indexes: what each member puts in it (its definitions
    // and its alias weak externals: an original without aliases puts in
    // its definitions alone).
    let has_aliases = |lib: &Library<'_>| {
        lib.members.iter().any(|m| {
            m.body.coff().is_some_and(|c| {
                c.weak
                    .iter()
                    .any(|w| w.search == turbonop_coff::weak_search::ALIAS)
            })
        })
    };
    let (o_built, r_index) = turbonop_par::join(
        || has_aliases(o).then(|| index_names(o, &oi)),
        || index_names(r, &ri),
    );
    let o_index = o_built.as_ref().unwrap_or(&o_defs);
    let is_synthesized = |j: usize| synthesized.binary_search(&j).is_ok();
    let (a, b) = turbonop_par::join(
        || check_index(o, o_index, &|_| false, "original"),
        || check_index(r, &r_index, &is_synthesized, "rewritten"),
    );
    report.merge(a);
    report.merge(b);
    check_pull(o, r, &p, options, &mut report);
    check_pch(r, &mut report);
    if options.contents() {
        types::check(o, r, &p, &types::objects_in(pch_files), &mut report);
    }
    report
}

/// The names each member puts in the archive index, with their definers:
/// its [`indexed`] names and its alias weak externals ([`Class::Alias`];
/// but turbolib's own, whose default is the alias default, which turbolib
/// indexes as definitions: `turbolib`'s `own_aliases_as_definitions`).
fn index_names<'s>(lib: &'s Library<'_>, indexed: &'s [Indexed<'s>]) -> Definitions<'s> {
    let alias = Kind {
        class: Class::Alias,
        selection: ComdatSelection(0),
    };
    let own = Kind {
        class: Class::Indexed,
        selection: ComdatSelection(0),
    };
    Sharded::build(
        indexed,
        |i, list, out| {
            out.extend(list.iter().map(|(n, k)| (&**n, (i, *k))));
            if let Some(c) = lib.members[i].body.coff() {
                out.extend(
                    c.weak
                        .iter()
                        .filter(|w| w.search == turbonop_coff::weak_search::ALIAS)
                        .map(|w| {
                            let k = if is_alias_default(w.alternate, c.machine) {
                                own
                            } else {
                                alias
                            };
                            (w.name, (i, k))
                        }),
                );
            }
        },
        |m: &mut Map<&'s [u8], Vec<(usize, Kind)>>, name, d| m.entry(name).or_default().push(d),
    )
}

/// The synthesized members a member refers to by anchor.
fn anchored(c: &Coff, facts: &Facts<'_>) -> Vec<usize> {
    let mut out: Vec<usize> = c
        .undefined
        .iter()
        .map(|n| &**n)
        .chain(c.weak.iter().map(|w| w.name))
        .filter_map(|n| facts.anchor_of.get(n).copied())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

fn check_member(
    o: &Library<'_>,
    r: &Library<'_>,
    i: usize,
    j: usize,
    facts: &Facts<'_>,
    rep: &mut Report,
) {
    let (om, rm) = (&o.members[i], &r.members[j]);
    let (oc, rc) = match (&om.body, &rm.body) {
        (Body::Coff(a), Body::Coff(b)) => (&**a, &**b),
        (a, _) if a.passed_through() => {
            rep.checked("members passed through", 1);
            if om.data != rm.data {
                rep.fail("passed-through members changed", || {
                    format!("{}: {}", o.name(i), a.describe())
                });
            }
            return;
        }
        (a, b) => {
            rep.fail("members that changed what they are", || {
                format!("{}: was {}, now {}", o.name(i), a.describe(), b.describe())
            });
            return;
        }
    };
    rep.checked("original COFF members compared", 1);
    let name = || o.name(i);
    if oc.directives != rc.directives {
        rep.fail("original members whose directives changed", name);
    }
    if oc.environment != rc.environment || oc.machine != rc.machine {
        rep.fail(
            "original members whose environment (machine, @feat.00, /FAILIFMISMATCH) changed",
            name,
        );
    }
    if oc.pieces != rc.pieces {
        let changed = oc
            .pieces
            .iter()
            .find(|p| !rc.pieces.contains(p))
            .or_else(|| rc.pieces.iter().find(|p| !oc.pieces.contains(p)))
            .map_or_else(String::new, |p| show(p.name));
        rep.fail(
            "original members whose sections outside COMDATs changed",
            || format!("{}: {changed}", name()),
        );
    }
    let synthesized = anchored(rc, facts);
    // Each COMDAT of a synthesized member it anchors is one it had (by its
    // key; under select-any, a copy of its name): a link that loads that
    // member through this one gets no COMDAT this one didn't bring. (A
    // partial fold, `--max-members`, leaves the copies of a group's other
    // members where they were; a member holding two sets' groups would
    // fail here.) Local units copied under `--locals` are the copies'
    // own, checked with them.
    {
        let select_any = facts.options.fold == Fold::SelectAny;
        let had: Set<u128> = oc
            .units
            .iter()
            .flat_map(|u| {
                [
                    u.key,
                    if select_any {
                        name_key(u, oc.environment)
                    } else {
                        u.key
                    },
                ]
            })
            .collect();
        for &s in &synthesized {
            let Body::Coff(sc) = &r.members[s].body else {
                continue;
            };
            for u in sc.units.iter().filter(|u| !u.local) {
                rep.checked("synthesized members' COMDATs each anchoring member had", 1);
                let ok = had.contains(&u.key)
                    || (select_any && had.contains(&name_key(u, sc.environment)));
                if !ok {
                    rep.fail(
                        "synthesized members' COMDATs a member anchoring them didn't have",
                        || format!("{}: {} (in {})", name(), show(u.leader), r.name(s)),
                    );
                }
            }
        }
    }
    // COMDATs kept and lost.
    let had: Set<u128> = oc.units.iter().map(|u| u.id).collect();
    // Under `--moved-names=copies`, a one-byte copy of a COMDAT the member
    // gave up (of at most a byte, of a leader an original unit had)
    // stands for it, as an alias would: the COMDAT moved.
    let small: Vec<bool> = if facts.options.moved_names == turbonop_fold::MovedNames::Copies {
        let leaders: Set<&[u8]> = oc.units.iter().map(|u| u.leader).collect();
        rc.units
            .iter()
            .map(|u| u.size <= 1 && !u.local && !had.contains(&u.id) && leaders.contains(u.leader))
            .collect()
    } else {
        vec![false; rc.units.len()]
    };
    let kept: Set<u128> = rc
        .units
        .iter()
        .zip(&small)
        .filter(|(_, small)| !**small)
        .map(|(u, _)| u.id)
        .collect();
    for (u, _) in rc.units.iter().zip(&small).filter(|(_, small)| !**small) {
        if !had.contains(&u.id) {
            rep.fail("COMDATs of original members changed or added", || {
                format!("{}: {}", name(), show(u.leader))
            });
        }
    }
    // Each unit's leader lost (no unit of its name and fingerprint kept).
    let mut lost_leaders: Set<&[u8]> = Set::default();
    for u in &oc.units {
        if kept.contains(&u.id) {
            continue;
        }
        lost_leaders.insert(u.leader);
        rep.checked("COMDATs moved out of original members", 1);
        if u.selection == turbonop_coff::ComdatSelection::NODUPLICATES {
            rep.fail("strong (NODUPLICATES) COMDATs moved", || {
                format!("{}: {}", name(), show(u.leader))
            });
            continue;
        }
        if oc.initializer_leaders.contains(&u.leader) {
            rep.fail(
                "COMDATs holding initializers moved (.CRT$X*, or sections declared initializers)",
                || format!("{}: {}", name(), show(u.leader)),
            );
        }
        if oc.unknown_sections {
            rep.fail(
                "COMDATs moved from members with sections of unknown kinds (not declared with sections=)",
                || format!("{}: {}", name(), show(u.leader)),
            );
        }
        match facts.holders.get(&u.key) {
            None if facts.options.fold == Fold::SelectAny && !u.local => {
                // Another copy of its name, as the selection allows.
                let allowed = |&&(j, size, checksum): &&(usize, u32, u32)| {
                    synthesized.binary_search(&j).is_ok()
                        && match u.selection {
                            ComdatSelection::SAME_SIZE => size == u.size,
                            ComdatSelection::EXACT_MATCH => {
                                size == u.size && checksum == u.checksum
                            }
                            ComdatSelection::LARGEST => size >= u.size,
                            _ => true,
                        }
                };
                let held = facts
                    .by_name
                    .get(&name_key(u, oc.environment))
                    .is_some_and(|list| list.iter().any(|x| allowed(&x)));
                if held {
                    rep.expect(
                        "moved COMDATs held as another copy of their name (--fold=select-any)",
                        || format!("{}: {}", name(), show(u.leader)),
                    );
                } else {
                    rep.fail(
                        "moved COMDATs that no anchored synthesized member holds, or another copy of whose name the selection allows (--fold=select-any)",
                        || format!("{}: {}", name(), show(u.leader)),
                    );
                }
            }
            None => rep.fail(
                "moved COMDATs that no synthesized member holds (in their environment)",
                || format!("{}: {}", name(), show(u.leader)),
            ),
            Some((_, holders)) => {
                if !holders.iter().any(|h| synthesized.binary_search(h).is_ok()) {
                    rep.fail(
                        "moved COMDATs whose synthesized member the original member doesn't anchor",
                        || format!("{}: {}", name(), show(u.leader)),
                    );
                }
            }
        }
    }
    // Each unit lost, by its position (a unit whose leader's name is lost).
    let lost_units: Vec<bool> = oc
        .units
        .iter()
        .map(|u| lost_leaders.contains(u.leader))
        .collect();
    drop(lost_leaders);
    // Every name either member defines, refers to, or weakly refers to,
    // each hashed once, in the order the original then the rewritten
    // member list them.
    let mut names = Names::with_capacity(
        oc.definitions.len() + oc.undefined.len() + oc.weak.len() + rc.undefined.len(),
    );
    for d in &oc.definitions {
        names.at(d.name).o_def.get_or_insert(d);
    }
    for d in &rc.definitions {
        names.at(d.name).r_def.get_or_insert(d);
    }
    for n in &oc.undefined {
        names.at(n).o_undef = true;
    }
    for n in &rc.undefined {
        names.at(n).r_undef = true;
    }
    for w in &oc.weak {
        names.at(w.name).o_weak.get_or_insert(w);
    }
    for w in &rc.weak {
        names.at(w.name).r_weak.get_or_insert(w);
    }
    for d in &oc.directives {
        if starts_with_ignore_case(d, b"/include:") || starts_with_ignore_case(d, b"-include:") {
            names.at(&d[9..]).o_include = true;
        }
    }
    // Definitions and weak externals.
    for (n, s) in &mut names.list {
        let n: &[u8] = n;
        if let Some(d) = s.o_def {
            // (A synthesized member of a library folded before, folded
            // again: its definition of the old default is gone.)
            if s.r_def.is_none() && d.name == LEGACY_ALIAS_DEFAULT {
                continue;
            }
            // (A moved name's one-byte copy, or its common symbol.)
            if let Some(now) = s.r_def
                && (now
                    .unit
                    .is_some_and(|u| small.get(u as usize) == Some(&true))
                    || (facts.options.moved_names == turbonop_fold::MovedNames::Commons
                        && now.kind.class == Class::Common
                        && d.kind.class != Class::Common))
            {
                s.moved = true;
                check_moved(
                    d,
                    s,
                    rc.machine,
                    &synthesized,
                    lost_units.as_slice(),
                    facts,
                    rep,
                    &name,
                );
            } else if let Some(now) = s.r_def {
                if now.kind != d.kind {
                    rep.fail("definitions of original members changed kind", || {
                        format!(
                            "{}: {}: was {}, now {}",
                            name(),
                            show(n),
                            d.kind.describe(),
                            now.kind.describe()
                        )
                    });
                }
            } else {
                s.moved = true;
                check_moved(
                    d,
                    s,
                    rc.machine,
                    &synthesized,
                    lost_units.as_slice(),
                    facts,
                    rep,
                    &name,
                );
            }
        } else if s.r_def.is_some() {
            rep.fail("definitions added to original members", || {
                format!("{}: {}", name(), show(n))
            });
        }
        if s.o_undef && !s.r_undef && n != LEGACY_ALIAS_DEFAULT {
            rep.fail("undefined references that original members lost", || {
                format!("{}: {}", name(), show(n))
            });
        }
        if let Some(w) = s.o_weak
            && !s.r_weak.is_some_and(|r| same_weak(w, r, rc.machine))
        {
            rep.fail("weak externals of original members changed or lost", || {
                format!("{}: {}", name(), show(n))
            });
        }
        if let Some(w) = s.r_weak
            && !s.o_weak.is_some_and(|o| same_weak(o, w, rc.machine))
            && !s.moved
        {
            rep.fail("weak externals added to original members", || {
                format!("{}: {}", name(), show(n))
            });
        }
    }
    // References added: moved symbols, the defaults of their weak
    // externals (renamed copies, and the alias default, which loads
    // nothing: the linkers define it), anchors, and precompiled-types
    // members.
    let defaults: Set<&[u8]> = names
        .list
        .iter()
        .filter(|(_, s)| s.moved)
        .filter_map(|(_, s)| s.r_weak.map(|w| w.alternate))
        .collect();
    for (n, s) in &names.list {
        let n: &[u8] = n;
        if !s.r_undef
            || s.o_undef
            || s.moved
            || defaults.contains(n)
            || n == alias_default(rc.machine)
        {
            continue;
        }
        // A precompiled-types member's symbol, which a member whose types
        // now begin with an LF_PRECOMP naming that member refers to (a
        // library folded before, folded again: the member now shares the
        // input's precompiled types). Loading that member loads types
        // alone; check_pch checks the pairing.
        if let Some(&k) = facts.types_members.get(n)
            && rc.pch_use.as_ref().is_some_and(|u| {
                r.members[k]
                    .body
                    .coff()
                    .and_then(|c| c.pch.as_ref())
                    .is_some_and(|p| pch::names(u, p, &r.members[k].name))
            })
        {
            rep.expect(
                "references added to precompiled-types members whose types the member now uses",
                || format!("{}: {}", name(), show(n)),
            );
            continue;
        }
        if !facts.anchor_of.contains_key(n) {
            rep.fail(
                "undefined references added to original members (not moved symbols or anchors)",
                || format!("{}: {}", name(), show(n)),
            );
        }
    }
    // Side tables.
    rep.checked("side-table entries", oc.side.len() as u64);
    for e in &oc.side {
        if rc.side.binary_search(e).is_ok() {
            continue;
        }
        let elsewhere = synthesized.iter().any(|&s| {
            r.members[s]
                .body
                .coff()
                .is_some_and(|c| c.side.binary_search(e).is_ok())
        });
        if !elsewhere {
            rep.fail(
                "side-table entries neither in their member nor in a synthesized member it anchors",
                || format!("{}: {} {}", name(), show(e.0), show(&e.1)),
            );
        }
    }
    // Under `--moved-names=commons`, each common of a synthesized member it
    // anchors is one this member defines (by a copy, or a common its own
    // anchored synthesized member's copy stands behind): a link that loads
    // the synthesized member loads it through a member that anchors it, so
    // a real definition comes with it, and the common never becomes storage
    // of its own (link.exe makes zeroed storage of a common with no
    // definition, silently).
    if facts.options.moved_names == turbonop_fold::MovedNames::Commons {
        let defines: Set<&[u8]> = rc.definitions.iter().map(|d| d.name).collect();
        for &sm in &synthesized {
            let Some(sc) = r.members[sm].body.coff() else {
                continue;
            };
            for d in sc
                .definitions
                .iter()
                .filter(|d| d.kind.class == Class::Common)
            {
                rep.checked(
                    "commons of synthesized members their anchoring members define",
                    1,
                );
                if !defines.contains(d.name) {
                    rep.fail(
                        "commons of synthesized members that a member anchoring them doesn't define (a link could make storage of them)",
                        || format!("{}: {} ({})", name(), show(d.name), r.name(sm)),
                    );
                }
            }
        }
    }
    // Under preserve, a synthesized member it anchors refers to nothing it
    // didn't: so loading it loads no member the original didn't.
    if facts.options.pull == Pull::Preserve {
        for &sm in &synthesized {
            rep.checked("references of synthesized members their members anchor", 1);
            for &n in facts.foreign.get(&sm).map_or(&[][..], Vec::as_slice) {
                if names.get(n).is_some_and(|s| {
                    s.o_def.is_some() || s.o_undef || s.o_weak.is_some() || s.o_include
                }) {
                    continue;
                }
                // A compiler's PCH object's symbol: the synthesized member
                // holds a PCH user's copy of a unit this member gave up
                // too, and names the user's PCH (phase 2.4), so a link
                // that loads this member alone now loads the PCH object.
                if starts_with_ignore_case(n, b"__@@_PchSym_") {
                    rep.expect(
                        "PCH objects' symbols a synthesized member refers to that a member anchoring it didn't (the PCH object loads with it)",
                        || format!("{}: {} ({})", name(), show(n), r.name(sm)),
                    );
                    continue;
                }
                rep.fail(
                    "names a synthesized member refers to that a member anchoring it didn't (--pull=preserve)",
                    || format!("{}: {} ({})", name(), show(n), r.name(sm)),
                );
            }
        }
    }
    if oc.debug {
        rep.unchecked(
            "debug sections (.debug$S, .debug$T) of original members, but through their types where those changed (compare-images compares PDBs)",
            name,
        );
    }
}

/// What two members say about one name.
#[derive(Clone, Copy, Default)]
struct NameState<'n, 'd> {
    o_def: Option<&'n member::Definition<'d>>,
    r_def: Option<&'n member::Definition<'d>>,
    o_undef: bool,
    r_undef: bool,
    o_weak: Option<&'n member::Weak<'d>>,
    r_weak: Option<&'n member::Weak<'d>>,
    /// The original member's `/INCLUDE`s name it.
    o_include: bool,
    /// The original defines it, the rewritten member doesn't.
    moved: bool,
}

/// The names of an original member and its counterpart, each once, in the
/// order they were first met.
struct Names<'n, 'd> {
    at: Map<&'d [u8], u32>,
    list: Vec<(&'d [u8], NameState<'n, 'd>)>,
}

impl<'n, 'd> Names<'n, 'd> {
    fn with_capacity(n: usize) -> Self {
        Names {
            at: turbonop_hash::map_with_capacity(n),
            list: Vec::with_capacity(n),
        }
    }

    fn at(&mut self, name: &'d [u8]) -> &mut NameState<'n, 'd> {
        let k = *self.at.entry(name).or_insert_with(|| {
            self.list.push((name, NameState::default()));
            (self.list.len() - 1) as u32
        });
        &mut self.list[k as usize].1
    }

    fn get(&self, name: &[u8]) -> Option<&NameState<'n, 'd>> {
        self.at.get(name).map(|&k| &self.list[k as usize].1)
    }
}

/// A definition `d` of an original member that its counterpart no longer
/// has (`s` what the counterpart says of the name): it may only have moved
/// with its COMDAT, and the counterpart must still name it as the engine
/// writes it.
#[allow(clippy::too_many_arguments)]
fn check_moved(
    d: &member::Definition<'_>,
    s: &NameState<'_, '_>,
    machine: Machine,
    synthesized: &[usize],
    lost_units: &[bool],
    facts: &Facts<'_>,
    rep: &mut Report,
    name: &dyn Fn() -> String,
) {
    if !d.kind.foldable()
        || !d
            .unit
            .is_some_and(|u| lost_units.get(u as usize) == Some(&true))
    {
        rep.fail(
            "definitions that left an original member without their COMDAT moving",
            || format!("{}: {} ({})", name(), show(d.name), d.kind.describe()),
        );
        return;
    }
    // A one-byte copy (`--moved-names=copies`), an alias (whether or not
    // the name also has a plain undefined record, as the engine writes it),
    // or undefined.
    if s.r_def.is_some() {
        rep.checked("moved symbols defined by one-byte copies or commons", 1);
        if !facts
            .synthesized_definitions
            .get(d.name)
            .is_some_and(|s| s.iter().any(|s| synthesized.binary_search(s).is_ok()))
        {
            rep.fail(
                "one-byte copies or commons of moved symbols that no anchored synthesized member defines",
                || format!("{}: {}", name(), show(d.name)),
            );
        }
    } else if let Some(w) = s.r_weak {
        if w.search != turbonop_coff::weak_search::ALIAS {
            rep.fail(
                "moved symbols left weak externals that aren't aliases",
                || format!("{}: {}", name(), show(d.name)),
            );
        } else if !is_alias_default(w.alternate, machine) {
            rep.fail(
                "alias weak externals whose default isn't __ImageBase (or the old __turbolib$alias)",
                || format!("{}: {}", name(), show(d.name)),
            );
        } else if !facts
            .synthesized_definitions
            .get(d.name)
            .is_some_and(|s| s.iter().any(|s| synthesized.binary_search(s).is_ok()))
        {
            rep.fail(
                "aliases of moved symbols that no anchored synthesized member defines",
                || format!("{}: {}", name(), show(d.name)),
            );
        }
    } else if s.r_undef {
        if !facts.defined.contains(&d.name) {
            rep.fail("moved symbols that no member defines", || {
                format!("{}: {}", name(), show(d.name))
            });
        }
    } else {
        rep.fail(
            "moved definitions that their member no longer names",
            || format!("{}: {}", name(), show(d.name)),
        );
    }
}

fn check_synthesized(r: &Library<'_>, j: usize, facts: &Facts<'_>, rep: &mut Report) {
    let Some(c) = r.members[j].body.coff() else {
        return;
    };
    for u in &c.units {
        rep.checked("COMDATs in synthesized members", 1);
        if !facts.original_units.contains(&u.key) {
            rep.fail(
                "synthesized COMDATs that match no original copy (in their environment)",
                || format!("{}: {}", r.name(j), show(u.leader)),
            );
        }
    }
    for n in c
        .undefined
        .iter()
        .map(|n| &**n)
        .chain(c.weak.iter().map(|w| w.name))
    {
        if !facts.original_names.contains(&n)
            && !facts.anchor_of.contains_key(n)
            && n != alias_default(c.machine)
        {
            rep.fail(
                "symbols synthesized members refer to that no original member defines or refers to",
                || format!("{}: {}", r.name(j), show(n)),
            );
        }
    }
}

/// The member `lib.exe`'s index names for a name whose definers (in
/// member order, but those `skip` says) are `d`: the first, but that an
/// alias yields to any later definer and a common symbol to a later
/// definition or common one (`turbonop_archive::coff::Definer`).
fn lib_exe_definer(d: &[(usize, Kind)], skip: &dyn Fn(usize) -> bool) -> Option<usize> {
    use turbonop_archive::coff::{Definer, Tool};
    let definer = |k: Kind| match k.class {
        Class::Alias => Definer::Alias,
        Class::Common => Definer::Common,
        _ => Definer::Defined,
    };
    let mut winner: Option<(usize, Definer)> = None;
    for &(m, k) in d.iter().filter(|&&(m, _)| !skip(m)) {
        match winner {
            Some((_, w)) if !w.yields_to(definer(k), Tool::LibExe) => {}
            _ => winner = Some((m, definer(k))),
        }
    }
    winner.map(|w| w.0)
}

/// Whether member `at` holds a common of a name whose definers are `d`,
/// and every definer before it a common too (or is one `optional` says may
/// go unlisted): an entry turbolib may write under `--moved-names=commons`,
/// which indexes the commons a member keeps of the names it gave up as
/// definitions, so that the entry names the member the original's did
/// (where lib.exe would let a later definition take it).
fn commons_up_to(d: &[(usize, Kind)], optional: &dyn Fn(usize) -> bool, at: usize) -> bool {
    for &(m, k) in d {
        if k.class != Class::Common && !optional(m) {
            return false;
        }
        if m == at {
            return k.class == Class::Common;
        }
    }
    false
}

/// Checks `lib`'s index against its members' index names (`defs`): each
/// entry naming the member `llvm-lib` names (the first definer) or the one
/// `lib.exe` names ([`lib_exe_definer`]: they differ for aliases and common
/// symbols defined more than once). The names of members `optional` says
/// may go unlisted, so an entry may send past them to the next definer, and
/// a name only they have may be missing (but not their anchors).
fn check_index(
    lib: &Library<'_>,
    defs: &Definitions<'_>,
    optional: &(dyn Fn(usize) -> bool + Sync),
    which: &str,
) -> Report {
    let mut rep = Report::new();
    let entries = lib.index.entries();
    rep.checked(&format!("{which} index entries"), entries.len() as u64);
    let no_definer = format!("{which} index entries no member defines");
    let other = format!("{which} index entries naming a member other than the first definer");
    let missing = format!("{which} definitions missing from the index");
    // Each entry, in parallel chunks (in order).
    let chunk = entries
        .len()
        .div_ceil(turbonop_par::threads() * 4)
        .max(1024);
    let found = turbonop_par::map_range(entries.len().div_ceil(chunk), 1, |c| {
        let mut f: Vec<(usize, bool, String)> = Vec::new();
        for &(name, offset) in &entries[c * chunk..entries.len().min((c + 1) * chunk)] {
            // (lib.exe indexes the absolute `__turbolib$alias` of the
            // synthesized members of a library an earlier turbolib folded
            // when it archives one again; turbolib never does. It never
            // decides what a link loads: a member referring to it, as its
            // aliases' default, refers to an anchor too, whose member
            // defines it.)
            if name == LEGACY_ALIAS_DEFAULT {
                continue;
            }
            let Some(d) = defs.get(&name).filter(|d| !d.is_empty()) else {
                f.push((0, false, show(name)));
                continue;
            };
            let want = lib_exe_definer(d, &|_| false).unwrap_or(d[0].0);
            // The definers an entry may name: the first, and each after
            // optional ones only; and lib.exe's, with the optional ones or
            // without them.
            let allowed = |at: usize| {
                d.iter()
                    .take_while(|&&(m, _)| m == at || optional(m))
                    .any(|&(m, _)| m == at)
                    || lib_exe_definer(d, &|_| false) == Some(at)
                    || lib_exe_definer(d, optional) == Some(at)
                    || commons_up_to(d, optional, at)
            };
            match lib.by_offset.get(&offset) {
                Some(&at) if allowed(at) => {}
                at => f.push((
                    0,
                    true,
                    format!(
                        "{}: {} rather than {}",
                        show(name),
                        at.map_or_else(|| format!("offset {offset}"), |&a| lib.name(a)),
                        lib.name(want)
                    ),
                )),
            }
        }
        f
    });
    for (_, wrong_member, example) in found.into_iter().flatten() {
        rep.fail(if wrong_member { &other } else { &no_definer }, || example);
    }
    let indexed: Sharded<&[u8], ()> = Sharded::build(
        &[()],
        |_, (), out| out.extend(entries.iter().map(|&(n, _)| (n, ()))),
        |m, k, ()| {
            m.insert(k, ());
        },
    );
    let found = turbonop_par::map_balanced(defs.shards(), 1, |shard| {
        let mut f = Findings::new();
        for (name, d) in shard {
            let only_optional = d.iter().all(|&(m, _)| optional(m));
            if !indexed.contains(name) && !only_optional {
                f.push((name.to_vec(), "", show(name)));
            }
        }
        f
    });
    let mut found: Findings = found.into_iter().flatten().collect();
    found.sort();
    for (_, _, example) in found {
        rep.fail(&missing, || example);
    }
    if let Some(second) = &lib.index.second {
        if !second.is_sorted_by(|x, y| x.0 <= y.0) {
            rep.fail(&format!("{which} second linker members not sorted"), || {
                "the second linker member".into()
            });
        }
        let mut a = lib.index.first.clone();
        let mut b = second.clone();
        turbonop_par::join(|| a.sort_unstable(), || b.sort_unstable());
        if a != b {
            rep.fail(&format!("{which} linker members that disagree"), || {
                format!("{} and {} entries", a.len(), b.len())
            });
        }
    }
    rep
}

/// Under `--pull=preserve`, every symbol of the original's index sends
/// to the same member in the rewritten's (whether or not that member has
/// side effects: under the alias technique, the index is the original's).
/// Under `--pull=relaxed`, those that don't are reported as expected.
fn check_pull(o: &Library<'_>, r: &Library<'_>, p: &Pairing, options: &Options, rep: &mut Report) {
    let entries = r.index.entries();
    let now: Sharded<&[u8], u64> = Sharded::build(
        &[()],
        |_, (), out| out.extend(entries.iter().copied()),
        |m, k, offset| {
            m.entry(k).or_insert(offset);
        },
    );
    let entries = o.index.entries();
    let chunk = entries
        .len()
        .div_ceil(turbonop_par::threads() * 4)
        .max(1024);
    let found = turbonop_par::map_range(entries.len().div_ceil(chunk), 1, |c| {
        let mut f: Vec<String> = Vec::new();
        for &(name, offset) in &entries[c * chunk..entries.len().min((c + 1) * chunk)] {
            // (lib.exe indexes the absolute `__turbolib$alias` of the
            // synthesized members of a library an earlier turbolib folded
            // when it archives one again; turbolib never does. It never
            // decides what a link loads: a member referring to it, as its
            // aliases' default, refers to an anchor too, whose member
            // defines it.)
            if name == LEGACY_ALIAS_DEFAULT {
                continue;
            }
            let Some(&i) = o.by_offset.get(&offset) else {
                continue;
            };
            let want = p.of_original[i];
            let got = now.get(&name).and_then(|off| r.by_offset.get(off)).copied();
            if got.is_none() || got != want {
                f.push(format!(
                    "{}: was {}, now {}",
                    show(name),
                    o.name(i),
                    got.map_or_else(|| "none".into(), |g| r.name(g))
                ));
            }
        }
        f
    });
    for example in found.into_iter().flatten() {
        match options.pull {
            Pull::Preserve => rep.fail(
                "symbols the index sends to another member (--pull=preserve)",
                || example,
            ),
            Pull::Relaxed => rep.expect(
                "symbols the index sends to another member (--pull=relaxed allows it)",
                || example,
            ),
        }
    }
}

/// Each user of a turbolib precompiled-types member names one of the
/// library's as link.exe pairs them (see [`pch`]).
fn check_pch(r: &Library<'_>, rep: &mut Report) {
    let pchs: Vec<(usize, &pch::Pch)> = r
        .members
        .iter()
        .enumerate()
        .filter(|(_, m)| pch::names_turbolib_pch(&m.name))
        .filter_map(|(j, m)| m.body.coff().and_then(|c| c.pch.as_ref()).map(|p| (j, p)))
        .collect();
    let uses: Vec<Option<&pch::Use>> = r
        .members
        .iter()
        .map(|m| {
            m.body
                .coff()
                .and_then(|c| c.pch_use.as_ref())
                .filter(|u| pch::names_turbolib_pch(&u.path))
        })
        .collect();
    for (j, u) in uses.iter().enumerate() {
        let Some(u) = u else { continue };
        rep.checked("users of turbolib's precompiled-types members", 1);
        let named: Vec<&(usize, &pch::Pch)> = pchs
            .iter()
            .filter(|(k, p)| pch::names(u, p, &r.members[*k].name))
            .collect();
        match named.as_slice() {
            [] => rep.fail(
                "users naming a precompiled-types member the library doesn't have (by its S_OBJNAME path)",
                || format!("{}: {}", r.name(j), show(&u.path)),
            ),
            [(k, p)] => {
                if !u.path.eq_ignore_ascii_case(&p.path) {
                    rep.fail(
                        "precompiled-types members whose S_OBJNAME isn't the path their users name (only the member's name matches, which re-archiving changes)",
                        || format!("{}: {} names {}", r.name(*k), show(&p.path), show(&u.path)),
                    );
                }
                if let Some(why) = pch::mismatch(u, p) {
                    rep.fail(
                        "users whose LF_PRECOMP doesn't match their precompiled-types member",
                        || format!("{}: {} ({why})", r.name(j), r.name(*k)),
                    );
                }
            }
            _ => rep.fail(
                "users naming a path more than one precompiled-types member has",
                || format!("{}: {}", r.name(j), show(&u.path)),
            ),
        }
    }
}

#[cfg(test)]
#[path = "library_tests.rs"]
pub(crate) mod tests;
