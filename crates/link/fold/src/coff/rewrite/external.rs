//! PCH objects outside the library (`--pch`): the `/Yc` objects of members
//! whose PCH object the library doesn't hold.
//!
//! A build that precompiles headers often archives its PCH objects apart
//! from the libraries that use them (LLVM's libraries reuse each other's;
//! a build may archive all of them into one library of their own). A
//! user (`/Yu`) whose PCH object isn't in the library keeps its types
//! under `--precomp`, and, if it doesn't name its PCH's symbol (`/Yl-`),
//! can't fold its units with debug information at all
//! ([`Unfoldable::PrecompMissing`](super::Unfoldable::PrecompMissing)).
//! Given the files that hold those PCH objects ([`crate::PchFile`]: an
//! object, or an archive whose members are searched), turbonop-lib uses them
//! as it uses a PCH object in the library:
//!
//! - **Finding them** ([`read`]): the signatures the library's users name
//!   are gathered first; then each file's objects (each member of an
//!   archive) are looked at only as far as their section headers and
//!   their `.debug$P`'s records' lengths, up to `LF_ENDPRECOMP`, on every
//!   core. Only an object whose signature a user names is read whole. A
//!   user takes one as it takes one in the library: its `LF_PRECOMP`'s
//!   signature is the object's `LF_ENDPRECOMP`'s, its count ends where the
//!   object's records do, and its machine is the object's
//!   ([`debug::find_pchs`]). Two objects with one signature and different
//!   records are no one's; the same object given twice (or in the library
//!   too) is one. The objects found are ordered by signature, so neither
//!   the files' order nor repeats change anything, and an object no user
//!   takes changes nothing at all.
//! - **Weighing them** ([`choose`]): each PCH object found is used only if
//!   using it saves at least `--min-saving` bytes of the library, net (and
//!   at least 1). Under `--precomp`, its users are absorbed as users of a
//!   PCH in the library are: the plan of the library's shared types is
//!   made without any outside PCH object, and with each alone, and the
//!   types each plan leaves the library ([`precomp::Plan::types_size`]:
//!   the precompiled-types members and every member's `.debug$T`) are
//!   compared. The *cost* is what the precompiled-types members grow by
//!   (the PCH's records that are shared); the *saving* is the rest of the
//!   difference (the users' records shared, the others' too), plus what
//!   folding gains from the PCH's `/Yl-` users. Without `--precomp`, only
//!   those users change: their units fold, and synthesized members copy
//!   the records they reach. The cost is then the bytes of the records
//!   they reach, with what those name (a synthesized member holding all
//!   of their units would copy that much). Folding's gain is an estimate,
//!   an upper bound: for each group of identical units, the copies the
//!   PCH's users add to the copies that could fold without it, times the
//!   unit's size. Each synthesized member is still made only if it saves
//!   `--min-saving` bytes net, and the size guard still applies to the
//!   whole library.
//! - **Using them**: a PCH object used is one of the members as far as
//!   types go (its records hashed first, its users' indices into it
//!   hashed as its records), and is never written: the output has the
//!   library's members, rewritten and synthesized, alone. A user absorbed
//!   that names the PCH's symbol keeps its `/INCLUDE` of it (so a link
//!   still loads the PCH object, as before).

use super::debug::{self, Types};
use super::{Parsed, Precomp, cost, precomp};
use crate::{Fold, Options, PchFile};
use std::borrow::Cow;
use turbonop_codeview::c13::CV_SIGNATURE_C13;
use turbonop_codeview::types::leaf;
use turbonop_coff::Machine;
use turbonop_coff::section_characteristics as scn;
use turbonop_coff_object::{File, ObjectFile, SectionId};
use turbonop_hash::{Map as HashMap, Set as HashSet};

/// What was done with one PCH object outside the library, for reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalPch {
    /// Its `LF_ENDPRECOMP`'s signature.
    pub signature: u32,
    /// The `--pch` file it is in, and its member there (in an archive).
    pub file: Vec<u8>,
    pub member: Option<Vec<u8>>,
    /// The library's members that use it: those that name its symbol, and
    /// those that don't (`/Yl-`).
    pub named_users: u64,
    pub unnamed_users: u64,
    /// The bytes of its records (its `.debug$P`).
    pub bytes: u64,
    /// What using it costs the library, and saves, in bytes (see the
    /// module's documentation); `saving` includes `fold_saving`, folding's
    /// estimated gain.
    pub cost: u64,
    pub saving: u64,
    pub fold_saving: u64,
    pub decision: Decision,
}

impl ExternalPch {
    /// What using it saves, net.
    pub fn net(&self) -> i64 {
        i64::try_from(self.saving).unwrap_or(i64::MAX)
            - i64::try_from(self.cost).unwrap_or(i64::MAX)
    }
}

/// Whether a PCH object outside the library is used, and why (not).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Decision {
    /// Its users' types are shared with the library's (`--precomp`).
    Absorbed,
    /// Its `/Yl-` users' units fold, with copies of its records they reach
    /// (no `--precomp`).
    Copied,
    /// It would save less than `--min-saving` bytes, net (or nothing).
    Unprofitable,
    /// Nothing would change: its users all name its symbol, and nothing
    /// shares types (no `--precomp`).
    NotNeeded,
    /// The library holds it (the same records): its own member serves.
    InLibrary,
    /// Another PCH object (outside the library or in it) has its signature
    /// and other records: it is no one's.
    Ambiguous,
    /// Users name its signature, but their count doesn't end where its
    /// records do (or their machine isn't its).
    Mismatch,
}

impl Decision {
    pub fn describe(self) -> &'static str {
        match self {
            Decision::Absorbed => "used: its users' types shared with the library's",
            Decision::Copied => "used: its /Yl- users' units fold with copies of its records",
            Decision::Unprofitable => "not used: it would save less than --min-saving, net",
            Decision::NotNeeded => {
                "not used: its users name its symbol, and nothing shares types (no --precomp)"
            }
            Decision::InLibrary => "not used: the library holds it, and its own member serves",
            Decision::Ambiguous => {
                "not used: another PCH object has its signature with other records"
            }
            Decision::Mismatch => {
                "not used: no user's LF_PRECOMP ends where its records do (or its machine differs)"
            }
        }
    }

    /// Whether its users use it.
    pub fn used(self) -> bool {
        matches!(self, Decision::Absorbed | Decision::Copied)
    }
}

/// What reading the `--pch` files did, for reports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExternalReport {
    /// The files, and the objects in them looked at (their headers alone).
    pub files: u64,
    pub objects: u64,
    /// The PCH objects whose signature a user names (read whole), each.
    pub pchs: Vec<ExternalPch>,
    /// Files that couldn't be read as an object or an archive.
    pub unreadable: Vec<Vec<u8>>,
}

/// An object of a `--pch` file: which file, its member name (in an
/// archive), and its bytes.
struct Candidate<'a> {
    file: usize,
    member: Option<Cow<'a, [u8]>>,
    data: &'a [u8],
}

/// What a glance at an object finds: a PCH object's machine, its
/// `LF_ENDPRECOMP` signature, and its `.debug$P`.
struct Glance<'a> {
    machine: Machine,
    signature: u32,
    types: &'a [u8],
}

/// Whether `data` is a PCH object, read no further than its section
/// headers and its `.debug$P`'s record lengths up to `LF_ENDPRECOMP`.
fn glance(data: &[u8]) -> Option<Glance<'_>> {
    let file = ObjectFile::parse(data).ok()?;
    let coff = file.coff();
    let header = coff.sections().iter().find(|s| {
        coff.section_name(s) == b".debug$P" && s.characteristics.get() & scn::LNK_COMDAT == 0
    })?;
    let types = coff.section_data(header);
    if turbonop_core::u32_le_at(types, 0)? != CV_SIGNATURE_C13 {
        return None;
    }
    let mut at = 4usize;
    while at + 4 <= types.len() {
        let len = usize::from(turbonop_core::u16_le_at(types, at)?);
        if turbonop_core::u16_le_at(types, at + 2)? == leaf::LF_ENDPRECOMP {
            return Some(Glance {
                machine: coff.machine(),
                signature: turbonop_core::u32_le_at(types, at + 4)?,
                types,
            });
        }
        at += 2 + len;
    }
    None
}

/// The PCH objects of the `--pch` files that the library's members may
/// use: those whose signature a user's `LF_PRECOMP` names, each once,
/// ordered by signature (then records, then file and member), each with
/// its report entry; and the signatures two different PCH objects have
/// (among them, or one of them and one of the library's), which are no
/// one's.
pub(super) struct Read<'a> {
    pub parsed: Vec<Parsed<'a>>,
    pub entries: Vec<ExternalPch>,
    pub ambiguous: HashSet<u32>,
    pub report: ExternalReport,
}

/// Reads what `files` hold that the library's members `parsed` may use
/// (see the module's documentation).
pub(super) fn read<'a>(files: &[PchFile<'a>], parsed: &[Parsed<'a>]) -> Read<'a> {
    let mut report = ExternalReport {
        files: files.len() as u64,
        ..ExternalReport::default()
    };
    // The signatures users name.
    let wanted: HashSet<u32> = parsed
        .iter()
        .filter_map(|p| match p.debug.types {
            Types::Records {
                precomp: Some(p), ..
            } => Some(p.signature),
            _ => None,
        })
        .collect();
    // The library's own PCH objects' records, by signature.
    let mut own: HashMap<u32, &[u8]> = HashMap::default();
    for p in parsed {
        if let Types::Records {
            end_precomp: Some((signature, _)),
            precomp: None,
            ..
        } = p.debug.types
            && p.is_object
        {
            own.entry(signature).or_insert(p.types);
        }
    }
    let mut candidates: Vec<Candidate<'a>> = Vec::new();
    for (k, f) in files.iter().enumerate() {
        if turbonop_archive::Archive::is_archive(f.data) {
            match turbonop_archive::Archive::parse(f.data) {
                Ok(a) => candidates.extend(a.files().map(|m| Candidate {
                    file: k,
                    member: Some(m.name),
                    data: m.data,
                })),
                Err(_) => report.unreadable.push(f.path.to_vec()),
            }
        } else if ObjectFile::parse(f.data).is_ok() {
            candidates.push(Candidate {
                file: k,
                member: None,
                data: f.data,
            });
        } else {
            report.unreadable.push(f.path.to_vec());
        }
    }
    report.objects = candidates.len() as u64;
    let mut ambiguous: HashSet<u32> = HashSet::default();
    if wanted.is_empty() {
        return Read {
            parsed: Vec::new(),
            entries: Vec::new(),
            ambiguous,
            report,
        };
    }
    // A glance at each, on every core: only those a user names are read.
    let glances: Vec<Option<Glance<'a>>> = turbonop_par::map(&candidates, 4, |c| {
        glance(c.data).filter(|g| wanted.contains(&g.signature))
    });
    // Where each is from, as a key: its file's path and member name (so
    // that the first by name is taken, whatever order the files came in).
    let place = |c: &Candidate<'_>| {
        let mut v = files[c.file].path.to_vec();
        v.push(0);
        if let Some(m) = &c.member {
            v.extend_from_slice(m);
        }
        v
    };
    let mut seen: Vec<(u32, &'a [u8], Vec<u8>, usize)> = glances
        .iter()
        .enumerate()
        .filter_map(|(i, g)| {
            g.as_ref()
                .map(|g| (g.signature, g.types, place(&candidates[i]), i))
        })
        .collect();
    seen.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));
    // Each PCH once; a signature with two PCHs, or with one whose records
    // the library has others for, is no one's.
    let mut chosen: Vec<usize> = Vec::new();
    for (i, x) in seen.iter().enumerate() {
        let same_signature = i > 0 && seen[i - 1].0 == x.0;
        if same_signature && seen[i - 1].1 == x.1 {
            continue;
        }
        if same_signature {
            ambiguous.insert(x.0);
        }
        if own.get(&x.0).is_some_and(|&t| t != x.1) {
            ambiguous.insert(x.0);
        }
        chosen.push(i);
    }
    let entry = |i: usize, decision| {
        let (signature, types, _, k) = &seen[i];
        let c = &candidates[*k];
        ExternalPch {
            signature: *signature,
            file: files[c.file].path.to_vec(),
            member: c.member.as_ref().map(|m| m.to_vec()),
            named_users: 0,
            unnamed_users: 0,
            bytes: types.len() as u64,
            cost: 0,
            saving: 0,
            fold_saving: 0,
            decision,
        }
    };
    let mut to_read = Vec::new();
    for &i in &chosen {
        let signature = seen[i].0;
        if ambiguous.contains(&signature) {
            report.pchs.push(entry(i, Decision::Ambiguous));
        } else if own.contains_key(&signature) {
            // The library has it: its own member serves.
            report.pchs.push(entry(i, Decision::InLibrary));
        } else {
            to_read.push(i);
        }
    }
    // Each read whole, on every core.
    let read = turbonop_par::map_balanced(&to_read, 1, |&i| {
        let k = seen[i].3;
        let machine = glances[k].as_ref().map_or(Machine::UNKNOWN, |g| g.machine);
        parse(candidates[k].data, machine)
    });
    let mut out = Vec::new();
    let mut entries = Vec::new();
    for (&i, p) in to_read.iter().zip(read) {
        if let Some(p) = p {
            entries.push(entry(i, Decision::Mismatch));
            out.push(p);
        }
    }
    Read {
        parsed: out,
        entries,
        ambiguous,
        report,
    }
}

/// A PCH object outside the library, read as a member whose types alone
/// count: no units, no definitions, nothing written.
fn parse(data: &[u8], machine: Machine) -> Option<Parsed<'_>> {
    let Ok(File::Object(object)) = File::parse(data) else {
        return None;
    };
    let i = object.sections.iter().position(|s| {
        s.name.as_bytes() == b".debug$P" && s.characteristics & scn::LNK_COMDAT == 0
    })?;
    let types = object.sections[i].data.borrowed()?;
    let read = debug::read_types(SectionId(i as u32), types);
    if !matches!(
        read,
        Types::Records {
            precomp: None,
            end_precomp: Some(_),
            ..
        }
    ) {
        return None;
    }
    let mut facts = debug::Facts::default();
    facts.types = read;
    let scan = precomp::scan(&object, &facts, false);
    Some(Parsed {
        object: None,
        is_object: true,
        machine,
        facts: super::Facts::default(),
        passed_through: None,
        debug: facts,
        types,
        definitions: Vec::new(),
        scan,
        references: Vec::new(),
        bytes: cost::MemberBytes::default(),
        unknown: None,
    })
}

/// Decides which of the PCH objects outside the library (`parsed` from
/// `library` on, found for each user as `found` says) their users use
/// (see the module's documentation), filling in their `entries`: whether
/// each is used, by its position among them.
pub(super) fn choose(
    parsed: &mut [Parsed<'_>],
    library: usize,
    found: &[Option<usize>],
    options: &Options<'_>,
    clustering: Option<&precomp::Clustering<'_>>,
    entries: &mut [ExternalPch],
) -> Vec<bool> {
    let n = parsed.len() - library;
    let mut users: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (m, f) in found.iter().enumerate().take(library) {
        if let Some(e) = f.filter(|&e| e >= library) {
            users[e - library].push(m);
        }
    }
    for (r, list) in entries.iter_mut().zip(&users) {
        r.named_users = list
            .iter()
            .filter(|&&m| debug::names_its_pch(&parsed[m]))
            .count() as u64;
        r.unnamed_users = list.len() as u64 - r.named_users;
    }
    let mut take = vec![false; n];
    let threshold = i64::try_from(options.min_saving.max(1)).unwrap_or(i64::MAX);
    let precomp = !matches!(options.precomp, Precomp::None);
    let folds = options.fold != Fold::None;
    let fold_saving = if folds {
        fold_saving(parsed, library, found, n)
    } else {
        vec![0; n]
    };
    let min = match options.precomp {
        Precomp::Library { min } => min.max(1),
        Precomp::Clustered { min, .. } => min.max(2),
        Precomp::None => 0,
    };
    // The library's types with the outside PCH object `only` (or none).
    let plan_size = |parsed: &mut [Parsed<'_>], only: Option<usize>| {
        debug::assign(parsed, true, library, found, &|pch| {
            Some(pch - library) == only
        });
        precomp::plan(parsed, min, clustering).types_size(parsed, library)
    };
    let base = precomp.then(|| plan_size(parsed, None));
    for e in 0..n {
        if users[e].is_empty() {
            continue;
        }
        let (cost, saving) = if let Some(base) = base {
            let with = plan_size(parsed, Some(e));
            let cost = with.pchs.saturating_sub(base.pchs);
            // What the members' types (and other precompiled-types
            // members) save.
            let saved = i128::from(base.total()) - i128::from(with.total()) + i128::from(cost);
            (
                cost,
                u64::try_from(saved.max(0)).unwrap_or(u64::MAX) + fold_saving[e],
            )
        } else {
            let unnamed: Vec<usize> = users[e]
                .iter()
                .copied()
                .filter(|&m| !debug::names_its_pch(&parsed[m]))
                .collect();
            if unnamed.is_empty() || !folds {
                entries[e].decision = Decision::NotNeeded;
                continue;
            }
            (
                precomp::reached_bytes(parsed, library + e, &unnamed),
                fold_saving[e],
            )
        };
        let r = &mut entries[e];
        r.cost = cost;
        r.saving = saving;
        r.fold_saving = fold_saving[e];
        if r.net() >= threshold {
            r.decision = if precomp {
                Decision::Absorbed
            } else {
                Decision::Copied
            };
            take[e] = true;
        } else {
            r.decision = Decision::Unprofitable;
        }
    }
    take
}

/// A group of identical units, to [`fold_saving`]: the unit's size, the
/// copies that can fold without a PCH object from outside the library,
/// and those that can with one (which, and how many).
type Group = (u64, u64, Vec<(usize, u64)>);

/// For each PCH object outside the library (`parsed` from `library` on),
/// what folding could gain from its `/Yl-` users, at most: for each group
/// of identical units, the copies its users' units with debug
/// information add to the copies that fold without any PCH object from
/// outside, times the unit's size.
fn fold_saving(
    parsed: &[Parsed<'_>],
    library: usize,
    found: &[Option<usize>],
    n: usize,
) -> Vec<u64> {
    // By identity: the unit's size, the copies that can fold without an
    // outside PCH, and those that can with one (which).
    let mut groups: HashMap<u128, Group> = HashMap::default();
    for m in 0..library {
        let p = &parsed[m];
        let user = matches!(
            p.debug.types,
            Types::Records {
                precomp: Some(_),
                ..
            }
        );
        let outside = found[m].filter(|&e| e >= library);
        let named = debug::names_its_pch(p);
        for (k, u) in p.facts.units.iter().enumerate() {
            if u.unfoldable.is_some() {
                continue;
            }
            let has = p.debug.has_debug.get(k).copied().unwrap_or(false);
            let g = groups.entry(u.identity).or_insert((u.size, 0, Vec::new()));
            if !user || named || !has || found[m].is_some_and(|e| e < library) {
                g.1 += 1;
            } else if let Some(e) = outside {
                match g.2.iter_mut().find(|x| x.0 == e) {
                    Some(x) => x.1 += 1,
                    None => g.2.push((e, 1)),
                }
            }
        }
    }
    let mut out = vec![0u64; n];
    for (size, base, with) in groups.values() {
        for &(e, count) in with {
            let before = base.saturating_sub(1);
            let after = (base + count).saturating_sub(1);
            out[e - library] += size * (after - before);
        }
    }
    out
}

#[cfg(test)]
#[path = "external_tests.rs"]
mod tests;
