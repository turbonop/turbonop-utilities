//! Incremental archiving (`/TURBOLIB:previous=<path>`): a library folded
//! again from the one folded before, so that a link that loaded the old one
//! relinks incrementally against the new one.
//!
//! link.exe's incremental relink reads a library member again when its
//! COFF stamp changed, and gives up (a full link) on a member whose fold
//! decisions changed under it: a copy given up that wasn't, or the other
//! way round with a common ("previously initialized and is now common"); a
//! synthesized member renamed; a precompiled-types member moved within the
//! old library's size (LNK1235). Folding afresh makes such changes after
//! any edit: a member recompiled changes which copies fold where. So with
//! the previous library at hand, turbolib keeps everything it made as it
//! was, and writes only what changed:
//!
//! - a member whose input is the same (name, size, and hash as the state
//!   recorded) is the previous library's member, byte for byte, and its
//!   index entries the same: nothing is parsed;
//! - a member recompiled, or new, is written unfolded (*hot*): it keeps
//!   its own copies, so its names are defined by real COMDATs, as in the
//!   input. The members that gave up copies keep their commons, and the
//!   synthesized members their bodies (measured: link.exe accepts a member
//!   read again going from a common of a name to its own copy, in every
//!   load order, and relinks it incrementally: `tools/turbolib/incremental/
//!   commons.py`'s "hot" transitions);
//! - the synthesized and precompiled-types members stay where they were,
//!   with their names, bytes and index entries;
//! - a member removed is left out.
//!
//! A hot member stays hot until the library is folded afresh, which it is
//! when the previous library is missing, unreadable, not turbolib's, or
//! folded with other settings (its state's fingerprint), when two inputs
//! share a name, when a synthesized member still loaded may hold a stale
//! copy, or when the hot members gave back more than the waste limit's
//! share of the library's saving (what each saved when last folded, against
//! what every member did): what folding afresh would save again. A fresh
//! fold changes fold decisions, which costs every program linking the
//! library a full link, so the limit is generous.
//!
//! The state is a member of its own, `turbolib-state-<hash>.obj` (the hash
//! of the library's name, so that libraries combined keep theirs): a COFF
//! object with one `LNK_INFO | LNK_REMOVE` section and no symbols, so that
//! no archive index lists it and no link loads it.

use super::precomp::PCH_SYMBOL_PREFIX;
use super::{
    Input, MovedNames, Needs, Objects, Options, Output, OutputMember, Synth, debug, external,
    giver_stamp, parse, passed_through, precomp, set_stamp, skeleton_hash, strip, synthesize,
};
use crate::hash::H128;
use crate::options::Pull;
use std::borrow::Cow;
use turbonop_coff_object::File;

/// The start of a synthesized member's anchor's name.
const ANCHOR_PREFIX: &[u8] = b"__turbolib$anchor$";

/// The start of the state member's name.
pub const STATE_PREFIX: &[u8] = b"turbolib-state-";
/// The state's section name.
const SECTION: &[u8; 8] = b".tlstate";
const MAGIC: &[u8; 16] = b"TURBOLIB-STATE\0\0";
const VERSION: u32 = 4;

/// How to fold incrementally ([`crate::Options::incremental`]).
#[derive(Clone, Copy, Debug)]
pub struct Incremental<'a> {
    /// The previous library's bytes, if there is one.
    pub previous: Option<&'a [u8]>,
    /// What the output depends on besides the inputs (turbolib's build,
    /// the settings that shape the output): a previous library folded
    /// with another is folded afresh.
    pub fingerprint: u128,
    /// The share of the library's saving, in percent, that its hot members
    /// may give back before it is folded afresh: what they saved when last
    /// folded, against what every member saved.
    pub max_waste_percent: u32,
    /// The share of the library's members, in percent, that may have
    /// changed (or come, or gone) since the previous library before it is
    /// folded afresh: a change that large (a sync, a header that many
    /// members include) is one link.exe relinks in full anyway ("too many
    /// modules have changed", past about 30% of a program's modules), so
    /// folding afresh then costs no link, and gets the saving back.
    pub max_changed_percent: u32,
    /// Fold afresh whatever the previous library (`refold`): to get the
    /// saving back that unfolded members gave up, when the build expects a
    /// full link anyway (after a clean build or a sync).
    pub refold: bool,
}

/// Why a library was folded afresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fresh {
    /// No previous library.
    NoPrevious,
    /// The previous library isn't an archive.
    Unreadable,
    /// It has no state (turbolib didn't make it with `previous=`, or the
    /// size guard wrote it unfolded).
    NoState,
    /// Its state is of another version, or another fingerprint.
    Mismatch,
    /// A member the state names isn't in it.
    MissingMember,
    /// Two inputs share a name.
    DuplicateNames,
    /// The hot members gave back more of the saving than the waste limit
    /// allows.
    Waste,
    /// A synthesized member that kept members still load holds a copy of a
    /// name that none of them gave up: every member that gave it up
    /// changed (or went), so the copy may be stale.
    StaleCopies,
    /// More of the library's members changed than the limit allows.
    ManyChanged,
    /// A synthesized member no kept member refers to any more: every
    /// member that gave it copies changed.
    Unreferenced,
    /// Asked for (`refold`).
    Requested,
}

impl Fresh {
    pub fn describe(self) -> &'static str {
        match self {
            Fresh::NoPrevious => "no previous library",
            Fresh::Unreadable => "the previous library can't be read",
            Fresh::NoState => "the previous library has no state",
            Fresh::Mismatch => "the previous library was folded with other settings",
            Fresh::MissingMember => "the previous library lacks a member its state names",
            Fresh::DuplicateNames => "two members share a name",
            Fresh::Waste => {
                "the unfolded members gave back more of the saving than previous-waste allows"
            }
            Fresh::Requested => "refold asked for it",
            Fresh::ManyChanged => "more of its members changed than previous-changes allows",
            Fresh::Unreferenced => "every member that gave a synthesized member its copies changed",
            Fresh::StaleCopies => {
                "a synthesized member still loaded holds copies that every member giving them up changed"
            }
        }
    }
}

/// What an incremental fold did.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// Folded afresh, and why; or folded from the previous library.
    pub fresh: Option<Fresh>,
    /// Members whose previous bytes were kept; written unfolded because
    /// they changed (or were new) this time; hot from before; and removed.
    pub reused: u64,
    pub hot_new: u64,
    pub hot_kept: u64,
    pub removed: u64,
    /// The hot members' bytes, and all inputs'.
    pub hot_bytes: u64,
    pub input_bytes: u64,
    /// What the hot members saved when last folded (given back now), and
    /// what every member did: the waste limit's measure.
    pub given_back: u64,
    pub saving: u64,
    /// Synthesized members made again from their givers' new copies
    /// (every giver changed, its copies the same: `refold`).
    pub refolded: u64,
    /// The changed members that gave them their copies again.
    pub refolded_givers: u64,
}

/// A state entry's kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// One of the inputs (rewritten, passed through, or hot).
    Input = 0,
    /// Made by turbolib (a synthesized or precompiled-types member).
    Made = 1,
}

/// One member of the library, as the state records it: what can't be read
/// from the library's members themselves. (Their names in the index, the
/// anchors a giver refers to, the names it gave up, what a synthesized
/// member defines: all of it is in their symbol tables, read again when the
/// library is folded from this one. Recorded here, LLVM's `LLVMCodeGen`'s
/// state was 26 MB, 6% of the library.)
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    name: Vec<u8>,
    kind: Kind,
    /// The input's hash and size (inputs only).
    hash: u128,
    size: u64,
    /// Written unfolded since the last fresh fold.
    hot: bool,
    /// An input: the bytes it saved when the library was last folded
    /// afresh (its input's size less its member's), which written
    /// unfolded it gives back.
    saved: u64,
    /// The index lists only its own names of a kind (a member turbolib
    /// made: its anchor, or its PCH symbol).
    index_only: bool,
    /// The index lists its commons as definitions (an input that gave up
    /// copies under `moved-names=commons`).
    index_defined: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    fingerprint: u128,
    entries: Vec<Entry>,
}

/// An input's hash.
pub(super) fn input_hash(data: &[u8]) -> u128 {
    let mut h = H128::new();
    h.u64(0x0049_4E50_5554); // "INPUT"
    h.bytes(data);
    h.finish()
}

fn hashes(inputs: &[Input<'_>]) -> Vec<u128> {
    turbonop_par::map_range(inputs.len(), 4, |m| input_hash(inputs[m].data))
}

/// What a kept input's member says of its fold, read from its symbol table
/// and its input's: the anchors it refers to, and the names it keeps of
/// the copies it gave up (the commons and weak externals its input doesn't
/// have: turbolib's, not the source's).
#[derive(Debug, Default, PartialEq, Eq)]
struct Giver {
    anchors: Vec<Vec<u8>>,
    commons: Vec<Vec<u8>>,
    moved: Vec<Vec<u8>>,
}

fn giver(member: &[u8], input: &[u8]) -> Giver {
    let out = externals(member);
    let own = externals(input);
    let own_kept: turbonop_hash::Set<&[u8]> = own
        .commons
        .iter()
        .chain(&own.weak)
        .map(Vec::as_slice)
        .collect();
    let commons: Vec<Vec<u8>> = out
        .commons
        .into_iter()
        .filter(|n| !own_kept.contains(n.as_slice()))
        .collect();
    let mut moved = commons.clone();
    moved.extend(
        out.weak
            .into_iter()
            .filter(|n| !own_kept.contains(n.as_slice())),
    );
    Giver {
        anchors: out
            .undefined
            .into_iter()
            .filter(|n| n.starts_with(ANCHOR_PREFIX))
            .collect(),
        commons,
        moved,
    }
}

/// A member turbolib made: its anchor, if it is a synthesized member, and
/// the external names it defines.
type MadeNames = (Option<Vec<u8>>, Vec<Vec<u8>>);

/// [`MadeNames`] of a member turbolib made, read from its symbol table.
fn made_names(member: &[u8]) -> MadeNames {
    let defined = externals(member).defined;
    let anchor = defined
        .iter()
        .find(|n| n.starts_with(ANCHOR_PREFIX))
        .cloned();
    (anchor, defined)
}

/// The names the index lists for a member turbolib made, under
/// `index_only`: its anchor, or its PCH symbol.
fn own_index_names(defined: &[Vec<u8>]) -> Vec<Vec<u8>> {
    defined
        .iter()
        .filter(|n| n.starts_with(ANCHOR_PREFIX) || n.starts_with(PCH_SYMBOL_PREFIX))
        .cloned()
        .collect()
}

/// A member turbolib made, as [`kept_made`] reads it: its anchor (if it
/// is a synthesized member) and the names it defines.
type MadeView<'m> = (Option<&'m [u8]>, &'m [Vec<u8>]);

/// Which members turbolib made stay: each that a kept member still refers
/// to by anchor (the others are left out: nothing would load them), as
/// long as every name it defines but its anchor is one a kept member gave
/// up. A copy whose givers all changed or went may be stale: the library is
/// folded afresh. A member without an anchor (the precompiled-types
/// member) stays.
fn kept_made(
    made: &[MadeView<'_>],
    anchors: &turbonop_hash::Set<&[u8]>,
    moved: &turbonop_hash::Set<&[u8]>,
) -> Result<Vec<bool>, Fresh> {
    let mut keep = Vec::with_capacity(made.len());
    for &(anchor, defined) in made {
        let Some(anchor) = anchor else {
            keep.push(true);
            continue;
        };
        if !anchors.contains(anchor) {
            keep.push(false);
            continue;
        }
        if defined
            .iter()
            .any(|n| n.as_slice() != anchor && !moved.contains(n.as_slice()))
        {
            return Err(Fresh::StaleCopies);
        }
        keep.push(true);
    }
    Ok(keep)
}

/// The library folded from the previous one, or why it must be folded
/// afresh.
pub(super) fn reuse<'a>(
    inputs: &[Input<'a>],
    incremental: &Incremental<'a>,
    options: &Options<'a>,
) -> Result<(Output<'a>, Report), Fresh> {
    let library_name = options.library_name;
    if incremental.refold {
        return Err(Fresh::Requested);
    }
    let previous = incremental.previous.ok_or(Fresh::NoPrevious)?;
    if has_duplicates(inputs) {
        return Err(Fresh::DuplicateNames);
    }
    let archive = turbonop_archive::Archive::parse(previous).map_err(|_| Fresh::Unreadable)?;
    let mut by_name: turbonop_hash::Map<Vec<u8>, &'a [u8]> = turbonop_hash::Map::default();
    let mut state = None;
    for m in archive.members() {
        if m.kind != turbonop_archive::MemberKind::File {
            continue;
        }
        if m.name.starts_with(STATE_PREFIX) {
            state = read_state(m.data);
            continue;
        }
        // (A name twice: neither is taken.)
        if by_name
            .insert(m.name.to_ascii_lowercase(), m.data)
            .is_some()
        {
            return Err(Fresh::DuplicateNames);
        }
    }
    let state = state.ok_or(Fresh::NoState)?;
    if state.fingerprint != incremental.fingerprint {
        return Err(Fresh::Mismatch);
    }
    let hashes = hashes(inputs);
    let entries: turbonop_hash::Map<Vec<u8>, &Entry> = state
        .entries
        .iter()
        .filter(|e| e.kind == Kind::Input)
        .map(|e| (e.name.to_ascii_lowercase(), e))
        .collect();
    let mut report = Report::default();
    // Each input's previous member, if it is the same input.
    let mut kept: Vec<Option<(&Entry, &'a [u8])>> = Vec::with_capacity(inputs.len());
    let mut hot = vec![false; inputs.len()];
    let mut saved = vec![0u64; inputs.len()];
    let mut seen = 0;
    for (m, input) in inputs.iter().enumerate() {
        report.input_bytes += input.data.len() as u64;
        let key = input.name.to_ascii_lowercase();
        // (A member changed saves, folded, about what it did.)
        saved[m] = entries.get(&key).map_or(0, |e| e.saved);
        let same = entries
            .get(&key)
            .filter(|e| e.hash == hashes[m] && e.size == input.data.len() as u64);
        match same {
            Some(&e) => {
                seen += 1;
                let data = *by_name.get(&key).ok_or(Fresh::MissingMember)?;
                hot[m] = e.hot;
                report.reused += 1;
                report.hot_kept += u64::from(e.hot);
                kept.push(Some((e, data)));
            }
            None => {
                seen += usize::from(entries.contains_key(&key));
                hot[m] = true;
                report.hot_new += 1;
                kept.push(None);
            }
        }
        report.saving += saved[m];
        if hot[m] {
            report.hot_bytes += input.data.len() as u64;
            report.given_back += saved[m];
        }
    }
    report.removed = (entries.len() - seen) as u64;
    let changed = report.hot_new + report.removed;
    if changed * 100 > (inputs.len() as u64).max(1) * u64::from(incremental.max_changed_percent) {
        return Err(Fresh::ManyChanged);
    }
    if report.given_back * 100 > report.saving * u64::from(incremental.max_waste_percent) {
        return Err(Fresh::Waste);
    }
    // What the kept givers say of their folds, and what the members
    // turbolib made define: their symbol tables, read in parallel.
    let givers: Vec<Option<Giver>> = turbonop_par::map_range(inputs.len(), 8, |m| {
        kept[m]
            .filter(|_| !hot[m])
            .map(|(_, data)| giver(data, inputs[m].data))
    });
    let made_entries: Vec<&Entry> = state
        .entries
        .iter()
        .filter(|e| e.kind == Kind::Made)
        .collect();
    let made_datas: Vec<&'a [u8]> = made_entries
        .iter()
        .map(|e| {
            by_name
                .get(&e.name.to_ascii_lowercase())
                .copied()
                .ok_or(Fresh::MissingMember)
        })
        .collect::<Result<_, _>>()?;
    let made: Vec<MadeNames> =
        turbonop_par::map_range(made_datas.len(), 1, |k| made_names(made_datas[k]));
    let mut anchors: turbonop_hash::Set<&[u8]> = turbonop_hash::Set::default();
    let mut moved: turbonop_hash::Set<&[u8]> = turbonop_hash::Set::default();
    for g in givers.iter().flatten() {
        anchors.extend(g.anchors.iter().map(Vec::as_slice));
        moved.extend(g.moved.iter().map(Vec::as_slice));
    }
    let views: Vec<MadeView<'_>> = made
        .iter()
        .map(|(a, d)| (a.as_deref(), d.as_slice()))
        .collect();
    let keep = kept_made(&views, &anchors, &moved)?;
    // A synthesized member no kept member refers to any more (every member
    // that gave it copies changed): folded afresh rather than left out.
    // link.exe's incremental relink of an image it went into failed when
    // it went away (LNK1236, LNK1107: the LLVM replay's run 3, steps 229,
    // 230 and 235, 11 to 101 of them at once), where a library folded
    // afresh links in full; left as it was, its stale copies would stay in
    // the image (an unchanged member isn't read again).
    // Unless the members that gave it copies all have them still, the same
    // (a header edit): then they give them up again, and it is made again
    // from their copies, under its name (`refold`).
    let mut refolded = Refolded::default();
    if keep.iter().any(|&k| !k) {
        let orphans: Vec<Orphan<'_, 'a>> = (0..made.len())
            .filter(|&k| !keep[k])
            .filter_map(|k| {
                Some(Orphan {
                    made: k,
                    anchor: made[k].0.as_deref()?,
                    name: &made_entries[k].name,
                    data: made_datas[k],
                })
            })
            .collect();
        // The members that may give again: changed, whose previous member
        // referred to an orphan's anchor; with the names it held as commons
        // (only those may become commons again: an own copy in an image
        // becoming a common is a full link, "previously initialized and is
        // now common").
        let wanted: turbonop_hash::Set<&[u8]> = orphans.iter().map(|o| o.anchor).collect();
        let candidates: Vec<Candidate> = (0..inputs.len())
            .filter(|&m| kept[m].is_none())
            .filter_map(|m| {
                let key = inputs[m].name.to_ascii_lowercase();
                entries.get(&key)?;
                let old = externals(by_name.get(&key)?);
                let refers: Vec<Vec<u8>> = old
                    .undefined
                    .into_iter()
                    .filter(|n| wanted.contains(n.as_slice()))
                    .collect();
                (!refers.is_empty()).then(|| Candidate {
                    member: m,
                    refers,
                    commons: old.commons.into_iter().collect(),
                })
            })
            .collect();
        // (Its records name the precompiled-types members turbolib made.)
        let types: Vec<&'a [u8]> = made_entries
            .iter()
            .zip(&made_datas)
            .filter(|(e, _)| e.name.starts_with(b"turbolib-types-"))
            .map(|(_, &d)| d)
            .collect();
        refolded =
            refold(inputs, &orphans, &candidates, &types, options).ok_or(Fresh::Unreferenced)?;
        // (Folded again, not written unfolded.)
        for &(m, _) in &refolded.givers {
            hot[m] = false;
            report.hot_new -= 1;
            report.hot_bytes -= inputs[m].data.len() as u64;
            report.given_back -= saved[m];
        }
        report.refolded = orphans.len() as u64;
        report.refolded_givers = refolded.givers.len() as u64;
    }
    let mut refolded_givers: Vec<Option<OutputMember<'a>>> =
        (0..inputs.len()).map(|_| None).collect();
    for (m, o) in refolded.givers {
        refolded_givers[m] = Some(o);
    }
    let mut refolded_made: Vec<Option<OutputMember<'a>>> = (0..made.len()).map(|_| None).collect();
    for (k, o) in refolded.made {
        refolded_made[k] = Some(o);
    }
    let members: Vec<OutputMember<'a>> = inputs
        .iter()
        .enumerate()
        .map(|(m, input)| match kept[m] {
            Some((e, data)) => OutputMember {
                name: Cow::Borrowed(input.name),
                data: Cow::Borrowed(data),
                holes: Vec::new(),
                symbol_table: None,
                synthesized: false,
                index_only: None,
                index_defined: if e.index_defined {
                    givers[m]
                        .as_ref()
                        .map_or_else(|| giver(data, input.data).commons, |g| g.commons.clone())
                } else {
                    Vec::new()
                },
            },
            None => refolded_givers[m]
                .take()
                .unwrap_or_else(|| passed_through(input)),
        })
        .collect();
    // The members turbolib made, where they were: those before the first
    // input's member, the inputs, and those after.
    let mut made_member = |k: usize| {
        refolded_made[k].take().unwrap_or_else(|| OutputMember {
            name: Cow::Owned(made_entries[k].name.clone()),
            data: Cow::Borrowed(made_datas[k]),
            holes: Vec::new(),
            symbol_table: None,
            synthesized: true,
            index_only: made_entries[k]
                .index_only
                .then(|| own_index_names(&made[k].1)),
            index_defined: Vec::new(),
        })
    };
    let first_input = state.entries.iter().position(|e| e.kind == Kind::Input);
    let split = first_input.unwrap_or(state.entries.len());
    let before = state.entries[..split]
        .iter()
        .filter(|e| e.kind == Kind::Made)
        .count();
    let mut out = Vec::with_capacity(made_entries.len() + members.len() + 1);
    out.extend((0..before).map(&mut made_member));
    out.extend(members);
    out.extend((before..made_entries.len()).map(&mut made_member));
    let mut output = Output {
        members: out,
        report: super::Report::default(),
    };
    output.report.members = inputs.len() as u64;
    output.report.bytes_in = report.input_bytes;
    output.report.bytes_out = output.members.iter().map(|m| m.len() as u64).sum();
    output.report.synthesized = output.members.iter().filter(|m| m.synthesized).count() as u64;
    let state_member = state_member(
        inputs,
        &output,
        (&hashes, &hot, &saved),
        incremental.fingerprint,
        library_name,
    );
    output.members.push(state_member);
    Ok((output, report))
}

/// A synthesized member no kept member refers to any more.
struct Orphan<'n, 'a> {
    /// Its place among the members turbolib made.
    made: usize,
    anchor: &'n [u8],
    name: &'n [u8],
    data: &'a [u8],
}

/// A changed member that may give an orphan its copies again: the
/// orphans' anchors its previous member referred to, and the names it held
/// as commons.
struct Candidate {
    member: usize,
    refers: Vec<Vec<u8>>,
    commons: turbonop_hash::Set<Vec<u8>>,
}

/// What [`refold`] made: the givers' members and the synthesized members,
/// by their places.
#[derive(Default)]
struct Refolded<'a> {
    givers: Vec<(usize, OutputMember<'a>)>,
    made: Vec<(usize, OutputMember<'a>)>,
}

/// Each orphan, made again for its givers' copies now (`candidates`):
/// where every giver's copy of each of its units is the same as its own,
/// it stays as it is, and each giver that held the names as commons before
/// gives its copy up again, referring to its anchor; where a copy changed,
/// its givers keep their own copies, and it keeps only the units still the
/// same, under its name and anchor. Either way it is where it was, so that
/// an image it went into reads it again there (link.exe fails on a member
/// gone: see `reuse`), with no stale copy, and never read again together
/// with givers holding commons of it that changed. `None` if an orphan
/// would hold nothing: the library is folded afresh.
fn refold<'a>(
    inputs: &[Input<'a>],
    orphans: &[Orphan<'_, 'a>],
    candidates: &[Candidate],
    types: &[&'a [u8]],
    options: &Options<'a>,
) -> Option<Refolded<'a>> {
    // What is read: the candidates, the orphans, and the library's PCH
    // objects (members with a `.debug$P`), which the candidates' records
    // name; then the PCH objects outside it (`pch=`).
    let cands: Vec<usize> = candidates.iter().map(|c| c.member).collect();
    let pchs: Vec<usize> = (0..inputs.len())
        .filter(|&m| !cands.contains(&m) && has_section(inputs[m].data, b".debug$P"))
        .collect();
    let mut mini: Vec<Input<'a>> = cands.iter().map(|&m| inputs[m]).collect();
    let first_orphan = mini.len();
    mini.extend(orphans.iter().map(|o| Input {
        name: b"turbolib-orphan.obj",
        data: o.data,
    }));
    mini.extend(types.iter().map(|&data| Input {
        name: b"turbolib-types.obj",
        data,
    }));
    mini.extend(pchs.iter().map(|&m| inputs[m]));
    let library = mini.len();
    let opts = Options {
        fold: crate::Fold::Identical,
        precomp: super::Precomp::None,
        incremental: None,
        ..*options
    };
    let needs = Needs {
        keep: true,
        ..Needs::of(&opts)
    };
    let mut parsed = turbonop_par::map_costed(
        mini.len(),
        |m| mini[m].data.len() as u64,
        |m| parse(&mini[m], needs),
    );
    let mut ambiguous = turbonop_hash::Set::default();
    if !options.pch_files.is_empty() {
        let mut read = external::read(options.pch_files, &parsed);
        parsed.append(&mut read.parsed);
        ambiguous = read.ambiguous;
    }
    let found = debug::find_pchs(&parsed, library, &ambiguous);
    debug::resolve(&mut parsed, true, library, &found, &|_| true);

    let mut removals: Vec<Vec<usize>> = vec![Vec::new(); cands.len()];
    let mut refers: Vec<Vec<&[u8]>> = vec![Vec::new(); cands.len()];
    let mut made = Vec::with_capacity(orphans.len());
    for (k, o) in orphans.iter().enumerate() {
        let oi = first_orphan + k;
        let po = &parsed[oi];
        // Its givers before: the candidates whose previous member referred
        // to its anchor.
        let givers: Vec<usize> = (0..cands.len())
            .filter(|&c| {
                candidates[c]
                    .refers
                    .iter()
                    .any(|a| a.as_slice() == o.anchor)
            })
            .collect();
        // For each of its units, the givers' copies now: whether each is the
        // same as its own, and those that may move again (held as commons
        // before, foldable).
        let mut unchanged = true;
        let mut moving: Vec<(usize, usize)> = Vec::new();
        let mut valid: Vec<(usize, usize)> = Vec::new();
        for (ui, u) in po.facts.units.iter().enumerate() {
            let mut names: Vec<&[u8]> = u.externals.iter().map(|n| &**n).collect();
            names.sort_unstable();
            let mut same = true;
            let mut eligible = Vec::new();
            for &c in &givers {
                let p = &parsed[c];
                let Some(v) = p.facts.units.iter().position(|v| {
                    let mut w: Vec<&[u8]> = v.externals.iter().map(|n| &**n).collect();
                    w.sort_unstable();
                    w == names
                }) else {
                    continue;
                };
                let w = &p.facts.units[v];
                if w.identity != u.identity {
                    same = false;
                } else if w.unfoldable.is_none()
                    && w.externals
                        .iter()
                        .all(|n| candidates[c].commons.contains(&**n))
                {
                    eligible.push((c, v));
                }
            }
            if same {
                valid.push((oi, ui));
            }
            if !same || eligible.is_empty() {
                unchanged = false;
            }
            moving.extend(eligible);
        }
        if unchanged {
            // Every copy the same as its own: it stays as it is (not read
            // again), and its givers give them up again (read again, with
            // commons: incremental).
            for &(c, v) in &moving {
                removals[c].push(v);
                if !refers[c].contains(&o.anchor) {
                    refers[c].push(o.anchor);
                }
            }
            continue;
        }
        // A copy changed: its givers keep their own copies (written
        // unfolded), and it keeps only its units still the same, under its
        // name and anchor, which nothing refers to now. (Read again with
        // givers that hold commons of it, link.exe links in full: "previously
        // initialized and is now common".)
        if valid.is_empty() {
            return None;
        }
        let s = Synth {
            environment: po.facts.environment,
            debug: debug::key(po),
            givers: Vec::new(),
            units: valid,
            copies: Vec::new(),
        };
        let mut skeleton = synthesize(
            &s,
            Objects::kept(&parsed),
            &parsed,
            None,
            o.anchor,
            o.name,
            options.moved_names,
        );
        let hash = skeleton_hash(&skeleton);
        set_stamp(&mut skeleton.bytes, precomp::nonzero_stamp(hash));
        made.push((
            o.made,
            OutputMember {
                name: Cow::Owned(o.name.to_vec()),
                data: Cow::Owned(skeleton.bytes),
                holes: skeleton.holes,
                symbol_table: Some(skeleton.symbol_table),
                synthesized: true,
                index_only: (options.pull == Pull::Preserve).then(|| vec![o.anchor.to_vec()]),
                index_defined: Vec::new(),
            },
        ));
    }
    // The givers, as the fold writes them (`rewrite_member`).
    let mut givers = Vec::new();
    for c in 0..cands.len() {
        if removals[c].is_empty() {
            continue;
        }
        removals[c].sort_unstable();
        removals[c].dedup();
        let input = &inputs[cands[c]];
        let Ok(File::Object(mut object)) = File::parse(input.data) else {
            return None;
        };
        let commons = options.moved_names == MovedNames::Commons;
        object.time_date_stamp = if commons {
            0
        } else {
            giver_stamp(input, &removals[c], &refers[c], false)
        };
        let mut skeleton = strip(
            object,
            &parsed[c],
            &removals[c],
            &refers[c],
            None,
            options.moved_names,
        );
        if commons {
            let hash = skeleton_hash(&skeleton);
            set_stamp(&mut skeleton.bytes, precomp::nonzero_stamp(hash));
        }
        givers.push((
            cands[c],
            OutputMember {
                name: Cow::Borrowed(input.name),
                data: Cow::Owned(skeleton.bytes),
                holes: skeleton.holes,
                symbol_table: Some(skeleton.symbol_table),
                synthesized: false,
                index_only: None,
                index_defined: if commons {
                    removals[c]
                        .iter()
                        .flat_map(|&u| parsed[c].facts.units[u].externals.iter())
                        .map(|n| n.to_vec())
                        .collect()
                } else {
                    Vec::new()
                },
            },
        ));
    }
    Some(Refolded { givers, made })
}

/// Whether a COFF object (regular or big) has a section named `name` (up
/// to eight bytes), read from its section headers alone.
fn has_section(d: &[u8], name: &[u8]) -> bool {
    let u16_at = |at: usize| d.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |at: usize| {
        d.get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let (count, first) = match (u16_at(0), u16_at(2)) {
        (Some(0), Some(0xFFFF)) => match (u16_at(4), u32_at(44)) {
            (Some(v), Some(n)) if v >= 2 => (n as usize, 56),
            _ => return false,
        },
        (_, Some(n)) => match u16_at(16) {
            Some(opt) => (n as usize, 20 + opt as usize),
            None => return false,
        },
        _ => return false,
    };
    (0..count).any(|i| {
        let at = first + 40 * i;
        d.get(at..at + 8).is_some_and(|n| {
            let end = n.iter().position(|&b| b == 0).unwrap_or(8);
            &n[..end] == name
        })
    })
}

fn has_duplicates(inputs: &[Input<'_>]) -> bool {
    let mut names: turbonop_hash::Set<Vec<u8>> = turbonop_hash::Set::default();
    inputs
        .iter()
        .any(|i| !names.insert(i.name.to_ascii_lowercase()))
}

/// The state member of `output` (made of `inputs`, whose members are
/// `output`'s unsynthesized ones in order), with each input's hash,
/// whether it is hot (written unfolded since the last fresh fold), and
/// what it saved then; named after the library's name.
pub(super) fn state_member<'a>(
    inputs: &[Input<'_>],
    output: &Output<'_>,
    (hashes, hot, saved): (&[u128], &[bool], &[u64]),
    fingerprint: u128,
    library_name: &[u8],
) -> OutputMember<'a> {
    let mut entries = Vec::with_capacity(output.members.len());
    let mut m = 0;
    for o in &output.members {
        if o.synthesized {
            entries.push(Entry {
                name: o.name.to_vec(),
                kind: Kind::Made,
                hash: 0,
                size: 0,
                hot: false,
                saved: 0,
                index_only: o.index_only.is_some(),
                index_defined: false,
            });
        } else {
            entries.push(Entry {
                name: o.name.to_vec(),
                kind: Kind::Input,
                hash: hashes[m],
                size: inputs[m].data.len() as u64,
                hot: hot[m],
                saved: saved[m],
                index_only: false,
                index_defined: !o.index_defined.is_empty(),
            });
            m += 1;
        }
    }
    let state = State {
        fingerprint,
        entries,
    };
    let mut h = H128::new();
    h.u64(0x0053_5441_5445); // "STATE"
    h.bytes(library_name);
    let name = format!(
        "{}{:016x}.obj",
        String::from_utf8_lossy(STATE_PREFIX),
        (h.finish() >> 64) as u64
    );
    OutputMember {
        name: Cow::Owned(name.into_bytes()),
        data: Cow::Owned(object(machine(inputs), &write_state(&state))),
        holes: Vec::new(),
        symbol_table: None,
        synthesized: true,
        index_only: Some(Vec::new()),
        index_defined: Vec::new(),
    }
}

/// The state of a fresh fold: every member's entry, none hot, each saving
/// what its member is smaller than its input.
pub(super) fn fresh_state<'a>(
    inputs: &[Input<'_>],
    output: &Output<'_>,
    fingerprint: u128,
    library_name: &[u8],
) -> OutputMember<'a> {
    let hashes = hashes(inputs);
    let hot = vec![false; inputs.len()];
    let saved: Vec<u64> = output
        .members
        .iter()
        .filter(|o| !o.synthesized)
        .zip(inputs)
        .map(|(o, i)| (i.data.len() as u64).saturating_sub(o.len() as u64))
        .collect();
    state_member(
        inputs,
        output,
        (&hashes, &hot, &saved),
        fingerprint,
        library_name,
    )
}

/// The inputs' machine: the first regular object's (a big object's too).
fn machine(inputs: &[Input<'_>]) -> u16 {
    inputs
        .iter()
        .find_map(|i| {
            let d = i.data;
            if d.len() < 20 {
                return None;
            }
            let first = u16::from_le_bytes([d[0], d[1]]);
            let second = u16::from_le_bytes([d[2], d[3]]);
            match (first, second) {
                // An import object, or a big object (its machine at 6).
                (0, 0xFFFF) => (d.len() >= 8 && u16::from_le_bytes([d[4], d[5]]) >= 2)
                    .then(|| u16::from_le_bytes([d[6], d[7]]))
                    .filter(|&m| m != 0),
                (0, _) => None,
                (m, _) => Some(m),
            }
        })
        .unwrap_or(0)
}

/// An object's external names: those it defines (in a section, or
/// absolute), those it refers to (undefined, not common or weak), its
/// commons, and its weak externals.
#[derive(Debug, Default, PartialEq, Eq)]
struct Externals {
    defined: Vec<Vec<u8>>,
    undefined: Vec<Vec<u8>>,
    commons: Vec<Vec<u8>>,
    weak: Vec<Vec<u8>>,
}

/// [`Externals`] of a COFF object (regular or big), read from its symbol
/// table alone; none of anything else.
fn externals(data: &[u8]) -> Externals {
    read_externals(data).unwrap_or_default()
}

fn read_externals(d: &[u8]) -> Option<Externals> {
    let u16_at = |at: usize| Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?));
    let (big, table, count, record) = match (u16_at(0)?, u16_at(2)?) {
        (0, 0xFFFF) => {
            // An import object has no symbol table; a big object's
            // version is 2.
            if u16_at(4)? < 2 {
                return None;
            }
            (true, u32_at(48)? as usize, u32_at(52)? as usize, 20)
        }
        _ => (false, u32_at(8)? as usize, u32_at(12)? as usize, 18),
    };
    let strings = table.checked_add(count.checked_mul(record)?)?;
    let mut out = Externals::default();
    let mut i = 0;
    while i < count {
        let at = table + i * record;
        let raw = d.get(at..at + 8)?;
        let name = if raw[..4] == [0; 4] {
            let off = strings + u32::from_le_bytes(raw[4..8].try_into().ok()?) as usize;
            let rest = d.get(off..)?;
            &rest[..rest.iter().position(|&b| b == 0)?]
        } else {
            &raw[..raw.iter().position(|&b| b == 0).unwrap_or(8)]
        };
        let value = u32_at(at + 8)?;
        let (section, class, aux) = if big {
            (
                i32::from_le_bytes(d.get(at + 12..at + 16)?.try_into().ok()?),
                *d.get(at + 18)?,
                *d.get(at + 19)?,
            )
        } else {
            (
                i32::from(i16::from_le_bytes(
                    d.get(at + 12..at + 14)?.try_into().ok()?,
                )),
                *d.get(at + 16)?,
                *d.get(at + 17)?,
            )
        };
        // IMAGE_SYM_CLASS_EXTERNAL (a weak external's class is 105).
        // (A synthesized member's anchor is absolute: section -1.)
        if class == 2 {
            if section > 0 || section == -1 {
                out.defined.push(name.to_vec());
            } else if section == 0 && value == 0 {
                out.undefined.push(name.to_vec());
            } else if section == 0 {
                out.commons.push(name.to_vec());
            }
        } else if class == 105 {
            // IMAGE_SYM_CLASS_WEAK_EXTERNAL.
            out.weak.push(name.to_vec());
        }
        i += 1 + usize::from(aux);
    }
    Some(out)
}

/// A COFF object holding `data` in one section that links drop.
fn object(machine: u16, data: &[u8]) -> Vec<u8> {
    const HEADER: usize = 20;
    const SECTION_HEADER: usize = 40;
    // IMAGE_SCN_LNK_INFO | IMAGE_SCN_LNK_REMOVE | IMAGE_SCN_ALIGN_1BYTES.
    const CHARACTERISTICS: u32 = 0x0000_0200 | 0x0000_0800 | 0x0010_0000;
    let mut o = Vec::with_capacity(HEADER + SECTION_HEADER + data.len());
    o.extend_from_slice(&machine.to_le_bytes());
    o.extend_from_slice(&1u16.to_le_bytes()); // sections
    o.extend_from_slice(&0u32.to_le_bytes()); // stamp
    o.extend_from_slice(&0u32.to_le_bytes()); // symbol table
    o.extend_from_slice(&0u32.to_le_bytes()); // symbols
    o.extend_from_slice(&0u16.to_le_bytes()); // optional header
    o.extend_from_slice(&0u16.to_le_bytes()); // characteristics
    o.extend_from_slice(SECTION);
    o.extend_from_slice(&0u32.to_le_bytes()); // virtual size
    o.extend_from_slice(&0u32.to_le_bytes()); // virtual address
    o.extend_from_slice(&(data.len() as u32).to_le_bytes());
    o.extend_from_slice(&((HEADER + SECTION_HEADER) as u32).to_le_bytes());
    o.extend_from_slice(&0u32.to_le_bytes()); // relocations
    o.extend_from_slice(&0u32.to_le_bytes()); // line numbers
    o.extend_from_slice(&0u16.to_le_bytes());
    o.extend_from_slice(&0u16.to_le_bytes());
    o.extend_from_slice(&CHARACTERISTICS.to_le_bytes());
    o.extend_from_slice(data);
    o
}

/// The state section's bytes in a state member, if it is one.
fn section_data(member: &[u8]) -> Option<&[u8]> {
    if member.len() < 60 || u16::from_le_bytes([member[2], member[3]]) != 1 {
        return None;
    }
    let h = &member[20..60];
    if &h[..8] != SECTION {
        return None;
    }
    let size = u32::from_le_bytes(h[16..20].try_into().ok()?) as usize;
    let at = u32::from_le_bytes(h[20..24].try_into().ok()?) as usize;
    member.get(at..at.checked_add(size)?)
}

fn write_state(state: &State) -> Vec<u8> {
    let mut w = Vec::new();
    w.extend_from_slice(MAGIC);
    w.extend_from_slice(&VERSION.to_le_bytes());
    w.extend_from_slice(&state.fingerprint.to_le_bytes());
    w.extend_from_slice(&(state.entries.len() as u32).to_le_bytes());
    for e in &state.entries {
        w.extend_from_slice(&(e.name.len() as u32).to_le_bytes());
        w.extend_from_slice(&e.name);
        w.push(e.kind as u8);
        w.push(u8::from(e.hot) | u8::from(e.index_only) << 1 | u8::from(e.index_defined) << 2);
        w.extend_from_slice(&e.hash.to_le_bytes());
        w.extend_from_slice(&e.size.to_le_bytes());
        w.extend_from_slice(&e.saved.to_le_bytes());
    }
    w
}

/// A reader of the state's fields; `None` past its end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn u128(&mut self) -> Option<u128> {
        Some(u128::from_le_bytes(self.take(16)?.try_into().ok()?))
    }
}

fn read_state(member: &[u8]) -> Option<State> {
    let mut r = Reader(section_data(member)?);
    if r.take(16)? != MAGIC || r.u32()? != VERSION {
        return None;
    }
    let fingerprint = r.u128()?;
    let n = r.u32()? as usize;
    if n > r.0.len() {
        return None;
    }
    let mut entries = Vec::with_capacity(n);
    for _ in 0..n {
        let len = r.u32()? as usize;
        let name = r.take(len)?.to_vec();
        let kind = match r.u8()? {
            0 => Kind::Input,
            1 => Kind::Made,
            _ => return None,
        };
        let flags = r.u8()?;
        if flags & !7 != 0 {
            return None;
        }
        entries.push(Entry {
            name,
            kind,
            hot: flags & 1 != 0,
            index_only: flags & 2 != 0,
            index_defined: flags & 4 != 0,
            hash: r.u128()?,
            size: r.u64()?,
            saved: r.u64()?,
        });
    }
    r.0.is_empty().then_some(State {
        fingerprint,
        entries,
    })
}

#[cfg(test)]
#[path = "previous_tests.rs"]
mod tests;
