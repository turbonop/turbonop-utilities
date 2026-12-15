//! The output sections: which there are, their order, and the order of the
//! groups in each.

use super::OutputSection;
use super::chunk::ChunkKind;
use super::groups::{Group, Groups};
use super::guard_targets::group_is_there;
use super::live::keep_executed;
use super::room::IMPORTS;
use super::section_names::{base_name, discardable_section, kept_in_memory, output_name};
use crate::address::Rva;
use crate::config::Config;
use crate::index::{ChunkId, FileId, List, SectionId};
use crate::merge::{CONTENTS, Plan, attributes_given, made_by_link, stronger_contents};
use crate::object::{Selection, scn};
use crate::resolve::{FileKind, Resolved};
use turbonop_hash::{Map, Set};

/// Where the output sections are, by name: those of one name each with its
/// own groups' attributes, or none if it has merged groups only.
#[derive(Default)]
struct SectionPlaces(Map<Vec<u8>, Vec<(Option<u32>, usize)>>);

impl SectionPlaces {
    /// `name`'s section of the attributes `own` is at `at`.
    fn add(&mut self, name: &[u8], own: Option<u32>, at: usize) {
        self.0.entry(name.to_vec()).or_default().push((own, at));
    }

    /// Where `name`'s section of the attributes `own` is, or its first.
    fn find(&self, name: &[u8], own: Option<u32>) -> Option<usize> {
        let same = |of: &&(Option<u32>, usize)| own.is_none() || of.0 == own;
        Some(self.0.get(name)?.iter().find(same)?.1)
    }
}

/// An output section yet to be placed.
struct Named {
    name: Vec<u8>,
    /// Its own groups' characteristics, or none if it has merged groups
    /// only.
    own: Option<u32>,
    characteristics: u32,
}

/// The output sections: each a name and its own groups' characteristics (a
/// group is the section's own when its name is the section's, `$` suffix
/// aside; the rest were merged into it). Sections of one name whose own
/// groups' characteristics differ stay apart, as link.exe writes them
/// (warning LNK4078: a read-only .CRT and a writable one); a merged group
/// goes to its name's first section.
struct Sections {
    list: Vec<Named>,
    places: SectionPlaces,
}

impl Sections {
    /// The sections of `groups`, sorted.
    fn new(plan: &Plan, groups: &[Group]) -> Sections {
        let mut sections = Sections {
            list: Vec::new(),
            places: SectionPlaces::default(),
        };
        for g in groups.iter().filter(|g| g.is_own()) {
            let own = Some(g.characteristics);
            if sections.places.find(&g.output, own).is_none() {
                sections.add(&g.output, own, g.characteristics);
            }
        }
        // (A section of merged groups only: the attributes a merge made it
        // with, or link.exe's own section's, or else its groups', combined.)
        let mut settled: Set<&[u8]> = Set::default();
        for g in groups.iter().filter(|g| !g.is_own()) {
            if let Some(i) = sections.places.find(&g.output, None) {
                let section = &mut sections.list[i];
                if section.own.is_none() && !settled.contains(g.output.as_slice()) {
                    section.characteristics |= g.characteristics;
                }
                continue;
            }
            let made = plan.made.iter().find(|(n, _)| *n == g.output);
            let made = made.map(|m| m.1).or_else(|| made_by_link(&g.output));
            if made.is_some() {
                settled.insert(&g.output);
            }
            sections.add(&g.output, None, made.unwrap_or(g.characteristics));
        }
        sections.set_contents(plan, groups);
        sections
    }

    fn add(&mut self, name: &[u8], own: Option<u32>, characteristics: u32) {
        self.places.add(name, own, self.list.len());
        self.list.push(Named {
            name: name.to_vec(),
            own,
            characteristics,
        });
    }

    /// Which section `group` goes to: the one of its name whose own groups'
    /// attributes are its, or (a group merged into it) the first of its
    /// name.
    fn of(&self, group: &Group) -> Option<usize> {
        let own = group.is_own().then_some(group.characteristics);
        self.places.find(&group.output, own)
    }

    /// Each section's contents: the strongest of everything in it (its
    /// groups', discarded ones' too), as link.exe's merges make them: code
    /// over initialized data over uninitialized data. (Not what came by a
    /// placing that changes nothing, `.tls`'s: see `Plan::unchanging`.)
    fn set_contents(&mut self, plan: &Plan, groups: &[Group]) {
        let mut contents: Vec<u32> = self.list.iter().map(|s| s.characteristics).collect();
        for g in groups.iter().filter(|g| !is_unchanging(plan, &g.name)) {
            if let Some(i) = self.of(g) {
                contents[i] = stronger_contents(contents[i], g.characteristics);
            }
        }
        for (s, c) in self.list.iter_mut().zip(contents) {
            s.characteristics = (s.characteristics & !CONTENTS) | c;
        }
    }

    /// Puts the sections in the image's order.
    fn sort(&mut self, config: &Config, plan: &Plan, met: &FirstMet) {
        let made: Map<&[u8], usize> = plan
            .made
            .iter()
            .enumerate()
            .map(|(i, (n, _))| (n.as_slice(), i))
            .collect();
        self.list.sort_by_key(|s| rank(config, &made, met, s));
        self.places = SectionPlaces::default();
        for (i, s) in self.list.iter().enumerate() {
            self.places.add(&s.name, s.own, i);
        }
    }
}

/// Whether the group `name` goes where it does by a merge that changes
/// nothing there.
fn is_unchanging(plan: &Plan, name: &[u8]) -> bool {
    let mut at = base_name(name).to_vec();
    for _ in 0..=plan.merges.len() {
        if plan.unchanging.contains(&at) {
            return true;
        }
        match plan.merges.iter().find(|(from, _)| *from == at) {
            Some((_, to)) => at.clone_from(to),
            None => break,
        }
    }
    false
}

/// Where an output section was first met: by the inputs' sections, discarded
/// ones too, in the link's order, as link.exe makes its sections; one of the
/// linker's own where it was made among the inputs': after the input
/// sections made before it.
type Met = (usize, usize);

/// Where each output section was first met. (A section's place is its own
/// groups', not those merged into it; a section of merged groups only is
/// where the first of them was.)
#[derive(Default)]
struct FirstMet {
    /// By name, its own groups.
    own: Map<Vec<u8>, Met>,
    /// By name, the groups merged into it.
    merged: Map<Vec<u8>, Met>,
    /// By name and characteristics, the first of its own groups.
    group: Map<(Vec<u8>, u32), usize>,
}

impl FirstMet {
    /// Where the sections of `groups` (in input order) were met.
    fn new(plan: &Plan, groups: &[Group]) -> FirstMet {
        let inputs: Map<&[u8], usize> = plan
            .inputs
            .iter()
            .enumerate()
            .map(|(i, (n, _))| (*n, i))
            .collect();
        let mut met = FirstMet::default();
        let mut last = 0;
        for (i, g) in groups.iter().enumerate() {
            let at = match inputs.get(base_name(&g.name)) {
                Some(&m) => {
                    last = last.max(m);
                    (m, 0)
                }
                None => (last, i + 1),
            };
            let sections = if g.is_own() {
                let key = (g.output.clone(), g.characteristics);
                met.group.entry(key).or_insert(i);
                &mut met.own
            } else {
                &mut met.merged
            };
            let first = sections.entry(g.output.clone()).or_insert(at);
            *first = (*first).min(at);
        }
        met
    }
}

/// What the output sections are sorted by (see [`rank`]).
type Rank = (u32, u32, usize, Met, (bool, usize));

/// Where a section goes, in link.exe's order: what is never paged (a
/// driver's sections, but the pageable, or `/SECTION`'s `!P`), then the rest,
/// then the resources, then what is discardable (`/SECTION`'s `D` and a
/// driver's `INIT` too); within each, code, then uninitialized data, then
/// initialized data; within those, the sections link.exe makes first (in
/// `ORDER`'s order), then as the link met them, then those the merges made
/// (`made`, numbered).
fn rank(config: &Config, made: &Map<&[u8], usize>, met: &FirstMet, s: &Named) -> Rank {
    const ORDER: [&[u8]; 9] = [
        b".bss", b".rdata", b".data", b".pdata", b".idata", b".didat", b".edata", b".xdata",
        b".tls",
    ];
    let name = s.name.as_slice();
    let order = if discardable_section(config, name, s.characteristics) {
        3
    } else if name == b".rsrc" {
        2
    } else if kept_in_memory(config, name) {
        0
    } else {
        1
    };
    let kind = if s.characteristics & scn::CNT_CODE != 0 {
        0
    } else if s.characteristics & scn::CNT_UNINITIALIZED_DATA != 0 {
        1
    } else {
        2
    };
    let fixed = ORDER.iter().position(|o| *o == name).unwrap_or(ORDER.len());
    let own = met.own.get(name);
    let first = match made.get(name) {
        Some(&i) if own.is_none() => (usize::MAX / 2, i),
        _ => own
            .or_else(|| met.merged.get(name))
            .copied()
            .unwrap_or((usize::MAX, 0)),
    };
    // (The imports' own section before an object's read-only one.)
    let imports = name == b".idata" && s.own == Some(IMPORTS);
    let group = s
        .own
        .and_then(|c| met.group.get(&(s.name.clone(), c)).copied())
        .unwrap_or(usize::MAX);
    (order, kind, fixed, first, (!imports, group))
}

/// `/ORDER`: in each group, the functions it names first, in its order
/// (`order`), then the rest as they were (as link.exe orders them).
pub(super) fn apply_order(
    r: &Resolved,
    order: &Map<(FileId, SectionId), u32>,
    groups: &mut Groups<'_>,
) {
    if order.is_empty() {
        return;
    }
    /// The longest chain of associative sections followed.
    const CHAIN: usize = 16;
    let chunks = &groups.chunks;
    for group in &mut groups.list {
        // A function's associative sections (its unwind data) follow it.
        // (Found once for each, not for each comparison.)
        group.chunks.sort_by_cached_key(|&c| match chunks[c].kind {
            ChunkKind::Input(f, mut s) => {
                if let FileKind::Object { object, .. } = &r.files[f].kind {
                    for _ in 0..CHAIN {
                        match object.sections[s].comdat {
                            Some(Selection::Associative(p)) => s = p,
                            _ => break,
                        }
                    }
                }
                order.get(&(f, s)).copied().unwrap_or(u32::MAX)
            }
            _ => u32::MAX,
        });
    }
}

/// `/GUARD`'s function table lists only what the image can execute, and only
/// that is aligned for it.
fn drop_unexecuted(
    r: &Resolved,
    sections: &Sections,
    guard: &mut crate::guard::Tables,
    groups: &mut Groups<'_>,
) {
    if guard.functions.is_empty() {
        return;
    }
    let executed = |g: &Group| {
        sections.of(g).is_some_and(|i| {
            let s = &sections.list[i];
            attributes_given(&r.config, &s.name, s.characteristics) & scn::MEM_EXECUTE != 0
        })
    };
    keep_executed(r, guard, &groups.chunks, &groups.list, &executed);
    let functions = guard.count(0);
    let chunks = &mut groups.chunks;
    let has_table = |g: &Group| {
        let table = |c: &ChunkId| matches!(chunks[*c].kind, ChunkKind::GuardTable(0));
        g.name == crate::guard::GROUPS[0] && g.chunks.iter().any(table)
    };
    if let Some(g) = groups.list.iter().position(has_table) {
        for &c in &groups.list[g].chunks {
            chunks[c].size = functions * crate::guard::entry_size(guard);
        }
        if functions == 0 {
            groups.list.remove(g);
        }
    }
}

/// The output sections of `groups`, in the image's order, each with its
/// groups in order and its chunks: link.exe's order first, then the others
/// in input order (as link.exe meets them). `coff_groups` is the chunk of the
/// groups' list, sized here.
pub(super) fn output_sections(
    r: &Resolved,
    plan: &Plan,
    guard: &mut crate::guard::Tables,
    coff_groups: Option<ChunkId>,
    groups: &mut Groups<'_>,
) -> Vec<OutputSection> {
    let config = &r.config;
    let met = FirstMet::new(plan, &groups.list);
    groups.list.sort_by(|a, b| a.key().cmp(&b.key()));
    let mut sections = Sections::new(plan, &groups.list);
    drop_unexecuted(r, &sections, guard, groups);
    sections.sort(config, plan, &met);

    let mut groups_of: Vec<Vec<&Group>> = vec![Vec::new(); sections.list.len()];
    for g in &groups.list {
        groups_of[sections.of(g).unwrap_or(0)].push(g);
    }
    let last = groups_after_data(plan, &groups.list);
    let mut out: Vec<OutputSection> = sections
        .list
        .into_iter()
        .zip(groups_of)
        .map(|(s, mut mine)| {
            sort_groups(&last, &mut mine);
            if plan.exports_placed {
                place_exports(&mut mine);
            }
            OutputSection {
                characteristics: if s.name == b".idata" && !config.incremental_layout() {
                    s.characteristics & !scn::MEM_WRITE
                } else {
                    s.characteristics
                },
                name: s.name,
                // (In the groups' order: uninitialized data among the rest
                // takes room in the file too, as link.exe lays it out.)
                chunks: mine.iter().flat_map(|g| g.chunks.iter().copied()).collect(),
                rva: Rva::ZERO,
                virtual_size: 0,
                raw_size: 0,
                file_offset: 0,
                groups: mine
                    .iter()
                    .map(|g| (g.name.clone(), g.chunks.clone()))
                    .collect(),
            }
        })
        .collect();
    if let Some(c) = coff_groups {
        groups.chunks[c].size = coff_groups_size(&out, &groups.chunks);
    }
    // Empty sections aren't written (the loader refuses a section of no
    // size).
    let chunks = &groups.chunks;
    out.retain(|s| s.chunks.iter().any(|&c| chunks[c].size > 0));
    set_attributes(config, plan, &mut out);
    out
}

/// The groups that went by link.exe's own merge of uninitialized data to
/// where .data goes (by their input names): after the rest.
fn groups_after_data<'g>(plan: &Plan, groups: &'g [Group]) -> Set<&'g [u8]> {
    let Some(i) = plan.bss_follows else {
        return Set::default();
    };
    let mut without = plan.merges.clone();
    without.remove(i);
    groups
        .iter()
        .filter(|g| g.output != b".bss" && output_name(&g.name, &without) == b".bss")
        .map(|g| g.name.as_slice())
        .collect()
}

/// Sorts a section's groups in link.exe's order (as its COFF groups record
/// it): every group by its name, the merged ones among the section's own;
/// except the imports': the address table (`.idata$5`) first, the rest of
/// `.idata$` last, after the delay-load tables, then uninitialized data that
/// went where .data went (`last`).
fn sort_groups(last: &Set<&[u8]>, groups: &mut [&Group]) {
    let rank = |g: &Group| {
        let name = g.name.as_slice();
        if name == b".idata$5" {
            0
        } else if last.contains(name) {
            3
        } else if name.starts_with(b".idata$") {
            4
        } else if name.starts_with(b".didat$") && (name != b".didat$5" || g.output == b".didat") {
            2
        } else {
            1
        }
    };
    groups.sort_by(|a, b| (rank(a), &a.name).cmp(&(rank(b), &b.name)));
}

/// Puts the export directory, if it is among `groups`, where link.exe places
/// it: after the inputs' groups, among the last ones by name (after .didat$,
/// before .idata$; after uninitialized data that went where .data went), and
/// its own .rdata$voltmd and .rdata$zzzdbg then each go before the first
/// group that sorts after them: a DLL without imports or unwind data has
/// .rdata, .edata, .rdata$voltmd; with unwind data, .rdata, .rdata$voltmd,
/// .rdata$zzzdbg, .xdata, .edata. (Not where a `/MERGE` put it: there it is a
/// group as any.)
fn place_exports(groups: &mut Vec<&Group>) {
    let Some(e) = groups.iter().position(|g| g.name == b".edata") else {
        return;
    };
    let exports = groups.remove(e);
    let is_late = |g: &&Group| matches!(g.name.as_slice(), b".rdata$voltmd" | b".rdata$zzzdbg");
    let (late, mut order): (Vec<&Group>, Vec<&Group>) = groups.drain(..).partition(is_late);
    let is_tail = |g: &Group| {
        let name = g.name.as_slice();
        (name.starts_with(b".idata$") && name != b".idata$5") || name.starts_with(b".didat$")
    };
    let cut = order
        .iter()
        .position(|g| is_tail(g) && g.name > exports.name)
        .unwrap_or(order.len());
    let tail = order.split_off(cut);
    order.push(exports);
    for g in late {
        let at = order
            .iter()
            .position(|o| o.name > g.name)
            .unwrap_or(order.len());
        order.insert(at, g);
    }
    order.extend(tail);
    *groups = order;
}

/// The COFF groups' list's size: each section's groups, each 8 bytes and its
/// name (NUL-terminated, to 4 bytes), after a 4-byte signature. Its room is
/// for every group something is in, empty or not (an assembler's empty
/// .gssep$x and .gsspr$y, whose sections aren't written), as link.exe
/// reserves it; only those not empty are listed.
fn coff_groups_size(sections: &[OutputSection], chunks: &List<ChunkId, super::Chunk>) -> u32 {
    4 + sections
        .iter()
        .flat_map(|s| &s.groups)
        .filter(|(_, group)| group_is_there(chunks, group))
        .map(|(name, _)| 8 + ((crate::n32(name.len()) + 1 + 3) & !3))
        .sum::<u32>()
}

/// Gives the sections `/SECTION`'s attributes, every section of the name's,
/// as link.exe sets them; and a driver's, what keeps them in memory.
fn set_attributes(config: &Config, plan: &Plan, sections: &mut [OutputSection]) {
    for s in &mut *sections {
        s.characteristics = attributes_given(config, &s.name, s.characteristics);
    }
    // A driver's sections stay in memory (NOT_PAGED) but for its pageable
    // ones and what is discardable (unless `/SECTION` gives them `!P`); its
    // `INIT` is discardable, whatever `/SECTION` says (and stays in memory
    // if no input has one: the import tables' alone).
    if config.driver.is_some() {
        for s in sections {
            if s.name == b"INIT" {
                s.characteristics |= scn::MEM_DISCARDABLE;
                if !plan.inputs.iter().any(|i| i.0 == b"INIT") {
                    s.characteristics |= scn::MEM_NOT_PAGED;
                }
            }
            if kept_in_memory(config, &s.name) && s.characteristics & scn::MEM_DISCARDABLE == 0 {
                s.characteristics |= scn::MEM_NOT_PAGED;
            }
        }
    }
}
