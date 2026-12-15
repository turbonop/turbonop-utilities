//! Deciding which copies fold, group by group, and laying out the
//! synthesized members that hold the survivors ([`Decider`]); then what
//! each member gives up ([`apply`]).

use super::*;

/// Decides, group by group, which copies fold, and lays out the
/// synthesized members that hold the survivors.
pub(super) struct Decider<'d, 'p, 'a> {
    pub(super) parsed: &'p [Parsed<'a>],
    pub(super) options: Options<'d>,
    pub(super) first_definer: &'d NameMap<'p, usize>,
    pub(super) one_code: &'d NameMap<'p, Option<u128>>,
    pub(super) one_key: &'d NameMap<'p, Option<u128>>,
    pub(super) report: &'d mut Report,
    /// Each member's units that move, and how.
    pub(super) removals: Vec<Vec<usize>>,
    /// Each member's units that move whose copy is the survivor's code (so
    /// the synthesized member holds the same locals they reach).
    pub(super) same: Vec<Vec<usize>>,
    pub(super) synth_of: HashMap<(u128, u64, Vec<usize>), usize>,
    pub(super) synths: Vec<Synth>,
    /// The groups decided to fold, in order (see [`apply`]).
    pub(super) pending: Vec<Pending>,
}

impl<'a> Decider<'_, '_, 'a> {
    pub(super) fn unit(&self, (m, u): (usize, usize)) -> &units::Unit<'a> {
        &self.parsed[m].facts.units[u]
    }

    /// One group of copies: by identity, or (`by_name`) by name under
    /// select-any.
    pub(super) fn group(&mut self, c: &[(usize, usize)], by_name: bool) {
        // The copies that can move; the first of them survives. A copy that
        // can't stays where it is.
        let movable: Vec<(usize, usize)> = c
            .iter()
            .copied()
            .filter(|&x| self.unit(x).unfoldable.is_none())
            .collect();
        for &x in c {
            if let Some(w) = self.unit(x).unfoldable {
                *self.report.not_folded.entry(w).or_default() += 1;
            }
        }
        if movable.len() < 2 {
            if movable.len() == 1 {
                let w = if c.len() < 2 {
                    Unfoldable::Single
                } else {
                    Unfoldable::CopyUnfoldable
                };
                *self.report.not_folded.entry(w).or_default() += 1;
            }
            return;
        }
        if by_name {
            self.select_any(&movable);
        } else {
            self.identical(&movable);
        }
    }

    pub(super) fn not_folded(&mut self, c: &[(usize, usize)], why: Unfoldable) {
        *self.report.not_folded.entry(why).or_default() += c.len().max(1) as u64;
        if c.len() > 1 {
            *self.report.not_folded_bytes.entry(why).or_default() +=
                self.unit(c[0]).size * (c.len() as u64 - 1);
        }
    }

    /// Copies with the same identity (`--fold=identical`, and what
    /// select-any leaves).
    pub(super) fn identical(&mut self, c: &[(usize, usize)]) {
        let first = c[0];
        // Under Preserve, a link must get the same code for each name, from
        // the same members. Which copy a link keeps depends on which members
        // it loads and in what order, so a name folds only if every
        // definition of it in the library is a unit with the same code;
        // then any copy is the same. Which members load doesn't change,
        // whatever they do when loaded: every member keeps each name it gave
        // up defined, as an alias, so the index sends every name to the
        // member it sent it to (see `Pull::Preserve`).
        if self.options.pull == Pull::Preserve
            && self.unit(first).externals.iter().any(|n| {
                self.one_code.get(n.as_ref()).copied().flatten() != Some(self.unit(first).code)
            })
        {
            self.not_folded(c, Unfoldable::OtherDefinitions);
            return;
        }
        self.fold(first, c, false);
    }

    /// Copies of one name, selection, and environment, under select-any:
    /// what the linker could choose among (see `docs/turbonop-lib.md`,
    /// "`--fold`").
    pub(super) fn select_any(&mut self, c: &[(usize, usize)]) {
        let first = c[0];
        let all_same = c
            .iter()
            .all(|&x| self.unit(x).identity == self.unit(first).identity);
        let selection = self.unit(first).selection;
        // SAME_SIZE and EXACT_MATCH copies that disagree would fail a link
        // that has two of them: they stay, and only identical ones fold.
        let agree = match selection {
            ComdatSelection::SAME_SIZE => c
                .iter()
                .all(|&x| self.unit(x).leader_size == self.unit(first).leader_size),
            ComdatSelection::EXACT_MATCH => c.iter().all(|&x| {
                self.unit(x).checksum == self.unit(first).checksum
                    && self.unit(x).leader_size == self.unit(first).leader_size
            }),
            _ => true,
        };
        if !agree {
            self.report.mismatches.push(Mismatch {
                names: self
                    .unit(first)
                    .externals
                    .iter()
                    .map(|n| n.to_vec())
                    .collect(),
                selection,
                copies: c
                    .iter()
                    .map(|&x| (x.0, self.unit(x).leader_size, self.unit(x).checksum))
                    .collect(),
            });
            // By identity, in order of first appearance.
            let mut subgroups: Vec<Vec<(usize, usize)>> = Vec::new();
            let mut of: HashMap<u128, usize> = HashMap::default();
            for &x in c {
                let g = *of.entry(self.unit(x).identity).or_insert_with(|| {
                    subgroups.push(Vec::new());
                    subgroups.len() - 1
                });
                subgroups[g].push(x);
            }
            for g in subgroups {
                if g.len() < 2 {
                    *self
                        .report
                        .not_folded
                        .entry(Unfoldable::SelectAnyMismatch)
                        .or_default() += 1;
                } else {
                    self.identical(&g);
                }
            }
            return;
        }
        // The survivor: the first, or the largest (as LARGEST keeps it).
        let pick_largest = selection == ComdatSelection::LARGEST
            || matches!(self.options.fold, Fold::SelectAny(Pick::Largest));
        let survivor = if pick_largest {
            let mut best = first;
            for &x in c {
                if self.unit(x).leader_size > self.unit(best).leader_size {
                    best = x;
                }
            }
            best
        } else {
            first
        };
        let mut why = None;
        if self.options.pull == Pull::Preserve {
            // Every definition of its names in the library is a copy of
            // this group's kind, so whichever copy a link would have kept,
            // it could have kept the survivor.
            if self.unit(first).externals.iter().any(|n| {
                self.one_key.get(n.as_ref()).copied().flatten() != Some(self.unit(first).name_key)
            }) {
                why = Some(Unfoldable::OtherDefinitions);
            }
            // The survivor refers to no name a copy it stands for doesn't:
            // each member that gave a copy keeps the copy's references, so
            // a link that loads it needs nothing new, and loads no other
            // member.
            if why.is_none() && !all_same {
                // (Read with the members' objects.)
                let refs = |x: (usize, usize)| self.parsed[x.0].references[x.1];
                let r0 = refs(survivor);
                if c.iter().any(|&x| refs(x) != r0) {
                    why = Some(Unfoldable::DifferingReferences);
                }
            }
        }
        if let Some(w) = why {
            self.not_folded(c, w);
            return;
        }
        self.fold(survivor, c, !all_same);
    }

    /// Folds `removed` (the copies that move, in member order) into the
    /// synthesized member for their members, holding `survivor`: as a
    /// pending group, which [`apply`] applies once every group is
    /// decided and its synthesized member is known to save enough.
    pub(super) fn fold(
        &mut self,
        survivor: (usize, usize),
        removed: &[(usize, usize)],
        differing: bool,
    ) {
        let mut givers: Vec<usize> = removed.iter().map(|&(m, _)| m).collect();
        givers.dedup();
        // (And the PCH its CodeView names, if any: see debug::key.)
        let environment = self.parsed[survivor.0].facts.environment;
        let key = (
            environment,
            debug::key(&self.parsed[survivor.0]),
            givers.clone(),
        );
        let synths = &mut self.synths;
        let s = *self.synth_of.entry(key).or_insert_with(|| {
            synths.push(Synth {
                environment,
                givers,
                units: Vec::new(),
                copies: Vec::new(),
            });
            synths.len() - 1
        });
        self.synths[s].units.push(survivor);
        let taken = if self.options.pull == Pull::Relaxed {
            self.unit(survivor)
                .externals
                .iter()
                .filter_map(|n| {
                    let &m = self.first_definer.get(n.as_ref())?;
                    let p = &self.parsed[m];
                    let hazard = p.facts.side_effects
                        || p.passed_through.is_some_and(|w| w != Unfoldable::Import);
                    Some((m, hazard.then(|| n.to_vec())))
                })
                .collect()
        } else {
            Vec::new()
        };
        self.pending.push(Pending {
            synth: s,
            survivor,
            removed: removed.to_vec(),
            differing,
            taken,
        });
    }
}

/// Applies the pending groups, in the order they were decided, of the
/// synthesized members made (`place`: each member's place among those
/// made, if it is); the others' copies stay where they are.
pub(super) fn apply(
    parsed: &[Parsed<'_>],
    report: &mut Report,
    pending: Vec<Pending>,
    place: &[Option<usize>],
    removals: &mut [Vec<usize>],
    same: &mut [Vec<usize>],
) {
    let unit = |(m, u): (usize, usize)| &parsed[m].facts.units[u];
    let mut taken_from = vec![false; parsed.len()];
    let mut hazards: BTreeMap<usize, Vec<Vec<u8>>> = BTreeMap::new();
    for p in pending {
        if place[p.synth].is_none() {
            // As the groups that don't fold for other reasons are counted:
            // every copy, and what all but one would save.
            let n = p.removed.len() as u64;
            *report
                .not_folded
                .entry(Unfoldable::SmallMember)
                .or_default() += n;
            *report
                .not_folded_bytes
                .entry(Unfoldable::SmallMember)
                .or_default() += unit(p.survivor).size * n.saturating_sub(1);
            continue;
        }
        report.groups += 1;
        for (m, name) in p.taken {
            taken_from[m] = true;
            report.index_changes.names += 1;
            if let Some(n) = name {
                hazards.entry(m).or_default().push(n);
            }
        }
        report.differing_groups += u64::from(p.differing);
        let identity = unit(p.survivor).identity;
        for &(m, u) in &p.removed {
            removals[m].push(u);
            if parsed[m].facts.units[u].identity == identity {
                same[m].push(u);
            }
        }
        report.copies_removed += p.removed.len() as u64;
        report.removed_bytes += p.removed.iter().map(|&x| unit(x).size).sum::<u64>();
    }
    report.index_changes.members = taken_from.iter().filter(|&&t| t).count() as u64;
    report.index_changes.with_side_effects = hazards
        .into_iter()
        .map(|(member, names)| EntriesTaken {
            member,
            passed_through: parsed[member].passed_through,
            names,
        })
        .collect();
}

/// A group decided to fold, applied by [`apply`] if its synthesized
/// member is made.
pub(super) struct Pending {
    /// Its synthesized member (an index into [`Decider::synths`]).
    pub(super) synth: usize,
    pub(super) survivor: (usize, usize),
    /// The copies that move, in member order.
    pub(super) removed: Vec<(usize, usize)>,
    /// Its copies' code differs (`--fold=select-any`).
    pub(super) differing: bool,
    /// Under [`Pull::Relaxed`], the index entries its synthesized member
    /// takes: each name's member before, and the name if that member has
    /// (or may have) side effects ([`IndexChanges`]).
    pub(super) taken: Vec<(usize, Option<Vec<u8>>)>,
}

/// The local units of a member (`facts`) that go with the units it gives
/// up whose copies are the survivors' (`same`): each local unit those
/// reach that nothing else refers to (nothing that stays, and no local
/// unit that stays), and that can be copied.
pub(super) fn absorb(facts: &units::Facts, same: &[usize]) -> Vec<usize> {
    if same.is_empty() {
        return Vec::new();
    }
    let n = facts.units.len();
    let mut removed = vec![false; n];
    for &u in same {
        removed[u] = true;
    }
    let mut going = vec![false; n];
    for &u in same {
        for node in facts.units[u].closure().iter().skip(1) {
            if let locals::Node::Unit(v) = *node {
                let v = v as usize;
                let unit = &facts.units[v];
                if unit.pure_local() && !unit.pinned() && unit.blocked().is_none() {
                    going[v] = true;
                }
            }
        }
    }
    loop {
        let mut changed = false;
        for v in 0..n {
            if going[v]
                && facts.units[v]
                    .referrers()
                    .iter()
                    .any(|&r| !removed[r as usize] && !going[r as usize])
            {
                going[v] = false;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    (0..n).filter(|&v| going[v]).collect()
}

/// The locals a synthesized member holds copies of: what its units reach,
/// each once for each member it comes from (`copy`), or each once by its
/// contents (`merge`), in the order its units reach them.
pub(super) fn local_copies(s: &Synth, parsed: &[Parsed<'_>], mode: Locals) -> Vec<LocalCopy> {
    let mut out: Vec<LocalCopy> = Vec::new();
    let mut seen: HashMap<(u8, u128), ()> = HashMap::default();
    for &(m, u) in &s.units {
        let facts = &parsed[m].facts;
        for &node in facts.units[u].closure().iter().skip(1) {
            let key = match (mode, node) {
                (Locals::Merge, locals::Node::Unit(v)) => (1, facts.units[v as usize].structural()),
                (Locals::Merge, locals::Node::Piece(p)) => (2, facts.pieces[p as usize].closure),
                (_, locals::Node::Unit(v)) => (3, (m as u128) << 64 | u128::from(v)),
                (_, locals::Node::Piece(p)) => (4, (m as u128) << 64 | u128::from(p)),
            };
            if seen.insert(key, ()).is_none() {
                out.push(LocalCopy { member: m, node });
            }
        }
    }
    out
}

/// Names whose definitions in the library differ (`--report odr`): units
/// defining the same external names whose code differs (their locals by
/// content), in order of first appearance.
pub(super) fn odr(inputs: &[Input<'_>], parsed: &[Parsed<'_>]) -> Vec<OdrFinding> {
    let mut of: HashMap<u128, usize> = HashMap::default();
    let mut found: Vec<Vec<(usize, usize)>> = Vec::new();
    for (m, p) in parsed.iter().enumerate() {
        for (u, unit) in p.facts.units.iter().enumerate() {
            if unit.externals.is_empty() {
                continue;
            }
            let mut names: Vec<&[u8]> = unit.externals.iter().map(AsRef::as_ref).collect();
            names.sort_unstable();
            let mut h = H128::new();
            for n in names {
                h.u64(n.len() as u64);
                h.bytes(n);
            }
            let g = *of.entry(h.finish()).or_insert_with(|| {
                found.push(Vec::new());
                found.len() - 1
            });
            found[g].push((m, u));
        }
    }
    let mut out = Vec::new();
    for copies in found {
        let unit = |(m, u): (usize, usize)| &parsed[m].facts.units[u];
        let first = unit(copies[0]).structural();
        if copies.iter().all(|&x| unit(x).structural() == first) {
            continue;
        }
        let mut variants: Vec<OdrVariant> = Vec::new();
        for &(m, u) in &copies {
            let x = unit((m, u));
            let name = inputs[m].name.to_vec();
            match variants.iter_mut().find(|v| v.code == x.structural()) {
                Some(v) => {
                    if v.members.last() != Some(&name) {
                        v.members.push(name);
                    }
                    if !v.environments.contains(&parsed[m].facts.environment) {
                        v.environments.push(parsed[m].facts.environment);
                    }
                }
                None => variants.push(OdrVariant {
                    code: x.structural(),
                    size: x.size,
                    selection: x.selection,
                    members: vec![name],
                    environments: vec![parsed[m].facts.environment],
                }),
            }
        }
        // Whether one environment has two of them (not merely other
        // compiler options in other members).
        let mut envs: Vec<u128> = variants
            .iter()
            .flat_map(|v| v.environments.iter().copied())
            .collect();
        let total = envs.len();
        envs.sort_unstable();
        envs.dedup();
        out.push(OdrFinding {
            names: unit(copies[0])
                .externals
                .iter()
                .map(|n| n.to_vec())
                .collect(),
            same_environment: envs.len() < total,
            variants,
        });
    }
    out
}
