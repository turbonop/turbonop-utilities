//! The merges carried out ([`plan`]): the command line's, then link.exe's
//! own.

use super::{
    APART_INCREMENTAL, CONTENTS, MADE, PLACED, Plan, attributes_given, checked_names, existing,
    stronger_contents,
};
use crate::config::{Config, Merge};
use crate::diagnostic::{Code, Diagnostic};
use crate::object::scn;
use crate::resolve::Resolved;
use turbonop_hash::Map;

/// The link's `/MERGE`s, carried out as link.exe does.
pub fn plan(r: &Resolved) -> Plan {
    let config = &r.config;
    let mut plan = Plan::default();
    let carried_out = match checked_names(config) {
        Some(e) => Err(e),
        None => {
            plan.inputs = existing(r);
            let sections = Sections::of(&plan.inputs);
            let mut merges = Merges {
                r,
                config,
                sections,
                plan: &mut plan,
                apart: Vec::new(),
            };
            merges.carry_out()
        }
    };
    if let Err(e) = carried_out {
        plan.diagnostics.push(e);
        plan.fatal = true;
    }
    plan
}

/// One section as the merges see it.
struct Section {
    name: Vec<u8>,
    /// Its attributes now (an image header's).
    characteristics: u32,
    /// Where it was merged, if it was.
    into: Option<usize>,
}

/// The sections there are, in order.
struct Sections {
    all: Vec<Section>,
    by_name: Map<Vec<u8>, usize>,
}

impl Sections {
    /// Those link.exe makes whatever the inputs, and the `inputs`'.
    fn of(inputs: &[(&[u8], u32)]) -> Sections {
        let mut sections = Sections {
            all: Vec::new(),
            by_name: Map::default(),
        };
        for &(name, characteristics) in MADE.iter().chain(inputs) {
            match sections.get(name) {
                // (An input's attributes win over link.exe's own for a
                // section it makes.)
                Some(i) => sections.all[i].characteristics = characteristics,
                None => {
                    sections.add(name, characteristics);
                }
            }
        }
        sections
    }

    fn get(&self, name: &[u8]) -> Option<usize> {
        self.by_name.get(name).copied()
    }

    fn add(&mut self, name: &[u8], characteristics: u32) -> usize {
        self.by_name.insert(name.to_vec(), self.all.len());
        self.all.push(Section {
            name: name.to_vec(),
            characteristics,
            into: None,
        });
        self.all.len() - 1
    }

    /// The sections `at` was merged into, one after another (no more than
    /// there are, should they go round).
    fn way(&self, at: usize) -> impl Iterator<Item = usize> + '_ {
        std::iter::successors(self.all[at].into, |&next| self.all[next].into)
            .take(self.all.len() + 1)
    }

    /// Where section `at`'s merges take it: the section it ends in.
    fn end_of(&self, at: usize) -> usize {
        self.way(at).last().unwrap_or(at)
    }

    /// Whether section `from`'s merges take it to `to` (both there).
    fn ends_in(&self, from: &[u8], to: &[u8]) -> bool {
        match (self.get(from), self.get(to)) {
            (Some(from), Some(to)) => self.end_of(from) == to,
            _ => false,
        }
    }

    /// Section `name`'s attributes now, `/SECTION`'s too.
    fn given_to(&self, config: &Config, name: &[u8]) -> u32 {
        let own = self.get(name).map_or(0, |i| self.all[i].characteristics);
        attributes_given(config, name, own)
    }
}

/// LNK1145, about section `name`.
fn circle(name: &[u8]) -> Diagnostic {
    Diagnostic::error(
        Code::MERGES_IN_A_CIRCLE,
        format!(
            "the /MERGE options go round in a circle at section '{}'",
            String::from_utf8_lossy(name)
        ),
    )
}

/// A warning about `merge`: if a directive's, about its object.
fn about(merge: &Merge, code: Code, message: String) -> Diagnostic {
    let warning = Diagnostic::warning(code, message);
    match &merge.by {
        Some(object) => warning.about(object),
        None => warning,
    }
}

/// The merges as they are carried out.
struct Merges<'r> {
    r: &'r Resolved,
    config: &'r Config,
    sections: Sections,
    plan: &'r mut Plan,
    /// Which of link.exe's own placings it doesn't make in this link.
    apart: Vec<&'static str>,
}

impl Merges<'_> {
    /// Every one, in order; an error is fatal.
    fn carry_out(&mut self) -> Result<(), Diagnostic> {
        let config = self.config;
        for merge in &config.merges {
            self.merge(merge)?;
        }
        self.merge_unwind_information()?;
        self.keep_apart()?;
        let imports_apart = self.place_imports();
        self.place_links_own()?;
        self.keep_unmet();
        self.plan_own(imports_apart);
        Ok(())
    }

    /// `/MERGE`'s `merge` (the command line's, or a directive's).
    fn merge(&mut self, merge: &Merge) -> Result<(), Diagnostic> {
        let (a, b) = (merge.from.as_bytes(), merge.into.as_bytes());
        let Some(from) = self.sections.get(a) else {
            return Ok(());
        };
        let to = self.sections.get(b);
        if let Some(to) = to {
            let fc = self.sections.all[from].characteristics;
            let tc = self.sections.all[to].characteristics;
            if fc != tc && !(fc == scn::READ_ONLY_DATA && tc & scn::CNT_CODE != 0) {
                self.plan.diagnostics.push(about(
                    merge,
                    Code::MERGE_ATTRIBUTES_DIFFER,
                    format!(
                        "merging section '{}' ({fc:08X}) into '{}' ({tc:08X}), whose attributes it takes",
                        merge.from, merge.into
                    ),
                ));
            }
        }
        if self.is_merged_already(merge, from, to) {
            return Ok(());
        }
        self.join(from, b)?;
        self.plan.merges.push((a.to_vec(), b.to_vec()));
        Ok(())
    }

    /// Whether section `from`, `merge`'s, was merged before: it stays where
    /// it went (said, if that isn't `to`, where it goes now).
    fn is_merged_already(&mut self, merge: &Merge, from: usize, to: Option<usize>) -> bool {
        let Some(already) = self.sections.all[from].into else {
            return false;
        };
        if Some(already) != to {
            self.plan.diagnostics.push(about(
                merge,
                Code::MERGED_ALREADY,
                format!(
                    "section '{}' isn't merged into '{}': an earlier /MERGE took it to '{}'",
                    merge.from,
                    merge.into,
                    String::from_utf8_lossy(&self.sections.all[already].name)
                ),
            ));
        }
        true
    }

    /// link.exe's own merge of `.xdata` into `.rdata`: one of these, but
    /// only while the two have the same attributes.
    fn merge_unwind_information(&mut self) -> Result<(), Diagnostic> {
        let Some(from) = self.sections.get(b".xdata") else {
            return Ok(());
        };
        let own = Merge {
            from: ".xdata".to_owned(),
            into: ".rdata".to_owned(),
            by: None,
        };
        if self.is_merged_already(&own, from, self.sections.get(b".rdata")) {
            return Ok(());
        }
        if self.same_attributes(b".xdata", b".rdata") {
            self.join(from, b".rdata")
        } else {
            self.apart.push(".xdata");
            Ok(())
        }
    }

    /// Section `from` merged into the one named `into`, made if there is
    /// none; an error if that leads back to it.
    fn join(&mut self, from: usize, into: &[u8]) -> Result<(), Diagnostic> {
        let sections = &mut self.sections;
        let fc = sections.all[from].characteristics;
        let to = sections.get(into).unwrap_or_else(|| {
            self.plan.made.push((into.to_vec(), fc));
            sections.add(into, fc)
        });
        let tc = &mut sections.all[to].characteristics;
        *tc = (*tc & !CONTENTS) | stronger_contents(*tc, fc);
        sections.all[from].into = Some(to);
        if to == from || sections.way(to).any(|at| at == from) {
            return Err(circle(&sections.all[from].name));
        }
        Ok(())
    }

    /// Whether the two sections have the same attributes, `/SECTION`'s too.
    fn same_attributes(&self, a: &[u8], b: &[u8]) -> bool {
        self.sections.given_to(self.config, a) == self.sections.given_to(self.config, b)
    }

    /// Finds what link.exe keeps apart: what an incremental image does, and
    /// the export directory. An error if `.rdata` was merged by way of
    /// `.edata`.
    fn keep_apart(&mut self) -> Result<(), Diagnostic> {
        if self.config.incremental_layout() {
            self.apart.extend(APART_INCREMENTAL);
        }
        let (data, exports) = (self.sections.get(b".rdata"), self.sections.get(b".edata"));
        if let (Some(data), Some(exports)) = (data, exports)
            && self.sections.all[exports].into.is_some()
            && self.sections.way(data).any(|at| at == exports)
        {
            return Err(circle(b".rdata"));
        }
        if self.config.driver.is_some()
            // (Nor with `.rdata` merged into it.)
            || self.sections.ends_in(b".rdata", b".edata")
            || !self.same_attributes(b".edata", b".rdata")
        {
            self.apart.push(".edata");
        }
        Ok(())
    }

    /// Finds where the imports go, and `.00cfg`: whether to a `.idata` of
    /// their own.
    fn place_imports(&mut self) -> bool {
        // (The section `.rdata` was merged into, as it is without `/SECTION`;
        // not where that one went in turn.)
        let changeable = self.sections.get(b".rdata").is_some_and(|i| {
            let direct = self.sections.all[i].into.unwrap_or(i);
            self.sections.all[direct].characteristics & (scn::MEM_WRITE | scn::MEM_EXECUTE) != 0
        });
        let imports_apart = changeable && !self.config.incremental_layout();
        if imports_apart {
            self.apart.push(".idata");
            if self.r.loads_imports(false) {
                self.apart.push(".00cfg");
            }
        } else if self.config.driver.is_some() {
            self.plan.import_directory = Some(b"INIT".to_vec());
        }
        // (`.00cfg`, the guard pointers, goes where the imports do: in an
        // image with `/GUARD`'s tables that loads none, it stays itself.)
        if self.config.guard_tables() && !self.r.loads_imports(false) {
            self.apart.push(".00cfg");
        }
        imports_apart
    }

    /// link.exe's own placings, after the command line's merges, each
    /// silent and changing no attributes: a section the command line merged
    /// stays where it went, but the TLS template's placing is of wherever
    /// `.tls` went (`/MERGE:.tls=.x` takes `.x` into `.rdata`). One that
    /// closes a cycle is LNK1145, for its source (`.rdata=.tls`: `.tls`;
    /// `.tls=.rdata`: `.rdata`).
    fn place_links_own(&mut self) -> Result<(), Diagnostic> {
        let sections = &mut self.sections;
        for &(a, b) in PLACED.iter().filter(|(a, _)| !self.apart.contains(a)) {
            let (Some(named), Some(to)) = (sections.get(a.as_bytes()), sections.get(b.as_bytes()))
            else {
                continue;
            };
            let from = if a == ".tls" {
                sections.end_of(named)
            } else if sections.all[named].into.is_some() {
                continue;
            } else {
                named
            };
            if sections.end_of(to) == from {
                return Err(circle(&sections.all[from].name));
            }
            sections.all[from].into = Some(to);
            if from != named {
                let source = sections.all[from].name.clone();
                self.plan.unchanging.push(source.clone());
                self.plan.merges.push((source, b.as_bytes().to_vec()));
            }
        }
        Ok(())
    }

    /// A merge of the command line's whose source no input has still names
    /// where such a section of the linker's goes.
    fn keep_unmet(&mut self) {
        for m in &self.config.merges {
            let (a, b) = (m.from.as_bytes(), m.into.as_bytes());
            if self.sections.get(a).is_none() && !self.is_planned(a) {
                self.plan.merges.push((a.to_vec(), b.to_vec()));
            }
        }
    }

    /// Whether the plan has a merge of section `from`.
    fn is_planned(&self, from: &[u8]) -> bool {
        self.plan.merges.iter().any(|(f, _)| f == from)
    }

    /// Whether uninitialized data (`.bss`) doesn't follow `.data` where it
    /// goes: either has become code, `.data` went into it, or they're used
    /// differently.
    fn is_bss_apart(&self) -> bool {
        let sections = &self.sections;
        let code = |name: &[u8]| {
            let i = sections.get(name);
            i.is_some_and(|i| sections.all[i].characteristics & scn::CNT_CODE != 0)
        };
        let [data, bss] = [b".data".as_slice(), b".bss"].map(|n| sections.given_to(self.config, n));
        code(b".data")
            || code(b".bss")
            || sections.ends_in(b".data", b".bss")
            || (data ^ bss) & !CONTENTS != 0
    }

    /// Adds link.exe's own merges to the plan, after the command line's,
    /// but of a section that one took elsewhere.
    fn plan_own(&mut self, imports_apart: bool) {
        let mut own: Vec<(&str, &str)> = PLACED
            .iter()
            .copied()
            .chain([(".xdata", ".rdata")])
            .filter(|(a, _)| !self.apart.contains(a))
            .collect();
        if imports_apart && self.r.loads_imports(false) {
            own.push((".00cfg", ".idata"));
        }
        if !self.is_bss_apart() {
            own.push((".bss", ".data"));
        }
        for (a, b) in own {
            if self.is_planned(a.as_bytes()) {
                continue;
            }
            if a == ".bss" {
                self.plan.bss_follows = Some(self.plan.merges.len());
            }
            self.plan.exports_placed |= a == ".edata";
            self.plan
                .merges
                .push((a.as_bytes().to_vec(), b.as_bytes().to_vec()));
        }
    }
}
