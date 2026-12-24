//! What a process gets, and needs, by the marks of every module it starts
//! with: a protection that one unmarked library turns off for all (or only
//! for itself), a processor or system without which one doesn't load.
//!
//! What each loader does with the marks was learned from its documentation,
//! and seen by running it over programs of our own (glibc 2.43 and musl
//! 1.2.5 on x86-64; Windows 11, x64). What neither says is
//! [`Verdict::Unknown`], and its reason says what isn't known.

mod elf;
mod macho;
mod pe;

use std::collections::VecDeque;

use turbonop_image::Format;

use crate::{Ctx, DepKind, Graph, Problem, Severity, Status};

/// Whether the process has a protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// It has it, everywhere.
    Yes,
    /// It could have it: its modules are all marked, but the system turns
    /// it on only when asked to.
    WhenAsked,
    /// Nothing here prevents it: whether a process has it is up to what
    /// isn't here (a library's program, and that program's other
    /// libraries).
    Allowed,
    /// It has it, but not in every module.
    InPart,
    /// It doesn't have it.
    No,
    /// It can't be told: why not is in the reason.
    Unknown,
}

impl Verdict {
    /// A word for it (as the JSON has it).
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Yes => "yes",
            Verdict::WhenAsked => "when-asked",
            Verdict::Allowed => "allowed",
            Verdict::InPart => "in-part",
            Verdict::No => "no",
            Verdict::Unknown => "unknown",
        }
    }

    /// It, as text says it.
    pub fn describe(self) -> &'static str {
        match self {
            Verdict::Yes => "yes",
            Verdict::WhenAsked => "only when asked for",
            Verdict::Allowed => "nothing here prevents it",
            Verdict::InPart => "in part",
            Verdict::No => "no",
            Verdict::Unknown => "not known",
        }
    }
}

/// A module, and what of it matters to a protection or a requirement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reason {
    /// The module (an index into [`Graph::modules`]).
    pub module: usize,
    pub why: String,
    /// Whether it alone keeps the whole process from having the
    /// protection. (Otherwise it is only without it itself.)
    pub prevents: bool,
}

/// A protection of the process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Protection {
    /// What names it, always the same (`shadow-stacks`).
    pub key: &'static str,
    /// Its name for people.
    pub name: &'static str,
    pub verdict: Verdict,
    /// Why, in a sentence or two.
    pub why: String,
    /// The modules without its mark.
    pub without: Vec<Reason>,
    /// What happens when a library without it is loaded later (by
    /// `dlopen`, `LoadLibrary`), where that is known.
    pub later: Option<String>,
}

/// Something the process needs of the system it runs on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Requirement {
    /// What names it, always the same (`instruction-set`).
    pub key: &'static str,
    pub name: &'static str,
    /// What it needs: `x86-64-v3`, `GLIBC_2.38`.
    pub needs: String,
    /// What happens without it.
    pub why: String,
    /// The modules that need it.
    pub by: Vec<Reason>,
}

/// What the process of the image analyzed gets and needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Process {
    /// Whether the image is a program. (Of a library: what is here is what
    /// it brings to a process that loads it.)
    pub program: bool,
    /// The modules it starts with: the image, and what loads with it
    /// (nothing delay-loaded), in load order.
    pub startup: Vec<usize>,
    /// Those of them that weren't read, so whose marks aren't known.
    pub unread: Vec<usize>,
    /// Those read whose own dependencies weren't (system libraries, unless
    /// [`Options::system`](crate::Options::system)).
    pub unfollowed: Vec<usize>,
    pub protections: Vec<Protection>,
    pub requirements: Vec<Requirement>,
}

/// What judges a process: the analysis, done, and the modules it starts
/// with.
struct Judge<'a, 'o> {
    ctx: &'a Ctx<'o>,
    process: Process,
    problems: Vec<Problem>,
}

/// The modules loaded with the image, breadth first, and those of them
/// whose own weren't read.
pub(crate) fn startup(graph: &Graph) -> Vec<usize> {
    let mut seen = vec![false; graph.modules.len()];
    let mut out = Vec::new();
    let mut queue = VecDeque::from([0]);
    while let Some(m) = queue.pop_front() {
        let Some(module) = graph.modules.get(m) else {
            continue;
        };
        if std::mem::replace(&mut seen[m], true) {
            continue;
        }
        out.push(m);
        for d in &module.deps {
            if !d.kind.later() && d.kind != DepKind::Audit {
                queue.push_back(d.module);
            }
        }
    }
    out
}

impl Graph {
    /// The modules by which `module` comes to be loaded, the image first,
    /// `module` last: the shortest way, through what loads at startup
    /// where there is one. Empty for a module nothing loads.
    pub fn way_to(&self, module: usize) -> Vec<usize> {
        for later in [false, true] {
            let mut from = vec![None; self.modules.len()];
            let mut queue = VecDeque::from([0usize]);
            while let Some(m) = queue.pop_front() {
                if m == module {
                    let mut way = vec![m];
                    let mut at = m;
                    while at != 0
                        && let Some(Some(p)) = from.get(at).copied()
                    {
                        at = p;
                        way.push(at);
                    }
                    way.reverse();
                    return way;
                }
                for d in self.modules.get(m).into_iter().flat_map(|x| &x.deps) {
                    if d.module != 0
                        && (later || !d.kind.later())
                        && let Some(slot @ None) = from.get_mut(d.module)
                    {
                        *slot = Some(m);
                        queue.push_back(d.module);
                    }
                }
            }
        }
        Vec::new()
    }
}

/// Judges the process, once its modules are found.
pub(crate) fn judge(ctx: &mut Ctx<'_>) {
    let startup = startup(&ctx.graph);
    let unread = startup
        .iter()
        .copied()
        .filter(|&m| {
            ctx.loaded.get(m).is_none_or(Option::is_none)
                && !matches!(
                    ctx.graph.modules[m].status,
                    Status::Assembly { .. } | Status::Host | Status::ApiSet { known: true, .. }
                )
        })
        .collect();
    let unfollowed = startup
        .iter()
        .copied()
        .filter(|&m| {
            ctx.loaded.get(m).is_some_and(Option::is_some) && !ctx.graph.modules[m].followed
        })
        .collect();
    let mut judge = Judge {
        process: Process {
            program: crate::elf::is_executable(ctx, 0),
            startup,
            unread,
            unfollowed,
            protections: Vec::new(),
            requirements: Vec::new(),
        },
        problems: Vec::new(),
        ctx,
    };
    match judge.ctx.format {
        Format::Elf => elf::judge(&mut judge),
        Format::Pe => pe::judge(&mut judge),
        Format::MachO => macho::judge(&mut judge),
        // (A WebAssembly module's protections are its runtime's.)
        Format::Wasm | Format::Coff => {}
    }
    let (process, problems) = (judge.process, judge.problems);
    ctx.graph.process = process;
    ctx.graph.problems.extend(problems);
}

impl Judge<'_, '_> {
    fn name(&self, m: usize) -> &str {
        &self.ctx.graph.modules[m].name
    }

    fn add(&mut self, protection: Protection) {
        self.process.protections.push(protection);
    }

    fn problem(&mut self, severity: Severity, module: usize, message: String) {
        self.problems.push(Problem {
            severity,
            module,
            message,
        });
    }

    /// `N of its libraries weren't looked at`, if any weren't.
    fn unread(&self) -> Option<String> {
        let n = self.process.unread.len();
        (n > 0).then(|| {
            if n == 1 {
                format!("{} wasn't looked at", self.name(self.process.unread[0]))
            } else {
                format!("{n} of its libraries weren't looked at")
            }
        })
    }

    /// The names of `modules`, the first few, and how many more.
    fn names(&self, modules: impl IntoIterator<Item = usize>) -> String {
        let names: Vec<String> = modules
            .into_iter()
            .map(|m| self.name(m).to_string())
            .collect();
        crate::list(&names)
    }
}

/// A reason: `module` is without a protection, which it alone prevents.
fn prevents(module: usize, why: impl Into<String>) -> Reason {
    Reason {
        module,
        why: why.into(),
        prevents: true,
    }
}

/// A reason: `module` is without a protection others still have.
fn lacks(module: usize, why: impl Into<String>) -> Reason {
    Reason {
        module,
        why: why.into(),
        prevents: false,
    }
}
