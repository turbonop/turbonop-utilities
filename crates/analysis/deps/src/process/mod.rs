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

use std::borrow::Cow;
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
    /// The verdict that `name` is ([`Verdict::name`]).
    pub fn named(name: &str) -> Option<Verdict> {
        [
            Verdict::Yes,
            Verdict::WhenAsked,
            Verdict::Allowed,
            Verdict::InPart,
            Verdict::No,
            Verdict::Unknown,
        ]
        .into_iter()
        .find(|v| v.name() == name)
    }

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
    pub key: Cow<'static, str>,
    /// Its name for people.
    pub name: Cow<'static, str>,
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
    pub key: Cow<'static, str>,
    pub name: Cow<'static, str>,
    /// What it needs: `x86-64-v3`, `GLIBC_2.38`.
    pub needs: String,
    /// What happens without it.
    pub why: String,
    /// The modules that need it.
    pub by: Vec<Reason>,
}

/// Where an image's code runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Place {
    /// In a process.
    #[default]
    Process,
    /// In the kernel: a driver, or a library of drivers.
    Kernel,
    /// Before there is a system: a UEFI program or driver, or a boot
    /// application of Windows'.
    Firmware,
}

impl Place {
    /// A word for it (as the JSON has it).
    pub fn name(self) -> &'static str {
        match self {
            Place::Process => "process",
            Place::Kernel => "kernel",
            Place::Firmware => "firmware",
        }
    }

    /// The place that `name` is ([`Place::name`]).
    pub fn named(name: &str) -> Option<Place> {
        [Place::Process, Place::Kernel, Place::Firmware]
            .into_iter()
            .find(|p| p.name() == name)
    }
}

/// What the process of the image analyzed gets and needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Process {
    /// Whether the image is a program. (Of a library: what is here is what
    /// it brings to a process that loads it.)
    pub program: bool,
    /// Where its code runs.
    pub place: Place,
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

/// The way each module comes to be loaded: the shortest, through what loads
/// at startup where there is one (see [`Graph::ways`]).
#[derive(Clone, Debug)]
pub struct Ways {
    /// What loads each module, at startup only, and at any time; and how
    /// many steps from the image it is.
    startup: Vec<Option<(usize, usize)>>,
    any: Vec<Option<(usize, usize)>>,
}

impl Ways {
    fn by(&self, module: usize) -> Option<&[Option<(usize, usize)>]> {
        [&self.startup, &self.any]
            .into_iter()
            .find(|by| by.get(module).is_some_and(Option::is_some))
            .map(Vec::as_slice)
    }

    /// How many modules the way to `module` has, itself and the image too
    /// (0: nothing loads it).
    pub fn length(&self, module: usize) -> usize {
        match self.by(module).and_then(|by| by[module]) {
            Some((_, steps)) => steps + 1,
            None => usize::from(module == 0),
        }
    }

    /// The modules by which `module` comes to be loaded, the image first,
    /// `module` last. Empty for a module nothing loads.
    pub fn to(&self, module: usize) -> Vec<usize> {
        if module == 0 {
            return vec![0];
        }
        let Some(by) = self.by(module) else {
            return Vec::new();
        };
        let mut way = vec![module];
        let mut at = module;
        while let Some((from, _)) = by[at] {
            way.push(from);
            at = from;
        }
        way.reverse();
        way
    }
}

impl Graph {
    /// The way each module comes to be loaded.
    pub fn ways(&self) -> Ways {
        let from = |later: bool| {
            let mut from: Vec<Option<(usize, usize)>> = vec![None; self.modules.len()];
            let mut queue = VecDeque::from([(0usize, 0usize)]);
            while let Some((m, steps)) = queue.pop_front() {
                for d in self.modules.get(m).into_iter().flat_map(|x| &x.deps) {
                    if d.module != 0
                        && (later || !d.kind.later())
                        && let Some(slot @ None) = from.get_mut(d.module)
                    {
                        *slot = Some((m, steps + 1));
                        queue.push_back((d.module, steps + 1));
                    }
                }
            }
            from
        };
        Ways {
            startup: from(false),
            any: from(true),
        }
    }

    /// The way `module` comes to be loaded (see [`Ways::to`]).
    pub fn way_to(&self, module: usize) -> Vec<usize> {
        self.ways().to(module)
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
                    Status::Assembly { .. }
                        | Status::Framework { .. }
                        | Status::Host
                        | Status::ApiSet { known: true, .. }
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
            place: ctx.pe.place,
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
        Format::Wasm | Format::Coff | Format::Bytecode(_) | Format::Bitcode => {}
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
            symbols: Vec::new(),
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

    /// The names of `modules`, the first few, and how many more (each has
    /// a reason of its own, which names it).
    fn names(&self, modules: impl IntoIterator<Item = usize>) -> String {
        const SHOWN: usize = 8;
        let names: Vec<&str> = modules.into_iter().map(|m| self.name(m)).collect();
        let first = names[..names.len().min(SHOWN)].join(", ");
        match names.len().saturating_sub(SHOWN) {
            0 => first,
            more => format!("{first}, and {more} more"),
        }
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
