//! A Linux process: what its loader makes of its objects' marks (their GNU
//! properties, `PT_GNU_STACK`, `DF_STATIC_TLS`), and what the objects need
//! of the processor, the C library, and the kernel.
//!
//! What glibc does was seen by running glibc 2.43 (its shadow stacks on a
//! processor and kernel pretended by single-stepping it), and is in its
//! manual (tunables) and release announcements; what musl does, in 1.2.5's
//! source, and seen. ARM64's marks are from the manual and the ABI's
//! specification only.

use turbonop_elf::{
    DynamicTag, FileType, GnuProperties, Machine, SegmentType, dynamic_flags, gnu_property,
    note_type, segment_flags,
};
use turbonop_elf_image::ImageFile;

use super::{Judge, Protection, Reason, Requirement, Verdict, lacks, prevents};
use crate::Loaded;
use crate::elf::CLibrary;

/// What an object says of itself.
struct Marks {
    /// Whether it asks for an executable stack (`None`: no `PT_GNU_STACK`).
    executable_stack: Option<bool>,
    properties: GnuProperties,
    /// The size of its thread-local storage, if it uses it at fixed
    /// offsets (`DF_STATIC_TLS`).
    static_tls: Option<u64>,
    /// The oldest kernel it says it runs on (`NT_GNU_ABI_TAG`, Linux's).
    kernel: Option<(u32, u32, u32)>,
    /// Whether it is at a fixed address (`ET_EXEC`).
    fixed: bool,
    /// How it passes floating-point arguments, where its machine has
    /// several ways and its header says.
    float: Option<&'static str>,
    /// The newest `GLIBC_2.x` it needs.
    glibc: Option<(u32, u32)>,
}

fn marks(image: &ImageFile<'_>) -> Marks {
    let segment = |kind: SegmentType| image.segments().iter().find(|s| s.kind == kind);
    let flags = image
        .dynamic()
        .iter()
        .find(|d| d.tag == DynamicTag::FLAGS)
        .map_or(0, |d| d.value);
    let header = image.header();
    Marks {
        executable_stack: segment(SegmentType::GNU_STACK).map(|s| s.flags & segment_flags::X != 0),
        properties: image.gnu_properties(),
        static_tls: (flags & dynamic_flags::STATIC_TLS != 0)
            .then(|| segment(SegmentType::TLS).map_or(0, |s| s.memsz)),
        kernel: kernel(image),
        fixed: header.kind == FileType::Executable,
        float: match header.machine {
            // (`EF_ARM_ABI_FLOAT_*`, `EF_RISCV_FLOAT_ABI_*`.)
            Machine::ARM if header.flags & 0x400 != 0 => Some("hard float"),
            Machine::ARM if header.flags & 0x200 != 0 => Some("soft float"),
            Machine::RISCV => Some(match header.flags & 0x6 {
                0x0 => "soft float",
                0x2 => "single float",
                0x4 => "double float",
                _ => "quad float",
            }),
            _ => None,
        },
        glibc: image
            .version_needs()
            .iter()
            .flat_map(|n| &n.versions)
            .filter_map(|v| crate::elf::glibc_version(v.name))
            .max(),
    }
}

/// The oldest Linux an object says it runs on: its ABI tag note's.
fn kernel(image: &ImageFile<'_>) -> Option<(u32, u32, u32)> {
    image
        .segments()
        .iter()
        .filter(|s| s.kind == SegmentType::NOTE)
        .filter_map(|s| image.segment_data(s))
        .flat_map(|d| image.elf().notes_in(d))
        .filter(|n| n.kind == note_type::GNU_ABI_TAG && n.name == b"GNU")
        .find_map(|n| {
            let word = |at: usize| -> Option<u32> {
                let b: [u8; 4] = n.desc.get(at..at + 4)?.try_into().ok()?;
                Some(match image.endian() {
                    turbonop_core::Endian::Big => u32::from_be_bytes(b),
                    turbonop_core::Endian::Little => u32::from_le_bytes(b),
                })
            };
            // (0: Linux.)
            (word(0)? == 0).then_some((word(4)?, word(8)?, word(12)?))
        })
}

/// The objects read, and what else the verdicts turn on.
struct Seen {
    marks: Vec<(usize, Marks)>,
    machine: Machine,
    library: CLibrary,
    program: bool,
    /// Whether the kernel starts it alone: a program without a loader.
    alone: bool,
}

impl Seen {
    fn root(&self) -> Option<&Marks> {
        self.marks.first().map(|(_, m)| m)
    }

    /// The modules whose marks `has` doesn't find.
    fn without(&self, has: impl Fn(&Marks) -> bool) -> Vec<usize> {
        self.marks
            .iter()
            .filter(|(_, m)| !has(m))
            .map(|(i, _)| *i)
            .collect()
    }

    /// Whether the C library is glibc, of `minor` or later (2.x); `None`
    /// if its version isn't known.
    fn glibc_since(&self, minor: u32) -> Option<bool> {
        match self.library {
            CLibrary::Glibc(Some(v)) => Some(v >= (2, minor)),
            _ => None,
        }
    }
}

pub(super) fn judge(j: &mut Judge<'_, '_>) {
    let interpreter = j.ctx.graph.modules[0]
        .deps
        .iter()
        .find(|d| d.kind == crate::DepKind::Interpreter)
        .map(|d| d.module);
    let mut machine = Machine::NONE;
    let mut marks_of = Vec::new();
    for &m in &j.process.startup {
        // (The loader's own marks don't count: seen of shadow stacks.)
        if Some(m) == interpreter {
            continue;
        }
        if let Some(image) = j.ctx.loaded[m].as_ref().and_then(Loaded::image)
            && let Some(image) = image.elf_image()
        {
            if m == 0 {
                machine = image.header().machine;
            }
            marks_of.push((m, marks(image)));
        }
    }
    j.process.unread.retain(|&m| Some(m) != interpreter);
    if marks_of.first().is_none_or(|(m, _)| *m != 0) {
        return;
    }
    let seen = Seen {
        marks: marks_of,
        machine,
        library: crate::elf::c_library(j.ctx),
        program: j.process.program,
        alone: j.process.program && interpreter.is_none(),
    };
    executable_stack(j, &seen);
    match machine {
        Machine::X86_64 | Machine::I386 => {
            shadow_stacks(j, &seen);
            branch_tracking(j, &seen);
        }
        Machine::AARCH64 => {
            guarded_control_stacks(j, &seen);
            branch_targets(j, &seen);
            signed_returns(j, &seen);
        }
        Machine::RISCV => riscv(j, &seen),
        _ => {}
    }
    randomization(j, &seen);
    instruction_set(j, &seen);
    c_library_version(j, &seen);
    kernel_version(j, &seen);
    static_storage(j, &seen);
    float(j, &seen);
}

const ASKS: &str = "asks for an executable stack (PT_GNU_STACK)";
const NO_STACK: &str = "has no PT_GNU_STACK, which the loader takes for asking for an executable \
                        stack";

fn executable_stack(j: &mut Judge<'_, '_>, seen: &Seen) {
    let Some(root) = seen.root() else { return };
    let x86 = matches!(seen.machine, Machine::X86_64 | Machine::I386);
    let musl = seen.library == CLibrary::Musl;
    let mut reasons: Vec<Reason> = Vec::new();
    // What isn't known, if anything isn't.
    let mut unknown: Option<String> = None;
    for (m, k) in &seen.marks {
        if *m == 0 && seen.program {
            continue;
        }
        let reason = |why: &str| {
            if musl {
                lacks(*m, "asks for an executable stack, which musl doesn't heed")
            } else {
                prevents(*m, why)
            }
        };
        match k.executable_stack {
            Some(true) => reasons.push(reason(ASKS)),
            None if x86 && !musl => reasons.push(reason(NO_STACK)),
            None if !musl => {
                unknown.get_or_insert_with(|| {
                    format!(
                        "{} has no PT_GNU_STACK, and what the loader makes of that on this \
                         machine isn't known",
                        j.name(*m)
                    )
                });
            }
            _ => {}
        }
    }
    let prevented = reasons.iter().any(|r| r.prevents);
    let because = |j: &Judge<'_, '_>, reasons: &[Reason]| {
        j.names(reasons.iter().filter(|r| r.prevents).map(|r| r.module))
    };
    let known = matches!(seen.library, CLibrary::Glibc(_) | CLibrary::Musl);
    let (verdict, why) = if seen.program {
        match root.executable_stack {
            Some(true) => {
                reasons.insert(0, prevents(0, ASKS));
                (
                    Verdict::No,
                    "the program asks for an executable stack (PT_GNU_STACK)".into(),
                )
            }
            None if seen.machine == Machine::I386 => {
                reasons.insert(0, prevents(0, "has no PT_GNU_STACK"));
                (
                    Verdict::No,
                    "the program has no PT_GNU_STACK, and Linux gives such an i386 program an \
                     executable stack (and makes all it can read executable)"
                        .into(),
                )
            }
            None if seen.machine == Machine::X86_64 => (
                Verdict::Yes,
                "the program has no PT_GNU_STACK; an x86-64 program's stack isn't executable \
                 then, whatever its libraries ask for"
                    .into(),
            ),
            None => (
                Verdict::Unknown,
                "the program has no PT_GNU_STACK, and what Linux does then on this machine \
                 isn't known"
                    .into(),
            ),
            Some(false) if seen.alone => (
                Verdict::Yes,
                "the program doesn't ask for an executable stack (PT_GNU_STACK), and loads \
                 nothing"
                    .into(),
            ),
            Some(false) if musl => (
                Verdict::Yes,
                "the program doesn't ask for an executable stack (PT_GNU_STACK), and musl looks \
                 at no library's"
                    .into(),
            ),
            Some(false) if !known => (
                Verdict::Unknown,
                "the program doesn't ask for an executable stack, but what its loader does when \
                 a library does isn't known"
                    .into(),
            ),
            Some(false) if prevented => (
                Verdict::No,
                format!(
                    "the program doesn't ask for an executable stack, but {} does, and glibc \
                     gives it to the whole process",
                    because(j, &reasons)
                ),
            ),
            Some(false) => match unknown.take().or_else(|| j.unread()) {
                Some(why) => (
                    Verdict::Unknown,
                    format!("nothing read asks for an executable stack, but {why}"),
                ),
                None => (
                    Verdict::Yes,
                    "neither the program nor a library it starts with asks for an executable \
                     stack"
                        .into(),
                ),
            },
        }
    } else if prevented {
        (
            Verdict::No,
            format!(
                "a program that loads this library at startup gets an executable stack, \
                 for {}",
                because(j, &reasons)
            ),
        )
    } else {
        (
            Verdict::Allowed,
            "its program decides, and that program's other libraries".into(),
        )
    };
    let later = match (seen.library, seen.glibc_since(41)) {
        (CLibrary::Musl, _) => Some("musl loads such a library, and the stack stays as it is"),
        (CLibrary::Glibc(_), Some(true)) => Some(
            "glibc (2.41 on) refuses to load a library that asks for an executable stack, \
             unless the process already has one",
        ),
        (CLibrary::Glibc(_), Some(false)) => Some(
            "this glibc (before 2.41) makes the process's stack executable when a library that \
             asks for it is loaded",
        ),
        (CLibrary::Glibc(_), None) => Some(
            "glibc 2.41 on refuses to load a library that asks for an executable stack, unless \
             the process already has one; before, it made the stack executable",
        ),
        _ => None,
    };
    j.add(Protection {
        key: "no-execute-stack".into(),
        name: "Stack not executable".into(),
        verdict,
        why,
        without: reasons,
        later: later.filter(|_| !seen.alone).map(Into::into),
    });
}

/// What the modules without a mark, all of which must have it, make of a
/// protection: the verdict (`marked` if every one read has it), and why.
fn every_module(
    j: &Judge<'_, '_>,
    seen: &Seen,
    without: &[usize],
    marked: (Verdict, String),
) -> (Verdict, String) {
    if !without.is_empty() {
        let who = j.names(without.iter().copied());
        let verb = if without.len() == 1 {
            "isn't"
        } else {
            "aren't"
        };
        return (
            Verdict::No,
            format!("every module must be marked, and {who} {verb}"),
        );
    }
    if !seen.program {
        return (
            Verdict::Allowed,
            "this library and those it loads are marked; its program and the others must be too"
                .into(),
        );
    }
    match j.unread() {
        Some(why) => (
            Verdict::Unknown,
            format!("every module read is marked, but {why}"),
        ),
        None => marked,
    }
}

fn shadow_stacks(j: &mut Judge<'_, '_>, seen: &Seen) {
    let without = seen.without(|m| m.properties.has(gnu_property::X86_FEATURE_SHSTK));
    let reasons = without
        .iter()
        .map(|&m| prevents(m, "not marked SHSTK in its GNU properties"))
        .collect();
    let (verdict, why) = if seen.machine == Machine::I386 {
        (
            Verdict::No,
            "Linux gives them to 64-bit programs only".to_string(),
        )
    } else if seen.library == CLibrary::Musl {
        (Verdict::No, "musl doesn't turn them on".into())
    } else if seen.alone {
        (
            Verdict::Unknown,
            "a program without a loader turns them on itself, or doesn't: that isn't recorded"
                .into(),
        )
    } else if !matches!(seen.library, CLibrary::Glibc(_)) {
        (
            Verdict::Unknown,
            "what its loader does with them isn't known".into(),
        )
    } else if seen.glibc_since(39) == Some(false) {
        (
            Verdict::No,
            "this glibc is older than 2.39, the first that turns them on".into(),
        )
    } else {
        every_module(
            j,
            seen,
            &without,
            (
                Verdict::WhenAsked,
                "every module is marked, but glibc (2.39 on) turns them on only when asked to \
                 (GLIBC_TUNABLES=glibc.cpu.hwcaps=SHSTK), with a processor that has them and \
                 Linux 6.6 or later"
                    .into(),
            ),
        )
    };
    let glibc = matches!(seen.library, CLibrary::Glibc(_)) && seen.machine == Machine::X86_64;
    j.add(Protection {
        key: "shadow-stacks".into(),
        name: "Shadow stacks (SHSTK)".into(),
        verdict,
        why,
        without: reasons,
        later: glibc.then(|| {
            "where they are on, an unmarked library fails to load; with \
             glibc.cpu.x86_shstk=permissive it loads, and turns them off"
                .into()
        }),
    });
}

fn branch_tracking(j: &mut Judge<'_, '_>, seen: &Seen) {
    let without = seen.without(|m| m.properties.has(gnu_property::X86_FEATURE_IBT));
    j.add(Protection {
        key: "branch-tracking".into(),
        name: "Indirect branch tracking (IBT)".into(),
        verdict: Verdict::No,
        why: format!(
            "Linux doesn't give it to programs, only to itself{}",
            if without.is_empty() {
                "; every module read is marked for it"
            } else {
                ""
            }
        ),
        without: without
            .iter()
            .map(|&m| lacks(m, "not marked IBT in its GNU properties"))
            .collect(),
        later: None,
    });
}

/// Whether the C library is one whose manual says what it does with
/// ARM64's marks; else a verdict for the others.
fn arm_loader(seen: &Seen, since: u32) -> Option<(Verdict, String)> {
    if seen.alone {
        return Some((
            Verdict::Unknown,
            "what a program without a loader does itself isn't recorded".into(),
        ));
    }
    match seen.library {
        CLibrary::Glibc(Some(v)) if v < (2, since) => Some((
            Verdict::No,
            format!("this glibc is older than 2.{since}, the first with them"),
        )),
        CLibrary::Glibc(_) => None,
        _ => Some((
            Verdict::Unknown,
            "what its loader does with its modules' marks isn't known".into(),
        )),
    }
}

fn guarded_control_stacks(j: &mut Judge<'_, '_>, seen: &Seen) {
    let without = seen.without(|m| m.properties.has(gnu_property::AARCH64_FEATURE_GCS));
    let (verdict, why) = arm_loader(seen, 41).unwrap_or_else(|| {
        every_module(
            j,
            seen,
            &without,
            (
                Verdict::WhenAsked,
                "every module is marked, but glibc (2.41 on) turns them on only when asked to \
                 (the tunable glibc.cpu.aarch64_gcs), with a processor and kernel that have them"
                    .into(),
            ),
        )
    });
    j.add(Protection {
        key: "guarded-control-stacks".into(),
        name: "Guarded control stacks (GCS)".into(),
        verdict,
        why,
        without: without
            .iter()
            .map(|&m| prevents(m, "not marked GCS in its GNU properties"))
            .collect(),
        later: matches!(seen.library, CLibrary::Glibc(_)).then(|| {
            "where they are on, an unmarked library fails to load; glibc.cpu.aarch64_gcs=1 \
             (enforced) also refuses to start a program with an unmarked module, 2 (optional) \
             starts it without them, and 3 (override) turns them on all the same"
                .into()
        }),
    });
}

/// A protection each module has or not for its own code.
fn module_by_module(
    seen: &Seen,
    j: &Judge<'_, '_>,
    without: &[usize],
    all: &str,
) -> (Verdict, String) {
    let unread = j.unread().map(|u| format!("; {u}")).unwrap_or_default();
    if without.is_empty() {
        let verdict = match (seen.program, unread.is_empty()) {
            (false, _) => Verdict::Allowed,
            (true, true) => Verdict::Yes,
            (true, false) => Verdict::Unknown,
        };
        (verdict, format!("{all}{unread}"))
    } else {
        let verdict = if without.len() == seen.marks.len() {
            Verdict::No
        } else {
            Verdict::InPart
        };
        (
            verdict,
            format!(
                "each module has it for its own code, and {} {}{unread}",
                j.names(without.iter().copied()),
                if without.len() == 1 {
                    "hasn't"
                } else {
                    "haven't"
                }
            ),
        )
    }
}

fn branch_targets(j: &mut Judge<'_, '_>, seen: &Seen) {
    let without = seen.without(|m| m.properties.has(gnu_property::AARCH64_FEATURE_BTI));
    let (verdict, why) = arm_loader(seen, 32).unwrap_or_else(|| {
        module_by_module(
            seen,
            j,
            &without,
            "every module read is marked; a processor with it is needed",
        )
    });
    j.add(Protection {
        key: "branch-targets".into(),
        name: "Branch target identification (BTI)".into(),
        verdict,
        why,
        without: without
            .iter()
            .map(|&m| lacks(m, "not marked BTI in its GNU properties"))
            .collect(),
        later: matches!(seen.library, CLibrary::Glibc(_)).then(|| {
            "an unmarked library loads without it, unless glibc (2.43 on) is told to refuse it \
             (glibc.cpu.aarch64_bti=1)"
                .into()
        }),
    });
}

fn signed_returns(j: &mut Judge<'_, '_>, seen: &Seen) {
    let without = seen.without(|m| m.properties.has(gnu_property::AARCH64_FEATURE_PAC));
    let (verdict, why) = module_by_module(
        seen,
        j,
        &without,
        "every module read is marked as signing its return addresses",
    );
    j.add(Protection {
        key: "signed-returns".into(),
        name: "Signed return addresses (PAC)".into(),
        verdict,
        why: format!("{why}. (The mark only says so: no loader turns anything on by it)"),
        without: without
            .iter()
            .map(|&m| lacks(m, "not marked PAC in its GNU properties"))
            .collect(),
        later: None,
    });
}

fn riscv(j: &mut Judge<'_, '_>, seen: &Seen) {
    for (key, name, feature, mark) in [
        (
            "shadow-stacks",
            "Shadow stacks (Zicfiss)",
            gnu_property::RISCV_FEATURE_CFI_SS,
            "not marked CFI_SS in its GNU properties",
        ),
        (
            "landing-pads",
            "Landing pads (Zicfilp)",
            gnu_property::RISCV_FEATURE_CFI_LP_UNLABELED,
            "not marked CFI_LP_UNLABELED in its GNU properties",
        ),
    ] {
        let without = seen.without(|m| m.properties.has(feature));
        j.add(Protection {
            key: key.into(),
            name: name.into(),
            verdict: Verdict::Unknown,
            why: if without.is_empty() {
                "every module read is marked, but what Linux's loaders do with the marks isn't \
                 known"
                    .into()
            } else {
                format!(
                    "what Linux's loaders do with the marks isn't known; {} without",
                    crate::plural(without.len(), "module")
                )
            },
            without: without.iter().map(|&m| lacks(m, mark)).collect(),
            later: None,
        });
    }
}

fn randomization(j: &mut Judge<'_, '_>, seen: &Seen) {
    let Some(root) = seen.root() else { return };
    let (verdict, why) = match (seen.program, root.fixed) {
        (true, true) => (
            Verdict::InPart,
            "the program is at the address it was linked for (not position-independent); its \
             libraries, stack, and heap are moved",
        ),
        (true, false) => (
            Verdict::Yes,
            "the program is position-independent, as every library is",
        ),
        (false, _) => (Verdict::Allowed, "a library is position-independent"),
    };
    j.add(Protection {
        key: "address-randomization".into(),
        name: "Address randomization (ASLR)".into(),
        verdict,
        why: why.into(),
        without: if root.fixed {
            vec![lacks(0, "linked for a fixed address (ET_EXEC)")]
        } else {
            Vec::new()
        },
        later: None,
    });
}

/// The x86-64 level of `needed` (its highest), if it is above the
/// baseline.
fn level(needed: u32) -> Option<u32> {
    [
        (gnu_property::X86_ISA_V4, 4),
        (gnu_property::X86_ISA_V3, 3),
        (gnu_property::X86_ISA_V2, 2),
    ]
    .into_iter()
    .find(|(bit, _)| needed & bit != 0)
    .map(|(_, level)| level)
}

fn instruction_set(j: &mut Judge<'_, '_>, seen: &Seen) {
    let levels: Vec<(usize, u32)> = seen
        .marks
        .iter()
        .filter_map(|(m, k)| Some((*m, level(k.properties.isa_needed?)?)))
        .collect();
    let Some(highest) = levels.iter().map(|(_, l)| *l).max() else {
        return;
    };
    let why = match seen.library {
        CLibrary::Glibc(_) => {
            "on a processor without it glibc refuses to start the program, or, a library loaded \
             later, to load it"
        }
        CLibrary::Musl => {
            "musl doesn't check it: on a processor without it the program starts, and stops at \
             the first instruction the processor lacks"
        }
        _ => "whether its loader checks it isn't known",
    };
    j.process.requirements.push(Requirement {
        key: "instruction-set".into(),
        name: "Processor".into(),
        needs: format!("x86-64-v{highest}"),
        why: why.into(),
        by: levels
            .into_iter()
            .map(|(m, l)| lacks(m, format!("needs x86-64-v{l} (its GNU property)")))
            .collect(),
    });
}

fn c_library_version(j: &mut Judge<'_, '_>, seen: &Seen) {
    let needs: Vec<(usize, (u32, u32))> = seen
        .marks
        .iter()
        .filter(|(m, _)| !j.ctx.graph.modules[*m].system)
        .filter_map(|(m, k)| Some((*m, k.glibc?)))
        .collect();
    let Some(highest) = needs.iter().map(|(_, v)| *v).max() else {
        return;
    };
    let mut why = "an older glibc refuses to load what needs it".to_string();
    if let CLibrary::Glibc(Some((major, minor))) = seen.library {
        why.push_str(&format!("; the one found is {major}.{minor}"));
    }
    j.process.requirements.push(Requirement {
        key: "c-library".into(),
        name: "C library".into(),
        needs: format!("GLIBC_{}.{}", highest.0, highest.1),
        why,
        by: needs
            .into_iter()
            .map(|(m, v)| lacks(m, format!("needs GLIBC_{}.{}", v.0, v.1)))
            .collect(),
    });
}

fn kernel_version(j: &mut Judge<'_, '_>, seen: &Seen) {
    let kernels: Vec<(usize, (u32, u32, u32))> = seen
        .marks
        .iter()
        .filter_map(|(m, k)| Some((*m, k.kernel?)))
        .collect();
    let Some(highest) = kernels.iter().map(|(_, v)| *v).max() else {
        return;
    };
    let why = match (seen.library, seen.glibc_since(36)) {
        (CLibrary::Glibc(_), Some(true)) => "a note only: glibc 2.36 on doesn't check it",
        (CLibrary::Glibc(_), Some(false)) => {
            "this glibc (before 2.36) refuses to load it on an older kernel"
        }
        (CLibrary::Glibc(_), None) => {
            "glibc before 2.36 refuses to load it on an older kernel; since, none checks"
        }
        (CLibrary::Musl, _) => "a note only: musl doesn't check it",
        _ => "whether its loader checks it isn't known",
    };
    let show = |v: (u32, u32, u32)| format!("{}.{}.{}", v.0, v.1, v.2);
    j.process.requirements.push(Requirement {
        key: "kernel".into(),
        name: "Linux".into(),
        needs: show(highest),
        why: why.into(),
        by: kernels
            .into_iter()
            .map(|(m, v)| lacks(m, format!("says Linux {} (NT_GNU_ABI_TAG)", show(v))))
            .collect(),
    });
}

fn static_storage(j: &mut Judge<'_, '_>, seen: &Seen) {
    let users: Vec<(usize, u64)> = seen
        .marks
        .iter()
        .filter(|(m, _)| *m != 0 || !seen.program)
        .filter_map(|(m, k)| Some((*m, k.static_tls?)))
        .collect();
    if users.is_empty() {
        return;
    }
    let total = users.iter().fold(0u64, |t, (_, s)| t.saturating_add(*s));
    let why = match seen.library {
        CLibrary::Glibc(_) => {
            "no trouble for what a program starts with; loaded later, such a library loads only \
             if it fits in the little glibc keeps for it (the tunable \
             glibc.rtld.optional_static_tls, 512 bytes unless set)"
        }
        CLibrary::Musl => {
            "no trouble for what a program starts with; loaded later, musl refuses a library \
             that has any of its own"
        }
        _ => "no trouble for what a program starts with; loaded later, such a library may not load",
    };
    j.process.requirements.push(Requirement {
        key: "static-tls".into(),
        name: "Static thread-local storage".into(),
        needs: format!("{total} bytes"),
        why: why.into(),
        by: users
            .into_iter()
            .map(|(m, size)| {
                lacks(
                    m,
                    format!(
                        "must be there from the start (DF_STATIC_TLS), with {size} bytes of its own"
                    ),
                )
            })
            .collect(),
    });
}

fn float(j: &mut Judge<'_, '_>, seen: &Seen) {
    let Some(root) = seen.root().and_then(|r| r.float) else {
        return;
    };
    let others: Vec<Reason> = seen
        .marks
        .iter()
        .filter_map(|(m, k)| Some((*m, k.float?)))
        .filter(|(_, f)| *f != root)
        .map(|(m, f)| lacks(m, format!("{f} (its header's flags)")))
        .collect();
    if others.is_empty() {
        return;
    }
    j.process.requirements.push(Requirement {
        key: "float-abi".into(),
        name: "Floating-point calls".into(),
        needs: root.into(),
        why: format!(
            "{} passes floating-point values another way: calls between them go wrong; whether \
             the loader refuses it isn't known",
            j.names(others.iter().map(|r| r.module))
        ),
        by: others,
    });
}
