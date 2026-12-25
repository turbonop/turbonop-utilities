//! Whether a Linux process's stack is executable.

use turbonop_elf::Machine;

use super::super::{Judge, Protection, Reason, Verdict, lacks, prevents};
use super::Seen;
use crate::elf::CLibrary;

const ASKS: &str = "asks for an executable stack (PT_GNU_STACK)";
const NO_STACK: &str = "has no PT_GNU_STACK, which the loader takes for asking for an executable \
                        stack";

/// What the stack of a program without a `PT_GNU_STACK` is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stack {
    Executable,
    NotExecutable,
    /// Executable where the processor can't tell reading from executing.
    ByProcessor,
    Unknown,
}

/// What Linux gives a program without one (today's: from 5.8 on ARM64,
/// MIPS, and x86-64, which had executable ones before).
fn of_kernel(machine: Machine) -> Stack {
    match machine {
        Machine::I386
        | Machine::ARM
        | Machine::PPC
        | Machine::ALPHA
        | Machine::ALPHA_UNOFFICIAL
        | Machine::CSKY
        | Machine::M68K
        | Machine::MICROBLAZE
        | Machine::OPENRISC
        | Machine::PARISC
        | Machine::SH
        | Machine::SPARC
        | Machine::SPARC32PLUS
        | Machine::SPARCV9
        | Machine::XTENSA => Stack::Executable,
        Machine::X86_64
        | Machine::AARCH64
        | Machine::PPC64
        | Machine::RISCV
        | Machine::S390
        | Machine::LOONGARCH
        | Machine::ARC_COMPACT
        | Machine::ARC_COMPACT2
        | Machine::HEXAGON
        | Machine::ALTERA_NIOS2 => Stack::NotExecutable,
        Machine::MIPS => Stack::ByProcessor,
        _ => Stack::Unknown,
    }
}

/// Whether glibc takes an object without one to ask for an executable
/// stack; `None` if that isn't known.
fn asks_without(machine: Machine) -> Option<bool> {
    match machine {
        Machine::I386
        | Machine::X86_64
        | Machine::ALPHA
        | Machine::ALPHA_UNOFFICIAL
        | Machine::ARM
        | Machine::PARISC
        | Machine::M68K
        | Machine::MICROBLAZE
        | Machine::MIPS
        | Machine::OPENRISC
        | Machine::PPC
        | Machine::S390
        | Machine::SH
        | Machine::SPARC
        | Machine::SPARC32PLUS
        | Machine::SPARCV9 => Some(true),
        Machine::AARCH64
        | Machine::ARC_COMPACT
        | Machine::ARC_COMPACT2
        | Machine::CSKY
        | Machine::LOONGARCH
        | Machine::RISCV
        | Machine::PPC64 => Some(false),
        _ => None,
    }
}

/// What the libraries ask for.
struct Libraries {
    reasons: Vec<Reason>,
    /// What isn't known, if anything isn't.
    unknown: Option<String>,
}

/// The loader that heeds no library's stack, by its name.
fn heedless(library: CLibrary) -> Option<&'static str> {
    match library {
        CLibrary::Musl => Some("musl"),
        CLibrary::Bionic => Some("Android's linker"),
        CLibrary::Glibc(_) | CLibrary::Other => None,
    }
}

fn libraries(j: &Judge<'_, '_>, seen: &Seen) -> Libraries {
    let mut out = Libraries {
        reasons: Vec::new(),
        unknown: None,
    };
    for (m, k) in &seen.marks {
        if *m == 0 && seen.program {
            continue;
        }
        match (k.executable_stack, heedless(seen.library)) {
            (Some(true), Some(loader)) => out.reasons.push(lacks(
                *m,
                format!("asks for an executable stack, which {loader} doesn't heed"),
            )),
            (Some(true), None) => out.reasons.push(prevents(*m, ASKS)),
            (Some(false), _) | (None, Some(_)) => {}
            (None, None) => match asks_without(seen.machine) {
                Some(true) => out.reasons.push(prevents(*m, NO_STACK)),
                Some(false) => {}
                None => {
                    out.unknown.get_or_insert_with(|| {
                        format!(
                            "{} has no PT_GNU_STACK, and what the loader makes of that on this \
                             machine isn't known",
                            j.name(*m)
                        )
                    });
                }
            },
        }
    }
    out
}

pub(super) fn judge(j: &mut Judge<'_, '_>, seen: &Seen) {
    let Some(root) = seen.root() else { return };
    let Libraries {
        mut reasons,
        unknown,
    } = libraries(j, seen);
    let (verdict, why) = if !seen.program {
        of_library(j, &reasons)
    } else if root.executable_stack == Some(true) {
        reasons.insert(0, prevents(0, ASKS));
        (
            Verdict::No,
            "the program asks for an executable stack (PT_GNU_STACK)".into(),
        )
    } else {
        // (Where a program without one gets an executable stack, or the
        // loader takes it to have one, no library changes that.)
        let own = match root.executable_stack {
            None => of_program_without(seen),
            Some(_) => None,
        };
        if own.as_ref().is_some_and(|(v, _)| *v == Verdict::No) {
            reasons.insert(0, prevents(0, "has no PT_GNU_STACK"));
        }
        own.unwrap_or_else(|| of_program(j, seen, &reasons, unknown))
    };
    j.add(Protection {
        key: "no-execute-stack".into(),
        name: "Stack not executable".into(),
        verdict,
        why,
        without: reasons,
        later: later(seen).filter(|_| !seen.alone).map(Into::into),
    });
}

/// The modules that prevent it, by name.
fn because(j: &Judge<'_, '_>, reasons: &[Reason]) -> String {
    j.names(reasons.iter().filter(|r| r.prevents).map(|r| r.module))
}

fn of_library(j: &Judge<'_, '_>, reasons: &[Reason]) -> (Verdict, String) {
    if reasons.iter().any(|r| r.prevents) {
        (
            Verdict::No,
            format!(
                "a program that loads this library at startup gets an executable stack, for {}",
                because(j, reasons)
            ),
        )
    } else {
        (
            Verdict::Allowed,
            "its program decides, and that program's other libraries".into(),
        )
    }
}

/// What a program without a `PT_GNU_STACK` gets; `None` if it is as one
/// that doesn't ask for an executable stack, and its libraries may.
fn of_program_without(seen: &Seen) -> Option<(Verdict, String)> {
    let and_all = if matches!(seen.machine, Machine::I386 | Machine::ARM | Machine::PPC) {
        " (and makes all it can read executable)"
    } else {
        ""
    };
    let why = match of_kernel(seen.machine) {
        Stack::Executable => {
            return Some((
                Verdict::No,
                format!(
                    "the program has no PT_GNU_STACK, and Linux gives such a program an \
                     executable stack on this machine{and_all}"
                ),
            ));
        }
        Stack::ByProcessor => {
            return Some((
                Verdict::Unknown,
                "the program has no PT_GNU_STACK: Linux (5.8 on) gives it an executable stack on \
                 a MIPS processor without the RIXI feature, and not on others"
                    .into(),
            ));
        }
        Stack::Unknown => {
            return Some((
                Verdict::Unknown,
                "the program has no PT_GNU_STACK, and what Linux does then on this machine isn't \
                 known"
                    .into(),
            ));
        }
        Stack::NotExecutable => {
            let asks = asks_without(seen.machine) == Some(true);
            match seen.library {
                CLibrary::Musl | CLibrary::Bionic => "whatever its libraries ask for",
                // (glibc takes the stack to be executable already.)
                CLibrary::Glibc(_) | CLibrary::Other if asks => "whatever its libraries ask for",
                CLibrary::Glibc(_) | CLibrary::Other if seen.alone => "and it loads nothing",
                CLibrary::Glibc(_) | CLibrary::Other => return None,
            }
        }
    };
    Some((
        Verdict::Yes,
        format!(
            "the program has no PT_GNU_STACK; its stack isn't executable then on this machine, \
             {why}"
        ),
    ))
}

/// What a program that doesn't ask for an executable stack gets.
fn of_program(
    j: &Judge<'_, '_>,
    seen: &Seen,
    reasons: &[Reason],
    unknown: Option<String>,
) -> (Verdict, String) {
    if seen.alone {
        return (
            Verdict::Yes,
            "the program doesn't ask for an executable stack (PT_GNU_STACK), and loads nothing"
                .into(),
        );
    }
    if let Some(loader) = heedless(seen.library) {
        return (
            Verdict::Yes,
            format!(
                "the program doesn't ask for an executable stack (PT_GNU_STACK), and {loader} \
                 looks at no library's"
            ),
        );
    }
    if seen.library == CLibrary::Other {
        return (
            Verdict::Unknown,
            "the program doesn't ask for an executable stack, but what its loader does when a \
             library does isn't known"
                .into(),
        );
    }
    if reasons.iter().any(|r| r.prevents) {
        return (
            Verdict::No,
            format!(
                "the program doesn't ask for an executable stack, but {} does, and glibc gives \
                 it to the whole process",
                because(j, reasons)
            ),
        );
    }
    match unknown.or_else(|| j.unread()) {
        Some(why) => (
            Verdict::Unknown,
            format!("nothing read asks for an executable stack, but {why}"),
        ),
        None => (
            Verdict::Yes,
            "neither the program nor a library it starts with asks for an executable stack".into(),
        ),
    }
}

/// What becomes of a library that asks for one and is loaded later.
fn later(seen: &Seen) -> Option<&'static str> {
    match (seen.library, seen.glibc_since(41)) {
        (CLibrary::Musl, _) => Some("musl loads such a library, and the stack stays as it is"),
        (CLibrary::Bionic, _) => {
            Some("Android's linker loads such a library, and the stack stays as it is")
        }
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
        (CLibrary::Other, _) => None,
    }
}
