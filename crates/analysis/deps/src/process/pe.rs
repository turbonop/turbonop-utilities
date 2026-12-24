//! A Windows process: what its program's marks decide, and what each DLL's
//! do. (Seen on Windows 11, x64, but where it says documented.)

use turbonop_coff::{Machine, file_characteristics};
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::dll_characteristics as dc;
use turbonop_pe_image::load_config::guard_flags;

use super::{Judge, Place, Protection, Requirement, Verdict, lacks, prevents};
use crate::search::Arch;
use crate::{Loaded, Severity};

/// `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT`.
const EX_CET_COMPAT: u32 = 0x1;

/// What an image's headers say of its protections.
struct Marks {
    machine: Machine,
    wide: bool,
    shadow_stack: bool,
    flow_guard: bool,
    dynamic_base: bool,
    /// Whether it can be moved: its base relocations weren't stripped. (An
    /// image with nothing to relocate has none, and is moved: seen.)
    relocatable: bool,
    high_entropy: bool,
    no_execute: bool,
    /// Whether the system must check its signature to load it, and whether
    /// it has one of its own (else a catalog's, which isn't in the file).
    integrity: bool,
    signed: bool,
    subsystem_version: (u16, u16),
}

fn marks(pe: &ImageFile<'_>) -> Marks {
    let header = pe.optional_header();
    let dll = header.dll_characteristics();
    let file = pe.file_header().characteristics.get();
    Marks {
        machine: pe.machine(),
        wide: header.is_64(),
        shadow_stack: pe
            .debug_entries()
            .find_map(|e| e.ex_dll_characteristics())
            .is_some_and(|c| c & EX_CET_COMPAT != 0),
        flow_guard: dll & dc::GUARD_CF != 0
            && pe
                .load_config()
                .is_some_and(|l| l.guard_flags() & guard_flags::CF_INSTRUMENTED != 0),
        dynamic_base: dll & dc::DYNAMIC_BASE != 0,
        relocatable: file & file_characteristics::RELOCS_STRIPPED == 0,
        high_entropy: dll & dc::HIGH_ENTROPY_VA != 0,
        no_execute: dll & dc::NX_COMPAT != 0,
        integrity: dll & dc::FORCE_INTEGRITY != 0,
        signed: !pe.certificates().is_empty(),
        subsystem_version: (
            header.major_subsystem_version(),
            header.minor_subsystem_version(),
        ),
    }
}

pub(super) fn judge(j: &mut Judge<'_, '_>) {
    if let Some(system) = j.ctx.pe.other_system {
        let arch = j.ctx.graph.modules[0].arch.clone().unwrap_or_default();
        let message = format!(
            "{} is for {arch}, which this system, for {system}, doesn't run (another's Windows \
             directory can be given with --sysroot)",
            j.name(0)
        );
        j.problem(Severity::Error, 0, message);
    }
    if j.ctx.dotnet.is_hosted() {
        // (Its process is .NET's host's: dotnet.exe's, or the application's
        // own native host's.)
        pe_is_program(j);
        return;
    }
    // (What a process has is neither's; and what they have, by other marks,
    // isn't looked at.)
    if j.process.place != Place::Process {
        j.process.program = true;
        return;
    }
    let mut marks: Vec<(usize, Marks)> = j
        .process
        .startup
        .iter()
        .filter_map(|&m| {
            let image = j.ctx.loaded.get(m)?.as_ref().and_then(Loaded::image)?;
            Some((m, marks(image.pe()?)))
        })
        .collect();
    // (A .NET program for any processor: its process is the system's.)
    let process = j.ctx.search.arch.as_ref().and_then(Arch::pe_machine);
    if let (Some((0, root)), Some(machine)) = (marks.first_mut(), process) {
        root.wide |= matches!(machine, Machine::AMD64 | Machine::ARM64);
        root.machine = machine;
    }
    let Some((_, root)) = marks.first() else {
        return;
    };
    // The modules without a mark (but the first, which decides).
    let without = |has: fn(&Marks) -> bool| -> Vec<usize> {
        marks
            .iter()
            .skip(1)
            .filter(|(_, k)| !has(k))
            .map(|(m, _)| *m)
            .collect()
    };
    let program = pe_is_program(j);
    let system = j.ctx.sysroot.as_deref().and_then(crate::pe::system_machine);
    let no_shadow_stacks = match (root.machine, system) {
        (Machine::AMD64, Some(Machine::ARM64)) => Some((
            Verdict::No,
            "this system is for ARM64, which runs x64 programs without them",
        )),
        (Machine::AMD64, _) => None,
        (Machine::I386, _) => Some((Verdict::No, "Windows gives them to 64-bit programs only")),
        _ => Some((
            Verdict::No,
            "they are x64 processors', and Windows gives them to x64 programs only",
        )),
    };
    if let Some((verdict, why)) = no_shadow_stacks {
        j.add(Protection {
            key: "shadow-stacks".into(),
            name: "Shadow stacks (CET)".into(),
            verdict,
            why: why.into(),
            without: Vec::new(),
            later: None,
        });
    } else {
        shadow_stacks(j, root, program, &without(|k| k.shadow_stack));
    }
    flow_guard(j, root, program, &without(|k| k.flow_guard));
    randomization(j, &marks, program);
    let (verdict, why) = match (program, root.wide, root.no_execute) {
        (_, true, _) => (
            Verdict::Yes,
            "a 64-bit process always has it, whatever its modules' marks",
        ),
        (true, false, true) => (Verdict::Yes, "the program is marked (/NXCOMPAT)"),
        (true, false, false) => (
            Verdict::No,
            "the program isn't marked (/NXCOMPAT): it has it only if the system's policy forces it",
        ),
        (false, false, _) => (
            Verdict::Allowed,
            "its program's mark decides, not its libraries'",
        ),
    };
    let mut reasons = Vec::new();
    if verdict == Verdict::No {
        reasons.push(prevents(0, "not marked /NXCOMPAT"));
    }
    j.add(Protection {
        key: "no-execute-data".into(),
        name: "Data not executable (DEP)".into(),
        verdict,
        why: why.into(),
        without: reasons,
        later: None,
    });
    if program {
        let (major, minor) = root.subsystem_version;
        j.process.requirements.push(Requirement {
            key: "system-version".into(),
            name: "Windows version".into(),
            needs: format!("{major}.{minor}"),
            why: "an older Windows refuses to start the program (its subsystem version; its \
                  libraries' aren't checked)"
                .into(),
            by: vec![lacks(0, format!("subsystem version {major}.{minor}"))],
        });
    }
    let unsigned: Vec<usize> = marks
        .iter()
        .filter(|(m, k)| k.integrity && !k.signed && !j.ctx.graph.modules[*m].system)
        .map(|(m, _)| *m)
        .collect();
    for m in unsigned {
        let message = format!(
            "{} asks for its signature to be checked (/INTEGRITYCHECK) and has none: Windows \
             refuses to load it, unless a catalog on the system has its signature",
            j.name(m)
        );
        j.problem(Severity::Warning, m, message);
    }
}

/// Whether the root is a program (not a DLL).
fn pe_is_program(j: &mut Judge<'_, '_>) -> bool {
    let program = j.ctx.loaded[0]
        .as_ref()
        .and_then(Loaded::image)
        .and_then(|i| i.pe().map(|p| !p.is_dll()))
        .unwrap_or(false);
    j.process.program = program;
    program
}

/// What of the process's modules wasn't looked at, to end a sentence.
fn unseen(j: &Judge<'_, '_>) -> String {
    let n = j.process.unfollowed.len();
    let mut s = match j.unread() {
        Some(u) => format!("; {u}"),
        None => String::new(),
    };
    if n > 0 {
        s.push_str("; what its system libraries load wasn't looked at");
    }
    s
}

fn shadow_stacks(j: &mut Judge<'_, '_>, root: &Marks, program: bool, without: &[usize]) {
    let unmarked = "not marked /CETCOMPAT";
    let mut reasons: Vec<_> = without.iter().map(|&m| lacks(m, unmarked)).collect();
    let (verdict, why) = match (program, root.shadow_stack) {
        (true, false) => {
            reasons.insert(0, prevents(0, unmarked));
            (
                Verdict::No,
                "the program isn't marked (/CETCOMPAT), and its mark decides: the process has \
                 them only if the system's policy for it forces them"
                    .to_string(),
            )
        }
        (true, true) if without.is_empty() => (
            Verdict::Yes,
            format!(
                "the program is marked (/CETCOMPAT), and every library read too{}. A processor \
                 with them is needed",
                unseen(j)
            ),
        ),
        (true, true) => (
            Verdict::InPart,
            format!(
                "the program is marked (/CETCOMPAT), so the process has them, but a wrong return \
                 is fatal only in a marked module: in {} it is let pass{}. A processor with them \
                 is needed",
                j.names(without.iter().copied()),
                unseen(j)
            ),
        ),
        (false, true) => (
            Verdict::Allowed,
            "its program's mark decides; this library is marked (/CETCOMPAT)".into(),
        ),
        (false, false) => {
            reasons.insert(0, lacks(0, unmarked));
            (
                Verdict::Allowed,
                "its program's mark decides; this library isn't marked, so a wrong return in it \
                 is let pass, and a process that refuses unmarked libraries doesn't load it"
                    .into(),
            )
        }
    };
    j.add(Protection {
        key: "shadow-stacks".into(),
        name: "Shadow stacks (CET)".into(),
        verdict,
        why,
        without: reasons,
        later: Some(
            "an unmarked library loads, and a wrong return in it is let pass; a process whose \
             policy refuses unmarked binaries (BlockNonCetBinaries) fails to load it (error 5)"
                .into(),
        ),
    });
}

fn flow_guard(j: &mut Judge<'_, '_>, root: &Marks, program: bool, without: &[usize]) {
    let unmarked = "built without /guard:cf";
    let mut reasons: Vec<_> = without.iter().map(|&m| lacks(m, unmarked)).collect();
    let (verdict, why) = match (program, root.flow_guard) {
        (true, false) => {
            reasons.insert(0, prevents(0, unmarked));
            (
                Verdict::No,
                "the program was built without it, and its mark decides: calls aren't checked \
                 even in libraries built with it"
                    .to_string(),
            )
        }
        (true, true) if without.is_empty() => (
            Verdict::Yes,
            format!(
                "the program and every library read were built with it{}",
                unseen(j)
            ),
        ),
        (true, true) => (
            Verdict::InPart,
            format!(
                "the program was built with it, but {} without: calls from there aren't checked, \
                 and calls to anywhere in there are allowed{}",
                j.names(without.iter().copied()),
                unseen(j)
            ),
        ),
        (false, has) => {
            if !has {
                reasons.insert(0, lacks(0, unmarked));
            }
            (
                Verdict::Allowed,
                format!(
                    "its program's mark decides; this library was built {} it",
                    if has { "with" } else { "without" }
                ),
            )
        }
    };
    j.add(Protection {
        key: "control-flow-guard".into(),
        name: "Control Flow Guard (CFG)".into(),
        verdict,
        why,
        without: reasons,
        later: Some(
            "a library without it loads, unchecked; a process with strict Control Flow Guard \
             fails to load it (error 1657)"
                .into(),
        ),
    });
}

fn randomization(j: &mut Judge<'_, '_>, marks: &[(usize, Marks)], program: bool) {
    let Some((_, root)) = marks.first() else {
        return;
    };
    let mut reasons = Vec::new();
    for (m, k) in marks {
        let why = if !k.dynamic_base {
            "not marked /DYNAMICBASE: at the address it was linked for, if that is free"
        } else if !k.relocatable {
            "its base relocations were stripped: at the address it was linked for"
        } else {
            continue;
        };
        reasons.push(lacks(*m, why));
    }
    let fixed_root = !root.dynamic_base || !root.relocatable;
    let libraries: Vec<usize> = reasons
        .iter()
        .map(|r| r.module)
        .filter(|&m| m != 0)
        .collect();
    let mut why = if !program {
        if fixed_root {
            "this library stays at the address it was linked for".to_string()
        } else {
            "this library can be put anywhere".to_string()
        }
    } else if !root.dynamic_base {
        "the program isn't marked (/DYNAMICBASE): it is at the address it was linked for, and \
         its stacks and heaps aren't moved; its marked libraries are"
            .to_string()
    } else if fixed_root {
        "the program's base relocations were stripped, so it is at the address it was linked for"
            .into()
    } else {
        "the program is put at a random address".into()
    };
    if !libraries.is_empty() {
        why.push_str(&format!(
            "; {} at the address linked for",
            j.names(libraries.iter().copied())
        ));
    }
    if program && root.wide && !fixed_root {
        why.push_str(if root.high_entropy {
            ", with the 64-bit address space's entropy (/HIGHENTROPYVA)"
        } else {
            ", without the 64-bit address space's entropy (not marked /HIGHENTROPYVA)"
        });
    }
    why.push_str(&unseen(j));
    let verdict = match (program, reasons.is_empty()) {
        (true, true) => Verdict::Yes,
        (false, true) => Verdict::Allowed,
        (_, false) => Verdict::InPart,
    };
    j.add(Protection {
        key: "address-randomization".into(),
        name: "Address randomization (ASLR)".into(),
        verdict,
        why,
        without: reasons,
        later: Some(
            "a library without it loads at the address it was linked for, if that is free; the \
             rest of the process is as it was"
                .into(),
        ),
    });
}
