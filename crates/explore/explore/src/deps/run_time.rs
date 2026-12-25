//! What a module loads by name as it runs, by its code
//! ([`turbonop_references::loads`]), as the graph takes it.

use turbonop_debuginfo::DebugInfo;
use turbonop_debuginfo::bytecode_backend::BytecodeInfo;
use turbonop_deps::RunTime;
use turbonop_deps::run_time::{Call, Does, Known, Of, Subject};
use turbonop_program::Opened;
use turbonop_references::loads::{self, Library, Name};
use turbonop_references::xref::Xref;

use crate::{Error, Session};

/// The names `subject` loads. (One that can't be read says why.)
///
/// # Errors
///
/// If `session` was cancelled.
pub(super) fn names(session: &Session, subject: &Subject<'_>) -> Result<RunTime, Error> {
    session.check()?;
    let unread = |why: String| RunTime {
        unread: Some(why),
        ..RunTime::default()
    };
    let opened = match Opened::open_or_infer(subject.path, None, subject.slice) {
        Ok(opened) => opened,
        Err(e) => return Ok(unread(e.to_string())),
    };
    let program = match opened.program() {
        Ok(program) => program,
        Err(e) => return Ok(unread(e.to_string())),
    };
    if let DebugInfo::Bytecode(file) = &program.debug {
        return Ok(of_bytecode(file));
    }
    if program.debug.clr().is_some() {
        return Ok(unread(crate::managed::DOTNET_LOADS.to_string()));
    }
    if program.debug.bitcode().is_some() {
        return Ok(unread(crate::managed::BITCODE_LOADS.to_string()));
    }
    let found = match program.references() {
        Ok(x) => of(&loads::find(&program.image, x), x),
        Err(e) => unread(e.to_string()),
    };
    session.check()?;
    Ok(found)
}

/// What a file of bytecode loads: a call of one name, whatever path is
/// taken, or of any of several.
fn of_bytecode(file: &BytecodeInfo<'_>) -> RunTime {
    let methods = &file.contents().methods;
    let name = |method: u32| Some(methods.get(method as usize)?.name.clone());
    let mut calls = Vec::new();
    for load in loads::native_loads(file) {
        let call = |library: Option<String>, known| Call {
            does: Does::Loads,
            routine: Some(load.routine.to_string()),
            address: load.address,
            function: name(load.method),
            through: load.through.and_then(name),
            name: library,
            ordinal: None,
            known,
            flags: None,
            unknown_flags: false,
            of: None,
            dep: None,
        };
        let is_one = load.names.len() == 1 && !load.others;
        let known = if is_one {
            Known::Certain
        } else {
            Known::Possible
        };
        let names = load.names.iter().map(|n| call(Some(n.clone()), known));
        calls.extend(names);
        if load.others {
            calls.push(call(None, Known::Unknown));
        }
    }
    RunTime {
        calls,
        ..RunTime::default()
    }
}

fn of(found: &loads::Loads, x: &Xref) -> RunTime {
    let name = |node: u32| Some(x.names.get(node as usize)?.clone()).filter(|n| !n.is_empty());
    let does = |d: loads::Does| match d {
        loads::Does::Loads => Does::Loads,
        loads::Does::Finds => Does::Finds,
        loads::Does::FindsBundle => Does::FindsBundle,
        loads::Does::LooksUp => Does::LooksUp,
    };
    // (The functions whose callers say the name, and were found: each call
    // of those is here.)
    let passed_on: std::collections::HashSet<u32> =
        found.calls.iter().filter_map(|c| c.through).collect();
    let named = |at: u64| {
        let call = found.calls.iter().find(|c| c.address == at);
        call.map(|c| &c.name)
    };
    let mut calls: Vec<Call> = Vec::new();
    for c in &found.calls {
        let (text, ordinal, known) = match &c.name {
            // (The program itself: nothing is loaded.)
            Name::None | Name::Address => continue,
            Name::Passed if passed_on.contains(&c.node) => continue,
            Name::Constant { text, known } => {
                let known = match known {
                    loads::Known::Certain => Known::Certain,
                    loads::Known::Likely => Known::Likely,
                };
                (Some(text.clone()), None, known)
            }
            Name::Ordinal(n) => (None, Some(*n), Known::Certain),
            Name::Passed | Name::Unknown => (None, None, Known::Unknown),
        };
        calls.push(Call {
            does: does(c.routine.does),
            routine: Some(c.routine.name.to_string()),
            address: c.address,
            function: name(c.node),
            through: c.through.and_then(name),
            name: text,
            ordinal,
            known,
            flags: c.flags.flatten(),
            unknown_flags: c.flags == Some(None),
            of: match c.library {
                Library::None => None,
                Library::Of(at) => Some(match named(at) {
                    Some(Name::None) => Of::Program,
                    Some(Name::Address) => Of::Unknown,
                    _ => Of::Call(at),
                }),
                Library::All => Some(Of::All),
                Library::Unknown => Some(Of::Unknown),
            },
            dep: None,
        });
    }
    // (By functions that only find a library, if that is all theirs do.)
    let loads: std::collections::HashSet<u32> = found
        .calls
        .iter()
        .filter(|c| c.routine.does == loads::Does::Loads && c.name == Name::Unknown)
        .map(|c| c.node)
        .collect();
    calls.extend(found.possible.iter().map(|p| Call {
        does: if loads.contains(&p.node) {
            Does::Loads
        } else {
            Does::Finds
        },
        routine: None,
        address: p.address,
        function: name(p.node),
        through: None,
        name: Some(p.name.clone()),
        ordinal: None,
        known: Known::Possible,
        flags: None,
        unknown_flags: false,
        of: None,
        dep: None,
    }));
    RunTime {
        calls,
        uncalled: found.uncalled.iter().map(ToString::to_string).collect(),
        unread: found.unread.map(str::to_string),
    }
}
