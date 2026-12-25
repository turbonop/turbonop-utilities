//! The native libraries a file of bytecode loads: what its methods give
//! `System.loadLibrary` and its like, by whichever way the name gets there
//! ([`BytecodeInfo::passed`]), and through its own methods that only pass a
//! name on.

use std::collections::BTreeSet;

use turbonop_debuginfo::bytecode_backend::{BytecodeInfo, Callee, Passed, Wanted};

/// What loads a native library: its class, its name, and whether it is given
/// a path (else a library's name). All take one string; those of `Runtime`
/// are an object's. (The last is the JDK's own, for its modules' libraries.)
const ROUTINES: [(&str, &str, &str); 5] = [
    ("System.loadLibrary", "java/lang/System", "loadLibrary"),
    ("System.load", "java/lang/System", "load"),
    ("Runtime.loadLibrary", "java/lang/Runtime", "loadLibrary"),
    ("Runtime.load", "java/lang/Runtime", "load"),
    (
        "BootLoader.loadLibrary",
        "jdk/internal/loader/BootLoader",
        "loadLibrary",
    ),
];

/// How many of the file's own methods a name is followed through, and how
/// many methods are asked of in all.
const MOST_THROUGH: usize = 8;
const MOST_LOADERS: usize = 4096;

/// A call that loads a native library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeLoad {
    /// Where it is.
    pub address: u64,
    /// The method that makes it (an index into the file's methods).
    pub method: u32,
    /// What it calls, in the end: `System.loadLibrary`.
    pub routine: &'static str,
    /// The file's own method it calls, that passes the name on, if it is
    /// through one.
    pub through: Option<u32>,
    /// The names it may pass, by every path to it: a library's
    /// (`loadLibrary`) or a file's (`load`).
    pub names: Vec<String>,
    /// Whether it may pass another, that isn't known: computed, read from a
    /// field, or given by who calls the method.
    pub others: bool,
}

/// What loads a library as a method calls it: a routine, or a method of the
/// file's that passes its argument on to one.
#[derive(Clone, Copy)]
struct Loader {
    routine: &'static str,
    through: Option<u32>,
}

/// Every call by which the methods of `file` load a native library, by its
/// address. (A call of a method that another overrides isn't taken for one
/// of the other.)
pub fn native_loads(file: &BytecodeInfo<'_>) -> Vec<NativeLoad> {
    let mut loaders: Vec<Loader> = Vec::new();
    let mut wanted: Vec<Wanted> = Vec::new();
    for (routine, class, name) in ROUTINES {
        loaders.push(Loader {
            routine,
            through: None,
        });
        wanted.push(Wanted {
            callee: Callee::Named {
                class: class.into(),
                name: name.into(),
                descriptor: "(Ljava/lang/String;)V".into(),
            },
            // (Runtime's are an object's.)
            argument: u32::from(class.ends_with("Runtime")),
        });
    }
    let methods = &file.contents().methods;
    let mut asked: BTreeSet<(&str, u32, u32)> = BTreeSet::new();
    let mut found: Vec<NativeLoad> = Vec::new();
    // The calls that pass on an argument: by the method and argument, whose
    // callers are to say the name.
    let mut passes: Vec<(NativeLoad, Vec<u32>)> = Vec::new();
    for _ in 0..MOST_THROUGH {
        if wanted.is_empty() {
            break;
        }
        let calls = file.passed(&wanted);
        let mut next: (Vec<Loader>, Vec<Wanted>) = Default::default();
        for call in calls {
            let loader = loaders[call.wanted];
            for &argument in &call.arguments {
                if asked.len() < MOST_LOADERS
                    && asked.insert((loader.routine, call.method, argument))
                {
                    next.0.push(Loader {
                        routine: loader.routine,
                        through: Some(call.method),
                    });
                    next.1.push(Wanted {
                        callee: Callee::Own(call.method),
                        argument,
                    });
                }
            }
            let Passed {
                method,
                offset,
                strings,
                arguments,
                others,
                ..
            } = call;
            let Some(from) = methods.get(method as usize) else {
                continue;
            };
            let load = NativeLoad {
                address: file.code_address(from, offset),
                method,
                routine: loader.routine,
                through: loader.through,
                names: strings,
                others,
            };
            if arguments.is_empty() {
                found.push(load);
            } else {
                passes.push((load, arguments));
            }
        }
        (loaders, wanted) = next;
    }
    // (One whose method's callers were found says no more than they do.)
    let called: BTreeSet<(&str, u32)> = found
        .iter()
        .chain(passes.iter().map(|p| &p.0))
        .filter_map(|l| Some((l.routine, l.through?)))
        .collect();
    for (mut load, _) in passes {
        let is_told = called.contains(&(load.routine, load.method));
        load.others |= !is_told;
        if load.others || !load.names.is_empty() {
            found.push(load);
        }
    }
    found.sort_by(|a, b| (a.address, a.routine, a.through).cmp(&(b.address, b.routine, b.through)));
    found.dedup();
    found
}
