//! A WebAssembly module's.

use turbonop_wasm::{Init, SegmentOffset};

use super::{Check, State, c};

/// A WebAssembly module's: its runtime isolates it (its code can't be
/// written or jumped into, its calls are checked by type), so what a
/// native image's mitigations guard is the runtime's to; what's left is
/// within its linear memory: stack canaries (its shadow stack is in
/// memory), whether it gives its memory to its host, and the features it
/// was built for.
pub(super) fn wasm_checks(m: &turbonop_wasm::Module<'_>) -> Vec<Check> {
    let mut out = Vec::new();
    out.push(c(
        "Isolated code",
        State::NotApplicable,
        "the runtime's: a module's code isn't in its memory, and its indirect calls are checked by type",
    ));
    // Its functions' names: its name section's, and its imports'.
    let imports = m.imports();
    let functions = m.names(turbonop_wasm::NAME_FUNCTION);
    let imported = imports.iter().filter(|i| i.kind == 0).map(|i| i.field);
    let named = functions.iter().map(|n| n.name);
    out.push(canaries(
        &named.chain(imported).collect::<Vec<_>>(),
        !functions.is_empty(),
    ));
    out.push(stack_placement(stack_pointer(m), &data_starts(m)));
    // (Kind 2: a memory.)
    let exported: Vec<String> = m
        .exports()
        .iter()
        .filter(|e| e.kind == 2)
        .map(|e| String::from_utf8_lossy(e.name).into_owned())
        .collect();
    out.push(c(
        "Memory exported",
        State::Info,
        if exported.is_empty() {
            "no: the host sees its memory only as its exports pass it".to_string()
        } else {
            format!(
                "yes ({}): the host reads and writes all of it",
                exported.join(", ")
            )
        },
    ));
    out.push(c(
        "Memory",
        State::Info,
        if m.is_memory64() { "64-bit" } else { "32-bit" },
    ));
    // The features it was built for (wasm-ld's target_features section).
    if let Some(features) = target_features(m) {
        out.push(c("Features", State::Info, features.join(", ")));
    }
    out
}

/// Its stack canaries, by its functions' `names`: all of them, or (`every`
/// false) only its imports'. (Its linker keeps only functions that are
/// used.)
fn canaries(names: &[&[u8]], every: bool) -> Check {
    let name = "Stack canaries";
    if names.contains(&b"__stack_chk_fail".as_slice()) {
        c(
            name,
            State::On,
            "its code uses __stack_chk_fail (its stack is in linear memory)",
        )
    } else if every {
        c(
            name,
            State::Off,
            "nothing in it is named __stack_chk_fail (its stack is in linear memory)",
        )
    } else {
        c(
            name,
            State::Unknown,
            "its functions have no names: __stack_chk_fail would be in it",
        )
    }
}

/// Where its stack begins: the initial value of `__stack_pointer`, if a
/// global of its own has that name.
fn stack_pointer(m: &turbonop_wasm::Module<'_>) -> Option<u64> {
    let names = m.names(turbonop_wasm::NAME_GLOBAL);
    let index = names.iter().find(|n| n.name == b"__stack_pointer")?.index;
    match m.globals().iter().find(|g| g.index == index)?.init {
        Init::I32(at) => Some(u64::from(at.cast_unsigned())),
        Init::I64(at) => Some(at.cast_unsigned()),
        Init::Global(_) | Init::Other => None,
    }
}

/// Where each data segment with an address of its own is.
fn data_starts(m: &turbonop_wasm::Module<'_>) -> Vec<u64> {
    let all = m.data_segment_details();
    let starts = all
        .iter()
        .filter(|s| s.size > 0)
        .filter_map(|s| match s.offset {
            SegmentOffset::I32(at) => Some(u64::from(at.cast_unsigned())),
            SegmentOffset::I64(at) => Some(at.cast_unsigned()),
            SegmentOffset::Global(_) | SegmentOffset::Other | SegmentOffset::Passive => None,
        });
    starts.collect()
}

/// Whether what overflows the stack, which grows down from `top`, leaves
/// linear memory (and so traps) or runs into data at `starts`.
fn stack_placement(top: Option<u64>, starts: &[u64]) -> Check {
    let name = "Stack before data";
    match (top, starts.iter().min()) {
        (None, _) => c(
            name,
            State::Unknown,
            "no global of its own is named __stack_pointer: where its stack is isn't recorded",
        ),
        (_, None) => c(
            name,
            State::Unknown,
            "no data segment has an address: where its data is isn't recorded",
        ),
        (Some(top), Some(&data)) if top <= data => c(
            name,
            State::On,
            "a stack overflow leaves its memory, and traps (--stack-first)",
        ),
        (Some(_), Some(_)) => c(
            name,
            State::Off,
            "a stack overflow writes over its data (no --stack-first)",
        ),
    }
}

/// A module's `target_features` section: each feature it uses (`+`) or
/// mustn't (`-`), as wasm-ld records them.
fn target_features(m: &turbonop_wasm::Module<'_>) -> Option<Vec<String>> {
    let s = m.custom(b"target_features")?;
    let start = usize::try_from(s.data_offset).ok()?;
    let end = usize::try_from(s.contents_offset + s.contents_size).ok()?;
    let data = m.data().get(start..end)?;
    let mut out = Vec::new();
    let mut at = 0usize;
    let uleb = |at: &mut usize| -> Option<u64> {
        turbonop_core::leb128::read_unsigned_bounded(data, at, turbonop_core::leb128::MAX_LEN_64)
            .ok()
    };
    let count = uleb(&mut at)?;
    for _ in 0..count {
        let prefix = *data.get(at)? as char;
        at += 1;
        let len = usize::try_from(uleb(&mut at)?).ok()?;
        let name = data.get(at..at.checked_add(len)?)?;
        at += len;
        out.push(format!("{prefix}{}", String::from_utf8_lossy(name)));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canaries_only_if_functions_are_named() {
        let state = |names: &[&[u8]], every| canaries(names, every).state;
        assert_eq!(state(&[b"main"], true), State::Off);
        assert_eq!(state(&[b"main", b"__stack_chk_fail"], true), State::On);
        // Its imports' names say nothing of its own functions.
        assert_eq!(state(&[b"fd_write"], false), State::Unknown);
        assert_eq!(state(&[], false), State::Unknown);
        assert_eq!(state(&[b"__stack_chk_fail"], false), State::On);
    }

    #[test]
    fn where_the_stack_is() {
        let state = |top, starts: &[u64]| stack_placement(top, starts).state;
        assert_eq!(state(Some(0x1_0000), &[0x1_0400, 0x1_0000]), State::On);
        assert_eq!(state(Some(0x1_1000), &[0x1_1010, 0x400]), State::Off);
        assert_eq!(state(None, &[0x400]), State::Unknown);
        assert_eq!(state(Some(0x1_0000), &[]), State::Unknown);
    }
}
