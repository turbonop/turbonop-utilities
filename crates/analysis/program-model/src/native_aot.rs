//! Programs that .NET compiled ahead of time (Native AOT): what the image
//! says of where their functions are, for the debug information that names
//! them ([`NativeAotInfo`]).

use std::collections::BTreeMap;

use turbonop_core::Rva;
use turbonop_debuginfo::DebugInfo;
use turbonop_debuginfo::native_aot_backend::{Extents, FunctionExtent, NativeAotInfo, UnwindData};
use turbonop_image::{AnyImage, Arch, ImageView};
use turbonop_native_aot::NativeAot;
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::exception::{RuntimeFunction, arm_xdata_extent};

use crate::inferred;

/// Whether .NET compiled `image` ahead of time: it then names its own
/// methods and types, with debug information or without.
pub fn is_program(image: &AnyImage<'_>) -> bool {
    NativeAot::find(image).is_some()
}

/// `debug`, the debug information of `image`, with what the image keeps for
/// .NET's runtime, if .NET compiled it ahead of time.
pub fn joined<'d>(image: &AnyImage<'d>, debug: DebugInfo<'d>) -> DebugInfo<'d> {
    let Some(program) = NativeAot::find(image) else {
        return debug;
    };
    let extents = extents(image, &program);
    let joined = NativeAotInfo::new(debug, program, extents);
    DebugInfo::NativeAot(Box::new(joined))
}

/// Where the functions that `program` names are, as `image`'s tables say.
fn extents(image: &AnyImage<'_>, program: &NativeAot<'_>) -> Extents {
    let mut recorded: BTreeMap<u64, Option<u64>> = BTreeMap::new();
    for (start, end) in inferred::tables(image) {
        let known = recorded.entry(start).or_default();
        *known = (*known).max(end);
    }
    let unwind = image.pe().map(unwind_data).unwrap_or_default();
    let mut starts: Vec<u64> = program.functions().iter().map(|f| f.address).collect();
    starts.dedup();
    let functions = starts.iter().enumerate().filter_map(|(i, &start)| {
        let next = starts.get(i + 1).copied().unwrap_or(u64::MAX);
        let end = match recorded.get(&start) {
            Some(Some(end)) => handled(&recorded, &unwind, *end, next),
            // (One that calls nothing has no unwind data on x64: it ends
            // before the next that something records, less the padding
            // between.)
            _ => {
                let after = recorded.range(start.saturating_add(1)..).next();
                let next = after.map_or(next, |(&s, _)| s.min(next));
                trimmed(image, start, next)?
            }
        };
        let end = end.min(next);
        (start < end).then_some(FunctionExtent { start, end })
    });
    Extents {
        functions: functions.collect(),
        unwind: unwind
            .iter()
            .filter(|(_, u)| u.runtime < u.end)
            .map(|(&function, u)| UnwindData {
                function,
                start: u.start,
                runtime: u.runtime,
                end: u.end,
            })
            .collect(),
    }
}

/// Where a function's code ends that is to `end` but for its exception
/// handlers, which follow it, each with unwind data of its own; `next` is
/// the next function's address.
fn handled(
    recorded: &BTreeMap<u64, Option<u64>>,
    unwind: &BTreeMap<u64, Unwind>,
    mut end: u64,
    next: u64,
) -> u64 {
    if end >= next {
        return next;
    }
    for (start, their_end) in recorded.range(end..next) {
        let is_handler = unwind.get(start).is_some_and(|u| u.is_handler);
        match their_end {
            Some(e) if is_handler => end = end.max(*e),
            _ => break,
        }
    }
    end
}

/// The end of the code at `start` that nothing records, before `next`: what
/// pads it isn't its own.
fn trimmed(image: &AnyImage<'_>, start: u64, next: u64) -> Option<u64> {
    let section = image.sections().iter().find(|s| {
        let end = s.address.saturating_add(s.file_size.min(s.vm_size));
        (s.address..end).contains(&start)
    })?;
    let limit = section.address + section.file_size.min(section.vm_size);
    let code = image.bytes_at(start, next.min(limit) - start)?;
    let padding = match image.arch() {
        // (The compiler pads with `int 3`.)
        Arch::X64 | Arch::X86 => code.iter().rev().take_while(|&&b| b == 0xCC).count(),
        _ => 0,
    };
    Some(start + (code.len() - padding) as u64)
}

/// A function's unwind data.
struct Unwind {
    start: u64,
    /// Where the runtime's own part begins.
    runtime: u64,
    /// Where that ends, as far as is known.
    end: u64,
    /// Whether the code is another function's exception handler.
    is_handler: bool,
}

/// The unwind data of a PE image's functions, by their addresses. What
/// follows what Windows reads of one is the runtime's: a byte that says what
/// kind of function it is, and to the next one's, what the garbage
/// collector needs.
fn unwind_data(pe: &ImageFile<'_>) -> BTreeMap<u64, Unwind> {
    let mut all: Vec<(u64, u64, u64, bool)> = Vec::new();
    for entry in pe.runtime_functions() {
        let (begin, at, size, read) = match entry.function {
            RuntimeFunction::X64 { begin, unwind, .. } => {
                let Some(info) = pe.x64_unwind_info(unwind) else {
                    continue;
                };
                // (The codes, an odd number of them unpadded if nothing of
                // Windows' follows them.)
                let codes = 4 + 2 * info.count_of_codes() as u32;
                let read = if info.handler().is_some() {
                    info.size()
                } else {
                    codes
                };
                (begin.0, unwind.0, info.size(), read)
            }
            RuntimeFunction::Arm { begin, unwind } if unwind & 3 == 0 => {
                let Some((size, _)) = arm_xdata_extent(pe, Rva(unwind), false) else {
                    continue;
                };
                (begin.0, unwind, size, size)
            }
            RuntimeFunction::Arm { .. } => continue,
        };
        let kind = at.checked_add(read).and_then(|at| {
            let bytes = pe.bytes_at_rva(Rva(at), 1).ok()?;
            bytes.first().copied()
        });
        let is_handler = kind.is_some_and(|k| k & 3 != 0);
        let start = u64::from(at);
        all.push((u64::from(begin), start, start + u64::from(size), is_handler));
    }
    let mut starts: Vec<u64> = all.iter().map(|u| u.1).collect();
    starts.sort_unstable();
    starts.dedup();
    all.into_iter()
        .map(|(function, start, runtime, is_handler)| {
            let next = starts.partition_point(|&s| s <= start);
            let end = starts.get(next).copied().unwrap_or(runtime).max(runtime);
            let unwind = Unwind {
                start,
                runtime,
                end,
                is_handler,
            };
            (function, unwind)
        })
        .collect()
}
