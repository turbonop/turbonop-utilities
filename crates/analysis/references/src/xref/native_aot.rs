//! What the data of a program that .NET compiled ahead of time refers to,
//! where neither its relocations nor its code say.

use turbonop_debuginfo::DebugInfo;
use turbonop_xref::{Builder, Edge};

/// Adds what the runtime writes as it starts refers to (method tables, their
/// methods), and what it is written from.
pub(super) fn edges(b: &mut Builder, debug: &DebugInfo<'_>) {
    let Some(joined) = debug.native_aot() else {
        return;
    };
    let program = joined.program();
    for (at, to) in program.references() {
        b.edge_at(at, to, Edge::Pointer);
    }
    let Some((start, end)) = program.hydrated() else {
        return;
    };
    let written: Vec<(u64, u64)> = b
        .nodes()
        .iter()
        .filter(|n| n.start >= start && n.end <= end)
        .map(|n| (n.start, n.end))
        .collect();
    for (start, end) in written {
        let source = program.dehydrated(start, end).filter(|(s, e)| s < e);
        if let Some((from, _)) = source
            && let (Some(n), Some(source)) = (b.node_at(start), b.node_at(from))
        {
            b.edge(n, source, Edge::Attached);
        }
    }
}
