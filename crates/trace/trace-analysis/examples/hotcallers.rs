//! Prints a trace's stack trees, by module, with timings:
//! CPU usage (sampled) by process and stack, inverted, and waits.
//!
//!     cargo run --release -p turbonop-trace-analysis --example stacktree -- trace.etl
//!
//! The output names processes and modules, so it is for your own traces.

use turbonop_global_alloc as _;

use std::time::Instant;

use turbonop_etl::Etl;
use turbonop_symbolize::SymbolPath;
use turbonop_trace::{Trace, etw};
use turbonop_trace_analysis::{
    DebugSymbolizer, Filter, FrameMode, Framer, GroupBy, Keys, NodeId, Precise, Resolver,
    SwitchWeight, Symbolizer, Tree, label, sources,
};

/// How many children each node shows (`WIDTH`, default 3).
fn width() -> usize {
    std::env::var("WIDTH")
        .ok()
        .and_then(|w| w.parse().ok())
        .unwrap_or(3)
}

#[allow(clippy::too_many_arguments)]
fn print(
    tree: &mut Tree,
    trace: &Trace,
    keys: &Keys,
    symbols: &dyn Symbolizer,
    node: NodeId,
    depth: usize,
    max_depth: usize,
    unit: &str,
) {
    let children: Vec<NodeId> = tree.children(node).iter().take(width()).copied().collect();
    let total = tree.inclusive(NodeId::ROOT).max(1);
    let children: Vec<NodeId> = children
        .into_iter()
        .filter(|&c| tree.inclusive(c) * 1000 >= total * 3)
        .collect();
    for c in children {
        let k = keys.get(tree.key(c).unwrap());
        #[allow(clippy::cast_precision_loss)]
        let pct = 100.0 * tree.inclusive(c) as f64 / total as f64;
        println!(
            "{:indent$}{:<50} {:>12} {unit} {pct:6.2}%  self {}",
            "",
            label(trace, k, symbols),
            tree.inclusive(c),
            tree.exclusive(c),
            indent = 2 * depth
        );
        if depth + 1 < max_depth {
            print(tree, trace, keys, symbols, c, depth + 1, max_depth, unit);
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: stacktree trace.etl")?;
    let map = turbonop_mmap::Mmap::open(path)?;
    let etl = Etl::parse(&map)?;
    let t = Instant::now();
    let (trace, _) = etw::import(&etl)?;
    println!("import {:.2} s", t.elapsed().as_secs_f64());

    // The PDBs of the system images named in FETCH (comma-separated file
    // names: ntoskrnl.exe,ntdll.dll), fetched into the symbol path's cache
    // from its servers.
    if let (Ok(want), Some(servers)) = (
        std::env::var("FETCH"),
        std::env::var("_NT_SYMBOL_PATH")
            .ok()
            .and_then(|p| turbonop_symbolize::server::SymbolServers::from_nt_symbol_path(&p)),
    ) {
        let want: Vec<String> = want.split(',').map(str::to_ascii_lowercase).collect();
        let mut ids = Vec::new();
        for image in &trace.images {
            let file = image
                .path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if let Some(d) = &image.debug_id
                && want.contains(&file)
            {
                let id = turbonop_symbolize::server::PdbId {
                    name: d.pdb_path.clone(),
                    guid: d.guid,
                    age: d.age,
                };
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
        for (id, got) in ids.iter().zip(servers.fetch_all(&ids, 4, |_, _, _| {})) {
            println!("fetched {}: {:?}", id.name, got);
        }
    }
    // Only samples in WINDOW ("start,end" in milliseconds from the trace's
    // start), if given.
    let mut filter = Filter::default();
    if let Ok(w) = std::env::var("WINDOW")
        && let Some((a, b)) = w.split_once(',')
        && let (Ok(a), Ok(b)) = (a.trim().parse::<i64>(), b.trim().parse::<i64>())
    {
        let tps = i64::try_from(trace.clock.ticks_per_second).unwrap_or(i64::MAX);
        let at = |ms: i64| trace.clock.origin + ms * (tps / 1000);
        filter.time = Some((at(a), at(b)));
    }
    let resolver = Resolver::new(&trace);
    // Functions from the debug information found on this machine (PDBs,
    // DWARF), or images' own symbols; images with none show as whole modules.
    let symbols = DebugSymbolizer::new(SymbolPath::from_env());
    let mut framer = Framer::new(&trace, &resolver, &symbols, FrameMode::Function);
    let mut keys = Keys::default();

    let t = Instant::now();
    let inst = sources::samples(&trace, &mut framer, &mut keys, &[GroupBy::Process], &filter);
    println!(
        "\nCPU (sampled): {} distinct stacks in {:.3} s",
        inst.len(),
        t.elapsed().as_secs_f64()
    );
    let inverted = inst.inverted();
    // CALLERS=<text>: the callers of every function whose name holds it
    // (a kernel function, say), merged into one.
    let callers = std::env::var("CALLERS").ok().map(|text| {
        let is_focus = |k| label(&trace, keys.get(k), &symbols).contains(text.as_str());
        let canonical = (0..inst.len())
            .flat_map(|i| inst.keys(i).iter().copied())
            .find(|&k| is_focus(k));
        canonical.map(|c| (text.clone(), inst.focused(is_focus, c, true)))
    });
    let mut tree = Tree::new(inst);
    let t = Instant::now();
    print(
        &mut tree,
        &trace,
        &keys,
        &symbols,
        NodeId::ROOT,
        0,
        3,
        "samples",
    );
    let first = tree.children(NodeId::ROOT)[0];
    let hot = tree.hot_path(first, 0.5);
    for &n in &hot {
        println!(
            "  hot: {}",
            label(&trace, keys.get(tree.key(n).unwrap()), &symbols)
        );
    }
    println!(
        "hot path under the top process: {} levels; expanding took {:.3} s",
        hot.len(),
        t.elapsed().as_secs_f64()
    );

    if let Some(found) = callers {
        match found {
            Some((text, focused)) => {
                println!("\nCPU (sampled), callers of \"{text}\":");
                let mut tree = Tree::new(focused);
                print(
                    &mut tree,
                    &trace,
                    &keys,
                    &symbols,
                    NodeId::ROOT,
                    0,
                    12,
                    "samples",
                );
            }
            None => println!("\nno function's name holds CALLERS"),
        }
    }
    println!("\nCPU (sampled), inverted:");
    let mut tree = Tree::new(inverted);
    let depth: usize = std::env::var("DEPTH")
        .ok()
        .and_then(|d| d.parse().ok())
        .unwrap_or(10);
    print(
        &mut tree,
        &trace,
        &keys,
        &symbols,
        NodeId::ROOT,
        0,
        depth,
        "samples",
    );

    let t = Instant::now();
    let precise = Precise::new(&trace);
    let inst = sources::switches(
        &trace,
        &precise,
        &mut framer,
        &mut keys,
        &[GroupBy::Process],
        &filter,
        SwitchWeight::Waited,
    );
    println!(
        "\nWaits: {} distinct stacks in {:.3} s",
        inst.len(),
        t.elapsed().as_secs_f64()
    );
    let mut tree = Tree::new(inst);
    print(
        &mut tree,
        &trace,
        &keys,
        &symbols,
        NodeId::ROOT,
        0,
        2,
        "ticks",
    );
    let (looked, found) = symbols.loaded();
    println!(
        "
PDBs: {found} found of {looked} looked for"
    );
    Ok(())
}
