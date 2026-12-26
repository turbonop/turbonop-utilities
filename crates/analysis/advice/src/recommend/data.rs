//! Data that is in the image twice, or needn't be.

use super::*;

/// The recommendation read-only data makes that is defined more than once,
/// under different names, with the same bytes: to keep one definition.
/// Each is reached (what nothing reaches is to be collected, not shared)
/// and at least [`MIN_SAVING`] bytes; the copies of one definition
/// (`duplicates`) are another recommendation's.
pub fn identical_data(
    image: &turbonop_image::AnyImage<'_>,
    x: &Xref,
    duplicates: &[DuplicateData],
) -> Option<Recommendation> {
    use turbonop_program_model::symbols::SymbolKind;
    let constant: Vec<(u64, u64)> = image
        .sections()
        .iter()
        .filter(|s| image.is_constant(s))
        .filter_map(|s| Some((s.address, s.address.checked_add(s.file_size)?)))
        .collect();
    // One copy of each duplicated variable stands for it.
    let copies: rustc_hash::FxHashSet<u64> = duplicates
        .iter()
        .flat_map(|d| d.copies.iter().skip(1).map(|c| c.0))
        .collect();
    let system = |n: u32| {
        x.contribution[n as usize].is_some_and(|(c, _)| {
            let of = |v: &[String]| v.get(c as usize).is_some_and(|l| system_library(l));
            of(&x.libraries) || of(&x.compilands)
        })
    };
    let mut candidates: Vec<(u32, &[u8])> = Vec::new();
    for n in x.ids() {
        let node = x.graph.nodes()[n as usize];
        let size = node.end - node.start;
        if node.code
            || size < MIN_SAVING
            || !matches!(
                x.kinds[n as usize],
                Some(SymbolKind::Data | SymbolKind::Public)
            )
            || !x.reach.is_reached(n)
            || copies.contains(&node.start)
            || made_by_compiler(&x.names[n as usize])
            || !constant
                .iter()
                .any(|&(a, e)| node.start >= a && node.end <= e)
            // (Where the loader writes its pointers, its bytes don't say
            // what they are.)
            || image.coff().is_none()
                && x.graph
                    .references(n)
                    .iter()
                    .any(|r| r.1 == turbonop_xref::Edge::Pointer)
            || system(n)
        {
            continue;
        }
        if let Some(bytes) = image.bytes_at(node.start, size) {
            candidates.push((n, bytes));
        }
    }
    let mut groups: rustc_hash::FxHashMap<&[u8], Vec<u32>> = rustc_hash::FxHashMap::default();
    for (n, bytes) in candidates {
        groups.entry(bytes).or_default().push(n);
    }
    let mut same: Vec<(String, u64)> = groups
        .into_values()
        .filter(|g| g.len() > 1)
        .map(|g| {
            let names: Vec<&str> = g.iter().map(|&n| x.names[n as usize].as_str()).collect();
            (names.join(" = "), x.size(g[0]) * (g.len() as u64 - 1))
        })
        .collect();
    if same.is_empty() {
        return None;
    }
    same.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let linker = if image.elf().is_some() {
        "; or, compiled with -fdata-sections, link with -Wl,--icf=all,--ignore-data-address-equality (lld), if nothing compares their addresses"
    } else if image.coff().is_some() {
        " (link.exe's /OPT:ICF doesn't fold constants)"
    } else if image.wasm().is_some() {
        " (wasm-ld folds none)"
    } else {
        " (the linker folds functions, not constants)"
    };
    Some(Recommendation {
        kind: "identical-data",
        advice: format!(
            "keep one definition of read-only data that is defined under several names with the same bytes, {} {}{linker}",
            num(same.len()),
            if same.len() == 1 { "case" } else { "cases" },
        ),
        saving: same.iter().map(|s| s.1).sum(),
        examples: same,
    })
}

/// Whether a function owns `n`, directly or through at most `depth`
/// owners (a function owns its `.pdata` entry, which owns its unwind data).
pub(super) fn owned_by_code(x: &Xref, n: u32, depth: u32) -> bool {
    depth > 0
        && x.graph.referrers(n).iter().any(|&(f, e)| {
            e == turbonop_xref::Edge::Attached
                && (x.graph.nodes()[f as usize].code || owned_by_code(x, f, depth - 1))
        })
}

/// `nodes` with their sizes, largest first.
pub(super) fn examples(x: &Xref, nodes: &[u32]) -> Vec<(String, u64)> {
    let order = |a: &u32, b: &u32| {
        x.size(*b)
            .cmp(&x.size(*a))
            .then_with(|| x.names[*a as usize].cmp(&x.names[*b as usize]))
    };
    let mut largest = nodes.to_vec();
    largest.sort_unstable_by(order);
    largest
        .into_iter()
        .map(|n| (x.names[n as usize].clone(), x.size(n)))
        .collect()
}

/// The recommendations pointer-heavy data makes
/// ([`turbonop_size::relocations::pointer_tables`], of `symbols`: (start, end,
/// name), by start): storing 32-bit offsets instead of pointers, each of
/// which costs a relocation (and, beyond 32 bits, its width), in tables of
/// at least 4 of them:
///
/// - `relative-vtables`: vtables (clang's relative vtables,
///   `-fexperimental-relative-c++-abi-vtables`, which change the C++ ABI;
///   not MSVC's).
/// - `pointer-tables`: other data (offsets from the table, or into one
///   blob of strings).
pub fn pointer_tables(
    relocs: &turbonop_size::relocations::Relocations,
    symbols: &[(u64, u64, String)],
    toolchain: Toolchain,
) -> Vec<Recommendation> {
    // (Not the image's own structures, `[PE Directory] Load Config`, nor
    // the runtime's: `_tls_used`, `__guard_...`.)
    let tables: Vec<turbonop_size::relocations::PointerTable> =
        turbonop_size::relocations::pointer_tables(relocs, symbols, 4)
            .into_iter()
            .filter(|t| !t.name.starts_with(['[', '_']) || t.name.starts_with("_Z"))
            .collect();
    let vtable =
        |n: &str| n.starts_with("vtable for ") || n.ends_with("`vftable'") || n.starts_with("_ZTV");
    let mut out = Vec::new();
    for (kind, of_vtables) in [("relative-vtables", true), ("pointer-tables", false)] {
        if of_vtables && toolchain == Toolchain::Msvc {
            continue;
        }
        let these: Vec<&turbonop_size::relocations::PointerTable> = tables
            .iter()
            .filter(|t| vtable(&t.name) == of_vtables)
            .collect();
        let cost = |t: &turbonop_size::relocations::PointerTable| {
            // (A count of bytes in a file.)
            #[allow(clippy::cast_possible_truncation)]
            let bytes = (t.relocations + t.narrower as f64).round() as u64;
            bytes
        };
        let saving: u64 = these.iter().map(|t| cost(t)).sum();
        if saving < MIN_SAVING {
            continue;
        }
        let pointers: u64 = these.iter().map(|t| t.pointers).sum();
        let per = relocs
            .list
            .iter()
            .find(|r| r.relative)
            .map_or(0.0, |r| relocs.share(r));
        let why = format!(
            "{} pointers, each a relocation ({per:.1} bytes here) and a page the loader writes{}",
            num(pointers),
            if relocs.word > 4 {
                ", and 4 bytes wider than an offset"
            } else {
                ""
            }
        );
        out.push(Recommendation {
            kind,
            advice: if of_vtables {
                format!(
                    "compile with -fexperimental-relative-c++-abi-vtables (clang; it changes the C++ ABI, so everything sharing these classes must): {} {why}",
                    if these.len() == 1 {
                        "a vtable holds".to_string()
                    } else {
                        format!("{} vtables hold", num(these.len()))
                    }
                )
            } else {
                format!(
                    "store 32-bit offsets instead of pointers (from the table, or into one blob of its strings): {} {why}",
                    if these.len() == 1 {
                        "a table of data holds".to_string()
                    } else {
                        format!("{} tables of data hold", num(these.len()))
                    }
                )
            },
            saving,
            examples: these
                .iter()
                .map(|t| (format!("{} ({} pointers)", t.name, num(t.pointers)), cost(t)))
                .collect(),
        });
    }
    out
}

/// The recommendations an image's strings make ([`crate::strings`]):
///
/// - `build-paths`: the build's source paths, shortened by mapping their
///   directory away (`-fmacro-prefix-map`; Rust's `--remap-path-prefix`;
///   MSVC's `/d1trimfile:`).
/// - `duplicate-strings`: string literals with copies, which pooling them
///   (`-fmerge-constants`, MSVC's `/GF`) would merge; `named` says whether
///   an address is in named data (an array, not merged).
pub fn strings(
    image: &turbonop_image::AnyImage<'_>,
    toolchain: Toolchain,
    named: &dyn Fn(u64) -> bool,
    rust: bool,
) -> Vec<Recommendation> {
    let mut out = Vec::new();
    let roots = crate::strings::build_paths(image);
    let saving: u64 = roots.iter().map(|r| r.saving).sum();
    if saving >= MIN_SAVING {
        let top = &roots[0];
        let paths: usize = roots.iter().map(|r| r.paths.len()).sum();
        let how = if top.rust {
            format!(
                "build with --remap-path-prefix={}=. (in RUSTFLAGS)",
                top.root
            )
        } else if toolchain == Toolchain::Msvc {
            format!(
                "compile with /d1trimfile:{}\\ (clang-cl: -fmacro-prefix-map)",
                top.root
            )
        } else {
            format!(
                "compile with -fmacro-prefix-map={0}=. (or -ffile-prefix-map={0}=., which maps the debug information's paths too)",
                top.root
            )
        };
        out.push(Recommendation {
            kind: "build-paths",
            advice: format!(
                "{how}{}: {} source files' paths (__FILE__, in asserts and logging{}) hold the directory they were built in",
                match roots.len() {
                    1 => String::new(),
                    2 => ", and so for one other directory".to_string(),
                    n => format!(", and so for {} other directories", num(n - 1)),
                },
                num(paths),
                if top.rust { "; panics' locations" } else { "" }
            ),
            saving,
            examples: roots
                .iter()
                .map(|r| {
                    let paths = match r.paths.len() {
                        1 => "1 path".to_string(),
                        n => format!("{} paths", num(n)),
                    };
                    (format!("{} ({paths})", r.root), r.saving)
                })
                .collect(),
        });
    }
    let dups = crate::strings::duplicate_strings(image, named);
    let saving: u64 = dups
        .iter()
        .map(|d| d.size * (d.copies.len() as u64 - 1))
        .sum();
    if saving >= MIN_SAVING {
        out.push(Recommendation {
            kind: "duplicate-strings",
            advice: format!(
                "{}: {} copies the linker didn't merge",
                if rust {
                    "build with LTO (Cargo: lto = true in the profile; their copies are of separate codegen units)"
                } else if toolchain == Toolchain::Msvc {
                    "compile with /GF (string pooling: /O1 and /O2 do)"
                } else {
                    "compile with -fmerge-constants (optimizing does: not -O0, or -fno-merge-constants)"
                },
                if dups.len() == 1 {
                    "a string literal has".to_string()
                } else {
                    format!("{} string literals have", num(dups.len()))
                }
            ),
            saving,
            examples: dups
                .iter()
                .map(|d| {
                    let mut t: String = d.text.chars().take(60).collect();
                    if t.len() < d.text.len() {
                        t.push('…');
                    }
                    (format!("\"{}\" ({} copies)", t.escape_debug(), num(d.copies.len())), d.size * (d.copies.len() as u64 - 1))
                })
                .collect(),
        });
    }
    out
}
