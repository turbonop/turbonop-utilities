//! Source lines, and annotations.

use std::collections::hash_map::Entry;

use turbonop_codeview::lines::LineBlock;

use super::*;

impl<'data> PdbInfo<'data> {
    /// Every module's annotations, by address.
    pub fn annotations(&self) -> Result<Vec<crate::Annotation>> {
        let dbi = self.pdb.dbi()?;
        let mut out = Vec::new();
        for module in dbi.modules() {
            let Some(stream) = self.pdb.module_stream(module)? else {
                continue;
            };
            let compiland = u32::try_from(module.index).unwrap_or(u32::MAX);
            // The open scopes: whether each is (in) an inline site.
            let mut scopes: Vec<bool> = Vec::new();
            for record in stream.symbols() {
                if kind::closes_scope(record.kind) {
                    scopes.pop();
                }
                let inlined = scopes.last().copied().unwrap_or(false);
                if kind::opens_scope(record.kind) {
                    let site = matches!(record.parse(), Ok(Symbol::InlineSite { .. }));
                    scopes.push(inlined || site);
                    continue;
                }
                let Ok(Symbol::Annotation {
                    offset,
                    segment,
                    strings,
                    count,
                }) = record.parse()
                else {
                    continue;
                };
                let Some(addr) = rva_in(&self.sections, segment, offset) else {
                    continue;
                };
                let strings = strings
                    .split(|&b| b == 0)
                    .take(usize::from(count))
                    .map(lossy)
                    .collect();
                out.push(crate::Annotation {
                    addr,
                    strings,
                    compiland,
                    inlined,
                });
            }
        }
        // An annotation's record is in its function's scope even when its
        // code is an inlined copy's: it is inlined if its address is in one.
        if !out.is_empty() {
            let mut ranges: Vec<(u64, u64)> = self
                .inline_sites_in(None)?
                .sites
                .iter()
                .flat_map(|s| s.ranges.iter().copied())
                .collect();
            ranges.sort_unstable();
            for a in &mut out {
                let i = ranges.partition_point(|r| r.0 <= a.addr);
                a.inlined |= ranges[..i]
                    .iter()
                    .rev()
                    .take(64)
                    .any(|r| a.addr < r.0 + r.1);
            }
        }
        out.sort_by(|a, b| a.addr.cmp(&b.addr).then_with(|| a.strings.cmp(&b.strings)));
        Ok(out)
    }

    /// Every module's line tables, as spans of code with their file and
    /// line (a line's code runs to the next line's, or the block's end).
    pub fn source_lines(&self) -> Result<crate::SourceLines> {
        let dbi = self.pdb.dbi()?;
        let names = self.pdb.names()?;
        let mut files: Vec<String> = Vec::new();
        let mut file_index: HashMap<String, u32> = HashMap::default();
        let mut spans = Vec::new();
        let mut shared = Vec::new();
        let mut openings = Vec::new();
        for module in dbi.modules() {
            let Some(stream) = self.pdb.module_stream(module)? else {
                continue;
            };
            let compiland = u32::try_from(module.index).unwrap_or(u32::MAX);
            // A module's checksum offsets name its files: look each up once.
            let mut by_offset: HashMap<u32, u32> = HashMap::default();
            let mut entries = Vec::new();
            for (group, others_differ) in &folded_line_blocks(&stream) {
                let Some(block) = group.first() else { continue };
                let Some(start) = rva_in(&self.sections, block.segment, block.offset) else {
                    continue;
                };
                if *others_differ {
                    shared.push((start, compiland));
                }
                entries.clear();
                for b in group {
                    let file = *by_offset.entry(b.file).or_insert_with(|| {
                        let path = stream
                            .file_checksum(b.file)
                            .and_then(|c| names.string(c.name))
                            .unwrap_or("")
                            .to_string();
                        *file_index.entry(path.clone()).or_insert_with(|| {
                            files.push(path);
                            u32::try_from(files.len() - 1).unwrap_or(u32::MAX)
                        })
                    });
                    entries.extend(b.lines.iter().map(|l| (l.offset.get(), file, l.line())));
                }
                line_spans(
                    &mut entries,
                    block.code_size,
                    false,
                    |at, end, file, line| {
                        spans.push(crate::LineSpan {
                            addr: start + u64::from(at),
                            size: u64::from(end - at),
                            file,
                            line,
                            compiland,
                        });
                    },
                );
                // (Sorted by offset, by then.)
                if let [(0, file, line), (0, ..), ..] = entries[..]
                    && line > 0
                {
                    openings.push(crate::LineSpan {
                        addr: start,
                        size: 0,
                        file,
                        line,
                        compiland,
                    });
                }
            }
        }
        openings.sort_by_key(|s| (s.addr, s.compiland));
        spans.sort_by_key(|s| (s.addr, s.size));
        shared.sort_unstable();
        Ok(crate::SourceLines {
            files,
            spans,
            shared,
            openings,
        })
    }
}

/// A module's line blocks, by function: each lines subsection's (its
/// blocks, one per source file, share a function's code). Of subsections
/// for the same code (functions folded into one), the first's (as DIA has
/// it).
pub(crate) fn function_line_blocks<'s>(
    stream: &'s turbonop_pdb::ModuleStream<'_>,
) -> Vec<Vec<LineBlock<'s>>> {
    let blocks = folded_line_blocks(stream).into_iter();
    blocks.map(|(blocks, _)| blocks).collect()
}

/// [`function_line_blocks`], each with whether another function folded into
/// the same code has other lines.
fn folded_line_blocks<'s>(
    stream: &'s turbonop_pdb::ModuleStream<'_>,
) -> Vec<(Vec<LineBlock<'s>>, bool)> {
    use turbonop_codeview::lines::{parse_lines, subsection};
    let same = |a: &[LineBlock<'_>], b: &[LineBlock<'_>]| {
        let lines = |b: &[LineBlock<'_>]| -> Vec<(u32, u32, u32)> {
            let of = |b: &LineBlock<'_>| {
                let file = b.file;
                let lines = b.lines.iter();
                lines
                    .map(|l| (file, l.offset.get(), l.line()))
                    .collect::<Vec<_>>()
            };
            b.iter().flat_map(of).collect()
        };
        lines(a) == lines(b)
    };
    let mut seen: HashMap<(u16, u32, u32), usize> = HashMap::default();
    let mut out: Vec<(Vec<LineBlock<'s>>, bool)> = Vec::new();
    for (kind, body) in stream.subsections() {
        if kind != subsection::DEBUG_S_LINES {
            continue;
        }
        let mut blocks = Vec::new();
        let _ = parse_lines(body, &mut blocks);
        let Some(b) = blocks.first() else { continue };
        match seen.entry((b.segment, b.offset, b.code_size)) {
            Entry::Vacant(at) => {
                at.insert(out.len());
                out.push((blocks, false));
            }
            Entry::Occupied(at) => {
                if let Some((first, others_differ)) = out.get_mut(*at.get()) {
                    *others_differ = *others_differ || !same(first, &blocks);
                }
            }
        }
    }
    out
}

/// A function's line entries, from all its blocks (one per source file),
/// as spans: `entries` are (offset, file, line), in their blocks' order;
/// each runs to the next entry at a greater offset (or `code_size`). Of
/// entries at one offset (MSVC puts a function's opening line and its
/// first statement's at its first byte) the last has the code; with
/// `exact`, the first has the byte at the offset itself, as DIA has it.
pub(crate) fn line_spans(
    entries: &mut [(u32, u32, u32)],
    code_size: u32,
    exact: bool,
    mut f: impl FnMut(u32, u32, u32, u32),
) {
    // (Stable: of entries at an offset, in their blocks' order.)
    entries.sort_by_key(|e| e.0);
    let mut i = 0;
    while let Some(&(at, file, line)) = entries.get(i) {
        let mut j = i + 1;
        while entries.get(j).is_some_and(|e| e.0 == at) {
            j += 1;
        }
        let end = entries.get(j).map_or(code_size, |e| e.0).min(code_size);
        let (_, last_file, last_line) = entries[j - 1];
        if end > at {
            if exact && j - i > 1 {
                f(at, at + 1, file, line);
                if end > at + 1 {
                    f(at + 1, end, last_file, last_line);
                }
            } else {
                f(at, end, last_file, last_line);
            }
        }
        i = j;
    }
}
