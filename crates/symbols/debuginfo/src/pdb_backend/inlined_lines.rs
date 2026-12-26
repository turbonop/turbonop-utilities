//! The line tables with inlined code's own lines: DWARF's line tables have
//! them so, but a PDB's have the line of the call, and each inlined copy's
//! record the lines of the function inlined.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use turbonop_codeview::annotations;

use super::lines::function_line_blocks;
use super::*;

/// A piece of code, and where it came from (its file: a place in the
/// module's checksums), as an inlined copy so deep in others (0: the line
/// tables' own) says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Piece {
    start: u64,
    end: u64,
    depth: u32,
    file: u32,
    line: u32,
}

impl<'data> PdbInfo<'data> {
    /// See [`crate::DebugInfo::innermost_source_lines`].
    pub fn innermost_source_lines(&self) -> Result<crate::SourceLines> {
        let dbi = self.pdb.dbi()?;
        let names = self.pdb.names()?;
        // Each module's pieces, and its files' names.
        type Module = (Vec<Piece>, HashMap<u32, String>);
        let modules = turbonop_par::map_balanced(dbi.modules(), 4, |module| -> Result<Module> {
            let Some(stream) = self.pdb.module_stream(module)? else {
                return Ok(Module::default());
            };
            let pieces = innermost(self.module_pieces(&stream));
            let mut files: HashMap<u32, String> = HashMap::default();
            for p in &pieces {
                files.entry(p.file).or_insert_with(|| {
                    let checksum = stream.file_checksum(p.file);
                    let name = checksum.and_then(|c| names.string(c.name));
                    name.unwrap_or("").to_string()
                });
            }
            Ok((pieces, files))
        });
        let mut files: Vec<String> = Vec::new();
        let mut file_index: HashMap<String, u32> = HashMap::default();
        let mut spans = Vec::new();
        for (module, read) in dbi.modules().iter().zip(modules) {
            let (pieces, own) = read?;
            let compiland = u32::try_from(module.index).unwrap_or(u32::MAX);
            let places: HashMap<u32, u32> = own
                .into_iter()
                .map(|(offset, name)| {
                    let place = *file_index.entry(name.clone()).or_insert_with(|| {
                        files.push(name);
                        u32::try_from(files.len() - 1).unwrap_or(u32::MAX)
                    });
                    (offset, place)
                })
                .collect();
            spans.extend(pieces.iter().map(|p| crate::LineSpan {
                addr: p.start,
                size: p.end - p.start,
                file: places.get(&p.file).copied().unwrap_or(u32::MAX),
                line: p.line,
                compiland,
            }));
        }
        spans.sort_by_key(|s| (s.addr, s.size));
        Ok(crate::SourceLines {
            files,
            spans,
            shared: Vec::new(),
            openings: Vec::new(),
        })
    }

    /// The pieces of a module's code that its line tables, and its inlined
    /// copies' records, give a line.
    fn module_pieces(&self, stream: &turbonop_pdb::ModuleStream<'_>) -> Vec<Piece> {
        use turbonop_codeview::lines::{inlinee_lines, subsection};
        let mut out = Vec::new();
        let mut entries = Vec::new();
        for group in &function_line_blocks(stream) {
            let Some(block) = group.first() else { continue };
            let Some(base) = rva_in(&self.sections, block.segment, block.offset) else {
                continue;
            };
            entries.clear();
            for b in group {
                entries.extend(b.lines.iter().map(|l| (l.offset.get(), b.file, l.line())));
            }
            let size = block.code_size;
            super::lines::line_spans(&mut entries, size, false, |at, end, file, line| {
                out.push(Piece {
                    start: base + u64::from(at),
                    end: base + u64::from(end),
                    depth: 0,
                    file,
                    line,
                });
            });
        }
        let mut inlinees: HashMap<u32, (u32, u32)> = HashMap::default();
        for (kind, body) in stream.subsections() {
            if kind == subsection::DEBUG_S_INLINEELINES {
                inlinees.extend(inlinee_lines(body).map(|e| (e.inlinee, (e.file, e.line))));
            }
        }
        inline_sites::each_site(&self.sections, stream.symbols(), |site| {
            // (Of a function whose lines aren't recorded: the caller's.)
            if let Some(&(file, line)) = inlinees.get(&site.inlinee) {
                let decoded = annotations::decode(site.annotations);
                site_pieces(
                    site.function,
                    site.depth + 1,
                    (file, line),
                    decoded,
                    &mut out,
                );
            }
        });
        out
    }
}

/// The pieces of an inlined copy's code in the function at `base`: `first`
/// is the inlined function's file and first line.
fn site_pieces(
    base: u64,
    depth: u32,
    first: (u32, u32),
    mut site: annotations::Site,
    out: &mut Vec<Piece>,
) {
    site.ranges.sort_unstable();
    site.lines.sort_by_key(|l| l.0);
    let mut done = 0;
    for (at, size) in site.ranges {
        let end = at.saturating_add(size);
        // (A damaged record's may overlap.)
        let mut at = at.max(done);
        done = done.max(end);
        // The entry each piece is in: the last at or before it, or the first.
        let mut next = site.lines.partition_point(|l| l.0 <= at);
        while at < end {
            let entry = site.lines.get(next.saturating_sub(1));
            let (line, file) = entry.map_or((0, None), |&(_, line, file)| (line, file));
            let stop = site.lines.get(next).map_or(end, |l| l.0.min(end));
            if stop > at {
                out.push(Piece {
                    start: base + u64::from(at),
                    end: base + u64::from(stop),
                    depth,
                    file: file.unwrap_or(first.0),
                    line: first.1.saturating_add_signed(line),
                });
            }
            at = at.max(stop);
            next += 1;
        }
    }
}

/// The deepest of `pieces` at each address, in order, none over another.
fn innermost(mut pieces: Vec<Piece>) -> Vec<Piece> {
    // (Stable: of two as deep, the first.)
    pieces.sort_by_key(|p| p.start);
    let mut out: Vec<Piece> = Vec::with_capacity(pieces.len());
    let mut open: BinaryHeap<(u32, Reverse<usize>)> = BinaryHeap::new();
    let mut next = 0;
    let mut at = 0;
    loop {
        while let Some(p) = pieces.get(next).filter(|p| p.start <= at) {
            open.push((p.depth, Reverse(next)));
            next += 1;
        }
        let Some(&(_, Reverse(top))) = open.peek() else {
            match pieces.get(next) {
                Some(p) => at = p.start,
                None => return out,
            }
            continue;
        };
        let piece = pieces[top];
        if piece.end <= at {
            open.pop();
            continue;
        }
        let end = pieces
            .get(next)
            .map_or(piece.end, |p| p.start.min(piece.end));
        match out.last_mut() {
            Some(l) if l.end == at && (l.file, l.line) == (piece.file, piece.line) => l.end = end,
            _ => out.push(Piece {
                start: at,
                end,
                ..piece
            }),
        }
        at = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn piece(start: u64, end: u64, depth: u32, line: u32) -> Piece {
        Piece {
            start,
            end,
            depth,
            file: 0,
            line,
        }
    }

    #[test]
    fn the_deepest_has_the_code() {
        let pieces = vec![
            piece(0, 10, 0, 1),
            piece(10, 20, 0, 2),
            piece(4, 12, 1, 30),
            piece(6, 8, 2, 40),
            // (The same again: a folded function's.)
            piece(4, 12, 1, 31),
            piece(30, 32, 0, 3),
        ];
        let found: Vec<_> = innermost(pieces)
            .iter()
            .map(|p| (p.start, p.end, p.line))
            .collect();
        assert_eq!(
            found,
            [
                (0, 4, 1),
                (4, 6, 30),
                (6, 8, 40),
                (8, 12, 30),
                (12, 20, 2),
                (30, 32, 3),
            ]
        );
    }

    #[test]
    fn a_sites_lines() {
        let site = annotations::Site {
            ranges: vec![(2, 6), (12, 4)],
            lines: vec![(2, 1, None), (5, -2, None), (12, 0, Some(9))],
        };
        let mut out = Vec::new();
        site_pieces(100, 1, (7, 50), site, &mut out);
        let found: Vec<_> = out
            .iter()
            .map(|p| (p.start, p.end, p.file, p.line))
            .collect();
        assert_eq!(
            found,
            [(102, 105, 7, 51), (105, 108, 7, 48), (112, 116, 9, 50)]
        );
    }

    /// Ranges over each other, lines out of order, and offsets past the end.
    #[test]
    fn a_damaged_site() {
        let site = annotations::Site {
            ranges: vec![(4, u32::MAX), (0, 8), (2, 3)],
            lines: vec![(9, i32::MAX, None), (1, i32::MIN, None)],
        };
        let mut out = Vec::new();
        site_pieces(0, 1, (0, 5), site, &mut out);
        assert!(out.windows(2).all(|w| w[0].end <= w[1].start), "{out:?}");
    }
}
