//! A function's line table rebuilt over its moved code.

use super::{CodeMap, Error};
use crate::c13::{LineBlock, Lines};
use crate::lines::subsection::DEBUG_S_LINES;
use crate::lines::{CV_LINE_STATEMENT, CV_LINES_HAVE_COLUMNS};

/// The line MSVC gives code that comes from no source line (a "hidden"
/// line, which debuggers step through): 0xFEEFEE.
pub const HIDDEN_LINE: u32 = 0x00FE_EFEE;

/// The run id of the code before a line table's first entry.
const NO_LINE: u32 = u32::MAX;

/// One line entry: its offset, its file, its line (`CV_Line_t`'s flags),
/// and its columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LineEntry {
    offset: u32,
    file: u32,
    line: u32,
    columns: (u16, u16),
}

/// The line table of a function whose code moved by `map`: `lines` must be
/// the function's own, its code the function's (`code_size` its old
/// length, its offset the function's start).
///
/// Each entry's code is a run from it to the next entry at a greater
/// offset; entries at one offset are a group (MSVC puts a function's
/// opening line and its first statement's at its first byte), which a
/// debugger reads in order. Each group is written where its first byte
/// went, and where a run of its code went elsewhere, the group's last
/// entry (the one that has the code) is written again there. Bytes
/// inserted after a piece take the line of the piece's last byte: no entry
/// starts at them. Code before the first entry has no line: where a piece
/// of it follows other code, an entry of the hidden line ([`HIDDEN_LINE`],
/// in the first entry's file) starts it, the one way a line table says a
/// byte has none. The entries are sorted by offset, and each run of one
/// file is a block. Entries at or past the old end stay as far past the new
/// end.
///
/// With the identity map, or any map that leaves the lines where they
/// were, this gives `lines` back (when its entries were in order, and its
/// blocks were the runs of their files, as compilers write them).
pub fn rebuild_lines(lines: &Lines, map: &CodeMap) -> Result<Lines, Error> {
    if lines.code_size != map.old_len() {
        return Err(Error::Length {
            function: lines.code_size,
            map: map.old_len(),
        });
    }
    let columns = lines.flags & CV_LINES_HAVE_COLUMNS != 0;
    let mut entries: Vec<LineEntry> = Vec::new();
    for b in &lines.blocks {
        if columns && b.columns.len() != b.lines.len() {
            return Err(Error::Malformed {
                record: 0,
                kind: DEBUG_S_LINES as u16,
            });
        }
        for (i, &(offset, line)) in b.lines.iter().enumerate() {
            entries.push(LineEntry {
                offset,
                file: b.file,
                line,
                columns: b.columns.get(i).copied().unwrap_or_default(),
            });
        }
    }
    // (Stable: a group's entries stay in their order.)
    entries.sort_by_key(|e| e.offset);
    let old_len = map.old_len();
    let inside = entries.partition_point(|e| e.offset < old_len);
    // The groups' starts, and the runs of code they have.
    let mut groups: Vec<usize> = Vec::new();
    for i in 0..inside {
        if i == 0 || entries[i - 1].offset != entries[i].offset {
            groups.push(i);
        }
    }
    // Code before the first entry has no line: a run of its own.
    let first_offset = entries.first().map_or(old_len, |e| e.offset).min(old_len);
    let no_line = (first_offset > 0).then_some((0, first_offset, NO_LINE));
    let runs: Vec<(u32, u32, u32)> = no_line
        .into_iter()
        .chain(groups.iter().enumerate().map(|(g, &i)| {
            let end = groups.get(g + 1).map_or(old_len, |&j| entries[j].offset);
            (entries[i].offset, end, g as u32)
        }))
        .collect();
    let mut out: Vec<LineEntry> = Vec::with_capacity(entries.len());
    for run in map.new_runs(&runs) {
        if run.id == NO_LINE {
            // Where it follows other code, the hidden line ends that code's.
            if run.new_start > 0 {
                out.push(LineEntry {
                    offset: run.new_start,
                    file: entries.first().map_or(0, |e| e.file),
                    line: CV_LINE_STATEMENT | HIDDEN_LINE,
                    columns: (0, 0),
                });
            }
            continue;
        }
        let g = run.id as usize;
        let first = groups[g];
        let end = groups.get(g + 1).copied().unwrap_or(inside);
        let group = if run.old_start == entries[first].offset {
            &entries[first..end]
        } else {
            &entries[end - 1..end]
        };
        out.extend(group.iter().map(|e| LineEntry {
            offset: run.new_start,
            ..*e
        }));
    }
    let shift = |o: u32| {
        (o - old_len)
            .checked_add(map.new_len())
            .ok_or(Error::Outside {
                record: 0,
                kind: DEBUG_S_LINES as u16,
            })
    };
    for e in &entries[inside..] {
        out.push(LineEntry {
            offset: shift(e.offset)?,
            ..*e
        });
    }
    let mut blocks: Vec<LineBlock> = Vec::new();
    for e in out {
        if blocks.last().is_none_or(|b| b.file != e.file) {
            blocks.push(LineBlock {
                file: e.file,
                lines: Vec::new(),
                columns: Vec::new(),
            });
        }
        if let Some(block) = blocks.last_mut() {
            block.lines.push((e.offset, e.line));
            if columns {
                block.columns.push(e.columns);
            }
        }
    }
    Ok(Lines {
        offset: lines.offset,
        segment: lines.segment,
        flags: lines.flags,
        code_size: map.new_len(),
        blocks,
    })
}
