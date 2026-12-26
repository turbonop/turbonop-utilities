//! Which of the line tables' spans say where code is from, where several do:
//! code that identical code folding merged has the lines of each function it
//! is, in the unit of each.

use turbonop_debuginfo::{LineSpan, SourceLines};

use crate::symbols::{Symbol, SymbolKind};

/// The spans with the byte at `addr` that start nearest before it.
fn spans_at(lines: &SourceLines, addr: u64) -> &[LineSpan] {
    let past = &lines.spans[..lines.spans.partition_point(|s| s.addr <= addr)];
    let Some(start) = past.last().map(|s| s.addr) else {
        return &[];
    };
    let near = &past[past.partition_point(|s| s.addr < start)..];
    // (Those that start together are by size.)
    let holds = |s: &LineSpan| addr - s.addr < s.size.max(1);
    &near[near.partition_point(|s| !holds(s))..]
}

/// The span of the byte at `addr`: `compiland`'s, if it has one there.
pub fn span_at(lines: &SourceLines, addr: u64, compiland: Option<u32>) -> Option<&LineSpan> {
    let spans = spans_at(lines, addr);
    let own = spans.iter().find(|s| Some(s.compiland) == compiland);
    own.or(spans.last())
}

/// The span that says where `symbol` starts: the first of its code with a
/// line (or the line it opens at, if no code is of that), if any has one, in
/// its own unit's table, if that has its code. None
/// if it is one of several functions of the unit, folded together, and each
/// has a line there: nothing says which is whose.
///
/// (What a compiler makes of a variable's initializer starts with line 0, of
/// no file in particular: each unit with a copy says its own. And IL has a
/// header before its first instruction, which no line is of.)
pub fn first_span<'l>(lines: &'l SourceLines, symbol: &Symbol) -> Option<&'l LineSpan> {
    let here = spans_at(lines, symbol.addr);
    if here.is_empty() && symbol.kind != SymbolKind::IlCode {
        return None;
    }
    let own = |s: &&LineSpan| Some(s.compiland) == symbol.compiland;
    let shared = |s: &LineSpan| lines.shared.binary_search(&(s.addr, s.compiland)).is_ok();
    let known = |spans: &'l [LineSpan]| -> Option<Option<&'l LineSpan>> {
        let lined = || spans.iter().filter(|s| s.line > 0);
        let any_own = lined().any(|s| own(&s));
        let mut of = lined().filter(|s| !any_own || own(s));
        let first = of.next()?;
        let one = of.all(|s| (s.file, s.line) == (first.file, first.line));
        Some((one && !shared(first)).then_some(first))
    };
    if let Some(first) = known(here) {
        let opening = |first: &LineSpan| {
            let key = (symbol.addr, first.compiland);
            let of = &lines.openings;
            let i = of.partition_point(|s| (s.addr, s.compiland) < key);
            of.get(i).filter(|s| (s.addr, s.compiland) == key)
        };
        return first.map(|first| opening(first).unwrap_or(first));
    }
    let past = lines.spans.partition_point(|s| s.addr <= symbol.addr);
    let end = symbol.addr.saturating_add(symbol.size.vm);
    let rest = &lines.spans[past..];
    let rest = &rest[..rest.partition_point(|s| s.addr < end)];
    rest.chunk_by(|a, b| a.addr == b.addr)
        .find_map(known)
        .unwrap_or_else(|| here.iter().find(own).or(here.first()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Size;

    /// Spans, each (address, size, file, line, compiland).
    fn lines(spans: &[(u64, u64, u32, u32, u32)]) -> SourceLines {
        SourceLines {
            files: Vec::new(),
            shared: Vec::new(),
            openings: Vec::new(),
            spans: spans
                .iter()
                .map(|&(addr, size, file, line, compiland)| LineSpan {
                    addr,
                    size,
                    file,
                    line,
                    compiland,
                })
                .collect(),
        }
    }

    fn symbol(addr: u64, vm: u64, compiland: Option<u32>) -> Symbol {
        Symbol {
            addr,
            size: Size { file: vm, vm },
            kind: SymbolKind::Function,
            folded: vm == 0,
            name: String::new(),
            compiland,
            file_static: false,
        }
    }

    #[test]
    fn folded_functions() {
        let mut lines = lines(&[
            (0x10, 4, 0, 7, 0),
            (0x10, 4, 1, 8, 1),
            (0x10, 4, 1, 9, 1),
            (0x10, 4, 2, 3, 2),
            (0x14, 2, 0, 9, 0),
            (0x14, 2, 2, 4, 2),
        ]);
        let first = |of| first_span(&lines, &symbol(0x10, 6, of)).map(|s| (s.file, s.line));
        assert_eq!(first(Some(0)), Some((0, 7)));
        // (Folded, its size is the other's.)
        let folded = first_span(&lines, &symbol(0x10, 0, Some(2))).unwrap();
        assert_eq!((folded.file, folded.line), (2, 3));
        // Two of one unit; and one of no unit known.
        assert_eq!((first(Some(1)), first(None)), (None, None));
        assert_eq!(first(Some(2)), Some((2, 3)));
        let at = |addr, of| span_at(&lines, addr, of).map(|s| s.line);
        assert_eq!((at(0x15, Some(0)), at(0x15, Some(2))), (Some(9), Some(4)));
        assert_eq!((at(0x15, Some(1)), at(0x16, None)), (Some(4), None));
        lines.shared.push((0x10, 2));
        let first = |of| first_span(&lines, &symbol(0x10, 6, of)).map(|s| s.line);
        assert_eq!((first(Some(0)), first(Some(2))), (Some(7), None));
    }

    #[test]
    fn code_of_no_opening_line() {
        let mut lines = lines(&[(0x10, 5, 0, 20, 3)]);
        lines.openings.push(LineSpan {
            size: 0,
            line: 19,
            ..lines.spans[0]
        });
        let first = |addr, of| first_span(&lines, &symbol(addr, 5, of)).map(|s| s.line);
        assert_eq!(
            (first(0x10, Some(3)), first(0x10, None)),
            (Some(19), Some(19))
        );
        assert_eq!(first(0x12, Some(3)), Some(20));
    }

    #[test]
    fn code_of_no_line() {
        let lines = lines(&[
            (0x10, 4, 0, 0, 0),
            (0x10, 4, 1, 0, 1),
            (0x14, 4, 5, 20, 0),
            (0x14, 4, 5, 20, 1),
            (0x30, 4, 1, 0, 1),
            (0x34, 4, 5, 30, 0),
        ]);
        let first = |addr, vm, of| {
            first_span(&lines, &symbol(addr, vm, of)).map(|s| (s.file, s.line, s.compiland))
        };
        assert_eq!(first(0x10, 8, Some(1)), Some((5, 20, 1)));
        // None has a line: its unit's file. (What is past it isn't its.)
        assert_eq!(first(0x10, 4, Some(1)), Some((1, 0, 1)));
        assert_eq!(first(0x30, 4, None), Some((1, 0, 1)));
        assert_eq!((first(0x0C, 4, None), first(0x18, 4, None)), (None, None));
    }
}
