//! Source lines.

use super::ranges::clip;
use super::*;

impl<'data> DwarfInfo<'data> {
    /// The line tables (see [`crate::DebugInfo::source_lines`]).
    pub fn source_lines(&self) -> Result<SourceLines> {
        let mut files: Vec<String> = Vec::new();
        let mut by_name: HashMap<String, u32> = HashMap::default();
        let mut spans = Vec::new();
        // Each unit's lines, their files numbered as the unit meets them,
        // on every core; then the files' numbers among all units'. (By the
        // units as the index has them, not as they are walked.)
        let read = self.each_unit(|m| {
            // (A split unit's lines are its skeleton's.)
            let compiland = m.compiland.filter(|_| !m.split)?;
            let lines = self.unit_lines(m)?;
            let mut names: Vec<String> = Vec::new();
            let mut local: HashMap<u64, u32> = HashMap::default();
            let spans: Vec<LineSpan> = lines
                .rows
                .iter()
                .map(|&(addr, size, index, line)| {
                    let file = *local.entry(index).or_insert_with(|| {
                        names.push(lines.path(index).unwrap_or_default());
                        u32::try_from(names.len() - 1).unwrap_or(u32::MAX)
                    });
                    LineSpan {
                        addr,
                        size,
                        file,
                        line,
                        compiland,
                    }
                })
                .collect();
            Some((names, spans))
        });
        for (names, mut unit) in read.into_iter().flatten() {
            let numbers: Vec<u32> = names
                .into_iter()
                .map(|name| {
                    *by_name.entry(name).or_insert_with_key(|name| {
                        files.push(name.clone());
                        u32::try_from(files.len() - 1).unwrap_or(u32::MAX)
                    })
                })
                .collect();
            for l in &mut unit {
                l.file = usize::try_from(l.file)
                    .ok()
                    .and_then(|i| numbers.get(i).copied())
                    .unwrap_or(u32::MAX);
            }
            spans.append(&mut unit);
        }
        spans.sort_unstable_by_key(|l| (l.addr, l.size));
        Ok(SourceLines {
            files,
            spans,
            shared: Vec::new(),
            openings: Vec::new(),
        })
    }

    /// The line table of the unit `m` (a compile or skeleton unit), its
    /// addresses as the image has them, in the program's order.
    pub(super) fn unit_lines(&self, m: &UnitMeta) -> Option<UnitLines<'_>> {
        let (u, a) = self.unit(m)?;
        let d = u.entry(a, u.dies)?;
        let offset = Self::uint(&u, &d, DW_AT_STMT_LIST)?;
        let s = self.sections_of(m.file, &[Kind::Line]);
        let map = self.object_map(m.file);
        let mut moved = Vec::new();
        // An object's rows run on over the padding between its
        // functions: they are kept to the unit's code (as dsymutil
        // keeps them).
        let mut code = match map {
            Some(_) => self.function_ranges(&u, a),
            None => Vec::new(),
        };
        code.sort_unstable();
        let program = self.line_program(&s, offset, u.address_size)?;
        let comp_dir = Self::string(&u, &d, DW_AT_COMP_DIR).unwrap_or_default();
        let mut rows = Vec::new();
        for w in program.rows.windows(2) {
            let (row, next) = (&w[0], &w[1]);
            // (An object file's code starts at 0: not discarded.)
            let discarded = row.discarded && map.is_none();
            if row.end_sequence || discarded || next.address <= row.address {
                continue;
            }
            let size = next.address - row.address;
            moved.clear();
            match map {
                Some(map) => {
                    map.range(row.address, size, &mut moved);
                    clip(&mut moved, &code);
                }
                None => moved.push((row.address, size)),
            }
            for &(addr, size) in &moved {
                if self.linked && !u.is_valid_address(addr) {
                    continue;
                }
                rows.push((
                    addr,
                    size,
                    row.file,
                    u32::try_from(row.line).unwrap_or(u32::MAX),
                ));
            }
        }
        // A WebAssembly function starts with its locals, which are no
        // instructions: its first row is after them. They are its first
        // line's too.
        if matches!(self.arch, Arch::Wasm32 | Arch::Wasm64) {
            let mut starts: Vec<(u64, usize)> =
                rows.iter().enumerate().map(|(i, r)| (r.0, i)).collect();
            starts.sort_unstable();
            for (at, size) in self.function_ranges(&u, a) {
                let i = starts.partition_point(|s| s.0 < at);
                if let Some(&(first, row)) = starts.get(i)
                    && first > at
                    && first - at < size
                {
                    rows[row].0 = at;
                    rows[row].1 += first - at;
                }
            }
        }
        Some(UnitLines {
            rows,
            program,
            comp_dir,
        })
    }
}

/// A DIE being walked, and those enclosing it.
/// A unit's line table: its rows, as (address, size, file index, line),
/// and its file table.
pub(super) struct UnitLines<'a> {
    pub(super) rows: Vec<(u64, u64, u64, u32)>,
    pub(super) program: turbonop_dwarf::LineProgram<'a>,
    pub(super) comp_dir: String,
}

impl UnitLines<'_> {
    /// The path of the file the program numbers `index`.
    pub(super) fn path(&self, index: u64) -> Option<String> {
        self.program.path(index, self.comp_dir.as_bytes())
    }
}
