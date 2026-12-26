//! A unit's line table: each function's rows, by how far into it each is,
//! and by how far its lines are from its first.

use std::cell::RefCell;

use turbonop_debuginfo::dwarf_backend::{DwarfInfo, UnitNumber};
use turbonop_dwarf::consts::*;
use turbonop_dwarf::{LineProgram, Unit};

use super::entries::{Frame, Open, Reader, hash, mix};

/// A unit's line table, and its files.
pub(super) struct Lines<'r> {
    program: LineProgram<'r>,
    comp_dir: Vec<u8>,
    /// Each file's path's hash, once made.
    files: RefCell<turbonop_hash::Map<u64, u64>>,
}

/// A row: where its code starts, which of the program's rows it is.
#[derive(Clone, Copy)]
struct Row {
    address: u64,
    index: usize,
}

/// The lines of one function, or of code none has.
pub(super) struct Told {
    pub content: u64,
    pub position: u64,
    /// The file and line of its first row.
    pub file: u64,
    pub line: u64,
    pub rows: usize,
}

/// The table's rows that have code, by address.
pub(super) struct Rows<'l, 'r> {
    lines: &'l Lines<'r>,
    rows: Vec<Row>,
    /// Which of them a function has had.
    taken: Vec<bool>,
}

impl<'r> Lines<'r> {
    pub fn of(open: &Open<'r, '_, '_, '_>) -> Option<Lines<'r>> {
        Self::read(open.reader, open.number, DwarfInfo::lines_at)
    }

    /// Those of unit `number` without their rows: the files alone.
    pub fn files_of(reader: &'r Reader<'_, '_, '_>, number: UnitNumber) -> Option<Lines<'r>> {
        Self::read(reader, number, DwarfInfo::line_header_at)
    }

    fn read<'s, 'd: 'r>(
        reader: &'r Reader<'s, '_, 'd>,
        number: UnitNumber,
        read: impl Fn(&'r DwarfInfo<'d>, &Unit<'r>, u64) -> Option<LineProgram<'r>>,
    ) -> Option<Lines<'r>> {
        let info = reader.info;
        // (A split unit's are its skeleton's.)
        let number = reader.skeleton(number).unwrap_or(number);
        let (unit, abbrevs) = info.open_unit(number)?;
        let root = unit.entry(abbrevs, unit.dies)?;
        let offset = unit.uint(&root.attr(DW_AT_STMT_LIST)?.value)?;
        let comp_dir = root
            .attr(DW_AT_COMP_DIR)
            .and_then(|a| unit.string(&a.value))
            .map_or_else(Vec::new, |s| s.bytes.to_vec());
        Some(Lines {
            program: read(info, &unit, offset)?,
            comp_dir,
            files: RefCell::default(),
        })
    }

    /// File `index`'s path: relative to the compilation's directory, where
    /// it is in it (which may be another for each build).
    pub fn path(&self, index: u64) -> String {
        let path = self.program.path(index, &self.comp_dir).unwrap_or_default();
        let dir = if self.program.version >= 5 {
            self.program.directories.first().copied()
        } else {
            None
        };
        let dir = String::from_utf8_lossy(dir.unwrap_or(&self.comp_dir)).into_owned();
        relative(&path, &dir).to_owned()
    }

    /// Every file's path, and its MD5 sum if the table has it.
    pub fn all(&self) -> impl Iterator<Item = (String, Option<[u8; 16]>)> {
        // (Before DWARF 5 files are numbered from 1.)
        let first = u64::from(self.program.version < 5);
        (0..)
            .zip(&self.program.files)
            .filter(move |(i, f)| *i >= first && !f.name.is_empty())
            .map(|(i, f)| (self.path(i), f.md5))
    }

    /// The hash of file `index`'s path.
    pub fn file(&self, index: u64) -> u64 {
        *self
            .files
            .borrow_mut()
            .entry(index)
            .or_insert_with(|| hash(self.path(index).as_bytes()))
    }

    /// The rows for code the image has.
    pub fn rows(&self, open: &Open<'_, '_, '_, '_>) -> Rows<'_, 'r> {
        let object = open.reader.info.in_object(&open.unit);
        let mut rows: Vec<Row> = self
            .program
            .rows
            .windows(2)
            .enumerate()
            .filter(|(_, w)| {
                !w[0].end_sequence
                    && w[1].address > w[0].address
                    && (object || !w[0].discarded && w[0].address != open.unit.max_address())
            })
            .map(|(index, w)| Row {
                address: w[0].address,
                index,
            })
            .collect();
        rows.sort_by_key(|r| r.address);
        Rows {
            lines: self,
            taken: vec![false; rows.len()],
            rows,
        }
    }
}

/// `path` without `dir`, if it is in it.
pub(super) fn relative<'a>(path: &'a str, dir: &str) -> &'a str {
    path.strip_prefix(dir)
        .filter(|_| !dir.is_empty())
        .map(|p| p.trim_start_matches(['/', '\\']))
        .filter(|p| !p.is_empty())
        .unwrap_or(path)
}

impl Rows<'_, '_> {
    /// Where the rows of `frame`'s piece at `low`, of `size` bytes, are.
    fn within(&self, low: u64, size: u64) -> std::ops::Range<usize> {
        let end = low.saturating_add(size);
        let from = self.rows.partition_point(|r| r.address < low);
        let to = self.rows.partition_point(|r| r.address < end);
        from..to.max(from)
    }

    /// The lines of the function whose code is `frame`; `None` if it has
    /// none (or too many were read already).
    pub fn function(&mut self, open: &Open<'_, '_, '_, '_>, frame: Frame<'_>) -> Option<Told> {
        let ranges: Vec<_> = frame
            .iter()
            .map(|&(at, n)| (at, self.within(at, n)))
            .collect();
        let count: usize = ranges.iter().map(|r| r.1.len()).sum();
        if count == 0 || !open.reader.take(count) {
            return None;
        }
        let mut said = Vec::with_capacity(count * 6);
        let mut bases: Vec<(u64, u64)> = Vec::new();
        for (piece, (low, range)) in (0u64..).zip(ranges) {
            for i in range {
                self.taken[i] = true;
                let r = &self.lines.program.rows[self.rows[i].index];
                let file = self.lines.file(r.file);
                let base = match bases.iter().find(|b| b.0 == file) {
                    Some(b) => b.1,
                    None => {
                        bases.push((file, r.line));
                        r.line
                    }
                };
                let flags = u64::from(r.is_stmt)
                    | u64::from(r.prologue_end) << 1
                    | u64::from(r.epilogue_begin) << 2;
                said.extend([
                    piece << 32 | flags,
                    r.address.wrapping_sub(low),
                    file,
                    r.line.wrapping_sub(base),
                    r.column,
                    r.discriminator,
                ]);
            }
        }
        let (file, line) = *bases.first()?;
        let flat: Vec<u64> = bases.iter().flat_map(|b| [b.0, b.1]).collect();
        Some(Told {
            content: mix(&said),
            position: mix(&flat),
            file,
            line,
            rows: count,
        })
    }

    /// The code that has lines and that no function asked for had: each
    /// run's address and size.
    pub fn rest(&self) -> Vec<(u64, u64)> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        for (r, _) in self.rows.iter().zip(&self.taken).filter(|(_, t)| !**t) {
            let program = &self.lines.program.rows;
            let size = program[r.index + 1].address - r.address;
            match out.last_mut() {
                Some(l) if r.address <= l.0 + l.1 => l.1 = l.1.max(r.address - l.0 + size),
                _ => out.push((r.address, size)),
            }
        }
        out
    }

    /// The rows of `frame`: where each is in it, and its file, line, and
    /// column.
    pub fn list(&self, frame: Frame<'_>) -> Vec<(u64, u64, u64, u64)> {
        frame
            .iter()
            .flat_map(|&(low, size)| {
                self.within(low, size).map(move |i| {
                    let r = &self.lines.program.rows[self.rows[i].index];
                    (r.address - low, r.file, r.line, r.column)
                })
            })
            .collect()
    }
}
