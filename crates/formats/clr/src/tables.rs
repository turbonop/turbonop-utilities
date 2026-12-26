//! The metadata tables (II.22, II.24.2.6): the `#~` (compressed) or `#-`
//! (uncompressed, with the `Ptr` tables of edit-and-continue) stream, every
//! table's schema, and typed rows.
//!
//! A column's width depends on the file: heap indexes are 2 or 4 bytes by
//! the stream's heap-size flags, a table index is 2 bytes while the table
//! has fewer than 2^16 rows, and a coded index (II.24.2.6) is 2 bytes while
//! every table it can point to has fewer than 2^(16 - tag bits) rows. The
//! portable PDB tables (0x30 to 0x37) count the type system's tables from
//! the `#Pdb` stream, which holds their row counts.
//!
//! Rows are numbered from 1 (a row id, *rid*); rid 0 is null.

mod coded;
mod schema;

use std::fmt;

use turbonop_core::{Error, ErrorKind, Result};

use crate::reader::Cursor;

pub use coded::{CodedIndex, CodedIndexKind};
pub use schema::*;

/// The most columns a table has (Assembly and AssemblyRef have 9).
pub const MAX_COLUMNS: usize = 9;

/// A metadata token: a table (the high byte) and a row id (the low 24
/// bits). User strings (`0x70`) put a `#US` offset where the row id is.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Token(pub u32);

impl Token {
    /// The token of row `rid` of `table`.
    pub const fn new(table: TableId, rid: u32) -> Self {
        Self(((table as u32) << 24) | (rid & 0x00FF_FFFF))
    }

    /// The table byte.
    pub const fn table_byte(self) -> u8 {
        (self.0 >> 24) as u8
    }

    /// The table, if the high byte is one.
    pub const fn table(self) -> Option<TableId> {
        TableId::from_u8(self.table_byte())
    }

    /// The row id (or `#US` offset).
    pub const fn rid(self) -> u32 {
        self.0 & 0x00FF_FFFF
    }

    /// Whether the row id is 0.
    pub const fn is_null(self) -> bool {
        self.rid() == 0
    }

    /// Whether this is a user string's (`0x70`).
    pub const fn is_user_string(self) -> bool {
        self.table_byte() == 0x70
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#010x}", self.0)
    }
}

impl fmt::Display for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#010x}", self.0)
    }
}

/// A table's place in the stream and its columns' layout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TableLayout {
    /// How many rows.
    pub rows: u32,
    /// Each row's size.
    pub row_size: u32,
    /// Where its rows start, from the start of the tables stream.
    pub offset: u32,
    /// Each column's offset in a row and width (2 or 4; 1 for none).
    pub columns: [(u8, u8); MAX_COLUMNS],
}

/// `HeapSizes` bits.
pub mod heap_sizes {
    /// `#Strings` indexes are 4 bytes.
    pub const STRINGS: u8 = 0x01;
    /// `#GUID` indexes are 4 bytes.
    pub const GUID: u8 = 0x02;
    /// `#Blob` indexes are 4 bytes.
    pub const BLOB: u8 = 0x04;
    /// (Uncompressed streams of edit-and-continue deltas.) Padding.
    pub const PADDING: u8 = 0x08;
    /// Delta-only data (edit and continue).
    pub const DELTA_ONLY: u8 = 0x20;
    /// Four extra bytes follow the row counts.
    pub const EXTRA_DATA: u8 = 0x40;
    /// Rows may be marked deleted (edit and continue).
    pub const HAS_DELETE: u8 = 0x80;
}

/// The tables stream (`#~` or `#-`).
#[derive(Clone, Debug)]
pub struct Tables<'d> {
    data: &'d [u8],
    /// Whether it was `#-` (uncompressed).
    pub uncompressed: bool,
    /// Reserved (0).
    pub reserved: u32,
    /// Its major version (2).
    pub major_version: u8,
    /// Its minor version (0).
    pub minor_version: u8,
    /// The `HeapSizes` flags ([`heap_sizes`]).
    pub heap_sizes: u8,
    /// Reserved (1; once the row-id width).
    pub reserved2: u8,
    /// Which tables are present (a bit for each).
    pub valid: u64,
    /// Which are sorted.
    pub sorted: u64,
    /// The extra data, with [`heap_sizes::EXTRA_DATA`].
    pub extra_data: Option<u32>,
    /// Each table's layout (row count 0 for one that's absent).
    layouts: Box<[TableLayout; 64]>,
    /// The width of `#Strings`, `#GUID`, and `#Blob` indexes.
    pub string_width: u8,
    /// See `string_width`.
    pub guid_width: u8,
    /// See `string_width`.
    pub blob_width: u8,
}

impl<'d> Tables<'d> {
    /// Parses a tables stream. `external_rows` holds the row counts of
    /// tables that another file has (a portable PDB's type-system tables,
    /// from its `#Pdb` stream), for the widths of indexes into them;
    /// `large_heaps` makes every heap index 4 bytes (a `#JTD` stream's
    /// minimal delta).
    pub fn parse(
        data: &'d [u8],
        uncompressed: bool,
        external_rows: Option<&[u32; 64]>,
        large_heaps: bool,
    ) -> Result<Self> {
        let mut c = Cursor::new(data);
        let reserved = c.u32("tables stream header")?;
        let major_version = c.u8("tables stream header")?;
        let minor_version = c.u8("tables stream header")?;
        let heap_sizes = c.u8("tables stream header")?;
        let reserved2 = c.u8("tables stream header")?;
        let valid = c.u64("tables stream header")?;
        let sorted = c.u64("tables stream header")?;
        let mut rows = [0u32; 64];
        for (i, r) in rows.iter_mut().enumerate() {
            if valid & (1 << i) == 0 {
                continue;
            }
            #[allow(clippy::cast_possible_truncation)]
            if TableId::from_u8(i as u8).is_none() {
                return Err(c.error(ErrorKind::Unsupported, "an unknown metadata table"));
            }
            *r = c.u32("table row counts")?;
            if *r > 0x00FF_FFFF {
                return Err(c.error(ErrorKind::Malformed, "table row count"));
            }
        }
        let extra_data = if heap_sizes & heap_sizes::EXTRA_DATA != 0 {
            Some(c.u32("tables extra data")?)
        } else {
            None
        };
        let big = |bit: u8| {
            if large_heaps || heap_sizes & bit != 0 {
                4
            } else {
                2
            }
        };
        let string_width = big(heap_sizes::STRINGS);
        let guid_width = big(heap_sizes::GUID);
        let blob_width = big(heap_sizes::BLOB);

        // Row counts for widths: this stream's, else the other file's.
        let mut counted = rows;
        if let Some(ext) = external_rows {
            for (i, r) in counted.iter_mut().enumerate() {
                if valid & (1 << i) == 0 {
                    *r = ext[i];
                }
            }
        }
        let index_width = |t: TableId| {
            if counted[t as usize] < 0x1_0000 {
                2u8
            } else {
                4
            }
        };
        let width = |kind: ColumnKind| -> u8 {
            match kind {
                ColumnKind::U8 | ColumnKind::U16 => 2,
                ColumnKind::U32 => 4,
                ColumnKind::Str => string_width,
                ColumnKind::Guid => guid_width,
                ColumnKind::Blob => blob_width,
                ColumnKind::Index(t) => index_width(t),
                ColumnKind::List(t) => match t.ptr_table() {
                    Some(p) => index_width(t).max(index_width(p)),
                    None => index_width(t),
                },
                ColumnKind::Coded(k) => {
                    let limit = 1u32 << (16 - k.tag_bits());
                    let max = k
                        .tables()
                        .iter()
                        .flatten()
                        .map(|&t| counted[t as usize])
                        .max()
                        .unwrap_or(0);
                    if max < limit { 2 } else { 4 }
                }
            }
        };

        let mut layouts = Box::new([TableLayout::default(); 64]);
        let mut at = c.pos() as u64;
        for &t in TableId::ALL {
            let l = &mut layouts[t as usize];
            let mut offset = 0u8;
            for (i, col) in t.columns().iter().enumerate() {
                let w = width(col.kind);
                l.columns[i] = (offset, w);
                offset += w;
            }
            l.row_size = u32::from(offset);
            l.rows = rows[t as usize];
            if l.rows == 0 {
                continue;
            }
            let size = u64::from(l.rows) * u64::from(l.row_size);
            if at + size > data.len() as u64 {
                return Err(Error::new(ErrorKind::Truncated, at, "metadata table rows"));
            }
            l.offset = u32::try_from(at)
                .map_err(|_| Error::new(ErrorKind::Overflow, at, "metadata tables"))?;
            at += size;
        }
        Ok(Self {
            data,
            uncompressed,
            reserved,
            major_version,
            minor_version,
            heap_sizes,
            reserved2,
            valid,
            sorted,
            extra_data,
            layouts,
            string_width,
            guid_width,
            blob_width,
        })
    }

    /// The stream's bytes.
    pub fn data(&self) -> &'d [u8] {
        self.data
    }

    /// Where the rows end (any bytes after are padding).
    pub fn end(&self) -> u32 {
        self.layouts
            .iter()
            .filter(|l| l.rows > 0)
            .map(|l| l.offset + l.rows * l.row_size)
            .max()
            .unwrap_or(0)
    }

    /// `table`'s layout.
    pub fn layout(&self, table: TableId) -> &TableLayout {
        &self.layouts[table as usize]
    }

    /// How many rows `table` has.
    pub fn rows(&self, table: TableId) -> u32 {
        self.layouts[table as usize].rows
    }

    /// Whether `table` is marked sorted.
    pub fn is_sorted(&self, table: TableId) -> bool {
        self.sorted & (1 << table as u32) != 0
    }

    /// Row `rid`'s bytes.
    pub fn raw_row(&self, table: TableId, rid: u32) -> Option<&'d [u8]> {
        let l = &self.layouts[table as usize];
        if rid == 0 || rid > l.rows {
            return None;
        }
        let at = l.offset as usize + (rid as usize - 1) * l.row_size as usize;
        self.data.get(at..at + l.row_size as usize)
    }

    /// Column `column` of row `rid`.
    pub fn column(&self, table: TableId, rid: u32, column: usize) -> Option<u32> {
        let row = self.raw_row(table, rid)?;
        let (offset, width) = *self.layouts[table as usize].columns.get(column)?;
        if column >= table.columns().len() {
            return None;
        }
        let b = row.get(offset as usize..offset as usize + width as usize)?;
        Some(
            read_le(b)
                & if table.columns()[column].kind == ColumnKind::U8 {
                    0xFF
                } else {
                    u32::MAX
                },
        )
    }

    /// Every column of row `rid`, in schema order.
    pub fn columns(&self, table: TableId, rid: u32) -> Option<[u32; MAX_COLUMNS]> {
        let row = self.raw_row(table, rid)?;
        let l = &self.layouts[table as usize];
        let mut out = [0u32; MAX_COLUMNS];
        for (i, col) in table.columns().iter().enumerate() {
            let (offset, width) = l.columns[i];
            let v = read_le(&row[offset as usize..offset as usize + width as usize]);
            out[i] = if col.kind == ColumnKind::U8 {
                v & 0xFF
            } else {
                v
            };
        }
        Some(out)
    }

    /// Row `rid` of `R`'s table.
    pub fn get<R: Row>(&self, rid: u32) -> Option<R> {
        self.columns(R::TABLE, rid).map(|c| R::from_columns(&c))
    }

    /// Every row of `R`'s table, with its rid.
    pub fn iter<R: Row>(&self) -> impl ExactSizeIterator<Item = (u32, R)> + '_ {
        (1..self.rows(R::TABLE) + 1).map(move |rid| {
            let c = self.columns(R::TABLE, rid).unwrap_or([0; MAX_COLUMNS]);
            (rid, R::from_columns(&c))
        })
    }

    /// The row a list column's position names: through the `Ptr` table if
    /// there is one.
    pub fn resolve_list(&self, table: TableId, position: u32) -> u32 {
        if let Some(p) = table.ptr_table()
            && self.rows(p) > 0
        {
            return self.column(p, position, 0).unwrap_or(0);
        }
        position
    }

    /// The positions a list column of `owner`'s row `rid` (column
    /// `column`, into `target`) spans: from its value to the next row's
    /// (or the end), as positions in the `Ptr` table if there is one.
    pub fn list_positions(
        &self,
        owner: TableId,
        rid: u32,
        column: usize,
        target: TableId,
    ) -> core::ops::Range<u32> {
        let count = match target.ptr_table() {
            Some(p) if self.rows(p) > 0 => self.rows(p),
            _ => self.rows(target),
        };
        let Some(start) = self.column(owner, rid, column) else {
            return 0..0;
        };
        let end = if rid < self.rows(owner) {
            self.column(owner, rid + 1, column).unwrap_or(count + 1)
        } else {
            count + 1
        };
        let start = start.clamp(1, count + 1);
        let end = end.clamp(start, count + 1);
        start..end
    }

    /// The rows of `target` that `owner`'s row `rid` lists (column
    /// `column`).
    pub fn list(
        &self,
        owner: TableId,
        rid: u32,
        column: usize,
        target: TableId,
    ) -> impl Iterator<Item = u32> + '_ {
        self.list_positions(owner, rid, column, target)
            .map(move |p| self.resolve_list(target, p))
    }
}

fn read_le(b: &[u8]) -> u32 {
    b.iter().rev().fold(0u32, |v, &x| (v << 8) | u32::from(x))
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    #[test]
    fn schema_is_whole() {
        // Every table of II.22 and of the portable PDB, at its number.
        assert_eq!(TableId::ALL.len(), 45 + 8);
        for &t in TableId::ALL {
            assert_eq!(TableId::from_u8(t as u8), Some(t));
            assert!(!t.columns().is_empty() && t.columns().len() <= MAX_COLUMNS);
        }
        assert_eq!(TableId::from_u8(0x2D), None);
        assert_eq!(TableId::from_u8(0x38), None);
        assert_eq!(TableId::Assembly.columns().len(), 9);
        assert_eq!(TableId::FieldRVA.name(), "FieldRVA");
    }

    #[test]
    fn coded_index_tags() {
        let bits: Vec<u32> = CodedIndexKind::ALL.iter().map(|k| k.tag_bits()).collect();
        assert_eq!(bits, [2, 2, 5, 1, 2, 3, 1, 1, 1, 2, 3, 2, 1, 5]);
        let c = CodedIndex::new(CodedIndexKind::TypeDefOrRef, (5 << 2) | 1);
        assert_eq!(c.token(), Some(Token::new(TableId::TypeRef, 5)));
        assert_eq!(
            CodedIndexKind::TypeDefOrRef.encode(Token::new(TableId::TypeRef, 5)),
            Some(c.raw)
        );
        assert_eq!(
            CodedIndexKind::TypeDefOrRef.encode(Token::new(TableId::Field, 5)),
            None
        );
        // An unused tag.
        let c = CodedIndex::new(CodedIndexKind::CustomAttributeType, (3 << 3) | 1);
        assert_eq!((c.table(), c.token_or_null()), (None, Token(0)));
        // A tag past the table list.
        let c = CodedIndex::new(CodedIndexKind::TypeDefOrRef, 3);
        assert_eq!(c.table(), None);
        let c = CodedIndex::new(CodedIndexKind::HasCustomAttribute, 31);
        assert_eq!(c.table(), None);
        assert_eq!(
            CodedIndexKind::HasCustomDebugInformation.encode(Token::new(TableId::ImportScope, 1)),
            Some(32 | 26)
        );
    }

    fn stream(heap: u8, rows: &[(TableId, u32)], body: usize) -> Vec<u8> {
        let mut v = vec![0, 0, 0, 0, 2, 0, heap, 1];
        let valid = rows.iter().fold(0u64, |m, (t, _)| m | 1 << *t as u32);
        v.extend_from_slice(&valid.to_le_bytes());
        v.extend_from_slice(&0u64.to_le_bytes());
        for (_, n) in rows {
            v.extend_from_slice(&n.to_le_bytes());
        }
        v.resize(v.len() + body, 0);
        v
    }

    #[test]
    fn widths_follow_row_counts_and_heap_flags() {
        let data = stream(0, &[(TableId::Module, 1), (TableId::TypeDef, 2)], 10 + 28);
        let t = Tables::parse(&data, false, None, false).unwrap();
        assert_eq!(t.layout(TableId::Module).row_size, 10);
        assert_eq!(t.layout(TableId::TypeDef).row_size, 14);
        assert_eq!(t.layout(TableId::TypeDef).offset, 24 + 8 + 10);
        // Wide heaps.
        let data = stream(7, &[(TableId::Module, 1)], 20);
        let t = Tables::parse(&data, false, None, false).unwrap();
        assert_eq!(t.layout(TableId::Module).row_size, 2 + 4 + 4 * 3);
        let data = stream(0, &[(TableId::Module, 1)], 18);
        let t = Tables::parse(&data, false, None, true).unwrap();
        assert_eq!(t.layout(TableId::Module).row_size, 18);
        // 2^14 TypeRefs make TypeDefOrRef (2 tag bits) 4 bytes; 2^14 - 1
        // don't.
        for (n, w) in [(0x3FFF, 2), (0x4000, 4)] {
            let data = stream(0, &[(TableId::TypeRef, n), (TableId::InterfaceImpl, 1)], 0);
            let t = Tables::parse(&data, false, None, false);
            assert!(t.is_err());
            // (TypeRef's own ResolutionScope widens with it.)
            let size = n as usize * (4 + w) + 2 + w;
            let data = stream(
                0,
                &[(TableId::TypeRef, n), (TableId::InterfaceImpl, 1)],
                size,
            );
            let t = Tables::parse(&data, false, None, false).unwrap();
            assert_eq!(t.layout(TableId::InterfaceImpl).columns[1].1 as usize, w);
        }
        // HasCustomAttribute (5 bits): 2^11 rows of any of its tables.
        let data = stream(
            0,
            &[(TableId::Param, 0x800), (TableId::CustomAttribute, 1)],
            0x800 * 6 + 10,
        );
        let t = Tables::parse(&data, false, None, false).unwrap();
        assert_eq!(t.layout(TableId::CustomAttribute).row_size, 4 + 2 + 2);
        // A PDB's counts of the type system's tables, from #Pdb.
        let mut ext = [0u32; 64];
        ext[TableId::MethodDef as usize] = 0x1_0000;
        let data = stream(0, &[(TableId::StateMachineMethod, 1)], 8);
        let t = Tables::parse(&data, false, Some(&ext), false).unwrap();
        assert_eq!(t.layout(TableId::StateMachineMethod).row_size, 8);
    }

    #[test]
    fn extra_data_and_damage() {
        let mut data = stream(heap_sizes::EXTRA_DATA, &[(TableId::ModuleRef, 1)], 4 + 2);
        data[28..32].copy_from_slice(&0x1234u32.to_le_bytes());
        let t = Tables::parse(&data, true, None, false).unwrap();
        assert_eq!(t.extra_data, Some(0x1234));
        assert_eq!(t.layout(TableId::ModuleRef).offset, 32);
        // An unknown table.
        let mut data = stream(0, &[], 8);
        data[8] = 0;
        data[13] = 0x20; // bit 0x2D
        assert_eq!(
            Tables::parse(&data, false, None, false).unwrap_err().kind,
            ErrorKind::Unsupported
        );
        // A row count past 2^24.
        let data = stream(0, &[(TableId::ModuleRef, 0x0100_0000)], 0);
        assert!(Tables::parse(&data, false, None, false).is_err());
        for n in 0..24 {
            assert!(Tables::parse(&data[..n], false, None, false).is_err());
        }
    }

    #[test]
    fn rows_and_lists() {
        // Three types; fields 1-2 belong to the first, none to the second,
        // 3 to the third.
        let mut data = stream(0, &[(TableId::TypeDef, 3), (TableId::Field, 3)], 0);
        for (flags, fields) in [(1u32, 1u16), (2, 3), (3, 3)] {
            data.extend_from_slice(&flags.to_le_bytes());
            data.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            data.extend_from_slice(&fields.to_le_bytes());
            data.extend_from_slice(&1u16.to_le_bytes());
        }
        data.extend_from_slice(&[0; 18]);
        let t = Tables::parse(&data, false, None, false).unwrap();
        let r: TypeDefRow = t.get(2).unwrap();
        assert_eq!((r.flags, r.field_list), (2, 3));
        assert!(t.get::<TypeDefRow>(0).is_none() && t.get::<TypeDefRow>(4).is_none());
        let lists: Vec<Vec<u32>> = (1..=3)
            .map(|rid| t.list(TableId::TypeDef, rid, 4, TableId::Field).collect())
            .collect();
        assert_eq!(lists, [vec![1, 2], vec![], vec![3]]);
        assert_eq!(t.iter::<TypeDefRow>().len(), 3);
        assert_eq!(t.column(TableId::TypeDef, 1, 9), None);
    }

    #[test]
    fn lists_through_ptr_tables() {
        // FieldPtr reverses the fields.
        let mut data = stream(
            0,
            &[
                (TableId::TypeDef, 1),
                (TableId::FieldPtr, 2),
                (TableId::Field, 2),
            ],
            0,
        );
        data.extend_from_slice(&[0; 10]);
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&2u16.to_le_bytes());
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&[0; 12]);
        let t = Tables::parse(&data, true, None, false).unwrap();
        let fields: Vec<u32> = t.list(TableId::TypeDef, 1, 4, TableId::Field).collect();
        assert_eq!(fields, [2, 1]);
        // A list start past the end, and one going backwards: clamped.
        let mut data = stream(0, &[(TableId::TypeDef, 2), (TableId::Field, 1)], 0);
        for fields in [9u16, 1] {
            data.extend_from_slice(&[0; 10]);
            data.extend_from_slice(&fields.to_le_bytes());
            data.extend_from_slice(&[0; 2]);
        }
        data.extend_from_slice(&[0; 6]);
        let t = Tables::parse(&data, false, None, false).unwrap();
        assert_eq!(t.list(TableId::TypeDef, 1, 4, TableId::Field).count(), 0);
        assert_eq!(
            t.list(TableId::TypeDef, 2, 4, TableId::Field)
                .collect::<Vec<_>>(),
            [1]
        );
    }
}
