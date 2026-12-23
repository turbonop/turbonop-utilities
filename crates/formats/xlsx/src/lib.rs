//! Tables written as an Excel workbook (`.xlsx`: Office Open XML,
//! ECMA-376's SpreadsheetML, in a ZIP archive): a sheet each, its headings
//! in bold, kept in view, and with filters.
//!
//! A table's rows are asked for by number, on every core, and written as
//! they come: a million rows needn't be in memory at once. Excel's own
//! limits hold: a table of more rows than a sheet has goes on in another
//! sheet, and text longer than a cell holds is cut ([`Written::cut`] says
//! how often). Nothing is a formula, whatever its text.
//!
//! # Evidence
//!
//! ECMA-376 part 1's SpreadsheetML, as far as plain tables need it. Checked
//! by reading what is written back with `turbonop-zip` (the unit tests),
//! and by hand with openpyxl.

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

use std::borrow::Cow;
use std::fmt::Write as _;
use std::io::{Result, Seek, Write};
use std::sync::atomic::{AtomicUsize, Ordering};

/// How many rows a sheet has, the headings' among them.
pub const MOST_ROWS: usize = 1 << 20;
/// How many columns a sheet has.
pub const MOST_COLUMNS: usize = 1 << 14;
/// How much text a cell holds, in UTF-16's units.
pub const MOST_TEXT: usize = 32_767;
/// How long a sheet's name can be, in UTF-16's units.
const MOST_NAME: usize = 31;
/// How many rows are made at once, by one thread.
const ROWS: usize = 4096;
/// The largest whole number that a cell's number (a double) has exactly.
const EXACT: u64 = 1 << 53;

/// What a cell holds.
#[derive(Clone, Debug, PartialEq)]
pub enum Cell<'a> {
    /// Nothing.
    Empty,
    /// Text.
    Text(Cow<'a, str>),
    /// A whole number (as text, if it is too large to be exact as a number).
    Whole(u64),
    /// A number.
    Number(f64),
    /// Yes or no.
    Flag(bool),
}

impl<'a> From<&'a str> for Cell<'a> {
    fn from(text: &'a str) -> Self {
        Cell::Text(text.into())
    }
}

impl From<String> for Cell<'_> {
    fn from(text: String) -> Self {
        Cell::Text(text.into())
    }
}

impl From<u64> for Cell<'_> {
    fn from(n: u64) -> Self {
        Cell::Whole(n)
    }
}

impl From<bool> for Cell<'_> {
    fn from(flag: bool) -> Self {
        Cell::Flag(flag)
    }
}

impl<'a, T: Into<Cell<'a>>> From<Option<T>> for Cell<'a> {
    fn from(it: Option<T>) -> Self {
        it.map_or(Cell::Empty, Into::into)
    }
}

/// A workbook being written.
#[derive(Debug)]
pub struct Workbook<W> {
    archive: turbonop_zip::write::Writer<W>,
    names: Vec<String>,
    cut: AtomicUsize,
}

/// A workbook that was written.
#[derive(Debug)]
pub struct Written<W> {
    /// What it was written to.
    pub out: W,
    /// How many cells' text was cut to what a cell holds.
    pub cut: usize,
}

impl<W: Write + Seek> Workbook<W> {
    /// A workbook to be written to `out`.
    pub fn new(out: W) -> Self {
        Self {
            archive: turbonop_zip::write::Writer::new(out),
            names: Vec::new(),
            cut: AtomicUsize::new(0),
        }
    }

    /// Adds a table as a sheet named `name` (or as near as Excel takes, and
    /// no other sheet has), or as many as its rows need: `rows` of them,
    /// each put in a list by `row`.
    ///
    /// # Errors
    ///
    /// If it can't be written, or is too large.
    pub fn table<'a>(
        &mut self,
        name: &str,
        columns: &[&str],
        rows: usize,
        row: impl Fn(usize, &mut Vec<Cell<'a>>) + Sync,
    ) -> Result<()> {
        let columns = &columns[..columns.len().min(MOST_COLUMNS)];
        let widths = widths(columns, rows, &row);
        let mut from = 0;
        loop {
            let to = rows.min(from + MOST_ROWS - 1);
            self.sheet(name, columns, &widths, from..to, &row)?;
            from = to;
            if from >= rows {
                return Ok(());
            }
        }
    }

    fn sheet<'a>(
        &mut self,
        name: &str,
        columns: &[&str],
        widths: &[usize],
        rows: std::ops::Range<usize>,
        row: &(impl Fn(usize, &mut Vec<Cell<'a>>) + Sync),
    ) -> Result<()> {
        let name = self.name(name);
        self.names.push(name);
        let path = format!("xl/worksheets/sheet{}.xml", self.names.len());
        let mut sheet = self.archive.entry(&path)?;
        let mut head = String::from(XML);
        head.push_str("<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetViews><sheetView workbookViewId=\"0\"><pane ySplit=\"1\" topLeftCell=\"A2\" activePane=\"bottomLeft\" state=\"frozen\"/></sheetView></sheetViews>");
        if !columns.is_empty() {
            head.push_str("<cols>");
            for (i, w) in (1..).zip(widths) {
                let _ = write!(
                    head,
                    "<col min=\"{i}\" max=\"{i}\" width=\"{w}\" customWidth=\"1\"/>"
                );
            }
            head.push_str("</cols>");
        }
        head.push_str("<sheetData><row>");
        for c in columns {
            text(&mut head, c, " s=\"1\"", &self.cut);
        }
        head.push_str("</row>");
        sheet.write(head.as_bytes())?;
        // (So many at a time that their text stays small.)
        let step = ROWS * turbonop_par::threads().max(1) * 4;
        let mut from = rows.start;
        while from < rows.end {
            let to = rows.end.min(from + step);
            let pieces = turbonop_par::map_range((to - from).div_ceil(ROWS), 1, |i| {
                let start = from + i * ROWS;
                let mut out = String::new();
                let mut cells = Vec::with_capacity(columns.len());
                for r in start..to.min(start + ROWS) {
                    cells.clear();
                    row(r, &mut cells);
                    cells.truncate(columns.len());
                    out.push_str("<row>");
                    for c in &cells {
                        cell(&mut out, c, &self.cut);
                    }
                    out.push_str("</row>");
                }
                out
            });
            for p in pieces {
                sheet.write(p.as_bytes())?;
            }
            from = to;
        }
        let mut end = String::from("</sheetData>");
        if !columns.is_empty() {
            let _ = write!(
                end,
                "<autoFilter ref=\"A1:{}{}\"/>",
                letters(columns.len() - 1),
                rows.len() + 1
            );
        }
        end.push_str("</worksheet>");
        sheet.write(end.as_bytes())?;
        sheet.finish()
    }

    /// `name`, as Excel takes a sheet's, and as no other sheet's is.
    fn name(&self, name: &str) -> String {
        let clean: String = name
            .chars()
            .map(|c| match c {
                '[' | ']' | ':' | '*' | '?' | '/' | '\\' => '_',
                c if !is_text(c) => '_',
                c => c,
            })
            .collect();
        let clean = clean.trim_matches('\'');
        let taken = |n: &str| {
            let n = n.to_lowercase();
            // (Excel keeps this one for itself.)
            n == "history" || self.names.iter().any(|x| x.to_lowercase() == n)
        };
        let clean = if clean.is_empty() { "Sheet" } else { clean };
        let first = cut(clean, MOST_NAME).to_string();
        if !taken(&first) {
            return first;
        }
        let mut n = 2usize;
        loop {
            let after = format!(" ({n})");
            let name = format!("{}{after}", cut(clean, MOST_NAME - after.len()));
            if !taken(&name) {
                return name;
            }
            n += 1;
        }
    }

    /// Writes the rest of it: what its sheets are. (A workbook has at least
    /// one: an empty one, if none was added.)
    ///
    /// # Errors
    ///
    /// If it can't be written, or is too large.
    pub fn finish(mut self) -> Result<Written<W>> {
        if self.names.is_empty() {
            self.table("Sheet1", &[], 0, |_, _| {})?;
        }
        let mut types = String::from(XML);
        types.push_str("<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/><Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"/>");
        let mut book = String::from(XML);
        book.push_str("<workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheets>");
        let mut relations = String::from(XML);
        relations.push_str("<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"styles\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>");
        for (i, name) in (1..).zip(&self.names) {
            let _ = write!(
                types,
                "<Override PartName=\"/xl/worksheets/sheet{i}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>"
            );
            book.push_str("<sheet name=\"");
            escape(&mut book, name);
            let _ = write!(book, "\" sheetId=\"{i}\" r:id=\"sheet{i}\"/>");
            let _ = write!(
                relations,
                "<Relationship Id=\"sheet{i}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{i}.xml\"/>"
            );
        }
        types.push_str("</Types>");
        book.push_str("</sheets></workbook>");
        relations.push_str("</Relationships>");
        for (path, xml) in [
            ("[Content_Types].xml", types.as_str()),
            ("_rels/.rels", RELATIONS),
            ("xl/workbook.xml", &book),
            ("xl/_rels/workbook.xml.rels", &relations),
            ("xl/styles.xml", STYLES),
        ] {
            let mut part = self.archive.entry(path)?;
            part.write(xml.as_bytes())?;
            part.finish()?;
        }
        Ok(Written {
            out: self.archive.finish()?,
            cut: self.cut.into_inner(),
        })
    }
}

const XML: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n";
const RELATIONS: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"book\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>";
/// The cells' styles: 0, as they are; 1, a heading's; 2, a whole number's
/// (its thousands apart: built-in format 3).
const STYLES: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><fonts count=\"2\"><font><sz val=\"11\"/><name val=\"Calibri\"/></font><font><b/><sz val=\"11\"/><name val=\"Calibri\"/></font></fonts><fills count=\"2\"><fill><patternFill patternType=\"none\"/></fill><fill><patternFill patternType=\"gray125\"/></fill></fills><borders count=\"1\"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs><cellXfs count=\"3\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/><xf numFmtId=\"0\" fontId=\"1\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyFont=\"1\"/><xf numFmtId=\"3\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyNumberFormat=\"1\"/></cellXfs></styleSheet>";

/// How wide each column is, in characters: as its heading and first rows
/// need, within reason.
fn widths<'a>(
    columns: &[&str],
    rows: usize,
    row: &impl Fn(usize, &mut Vec<Cell<'a>>),
) -> Vec<usize> {
    let mut widths: Vec<usize> = columns.iter().map(|c| c.chars().count() + 4).collect();
    let mut cells = Vec::new();
    for r in 0..rows.min(200) {
        cells.clear();
        row(r, &mut cells);
        for (w, c) in widths.iter_mut().zip(&cells) {
            let need = match c {
                Cell::Text(t) => t.chars().take(80).count(),
                Cell::Whole(n) => n.to_string().len() * 4 / 3,
                Cell::Empty | Cell::Number(_) | Cell::Flag(_) => 8,
            };
            *w = (*w).max(need + 1);
        }
    }
    widths.iter().map(|w| (*w).clamp(6, 80)).collect()
}

/// A column's name: `A`, `Z`, `AA`.
fn letters(mut column: usize) -> String {
    let mut out = Vec::new();
    loop {
        // (Less than 26.)
        #[allow(clippy::cast_possible_truncation)]
        out.push(b'A' + (column % 26) as u8);
        if column < 26 {
            break;
        }
        column = column / 26 - 1;
    }
    out.iter().rev().map(|&b| char::from(b)).collect()
}

fn cell(out: &mut String, it: &Cell<'_>, cuts: &AtomicUsize) {
    match it {
        Cell::Empty => out.push_str("<c/>"),
        Cell::Text(t) => text(out, t, "", cuts),
        Cell::Whole(n) if *n > EXACT => text(out, &n.to_string(), "", cuts),
        Cell::Whole(n) => {
            let _ = write!(out, "<c s=\"2\"><v>{n}</v></c>");
        }
        // (No number is infinite, or not one, in a sheet.)
        Cell::Number(n) if !n.is_finite() => text(out, &n.to_string(), "", cuts),
        Cell::Number(n) => {
            let _ = write!(out, "<c><v>{n}</v></c>");
        }
        Cell::Flag(f) => {
            let _ = write!(out, "<c t=\"b\"><v>{}</v></c>", u8::from(*f));
        }
    }
}

/// A cell of text (never a formula), with `style`.
fn text(out: &mut String, text: &str, style: &str, cuts: &AtomicUsize) {
    let shown = cut(text, MOST_TEXT);
    if shown.len() < text.len() {
        cuts.fetch_add(1, Ordering::Relaxed);
    }
    let _ = write!(
        out,
        "<c t=\"inlineStr\"{style}><is><t xml:space=\"preserve\">"
    );
    escape(out, shown);
    out.push_str("</t></is></c>");
}

/// As much of the start of `text` as is within `most` UTF-16 units.
fn cut(text: &str, most: usize) -> &str {
    // (No character is fewer bytes than units.)
    if text.len() <= most {
        return text;
    }
    let mut units = 0;
    for (i, c) in text.char_indices() {
        units += c.len_utf16();
        if units > most {
            return &text[..i];
        }
    }
    text
}

/// Whether XML 1.0 can have the character at all.
fn is_text(c: char) -> bool {
    !matches!(c, '\0'..='\x08' | '\x0B' | '\x0C' | '\x0E'..='\x1F' | '\u{FFFE}' | '\u{FFFF}')
}

/// `text` as XML has it; and a character it can't have as SpreadsheetML
/// writes one, `_x0001_` (so, too, the `_` of text that looks so).
fn escape(out: &mut String, text: &str) {
    for (i, c) in text.char_indices() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            // (A reader takes a bare one for a line's end.)
            '\r' => out.push_str("_x000D_"),
            '_' if looks_escaped(&text.as_bytes()[i..]) => out.push_str("_x005F_"),
            c if is_text(c) => out.push(c),
            c => {
                let _ = write!(out, "_x{:04X}_", u32::from(c));
            }
        }
    }
}

/// Whether `text` begins as `_x0041_` does.
fn looks_escaped(text: &[u8]) -> bool {
    matches!(text, [b'_', b'x', a, b, c, d, b'_', ..]
        if [a, b, c, d].iter().all(|h| h.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    /// A part of a workbook, as text.
    fn part(book: &[u8], path: &str) -> String {
        let archive = turbonop_zip::Archive::parse(book).unwrap();
        let e = archive.entries().iter().find(|e| e.name() == path).unwrap();
        String::from_utf8(archive.read(e).unwrap().into_owned()).unwrap()
    }

    fn written(book: Workbook<Cursor<Vec<u8>>>) -> (Vec<u8>, usize) {
        let w = book.finish().unwrap();
        (w.out.into_inner(), w.cut)
    }

    #[test]
    fn cells_of_every_kind() {
        let mut book = Workbook::new(Cursor::new(Vec::new()));
        let columns = ["name", "n", "x", "flag", "none"];
        book.table("All", &columns, 2, |r, out| {
            out.extend([
                Cell::from(if r == 0 {
                    "=1+1 <a&b> \u{1}_x0041_"
                } else {
                    "f"
                }),
                Cell::Whole(if r == 0 { 1234 } else { u64::MAX }),
                Cell::Number(if r == 0 { 0.5 } else { f64::NAN }),
                Cell::Flag(r == 0),
                Cell::from(None::<u64>),
            ]);
        })
        .unwrap();
        let (out, cut) = written(book);
        assert_eq!(cut, 0);
        let sheet = part(&out, "xl/worksheets/sheet1.xml");
        for expected in [
            "=1+1 &lt;a&amp;b&gt; _x0001__x005F_x0041_</t>",
            "<c s=\"2\"><v>1234</v></c><c><v>0.5</v></c><c t=\"b\"><v>1</v></c><c/>",
            ">18446744073709551615</t>",
            ">NaN</t>",
            "<autoFilter ref=\"A1:E3\"/>",
        ] {
            assert!(sheet.contains(expected), "{expected}: {sheet}");
        }
        assert!(!sheet.contains("<f>"));
        assert!(part(&out, "xl/workbook.xml").contains("<sheet name=\"All\" sheetId=\"1\""));
        assert!(part(&out, "[Content_Types].xml").contains("/xl/worksheets/sheet1.xml"));
    }

    #[test]
    fn more_rows_than_a_sheet_has() {
        let mut book = Workbook::new(Cursor::new(Vec::new()));
        let rows = MOST_ROWS + 5;
        book.table("Many", &["n"], rows, |r, out| {
            out.push(Cell::Whole(r as u64));
        })
        .unwrap();
        let (out, _) = written(book);
        let count = |p: &str| part(&out, p).matches("<row>").count();
        assert_eq!(count("xl/worksheets/sheet1.xml"), MOST_ROWS);
        assert_eq!(count("xl/worksheets/sheet2.xml"), 7);
        assert!(part(&out, "xl/workbook.xml").contains("\"Many (2)\""));
        assert!(part(&out, "xl/worksheets/sheet2.xml").contains(&format!("<v>{}</v>", rows - 1)));
    }

    #[test]
    fn text_too_long_for_a_cell() {
        let mut book = Workbook::new(Cursor::new(Vec::new()));
        let long = "\u{1F600}".repeat(20_000);
        book.table("T", &["t"], 1, |_, out| out.push(Cell::from(long.as_str())))
            .unwrap();
        let (out, cut) = written(book);
        assert_eq!(cut, 1);
        let sheet = part(&out, "xl/worksheets/sheet1.xml");
        // (Whole characters: of two units each.)
        assert_eq!(sheet.matches('\u{1F600}').count(), MOST_TEXT / 2);
    }

    #[test]
    fn names_excel_takes() {
        let mut book = Workbook::new(Cursor::new(Vec::new()));
        for name in [
            "a/b:c",
            "A/B:C",
            "",
            "history",
            &"x".repeat(40),
            &"x".repeat(41),
        ] {
            book.table(name, &["n"], 0, |_, _| {}).unwrap();
        }
        assert_eq!(
            book.names,
            [
                "a_b_c".to_string(),
                "A_B_C (2)".into(),
                "Sheet".into(),
                "history (2)".into(),
                "x".repeat(31),
                format!("{} (2)", "x".repeat(27)),
            ]
        );
        // (With none, one that is empty.)
        let (out, _) = written(Workbook::new(Cursor::new(Vec::new())));
        assert!(part(&out, "xl/worksheets/sheet1.xml").contains("<sheetData><row></row>"));
    }

    #[test]
    fn columns_names() {
        let all = [0, 25, 26, 51, 52, 701, 702, MOST_COLUMNS - 1].map(letters);
        assert_eq!(all, ["A", "Z", "AA", "AZ", "BA", "ZZ", "AAA", "XFD"]);
    }
}
