//! Line-number programs (`.debug_line`, DWARF 2 to 5): the header's
//! directories and files, and the rows the program produces.

use alloc::string::String;
use alloc::vec::Vec;

use crate::consts::{DW_LNCT_DIRECTORY_INDEX, DW_LNCT_MD5, DW_LNCT_PATH};
use crate::*;
use crate::{Reader, Sections};

/// A file of the program's file table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileEntry<'d> {
    pub name: &'d [u8],
    pub directory: u64,
    /// The MD5 sum of its contents, if the table has them (DWARF 5).
    pub md5: Option<[u8; 16]>,
}

/// One row of the line table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub address: u64,
    pub line: u64,
    pub column: u64,
    /// An index into [`LineProgram::files`].
    pub file: u64,
    pub is_stmt: bool,
    pub end_sequence: bool,
    /// The row's sequence was set to address 0: code the linker discarded.
    pub discarded: bool,
    /// `DW_LNE_set_discriminator`'s value (0 unless set for this row).
    pub discriminator: u64,
    /// `DW_LNS_set_prologue_end` and `DW_LNS_set_epilogue_begin`.
    pub prologue_end: bool,
    pub epilogue_begin: bool,
}

/// A line-number program: its header and the rows it produces.
#[derive(Clone, Debug)]
pub struct LineProgram<'d> {
    pub version: u16,
    pub directories: Vec<&'d [u8]>,
    /// The file table. In DWARF 2-4, entry 0 is a placeholder (files are
    /// numbered from 1); in DWARF 5 it is the primary source file.
    pub files: Vec<FileEntry<'d>>,
    pub rows: Vec<Row>,
}

/// Whether `p` is an absolute path, POSIX or Windows (`/`, `\`, `C:`).
fn is_absolute(p: &[u8]) -> bool {
    p.first().is_some_and(|&c| c == b'/' || c == b'\\') || p.get(1) == Some(&b':')
}

/// `dir` and `name` joined, by the separator `dir` uses.
fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        return String::from(name);
    }
    if name.is_empty() {
        return String::from(dir);
    }
    let windows =
        !dir.contains('/') && (dir.contains('\\') || dir.as_bytes().get(1) == Some(&b':'));
    let sep = if windows { '\\' } else { '/' };
    let mut out = String::from(dir);
    if !out.ends_with(['/', '\\']) {
        out.push(sep);
    }
    out.push_str(name);
    out
}

impl LineProgram<'_> {
    /// A file's path, as DWARF resolves it: its name in its directory, the
    /// directory in the compilation directory when it is relative (DWARF
    /// 5's directory 0; before 5, the unit's `comp_dir`).
    pub fn path(&self, index: u64, comp_dir: &[u8]) -> Option<String> {
        let f = self.files.get(usize::try_from(index).ok()?)?;
        let lossy = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        if is_absolute(f.name) {
            return Some(lossy(f.name));
        }
        let v5 = self.version >= 5;
        let dir: &[u8] = if !v5 && f.directory == 0 {
            comp_dir
        } else {
            self.directories
                .get(usize::try_from(f.directory).ok()?)
                .copied()
                .unwrap_or(b"")
        };
        let mut dir = lossy(dir);
        if !is_absolute(dir.as_bytes()) {
            let base: &[u8] = match (v5, f.directory) {
                (true, 0) => b"",
                (true, _) => self.directories.first().copied().unwrap_or(b""),
                (false, 0) => b"",
                (false, _) => comp_dir,
            };
            dir = join(&lossy(base), &dir);
        }
        Some(join(&dir, &lossy(f.name)))
    }
    /// A file's name as bloaty spells it: its directory, `/`, and its name
    /// (an absolute name alone).
    pub fn file_name(&self, index: u64) -> Option<String> {
        let f = self.files.get(usize::try_from(index).ok()?)?;
        let name = String::from_utf8_lossy(f.name);
        if name.starts_with('/') || name.as_bytes().get(1) == Some(&b':') {
            return Some(name.into_owned());
        }
        let dir = self
            .directories
            .get(usize::try_from(f.directory).ok()?)
            .copied()
            .unwrap_or(b"");
        let mut out = String::from_utf8_lossy(dir).into_owned();
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(&name);
        Some(out)
    }
}

/// A header field of the form `form` (DWARF 5 entry formats).
fn header_value<'d>(
    r: &mut Reader<'d>,
    s: &Sections<'d>,
    form: u16,
    dwarf64: bool,
) -> Option<HeaderValue<'d>> {
    let w = if dwarf64 { 8 } else { 4 };
    Some(match form {
        DW_FORM_STRING => HeaderValue::Str(r.cstr()?),
        DW_FORM_LINE_STRP => {
            let o = r.uint(w)?;
            HeaderValue::Str(Reader::new(s.line_str, usize::try_from(o).ok()?, s.endian).cstr()?)
        }
        DW_FORM_STRP => {
            let o = r.uint(w)?;
            HeaderValue::Str(Reader::new(s.str, usize::try_from(o).ok()?, s.endian).cstr()?)
        }
        DW_FORM_UDATA => HeaderValue::Uint(r.uleb()?),
        DW_FORM_DATA1 => HeaderValue::Uint(r.uint(1)?),
        DW_FORM_DATA2 => HeaderValue::Uint(r.uint(2)?),
        DW_FORM_DATA4 => HeaderValue::Uint(r.uint(4)?),
        DW_FORM_DATA8 => HeaderValue::Uint(r.uint(8)?),
        DW_FORM_DATA16 => HeaderValue::Sum(r.bytes(16)?.try_into().ok()?),
        DW_FORM_BLOCK => {
            let n = r.uleb()?;
            r.bytes(n)?;
            HeaderValue::Other
        }
        _ => return None,
    })
}

enum HeaderValue<'d> {
    Str(&'d [u8]),
    Uint(u64),
    Sum([u8; 16]),
    Other,
}

/// Reads the DWARF 5 directory or file table.
fn entry_table<'d>(
    r: &mut Reader<'d>,
    s: &Sections<'d>,
    dwarf64: bool,
) -> Option<Vec<FileEntry<'d>>> {
    let nformats = r.u8()?;
    let mut formats = Vec::new();
    for _ in 0..nformats {
        let kind = r.uleb()?;
        let form = u16::try_from(r.uleb()?).ok()?;
        formats.push((kind, form));
    }
    let count = r.uleb()?;
    let mut out = Vec::new();
    for _ in 0..count {
        let mut e = FileEntry {
            name: b"",
            directory: 0,
            md5: None,
        };
        // (An entry that reads nothing, with no formats or only forms
        // without data, is malformed: a count alone can't make entries.)
        let at = r.pos;
        for &(kind, form) in &formats {
            match (kind, header_value(r, s, form, dwarf64)?) {
                (DW_LNCT_PATH, HeaderValue::Str(p)) => e.name = p,
                (DW_LNCT_DIRECTORY_INDEX, HeaderValue::Uint(d)) => e.directory = d,
                (DW_LNCT_MD5, HeaderValue::Sum(sum)) => e.md5 = Some(sum),
                _ => {}
            }
        }
        if r.pos == at {
            return None;
        }
        out.push(e);
    }
    Some(out)
}

/// The line-number program at `offset` of `.debug_line`, for a unit of
/// `address_size`. `None` if its header is malformed; a malformed program
/// gives the rows before the damage.
pub fn line_program<'d>(
    s: &Sections<'d>,
    offset: u64,
    address_size: u8,
) -> Option<LineProgram<'d>> {
    read_program(s, offset, address_size, true)
}

/// [`line_program`] without its rows: its header alone is read.
pub fn line_header<'d>(s: &Sections<'d>, offset: u64, address_size: u8) -> Option<LineProgram<'d>> {
    read_program(s, offset, address_size, false)
}

fn read_program<'d>(
    s: &Sections<'d>,
    offset: u64,
    address_size: u8,
    with_rows: bool,
) -> Option<LineProgram<'d>> {
    let mut r = Reader::new(s.line, usize::try_from(offset).ok()?, s.endian);
    let (_, end, dwarf64) = r.initial_length()?;
    r.data = &s.line[..end];
    let version = u16::try_from(r.uint(2)?).ok()?;
    if !(2..=5).contains(&version) {
        return None;
    }
    let mut address_size = address_size;
    if version >= 5 {
        address_size = r.u8()?;
        r.u8()?; // segment selector size
    }
    let header_length = r.offset(dwarf64)?;
    let program = r.pos.checked_add(usize::try_from(header_length).ok()?)?;
    let encoding = Encoding::read(&mut r, version, address_size)?;
    let (directories, files) = if version >= 5 {
        let dirs = entry_table(&mut r, s, dwarf64)?
            .into_iter()
            .map(|e| e.name)
            .collect();
        (dirs, entry_table(&mut r, s, dwarf64)?)
    } else {
        old_tables(&mut r)?
    };
    let mut p = LineProgram {
        version,
        directories,
        files,
        rows: Vec::new(),
    };
    if with_rows {
        r.pos = program;
        run(&mut r, &encoding, &mut p);
    }
    Some(p)
}

/// The directories and files of a program before version 5.
fn old_tables<'d>(r: &mut Reader<'d>) -> Option<(Vec<&'d [u8]>, Vec<FileEntry<'d>>)> {
    // Directory 0 is the compilation directory, unnamed here.
    let mut dirs: Vec<&[u8]> = alloc::vec![b""];
    loop {
        let d = r.cstr()?;
        if d.is_empty() {
            break;
        }
        dirs.push(d);
    }
    let mut files = alloc::vec![FileEntry {
        name: b"",
        directory: 0,
        md5: None,
    }];
    loop {
        let name = r.cstr()?;
        if name.is_empty() {
            break;
        }
        let directory = r.uleb()?;
        r.uleb()?;
        r.uleb()?;
        files.push(FileEntry {
            name,
            directory,
            md5: None,
        });
    }
    Some((dirs, files))
}

/// How a program's opcodes are encoded, by its header.
struct Encoding {
    address_size: u8,
    min_inst: u64,
    max_ops: u64,
    default_is_stmt: bool,
    line_base: i64,
    line_range: u64,
    opcode_base: u8,
    /// How many operands each standard opcode has, from opcode 1.
    opcode_lengths: Vec<u8>,
}

impl Encoding {
    fn read(r: &mut Reader<'_>, version: u16, address_size: u8) -> Option<Self> {
        let min_inst = u64::from(r.u8()?);
        let max_ops = if version >= 4 { u64::from(r.u8()?) } else { 1 };
        let default_is_stmt = r.u8()? != 0;
        let line_base = i64::from(r.u8()? as i8);
        let line_range = u64::from(r.u8()?);
        let opcode_base = r.u8()?;
        if line_range == 0 || max_ops == 0 {
            return None;
        }
        let mut opcode_lengths = Vec::new();
        for _ in 1..opcode_base {
            opcode_lengths.push(r.u8()?);
        }
        Some(Self {
            address_size,
            min_inst,
            max_ops,
            default_is_stmt,
            line_base,
            line_range,
            opcode_base,
            opcode_lengths,
        })
    }

    /// The first row of a sequence.
    fn fresh(&self) -> Row {
        Row {
            address: 0,
            line: 1,
            column: 0,
            file: 1,
            is_stmt: self.default_is_stmt,
            end_sequence: false,
            discarded: false,
            discriminator: 0,
            prologue_end: false,
            epilogue_begin: false,
        }
    }
}

/// The state machine a line program runs on.
struct Machine<'e> {
    encoding: &'e Encoding,
    row: Row,
    op_index: u64,
}

/// Runs a program, adding its rows (and the files it defines) to `p`, to
/// its end or the first opcode that doesn't fit.
fn run<'d>(r: &mut Reader<'d>, encoding: &Encoding, p: &mut LineProgram<'d>) {
    let mut m = Machine {
        encoding,
        row: encoding.fresh(),
        op_index: 0,
    };
    while !r.is_empty() {
        let Some(op) = r.u8() else { break };
        if op >= encoding.opcode_base {
            m.special(op, p);
            continue;
        }
        let done = if op == 0 {
            m.extended(r, p)
        } else {
            m.standard(op, r, p)
        };
        if done.is_none() {
            break;
        }
    }
}

impl Machine<'_> {
    fn advance(&mut self, n: u64) {
        let total = self.op_index.wrapping_add(n);
        self.row.address = self.row.address.wrapping_add(
            self.encoding
                .min_inst
                .wrapping_mul(total / self.encoding.max_ops),
        );
        self.op_index = total % self.encoding.max_ops;
    }

    /// Appends the row, and resets the registers that does.
    fn append(&mut self, p: &mut LineProgram<'_>) {
        p.rows.push(self.row);
        self.row.discriminator = 0;
        self.row.prologue_end = false;
        self.row.epilogue_begin = false;
    }

    /// A special opcode: advances the address and the line at once.
    fn special(&mut self, op: u8, p: &mut LineProgram<'_>) {
        let e = self.encoding;
        let adjusted = u64::from(op - e.opcode_base);
        self.advance(adjusted / e.line_range);
        self.row.line = self
            .row
            .line
            .wrapping_add((e.line_base + (adjusted % e.line_range) as i64) as u64);
        self.append(p);
    }

    /// A standard opcode, or one this version doesn't define. `None` if its
    /// operands run out.
    fn standard(&mut self, op: u8, r: &mut Reader<'_>, p: &mut LineProgram<'_>) -> Option<()> {
        match op {
            1 => self.append(p),
            2 => {
                let n = r.uleb()?;
                self.advance(n);
            }
            3 => self.row.line = self.row.line.wrapping_add(r.sleb()? as u64),
            4 => self.row.file = r.uleb()?,
            5 => self.row.column = r.uleb()?,
            6 => self.row.is_stmt = !self.row.is_stmt,
            7 => {}
            8 => self
                .advance((255 - u64::from(self.encoding.opcode_base)) / self.encoding.line_range),
            9 => {
                self.row.address = self.row.address.wrapping_add(r.uint(2)?);
                self.op_index = 0;
            }
            10 => self.row.prologue_end = true,
            11 => self.row.epilogue_begin = true,
            12 => {
                r.uleb()?;
            }
            _ => {
                // An opcode this version doesn't define: skip its operands.
                let n = self
                    .encoding
                    .opcode_lengths
                    .get(usize::from(op) - 1)
                    .copied()
                    .unwrap_or(0);
                for _ in 0..n {
                    r.uleb()?;
                }
            }
        }
        Some(())
    }

    /// An extended opcode. `None` if it, or what it says its length is,
    /// runs past the program.
    fn extended<'d>(&mut self, r: &mut Reader<'d>, p: &mut LineProgram<'d>) -> Option<()> {
        let len = r.uleb()?;
        let start = r.pos;
        match r.u8()? {
            1 => {
                self.row.end_sequence = true;
                p.rows.push(self.row);
                self.row = Row {
                    discarded: self.row.discarded,
                    ..self.encoding.fresh()
                };
                self.op_index = 0;
            }
            2 => {
                let n = usize::try_from(len)
                    .ok()
                    .and_then(|l| l.checked_sub(1))
                    .unwrap_or(0);
                let n = if n == 0 || n > 8 {
                    usize::from(self.encoding.address_size)
                } else {
                    n
                };
                let address = r.uint(n)?;
                self.row.address = address;
                self.op_index = 0;
                self.row.discarded = address == 0;
            }
            3 => {
                let (name, directory) = (r.cstr()?, r.uleb()?);
                r.uleb()?;
                r.uleb()?;
                p.files.push(FileEntry {
                    name,
                    directory,
                    md5: None,
                });
            }
            4 => self.row.discriminator = r.uleb()?,
            _ => {}
        }
        // Whatever the extended opcode read, it is `len` bytes long.
        r.pos = start
            .checked_add(usize::try_from(len).unwrap_or(usize::MAX))
            .filter(|&end| end <= r.data.len())?;
        Some(())
    }
}
