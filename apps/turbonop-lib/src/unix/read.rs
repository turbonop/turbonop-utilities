//! Reading an existing archive as each tool reads it (F63 to F65, C40,
//! C56, C65): which members it sees, with which names, and where it stops
//! or fails.
//!
//! **GNU `ar`** reads the whole member list first: a damaged header (its
//! terminator, a size that isn't decimal), a long name past `//`, or an
//! index that counts more symbols than it holds is an error before
//! anything is listed; a header cut short, or one past the end, is the
//! end of the archive. A name in a header is read up to its first `/`.
//!
//! **`llvm-ar`** follows `llvm/lib/Object/Archive.cpp` of LLVM 24
//! (llvm-project `c74b358f44c3`): the archive's tables and first member
//! are checked when it's opened (`Archive::Archive`), then each member as
//! it is reached (`Child::getNext`, `getName`): a damaged one is an error
//! after the members before it are listed.

use crate::bytes::{text, trim_trailing_spaces};
use std::sync::Arc;

use turbonop_archive::table_name::{
    BSD_SYMBOL_TABLE, BSD_SYMBOL_TABLE_64, EC_SYMBOLS, LONG_NAMES, SYMBOL_TABLE, SYMBOL_TABLE_64,
    XFG_HASH_MAP,
};
use turbonop_archive::unix::Dialect;
use turbonop_archive::{HEADER_LEN, HEADER_SIZE, MAGIC, THIN_MAGIC, header};
use turbonop_mmap::Mmap;

/// A member as a tool reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// Its name, as the tool reads it.
    pub name: String,
    /// Its header's offset.
    pub header: u64,
    /// Its data's offset (after a BSD name).
    pub data_offset: u64,
    /// Its data's size (a thin member's: its file's).
    pub size: u64,
    /// The header's date, owner, group, and mode fields, trimmed.
    pub date: String,
    pub uid: String,
    pub gid: String,
    pub mode: String,
    /// A GNU thin archive's member of a regular archive: its header's
    /// offset there.
    pub origin: Option<u64>,
}

/// An archive as a tool read it.
#[derive(Debug)]
pub struct Archive {
    /// Its bytes.
    pub map: Arc<Mmap>,
    pub thin: bool,
    /// Its kind (`llvm-ar`'s `Archive::kind`; GNU's reader says GNU but for
    /// BSD names).
    pub dialect: Dialect,
    /// Whether it has an index.
    pub has_index: bool,
    /// Its members (the tables left out).
    pub members: Vec<Member>,
    /// The error the tool stops at, after `members` (`llvm-ar`).
    pub error: Option<String>,
}

impl Archive {
    /// Where a member's data is in the archive (nowhere for a thin one's;
    /// cut short where the archive is).
    fn data_range(&self, m: &Member) -> std::ops::Range<usize> {
        if self.thin {
            return 0..0;
        }
        let len = self.map.as_slice().len();
        let start = usize::try_from(m.data_offset)
            .unwrap_or(usize::MAX)
            .min(len);
        let end = usize::try_from(m.data_offset.saturating_add(m.size))
            .unwrap_or(usize::MAX)
            .min(len);
        start..end
    }

    /// A member's data in the archive (none for a thin one's; cut short
    /// where the archive is).
    pub fn data(&self, m: &Member) -> &[u8] {
        self.map
            .as_slice()
            .get(self.data_range(m))
            .unwrap_or_default()
    }

    /// Where a member's data starts in the archive, and its length (as
    /// [`Archive::data`] gives it; 0 and 0 for none).
    pub fn range(&self, m: &Member) -> (usize, usize) {
        let r = self.data_range(m);
        (if r.is_empty() { 0 } else { r.start }, r.len())
    }
}

/// Why a tool can't read a file as an archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not an archive (`llvm-ar`: "file too small to be an archive").
    NotArchive,
    /// Damaged (`llvm-ar`'s message).
    Malformed(String),
}

fn decimal(b: &[u8]) -> Option<u64> {
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(b).ok()?.parse().ok()
}

/// The leading digits of `b`, as C's `atoi` reads them (none: 0).
fn leading_decimal(b: &[u8]) -> u64 {
    b.iter()
        .take_while(|c| c.is_ascii_digit())
        .fold(0u64, |a, &c| {
            a.saturating_mul(10).saturating_add(u64::from(c - b'0'))
        })
}

/// Reads `map` as GNU `ar` does.
pub fn gnu(map: Arc<Mmap>) -> Result<Archive, Refusal> {
    let d = map.as_slice();
    let thin = if d.starts_with(MAGIC) {
        false
    } else if d.starts_with(THIN_MAGIC) {
        true
    } else {
        return Err(Refusal::NotArchive);
    };
    let bad = || Refusal::Malformed(String::new());
    let mut pos = MAGIC.len();
    let mut long: &[u8] = &[];
    let mut members = Vec::new();
    let mut has_index = false;
    let mut bsd = false;
    let mut first = true;
    while let Some(h) = d.get(pos..pos.saturating_add(HEADER_LEN)) {
        if &h[header::TERMINATOR] != header::TERMINATOR_TEXT {
            return Err(bad());
        }
        let size = decimal(trim_trailing_spaces(&h[header::SIZE])).ok_or_else(bad)?;
        let field = trim_trailing_spaces(&h[header::NAME]);
        let body = pos + HEADER_LEN;
        let data_end = body as u64 + size;
        let mut data_offset = body as u64;
        let mut data_size = size;
        let mut origin = None;
        let mut table = false;
        let name: Vec<u8> = match field {
            SYMBOL_TABLE | SYMBOL_TABLE_64 if first || has_index => {
                table = true;
                // The count must fit the table.
                let w = if field == SYMBOL_TABLE { 4 } else { 8 };
                let t = d.get(body..).unwrap_or(&[]);
                let t = &t[..t.len().min(usize::try_from(size).unwrap_or(usize::MAX))];
                let count = t
                    .get(..w)
                    .map_or(0, |b| b.iter().fold(0u64, |a, &x| (a << 8) | u64::from(x)));
                if (w as u64).saturating_add(count.saturating_mul(w as u64)) > size {
                    return Err(bad());
                }
                has_index = true;
                Vec::new()
            }
            LONG_NAMES => {
                table = true;
                let e = usize::try_from(data_end).unwrap_or(usize::MAX).min(d.len());
                long = &d[body.min(d.len())..e];
                Vec::new()
            }
            [b'#', b'1', b'/', digits @ ..] if decimal(digits).is_some() => {
                bsd = true;
                let n = decimal(digits).unwrap_or(0);
                let e = body.saturating_add(usize::try_from(n).unwrap_or(usize::MAX));
                let raw = d.get(body..e.min(d.len())).unwrap_or(&[]);
                data_offset += n;
                data_size = size.saturating_sub(n);
                raw[..raw.iter().position(|&c| c == 0).unwrap_or(raw.len())].to_vec()
            }
            [b'/', rest @ ..] if rest.first().is_some_and(u8::is_ascii_digit) => {
                let at = usize::try_from(leading_decimal(rest)).unwrap_or(usize::MAX);
                if thin && let Some(colon) = rest.iter().position(|&c| c == b':') {
                    origin = Some(leading_decimal(&rest[colon + 1..]));
                }
                if at >= long.len() {
                    return Err(bad());
                }
                let entry = &long[at..];
                let entry = &entry[..entry
                    .iter()
                    .position(|&c| c == b'\n')
                    .unwrap_or(entry.len())];
                entry.strip_suffix(b"/").unwrap_or(entry).to_vec()
            }
            _ => {
                let raw = &h[header::NAME];
                match raw.iter().position(|&c| c == b'/') {
                    Some(p) => raw[..p].to_vec(),
                    None => trim_trailing_spaces(raw).to_vec(),
                }
            }
        };
        first = false;
        if !table {
            members.push(Member {
                name: text(&name),
                header: pos as u64,
                data_offset,
                size: data_size,
                date: text(trim_trailing_spaces(&h[header::DATE])),
                uid: text(trim_trailing_spaces(&h[header::UID])),
                gid: text(trim_trailing_spaces(&h[header::GID])),
                mode: text(trim_trailing_spaces(&h[header::MODE])),
                origin,
            });
        }
        if data_end > d.len() as u64 && !(thin && !table) {
            break;
        }
        pos = if thin && !table {
            body
        } else {
            usize::try_from(data_end + (data_end & 1)).unwrap_or(usize::MAX)
        };
    }
    Ok(Archive {
        map,
        thin,
        dialect: if bsd { Dialect::Bsd } else { Dialect::Gnu },
        has_index,
        members,
        error: None,
    })
}

/// `llvm-ar`'s archive kinds that matter here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Gnu,
    Gnu64,
    Bsd,
    Darwin64,
    Coff,
}

/// A child, as `Archive::Child` holds it.
struct Child {
    header: usize,
    /// Its data's size (the header's, a BSD name included).
    raw_size: u64,
    /// Where its data starts after the header (60, or 60 and a BSD name).
    start_of_file: u64,
}

/// The malformed archive message `llvm-ar` prints.
fn malformed(m: &str) -> String {
    format!("truncated or malformed archive ({m})")
}

/// `llvm-ar`'s reader of one archive's bytes.
struct Reader<'d> {
    data: &'d [u8],
    thin: bool,
    kind: Kind,
    strings: &'d [u8],
}

impl<'d> Reader<'d> {
    /// The raw name (`getRawName`): up to a space after a name starting
    /// `/` or `#` (or in BSD kinds), else up to a `/`.
    fn raw_name(&self, h: &[u8], at: usize) -> Result<Vec<u8>, String> {
        let name = &h[header::NAME];
        let end = if matches!(self.kind, Kind::Bsd | Kind::Darwin64) {
            if name[0] == b' ' {
                return Err(malformed(&format!(
                    "name contains a leading space for archive member header at offset {at}"
                )));
            }
            b' '
        } else if name[0] == b'/' || name[0] == b'#' {
            b' '
        } else {
            b'/'
        };
        let e = name
            .iter()
            .position(|&c| c == end)
            .unwrap_or(header::len(header::NAME));
        Ok(name[..e.max(1)].to_vec())
    }

    /// The child whose header is at `at` (`Child::Child`).
    fn child(&self, at: usize) -> Result<Child, String> {
        let rest = self.data.len() - at.min(self.data.len());
        let Some(h) = self.data.get(at..at + HEADER_LEN) else {
            let name = self
                .data
                .get(at..at + header::len(header::NAME))
                .and_then(|h| self.raw_name(h, at).ok());
            return Err(malformed(&match name {
                Some(n) if rest >= header::len(header::NAME) => format!(
                    "remaining size of archive too small for next archive member header for {}",
                    text(&n)
                ),
                _ => format!(
                    "remaining size of archive too small for next archive member header at offset {at}"
                ),
            }));
        };
        if &h[header::TERMINATOR] != header::TERMINATOR_TEXT {
            let mut shown = String::new();
            for &c in &h[header::TERMINATOR] {
                match c {
                    b'\n' => shown.push_str("\\n"),
                    b'\\' => shown.push_str("\\\\"),
                    b'"' => shown.push_str("\\\""),
                    b' ' => shown.push(' '),
                    c if c.is_ascii_graphic() => shown.push(char::from(c)),
                    _ => shown.push_str(&format!("\\{c:02X}")),
                }
            }
            return Err(malformed(&format!(
                "terminator characters in archive member \"{shown}\" not the correct \"`\\n\" values for the archive member header at offset {at}"
            )));
        }
        let raw = self.raw_name(h, at)?;
        let size_field = trim_trailing_spaces(&h[header::SIZE]);
        let raw_size = decimal(size_field).ok_or_else(|| {
            malformed(&format!(
                "characters in size field in archive member header are not all decimal numbers: '{}' for the archive member header at offset {at}",
                text(size_field)
            ))
        })?;
        let mut start_of_file = HEADER_SIZE;
        if let Some(digits) = raw.strip_prefix(b"#1/") {
            let digits = trim_trailing_spaces(digits);
            let n = decimal(digits).ok_or_else(|| {
                malformed(&format!(
                    "long name length characters after the #1/ are not all decimal numbers: '{}' for archive member header at offset {at}",
                    text(digits)
                ))
            })?;
            start_of_file += n;
        }
        Ok(Child {
            header: at,
            raw_size,
            start_of_file,
        })
    }

    fn is_thin_member(&self, c: &Child) -> bool {
        let raw = self.raw_name_of(c).unwrap_or_default();
        self.thin && raw != SYMBOL_TABLE && raw != LONG_NAMES && raw != SYMBOL_TABLE_64
    }

    /// The child after `c` (`Child::getNext`): `None` at the end.
    fn next(&self, c: &Child) -> Result<Option<Child>, String> {
        let mut size = HEADER_SIZE;
        if !self.is_thin_member(c) {
            size += c.raw_size;
        }
        let next = c.header as u64 + size + (size & 1);
        if next == self.data.len() as u64 {
            return Ok(None);
        }
        if next > self.data.len() as u64 {
            let name = self
                .name(c)
                .unwrap_or_else(|_| format!("at offset {}", c.header));
            return Err(malformed(&format!(
                "offset to next archive member (0x{next:X}) past the end of the archive (size 0x{:X}) after member {name}",
                self.data.len()
            )));
        }
        self.child(usize::try_from(next).unwrap_or(usize::MAX))
            .map(Some)
    }

    /// A child's name (`Child::getName`).
    fn name(&self, c: &Child) -> Result<String, String> {
        let at = c.header;
        let raw = self.raw_name_of(c)?;
        if raw[0] == b'/' {
            if raw.len() == 1 || raw == LONG_NAMES || raw == XFG_HASH_MAP || raw == EC_SYMBOLS {
                return Ok(text(&raw));
            }
            let digits = trim_trailing_spaces(&raw[1..]);
            let offset = decimal(digits).ok_or_else(|| {
                malformed(&format!(
                    "long name offset characters after the '/' are not all decimal numbers: '{}' for archive member header at offset {at}",
                    text(digits)
                ))
            })?;
            let offset = usize::try_from(offset).unwrap_or(usize::MAX);
            if offset >= self.strings.len() {
                return Err(malformed(&format!(
                    "long name offset {offset} past the end of the string table for archive member header at offset {at}"
                )));
            }
            if matches!(self.kind, Kind::Gnu | Kind::Gnu64) {
                let rest = &self.strings[offset..];
                let end = rest.iter().position(|&b| b == b'\n');
                return match end {
                    Some(e) if offset + e >= 1 && self.strings[offset + e - 1] == b'/' => {
                        Ok(text(&rest[..e.saturating_sub(1)]))
                    }
                    _ => Err(malformed(&format!(
                        "string table at long name offset {offset} not terminated"
                    ))),
                };
            }
            let rest = &self.strings[offset..];
            return Ok(text(
                &rest[..rest.iter().position(|&b| b == 0).unwrap_or(rest.len())],
            ));
        }
        if let Some(digits) = raw.strip_prefix(b"#1/") {
            let n = decimal(trim_trailing_spaces(digits)).unwrap_or(0);
            if n > c.raw_size {
                return Err(malformed(&format!(
                    "long name length: {n} extends past the end of the member or archive for archive member header at offset {at}"
                )));
            }
            // (Cut short where the archive ends: a length past the address
            // space's end is no overflow.)
            let start = at.saturating_add(HEADER_LEN);
            let end = start
                .saturating_add(usize::try_from(n).unwrap_or(usize::MAX))
                .min(self.data.len());
            let name = self.data.get(start..end).unwrap_or_default();
            let name = &name[..name.iter().rposition(|&b| b != 0).map_or(0, |p| p + 1)];
            return Ok(text(name));
        }
        if raw.last() != Some(&b'/') {
            return Ok(text(trim_trailing_spaces(&raw)));
        }
        Ok(text(&raw[..raw.len() - 1]))
    }

    fn child_data(&self, c: &Child) -> (usize, usize) {
        // (Past the address space's end: no overflow, and nothing there.)
        let s = usize::try_from(c.start_of_file)
            .map_or(usize::MAX, |start| c.header.saturating_add(start));
        let len = c.raw_size.saturating_sub(c.start_of_file - HEADER_SIZE);
        (s, usize::try_from(len).unwrap_or(usize::MAX))
    }

    /// A child's header (a child is made only where its header fits).
    fn header_of(&self, c: &Child) -> &'d [u8] {
        &self.data[c.header..c.header + HEADER_LEN]
    }

    /// A child's raw name ([`raw_name`](Self::raw_name)).
    fn raw_name_of(&self, c: &Child) -> Result<Vec<u8>, String> {
        self.raw_name(self.header_of(c), c.header)
    }

    /// The bytes of a child's data that are in the archive.
    fn bytes_of(&self, c: &Child) -> &'d [u8] {
        let (s, l) = self.child_data(c);
        let end = self.data.len();
        &self.data[s.min(end)..s.saturating_add(l).min(end)]
    }
}

/// Reads `map` as `llvm-ar` does: refused, or its members up to the error
/// it stops at.
pub fn llvm(map: Arc<Mmap>) -> Result<Archive, Refusal> {
    let d = map.as_slice();
    let thin = if d.starts_with(THIN_MAGIC) {
        true
    } else if d.starts_with(MAGIC) {
        false
    } else {
        return Err(Refusal::NotArchive);
    };
    let mut r = Reader {
        data: d,
        thin,
        kind: Kind::Gnu,
        strings: &[],
    };
    let refuse = Refusal::Malformed;
    let mut has_index = false;
    // The special members (`Archive::Archive`).
    let mut first: Option<Child> = None;
    if d.len() > MAGIC.len() {
        let mut c = r.child(MAGIC.len()).map_err(refuse)?;
        let raw = r.raw_name_of(&c).map_err(refuse)?;
        let step = |r: &Reader<'_>, c: &Child| r.next(c);
        if raw == BSD_SYMBOL_TABLE || raw == BSD_SYMBOL_TABLE_64 {
            r.kind = if raw == BSD_SYMBOL_TABLE {
                Kind::Bsd
            } else {
                Kind::Darwin64
            };
            has_index = true;
            first = step(&r, &c).map_err(refuse)?;
        } else if raw.starts_with(b"#1/") {
            r.kind = Kind::Bsd;
            let name = r.name(&c).map_err(refuse)?;
            if name == "__.SYMDEF SORTED" || name == "__.SYMDEF" {
                has_index = true;
                first = step(&r, &c).map_err(refuse)?;
            } else if name == "__.SYMDEF_64 SORTED" || name == "__.SYMDEF_64" {
                r.kind = Kind::Darwin64;
                has_index = true;
                first = step(&r, &c).map_err(refuse)?;
            } else {
                first = Some(c);
            }
        } else {
            let mut raw = raw;
            let mut wide = false;
            let mut have = Some(());
            if raw == SYMBOL_TABLE || raw == SYMBOL_TABLE_64 {
                has_index = true;
                wide = raw == SYMBOL_TABLE_64;
                match step(&r, &c).map_err(refuse)? {
                    Some(n) => {
                        raw = r.raw_name_of(&n).map_err(refuse)?;
                        c = n;
                    }
                    None => have = None,
                }
            }
            if have.is_some() {
                if raw == LONG_NAMES {
                    r.kind = if wide { Kind::Gnu64 } else { Kind::Gnu };
                    r.strings = r.bytes_of(&c);
                    first = step(&r, &c).map_err(refuse)?;
                } else if raw[0] != b'/' {
                    r.kind = if wide { Kind::Gnu64 } else { Kind::Gnu };
                    first = Some(c);
                } else if raw != SYMBOL_TABLE {
                    return Err(Refusal::Malformed(
                        "Invalid data was encountered while parsing the file".into(),
                    ));
                } else {
                    r.kind = Kind::Coff;
                    match step(&r, &c).map_err(refuse)? {
                        None => {}
                        Some(mut n) => {
                            let mut raw = r.raw_name_of(&n).map_err(refuse)?;
                            let mut end = false;
                            if raw == LONG_NAMES {
                                r.strings = r.bytes_of(&n);
                                match step(&r, &n).map_err(refuse)? {
                                    Some(m) => {
                                        raw = r.raw_name_of(&m).map_err(refuse)?;
                                        n = m;
                                    }
                                    None => end = true,
                                }
                            }
                            if !end && raw == EC_SYMBOLS {
                                match step(&r, &n).map_err(refuse)? {
                                    Some(m) => n = m,
                                    None => end = true,
                                }
                            }
                            if !end {
                                first = Some(n);
                            }
                        }
                    }
                }
            }
        }
    }
    let mut members = Vec::new();
    let mut error = None;
    let mut at = first;
    while let Some(c) = at {
        let name = match r.name(&c) {
            Ok(n) => n,
            Err(e) => {
                error = Some(e);
                break;
            }
        };
        let h = r.header_of(&c);
        let (s, l) = r.child_data(&c);
        let thin_member = r.is_thin_member(&c);
        members.push(Member {
            name,
            header: c.header as u64,
            data_offset: s as u64,
            size: if thin_member { c.raw_size } else { l as u64 },
            date: text(trim_trailing_spaces(&h[header::DATE])),
            uid: text(trim_trailing_spaces(&h[header::UID])),
            gid: text(trim_trailing_spaces(&h[header::GID])),
            mode: text(trim_trailing_spaces(&h[header::MODE])),
            origin: None,
        });
        match r.next(&c) {
            Ok(n) => at = n,
            Err(e) => {
                error = Some(e);
                break;
            }
        }
    }
    let dialect = match r.kind {
        Kind::Gnu | Kind::Gnu64 => Dialect::Gnu,
        Kind::Bsd => Dialect::Bsd,
        Kind::Darwin64 => Dialect::Darwin,
        Kind::Coff => Dialect::Coff,
    };
    Ok(Archive {
        map,
        thin,
        dialect,
        has_index,
        members,
        error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn archive(bytes: &[u8]) -> Arc<Mmap> {
        Arc::new(Mmap::from(bytes.to_vec()))
    }

    fn header(name: &str, size: usize) -> Vec<u8> {
        format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 0, 0, 0, 644).into_bytes()
    }

    /// Two members, the second with a long name.
    fn base() -> Vec<u8> {
        let mut d = b"!<arch>\n".to_vec();
        let long = b"a_long_member_name.txt/\n";
        d.extend_from_slice(&format!("{:<48}{:<10}`\n", "//", long.len()).into_bytes());
        d.extend_from_slice(long);
        d.extend_from_slice(&header("t.txt/", 3));
        d.extend_from_slice(b"abc\n");
        d.extend_from_slice(&header("/0", 5));
        d.extend_from_slice(b"hello\n");
        d
    }

    fn names(a: &Archive) -> Vec<&str> {
        a.members.iter().map(|m| m.name.as_str()).collect()
    }

    /// E26's cases (F63 to F65).
    #[test]
    fn readers() {
        let b = base();
        let g = gnu(archive(&b)).unwrap();
        assert_eq!(names(&g), ["t.txt", "a_long_member_name.txt"]);
        let l = llvm(archive(&b)).unwrap();
        assert_eq!(
            (names(&l), l.error.is_none()),
            (vec!["t.txt", "a_long_member_name.txt"], true)
        );
        // Trailing garbage.
        let mut t = b.clone();
        t.extend_from_slice(b"garbage");
        assert!(gnu(archive(&t)).unwrap().members.len() == 2);
        assert!(llvm(archive(&t)).unwrap().error.is_some());
        // A missing odd padding byte.
        let lm = b.len() - 66;
        let mut m = b[..lm - 1].to_vec();
        m.extend_from_slice(&b[lm..]);
        assert!(gnu(archive(&m)).is_err());
        let l = llvm(archive(&m)).unwrap();
        assert_eq!((names(&l), l.error.is_some()), (vec!["t.txt"], true));
        // A long name offset that isn't decimal: GNU reads its digits.
        let mut x = b.clone();
        x[lm..lm + 16].copy_from_slice(b"/9x9            ");
        assert_eq!(
            names(&gnu(archive(&x)).unwrap()),
            ["t.txt", "mber_name.txt"]
        );
        assert!(llvm(archive(&x)).unwrap().error.is_some());
        assert_eq!(gnu(archive(b"junk")).unwrap_err(), Refusal::NotArchive);
        assert!(gnu(archive(b"!<arch>\n")).unwrap().members.is_empty());
        for cut in 0..b.len() {
            let _ = gnu(archive(&b[..cut]));
            let _ = llvm(archive(&b[..cut]));
        }
    }

    /// An archive of one member with a BSD name `#1/<length>` and the
    /// largest size the header holds.
    fn bsd_named(length: &str) -> Vec<u8> {
        let mut d = MAGIC.to_vec();
        d.extend_from_slice(
            format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                format!("#1/{length}"),
                0,
                0,
                0,
                644,
                header::MAX_SIZE
            )
            .as_bytes(),
        );
        d.extend_from_slice(b"name\0\0\0\0data");
        d
    }

    /// A BSD name's length that reaches past the end of a 32-bit address
    /// space is read to the archive's end, not an overflow.
    #[test]
    fn bsd_name_past_the_address_space() {
        let a = llvm(archive(&bsd_named("4294967290"))).unwrap();
        assert_eq!(names(&a), ["name\0\0\0\0data"]);
        let a = gnu(archive(&bsd_named("4294967290"))).unwrap();
        assert_eq!(names(&a), ["name"]);
    }

    /// A thin archive's member has no data in the archive: its range is
    /// empty, not an overflow.
    #[test]
    fn thin_member_range() {
        let mut d = THIN_MAGIC.to_vec();
        d.extend_from_slice(&header("a.o/", 3));
        let a = gnu(archive(&d)).unwrap();
        assert_eq!(names(&a), ["a.o"]);
        assert_eq!(a.range(&a.members[0]), (0, 0));
        assert!(a.data(&a.members[0]).is_empty());
    }

    /// A BSD name's length that puts the member's data past the end of a
    /// 32-bit address space gives no data, not an overflow.
    #[test]
    fn bsd_data_past_the_address_space() {
        let a = llvm(archive(&bsd_named("4294967230"))).unwrap();
        assert_eq!(a.members.len(), 1);
        assert!(a.data(&a.members[0]).is_empty());
    }
}
