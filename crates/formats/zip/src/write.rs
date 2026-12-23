//! Writing an archive: entries deflated in pieces, on every core, each
//! piece's end on a byte boundary so that they join into one stream.
//!
//! ZIP64 isn't written: an entry of 4 GiB or more (inflated or deflated),
//! an archive of that size, or 65,535 entries is an error, and what was
//! written is no archive.

use std::io::{Error, ErrorKind, Result, Seek, SeekFrom, Write};

use miniz_oxide::deflate::core::{
    CompressorOxide, TDEFLFlush, TDEFLStatus, compress_to_output, create_comp_flags_from_zip_params,
};
use turbonop_core::crc32;

/// How much of an entry is deflated at once, by one thread.
const PIECE: usize = 1 << 20;
/// The last block of a deflated stream: empty (a fixed block's end alone).
const LAST_BLOCK: [u8; 2] = [3, 0];
/// The names' flag: UTF-8.
const UTF8: u16 = 1 << 11;
/// The version needed to extract: 2.0, deflate's.
const VERSION: u16 = 20;
/// 1 January 1980, MS-DOS's first day: an archive of the same contents is
/// the same, whenever it's written.
const DATE: u16 = (1 << 5) | 1;

/// An archive being written.
#[derive(Debug)]
pub struct Writer<W> {
    out: W,
    at: u64,
    central: Vec<u8>,
    entries: u16,
}

/// An entry being written: what it holds, given in parts. It isn't in the
/// archive until [`EntryWriter::finish`].
#[derive(Debug)]
pub struct EntryWriter<'w, W> {
    archive: &'w mut Writer<W>,
    name: String,
    header: u64,
    pending: Vec<u8>,
    register: u32,
    inflated: u64,
    deflated: u64,
}

fn too_large(what: &str) -> Error {
    Error::new(
        ErrorKind::FileTooLarge,
        format!("{what} is too large for a ZIP archive without ZIP64"),
    )
}

fn field(n: u64, what: &str) -> Result<u32> {
    // (All ones means "see ZIP64's".)
    match u32::try_from(n) {
        Ok(n) if n != u32::MAX => Ok(n),
        _ => Err(too_large(what)),
    }
}

/// `data` deflated, all of it, ending on a byte boundary with more to come.
fn deflated(data: &[u8]) -> Vec<u8> {
    let flags = create_comp_flags_from_zip_params(6, -15, 0);
    let mut state = Box::new(CompressorOxide::new(flags));
    let mut out = Vec::with_capacity(data.len() / 4 + 64);
    let (status, taken) = compress_to_output(&mut state, data, TDEFLFlush::Sync, |b| {
        out.extend_from_slice(b);
        true
    });
    debug_assert!(status == TDEFLStatus::Okay && taken == data.len());
    out
}

impl<W: Write + Seek> Writer<W> {
    /// An archive to be written to `out`, from where it is.
    pub fn new(out: W) -> Self {
        Self {
            out,
            at: 0,
            central: Vec::new(),
            entries: 0,
        }
    }

    fn put(&mut self, data: &[u8]) -> Result<()> {
        self.out.write_all(data)?;
        self.at += data.len() as u64;
        Ok(())
    }

    /// Begins an entry named `name`.
    ///
    /// # Errors
    ///
    /// If it can't be written, or the archive is too large.
    pub fn entry(&mut self, name: &str) -> Result<EntryWriter<'_, W>> {
        let header = self.at;
        field(header, "the archive")?;
        if name.len() > usize::from(u16::MAX) || self.entries == u16::MAX - 1 {
            return Err(too_large("the archive's directory"));
        }
        // (Its sizes and CRC-32 once they are known.)
        self.put(&local_header(name, 0, 0, 0))?;
        Ok(EntryWriter {
            archive: self,
            name: name.to_string(),
            header,
            pending: Vec::new(),
            register: !0,
            inflated: 0,
            deflated: 0,
        })
    }

    /// Writes the archive's directory, and gives back what it was written
    /// to.
    ///
    /// # Errors
    ///
    /// If it can't be written, or the archive is too large.
    pub fn finish(mut self) -> Result<W> {
        let start = field(self.at, "the archive")?;
        let central = std::mem::take(&mut self.central);
        self.put(&central)?;
        let size = field(central.len() as u64, "the archive's directory")?;
        let mut end = Vec::with_capacity(crate::END_OF_CENTRAL_DIRECTORY_SIZE);
        end.extend(crate::END_OF_CENTRAL_DIRECTORY_SIGNATURE.to_le_bytes());
        end.extend([0; 4]);
        end.extend(self.entries.to_le_bytes());
        end.extend(self.entries.to_le_bytes());
        end.extend(size.to_le_bytes());
        end.extend(start.to_le_bytes());
        end.extend([0; 2]);
        self.put(&end)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

/// What a local header and a central directory's have alike: from the
/// version needed to the name's length.
fn common(name: &str, crc: u32, deflated: u32, inflated: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(26);
    for half in [VERSION, UTF8, 8, 0, DATE] {
        out.extend(half.to_le_bytes());
    }
    for word in [crc, deflated, inflated] {
        out.extend(word.to_le_bytes());
    }
    // (Its length fits: `entry` saw to it.)
    out.extend(u16::try_from(name.len()).unwrap_or(0).to_le_bytes());
    out
}

fn local_header(name: &str, crc: u32, deflated: u32, inflated: u32) -> Vec<u8> {
    let mut out = crate::LOCAL_HEADER_SIGNATURE.to_le_bytes().to_vec();
    out.extend(common(name, crc, deflated, inflated));
    out.extend([0; 2]);
    out.extend(name.as_bytes());
    out
}

impl<W: Write + Seek> EntryWriter<'_, W> {
    /// Adds `data` to it.
    ///
    /// # Errors
    ///
    /// If it can't be written.
    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        self.pending.extend_from_slice(data);
        if self.pending.len() >= PIECE * turbonop_par::threads().max(1) {
            self.deflate()?;
        }
        Ok(())
    }

    fn deflate(&mut self) -> Result<()> {
        let pending = std::mem::take(&mut self.pending);
        let pieces: Vec<&[u8]> = pending.chunks(PIECE).collect();
        let done = turbonop_par::map(&pieces, 1, |p| (deflated(p), crc32::update(0, p)));
        for (piece, (out, crc)) in pieces.iter().zip(done) {
            self.register = crc32::combine(self.register, crc, piece.len() as u64);
            self.inflated += piece.len() as u64;
            self.put(&out)?;
        }
        self.pending = pending;
        self.pending.clear();
        Ok(())
    }

    fn put(&mut self, data: &[u8]) -> Result<()> {
        self.deflated += data.len() as u64;
        self.archive.put(data)
    }

    /// Ends it: it is in the archive.
    ///
    /// # Errors
    ///
    /// If it can't be written, or it is too large.
    pub fn finish(mut self) -> Result<()> {
        self.deflate()?;
        self.put(&LAST_BLOCK)?;
        let crc = !self.register;
        let deflated = field(self.deflated, &self.name)?;
        let inflated = field(self.inflated, &self.name)?;
        let offset = field(self.header, "the archive")?;
        let archive = self.archive;
        // Its header, now that what it says is known.
        let back = i64::try_from(archive.at - self.header).map_err(Error::other)?;
        archive.out.seek(SeekFrom::Current(-back))?;
        let header = local_header(&self.name, crc, deflated, inflated);
        archive.out.write_all(&header)?;
        let on = i64::try_from(header.len()).map_err(Error::other)?;
        archive.out.seek(SeekFrom::Current(back - on))?;

        let central = &mut archive.central;
        central.extend(crate::CENTRAL_HEADER_SIGNATURE.to_le_bytes());
        central.extend(VERSION.to_le_bytes());
        central.extend(common(&self.name, crc, deflated, inflated));
        // (No extra field or comment, on disk 0, with no attributes.)
        central.extend([0; 12]);
        central.extend(offset.to_le_bytes());
        central.extend(self.name.as_bytes());
        archive.entries += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::Archive;

    /// What the reader makes of an archive of `entries`.
    fn round(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut w = Writer::new(Cursor::new(Vec::new()));
        for (name, data) in entries {
            let mut e = w.entry(name).unwrap();
            // (In uneven parts.)
            for part in data.chunks(700_001) {
                e.write(part).unwrap();
            }
            e.finish().unwrap();
        }
        let out = w.finish().unwrap().into_inner();
        let archive = Archive::parse(&out).unwrap();
        assert_eq!(archive.entries().len(), entries.len());
        for (e, (name, data)) in archive.entries().iter().zip(entries) {
            assert_eq!(&e.name(), name);
            assert!(*archive.read(e).unwrap() == **data, "{name}");
        }
        out
    }

    #[test]
    fn what_is_written_is_read() {
        round(&[]);
        let text: Vec<u8> = (0..600_000u32)
            .flat_map(|n| n.to_string().into_bytes())
            .collect();
        assert!(text.len() > 3 * PIECE);
        // (Whole pieces, and none at all.)
        let out = round(&[
            ("empty", Vec::new()),
            ("a/b.xml", b"<a/>".to_vec()),
            ("\u{e9}t\u{e9}", text.clone()),
            ("zeros", vec![0; 2 * PIECE]),
        ]);
        assert!(out.len() < text.len() / 2, "deflated: {}", out.len());
        assert_eq!(
            out,
            round(&[
                ("empty", Vec::new()),
                ("a/b.xml", b"<a/>".to_vec()),
                ("\u{e9}t\u{e9}", text),
                ("zeros", vec![0; 2 * PIECE]),
            ])
        );
    }

    #[test]
    fn an_entry_not_finished_is_not_there() {
        let mut w = Writer::new(Cursor::new(Vec::new()));
        w.entry("lost").unwrap().write(b"x").unwrap();
        w.entry("kept").unwrap().finish().unwrap();
        let out = w.finish().unwrap().into_inner();
        let archive = Archive::parse(&out).unwrap();
        let names: Vec<_> = archive
            .entries()
            .iter()
            .map(|e| e.name().to_string())
            .collect();
        assert_eq!(names, ["kept"]);
    }

    #[test]
    fn too_large_is_an_error() {
        assert!(field(u64::from(u32::MAX), "x").is_err());
        assert_eq!(field(5, "x").unwrap(), 5);
        let mut w = Writer::new(Cursor::new(Vec::new()));
        assert!(w.entry(&"n".repeat(70_000)).is_err());
    }
}
