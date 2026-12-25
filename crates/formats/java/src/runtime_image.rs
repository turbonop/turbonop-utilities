//! A Java runtime's image, `lib/modules`: the classes and resources of all
//! its modules in one file, as `jlink` writes it (`jimage` files).
//!
//! No specification of the format is published. What is here was found out
//! from images that `jlink` made of modules of our own, and what the JDK's
//! `jimage info` and `jimage list --verbose` say of them and of a JDK's own:
//! a header; a hash table (a displacement, and where a location is, for each
//! resource); the locations, each a list of numbered values; the names, each
//! ended by a zero; then the resources.

use std::borrow::Cow;
use std::ops::Range;

use turbonop_core::{Error, ErrorKind, Result};

/// What an image starts with, in the byte order of what it is for.
pub const MAGIC: u32 = 0xCAFE_DADA;

/// The header's size.
const HEADER_SIZE: usize = 28;

/// What a compressed resource starts with, and the size of that header.
const COMPRESSED_MAGIC: u32 = 0xCAFE_FAFA;
const COMPRESSED_HEADER_SIZE: usize = 29;

/// The most times one resource is compressed. (`jlink` 21 does so once; what
/// comes out may be compressed again, by its form.)
const MOST_LAYERS: usize = 4;

/// The longest of a resource's names that is read.
const LONGEST_NAME: usize = 1 << 12;

/// The largest resource unpacked.
const LARGEST: u64 = 1 << 30;

fn error(kind: ErrorKind, at: usize, what: &'static str) -> Error {
    Error::new(kind, at as u64, what)
}

/// Whether `data` starts as an image does.
pub fn is_runtime_image(data: &[u8]) -> bool {
    let first = data.first_chunk::<4>();
    first.is_some_and(|b| matches!(MAGIC, m if m.to_le_bytes() == *b || m.to_be_bytes() == *b))
}

/// The numbers of an image, in its byte order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Numbers<'d> {
    data: &'d [u8],
    is_big: bool,
}

impl Numbers<'_> {
    fn u32(self, at: usize, what: &'static str) -> Result<u32> {
        let bytes = self.data.get(at..).and_then(|d| d.first_chunk::<4>());
        let bytes = *bytes.ok_or(error(ErrorKind::Truncated, at, what))?;
        Ok(if self.is_big {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    }

    fn u64(self, at: usize, what: &'static str) -> Result<u64> {
        let (first, second) = (self.u32(at, what)?, self.u32(at.saturating_add(4), what)?);
        let (high, low) = if self.is_big {
            (first, second)
        } else {
            (second, first)
        };
        Ok(u64::from(high) << 32 | u64::from(low))
    }
}

/// A resource, or a directory of them (its value: where the names of what is
/// in it are).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resource<'d> {
    /// Its module; `modules` or `packages`, or nothing, of a directory.
    pub module: &'d [u8],
    /// The directory it is in, in its module: `java/lang`; nothing, of one
    /// at the top.
    pub parent: &'d [u8],
    /// Its name, less its extension.
    pub base: &'d [u8],
    /// Its extension: `class`; nothing, if it has none.
    pub extension: &'d [u8],
    /// Where it is in the file.
    pub offset: u64,
    /// What it takes there.
    pub stored_size: u64,
    /// Its size.
    pub size: u64,
    /// Whether it is compressed.
    pub is_compressed: bool,
    /// Where its record is among the locations, in the file, and its size.
    pub location: (u64, u64),
}

impl Resource<'_> {
    /// Its path in its module: `java/lang/Object.class`.
    pub fn path(&self) -> String {
        let text = String::from_utf8_lossy;
        let mut out = String::new();
        if !self.parent.is_empty() {
            out += &text(self.parent);
            out.push('/');
        }
        out += &text(self.base);
        if !self.extension.is_empty() {
            out.push('.');
            out += &text(self.extension);
        }
        out
    }

    /// Its path in the image, its module first:
    /// `java.base/java/lang/Object.class`.
    pub fn name(&self) -> String {
        format!("{}/{}", String::from_utf8_lossy(self.module), self.path())
    }

    /// Whether it is a directory's, not a file's.
    pub fn is_directory(&self) -> bool {
        matches!(self.module, b"" | b"modules" | b"packages")
    }
}

/// An image's header: where its parts are. (Enough to read a resource whose
/// place is known.)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header<'d> {
    numbers: Numbers<'d>,
    /// The format's version: major, and minor.
    pub version: (u16, u16),
    /// Its flags (none is known).
    pub flags: u32,
    /// Where the hash table's displacements are.
    pub displacements: Range<u64>,
    /// Where its locations' offsets are.
    pub offsets: Range<u64>,
    /// Where the locations are.
    pub locations: Range<u64>,
    /// Where the names are; what follows them, to the end, is the resources.
    pub names: Range<u64>,
}

/// An image, read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeImage<'d> {
    /// Where its parts are.
    pub header: Header<'d>,
    /// The resources and directories, by where they are in the file.
    pub resources: Vec<Resource<'d>>,
}

impl<'d> RuntimeImage<'d> {
    /// Reads the image `data`.
    ///
    /// # Errors
    ///
    /// If it isn't one, or is damaged.
    pub fn parse(data: &'d [u8]) -> Result<Self> {
        let header = Header::parse(data)?;
        let run = |r: &Range<u64>| {
            let at = |v: u64| usize::try_from(v).unwrap_or(usize::MAX);
            (
                at(r.start),
                data.get(at(r.start)..at(r.end)).unwrap_or_default(),
            )
        };
        let (first, locations) = run(&header.locations);
        let reader = Locations {
            size: data.len() as u64,
            first,
            locations,
            names: run(&header.names).1,
            resources: header.names.end,
        };
        // (An entry of the table that no resource has is another's again:
        // each is read once.)
        let (offsets, _) = run(&header.offsets);
        let count = run(&header.offsets).1.len() / 4;
        let mut wanted = Vec::with_capacity(count);
        for i in 0..count {
            wanted.push(
                header
                    .numbers
                    .u32(offsets + 4 * i, "runtime image offset")?,
            );
        }
        wanted.sort_unstable();
        wanted.dedup();
        let read = turbonop_par::map(&wanted, 512, |&at| reader.read(at as usize));
        let mut resources = Vec::with_capacity(read.len());
        for r in read {
            resources.extend(r?);
        }
        resources.sort_by_key(|r| (r.offset, r.stored_size, r.location));
        Ok(Self { header, resources })
    }

    /// The bytes of `resource`, unpacked if it is compressed.
    ///
    /// # Errors
    ///
    /// If it is damaged, or compressed in a way that isn't known.
    pub fn read(&self, resource: &Resource<'_>) -> Result<Cow<'d, [u8]>> {
        let size = resource.is_compressed.then_some(resource.size);
        self.header
            .read(resource.offset, resource.stored_size, size)
    }
}

impl<'d> Header<'d> {
    /// Reads the header of the image `data`.
    ///
    /// # Errors
    ///
    /// If it isn't one, or its parts aren't all there.
    pub fn parse(data: &'d [u8]) -> Result<Self> {
        const WHAT: &str = "runtime image header";
        if !is_runtime_image(data) {
            return Err(error(ErrorKind::BadMagic, 0, WHAT));
        }
        let is_big = data.starts_with(&MAGIC.to_be_bytes());
        let numbers = Numbers { data, is_big };
        let field = |i: usize| numbers.u32(4 * i, WHAT);
        let size = |i: usize| Ok::<_, Error>(field(i)? as usize);
        let version = field(1)?;
        let (count, table) = (size(3)?, size(4)?);
        let mut at = HEADER_SIZE;
        let mut next = |size: Option<usize>, what: &'static str| {
            let end = size.and_then(|s| at.checked_add(s));
            let end = end.filter(|&e| e <= data.len());
            let run = at..end.ok_or(error(ErrorKind::Truncated, at, what))?;
            at = run.end;
            Ok::<_, Error>(run)
        };
        let words = table.checked_mul(4);
        let displacements = next(words, "runtime image hash table")?;
        let offsets = next(words, "runtime image offsets")?;
        let locations = next(Some(size(5)?), "runtime image locations")?;
        let names = next(Some(size(6)?), "runtime image names")?;
        if count > table {
            return Err(error(ErrorKind::Malformed, 12, "runtime image's resources"));
        }
        let of = |r: Range<usize>| r.start as u64..r.end as u64;
        let [major, minor] =
            [version >> 16, version & 0xFFFF].map(|v| u16::try_from(v).unwrap_or_default());
        Ok(Self {
            numbers,
            version: (major, minor),
            flags: field(2)?,
            displacements: of(displacements),
            offsets: of(offsets),
            locations: of(locations),
            names: of(names),
        })
    }

    /// The file's bytes.
    pub fn data(&self) -> &'d [u8] {
        self.numbers.data
    }

    /// The resource of `stored_size` bytes at `offset`; `size` is its own, if
    /// it is compressed.
    ///
    /// # Errors
    ///
    /// If it is damaged, or compressed in a way that isn't known.
    pub fn read(&self, offset: u64, stored_size: u64, size: Option<u64>) -> Result<Cow<'d, [u8]>> {
        const WHAT: &str = "runtime image resource";
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let run = usize::try_from(stored_size)
            .ok()
            .and_then(|size| self.data().get(start..start.checked_add(size)?));
        let mut out = Cow::Borrowed(run.ok_or(error(ErrorKind::Truncated, start, WHAT))?);
        let Some(size) = size else {
            return Ok(out);
        };
        for _ in 0..MOST_LAYERS {
            match self.unpack(&out, start)? {
                Some(unpacked) => out = Cow::Owned(unpacked),
                None => break,
            }
        }
        if out.len() as u64 != size {
            let what = "runtime image resource's size";
            return Err(error(ErrorKind::Malformed, start, what));
        }
        Ok(out)
    }

    /// `packed` unpacked once; none, if it isn't packed.
    fn unpack(&self, packed: &[u8], start: usize) -> Result<Option<Vec<u8>>> {
        const WHAT: &str = "runtime image's compressed resource";
        let wrong = error(ErrorKind::Malformed, start, WHAT);
        let header = Numbers {
            data: packed,
            is_big: self.numbers.is_big,
        };
        if packed.len() < COMPRESSED_HEADER_SIZE || header.u32(0, WHAT)? != COMPRESSED_MAGIC {
            return Ok(None);
        }
        let (stored, size) = (header.u64(4, WHAT)?, header.u64(12, WHAT)?);
        let rest = &packed[COMPRESSED_HEADER_SIZE..];
        let body = usize::try_from(stored).ok().and_then(|s| rest.get(..s));
        let body = body.ok_or(error(ErrorKind::Truncated, start, WHAT))?;
        if size > LARGEST {
            return Err(wrong);
        }
        let out = match self.name(header.u32(20, WHAT)?)? {
            b"zip" => turbonop_zip::inflate_zlib(body, size, start as u64)?,
            b"compact-cp" => self.expand(body, start)?,
            _ => {
                let what = "runtime image's way to compress";
                return Err(error(ErrorKind::Unsupported, start, what));
            }
        };
        if out.len() as u64 == size {
            Ok(Some(out))
        } else {
            Err(wrong)
        }
    }

    /// The name at `offset` among the names.
    fn name(&self, offset: u32) -> Result<&'d [u8]> {
        let start = usize::try_from(self.names.start).unwrap_or(usize::MAX);
        let end = usize::try_from(self.names.end).unwrap_or(usize::MAX);
        name_at(&self.data()[start..end], offset as usize).ok_or(error(
            ErrorKind::Malformed,
            start,
            "runtime image name",
        ))
    }

    /// The class file that `packed` is (`compact-cp`): its strings are the
    /// image's names, and a descriptor's classes are taken out of it.
    fn expand(&self, packed: &[u8], start: usize) -> Result<Vec<u8>> {
        let mut r = Shrunk {
            data: packed,
            at: 0,
            start,
        };
        let mut out = r.take(10)?.to_vec();
        let count = u16::from_be_bytes([out[8], out[9]]);
        let mut i = 1;
        while i < count {
            let tag = r.take(1)?[0];
            i += 1;
            let size = match tag {
                1 => {
                    let size = r.take(2)?;
                    out.push(tag);
                    out.extend(size);
                    let size = u16::from_be_bytes([size[0], size[1]]);
                    out.extend(r.take(usize::from(size))?);
                    continue;
                }
                SHARED => {
                    let name = self.name(r.number()?)?;
                    r.text(&mut out, name)?;
                    continue;
                }
                SHARED_DESCRIPTOR => {
                    let text = self.descriptor(&mut r)?;
                    r.text(&mut out, &text)?;
                    continue;
                }
                3 | 4 | 9..=12 | 17 | 18 => 4,
                5 | 6 => {
                    i += 1;
                    8
                }
                7 | 8 | 16 | 19 | 20 => 2,
                15 => 3,
                _ => return Err(r.wrong()),
            };
            out.push(tag);
            out.extend(r.take(size)?);
        }
        out.extend(&packed[r.at..]);
        Ok(out)
    }

    /// A descriptor, or signature, whose classes' names were taken out: where
    /// each was, its package's name, and its own.
    fn descriptor(&self, r: &mut Shrunk<'_>) -> Result<Vec<u8>> {
        let pattern = self.name(r.number()?)?;
        let size = r.number()? as usize;
        let mut names = Shrunk {
            data: r.take(size)?,
            ..*r
        };
        names.at = 0;
        let mut out = Vec::with_capacity(pattern.len() + 32);
        for &b in pattern {
            out.push(b);
            if b == b'L' && names.at < names.data.len() {
                let package = self.name(names.number()?)?;
                if !package.is_empty() {
                    out.extend(package);
                    out.push(b'/');
                }
                out.extend(self.name(names.number()?)?);
                // (Many of long names: no class file has one so long.)
                if out.len() > usize::from(u16::MAX) {
                    return Err(r.wrong());
                }
            }
        }
        Ok(out)
    }
}

/// The tags of `compact-cp`'s constants: a name among the image's, and one of
/// a descriptor.
const SHARED: u8 = 23;
const SHARED_DESCRIPTOR: u8 = 25;

/// A class file whose constants were made shorter, being read.
#[derive(Clone, Copy)]
struct Shrunk<'d> {
    data: &'d [u8],
    at: usize,
    /// Where the resource is in the file.
    start: usize,
}

impl<'d> Shrunk<'d> {
    fn wrong(&self) -> Error {
        let what = "runtime image's shortened constants";
        error(ErrorKind::Malformed, self.start, what)
    }

    fn take(&mut self, size: usize) -> Result<&'d [u8]> {
        let end = self.at.checked_add(size);
        let run = end.and_then(|end| self.data.get(self.at..end));
        let run = run.ok_or_else(|| self.wrong())?;
        self.at += size;
        Ok(run)
    }

    /// A number: of four bytes, or, if its first bit is set, of as many as
    /// the next two say, the rest of that byte its highest bits.
    fn number(&mut self) -> Result<u32> {
        let first = self.take(1)?[0];
        let (mut value, more) = if first & 0x80 == 0 {
            (u32::from(first), 3)
        } else {
            (
                u32::from(first & 0x1F),
                usize::from(first >> 5 & 3).wrapping_sub(1),
            )
        };
        if more > 3 {
            return Err(self.wrong());
        }
        for &b in self.take(more)? {
            value = value << 8 | u32::from(b);
        }
        Ok(value)
    }

    /// Adds `text` to `out` as a constant.
    fn text(&self, out: &mut Vec<u8>, text: &[u8]) -> Result<()> {
        let size = u16::try_from(text.len()).map_err(|_| self.wrong())?;
        out.push(1);
        out.extend(size.to_be_bytes());
        out.extend(text);
        Ok(())
    }
}

/// The name at `offset` of `names`: up to its zero.
fn name_at(names: &[u8], offset: usize) -> Option<&[u8]> {
    let rest = names.get(offset..)?;
    let end = rest.iter().position(|&b| b == 0)?;
    Some(&rest[..end])
}

/// The locations, to be read.
struct Locations<'d> {
    /// The file's size.
    size: u64,
    /// Where they are in the file.
    first: usize,
    locations: &'d [u8],
    names: &'d [u8],
    /// Where the resources start in the file.
    resources: u64,
}

impl<'d> Locations<'d> {
    /// The resource whose location is at `at` among them; none, of one that
    /// says nothing.
    fn read(&self, at: usize) -> Result<Option<Resource<'d>>> {
        const WHAT: &str = "runtime image location";
        let wrong = error(ErrorKind::Malformed, self.first.saturating_add(at), WHAT);
        // (Each a byte, its kind and how many bytes its value has less one;
        // then the value, the highest byte first.)
        let mut values = [0u64; 8];
        let mut rest = self.locations.get(at..).ok_or(wrong)?;
        loop {
            let (&first, after) = rest.split_first().ok_or(wrong)?;
            rest = after;
            let (kind, size) = (usize::from(first >> 3), usize::from(first & 7) + 1);
            if kind == 0 {
                break;
            }
            let value = rest.get(..size).ok_or(wrong)?;
            rest = &rest[size..];
            // (One that isn't known is passed over.)
            if let Some(v) = values.get_mut(kind) {
                *v = value.iter().fold(0, |v, &b| v << 8 | u64::from(b));
            }
        }
        let end = self.locations.len() - rest.len();
        if values == [0; 8] {
            return Ok(None);
        }
        let [_, module, parent, base, extension, offset, stored, size] = values;
        let name = |at: u64| {
            let rest = usize::try_from(at).ok().and_then(|at| self.names.get(at..));
            // (No path is longer.)
            let rest = rest.map(|r| &r[..r.len().min(LONGEST_NAME)]);
            rest.and_then(|r| name_at(r, 0)).ok_or(wrong)
        };
        let is_compressed = stored != 0;
        let stored_size = if is_compressed { stored } else { size };
        let offset = self.resources.checked_add(offset).ok_or(wrong)?;
        let last = offset.checked_add(stored_size).ok_or(wrong)?;
        if last > self.size {
            return Err(error(ErrorKind::Truncated, self.first + at, WHAT));
        }
        Ok(Some(Resource {
            module: name(module)?,
            parent: name(parent)?,
            base: name(base)?,
            extension: name(extension)?,
            offset,
            stored_size,
            size,
            is_compressed,
            location: ((self.first + at) as u64, (end - at) as u64),
        }))
    }
}
