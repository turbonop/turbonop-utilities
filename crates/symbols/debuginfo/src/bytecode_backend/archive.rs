//! What the archives that bytecode is shipped in hold: JARs, APKs, app
//! bundles; and the archives in them.

use std::collections::BTreeMap;

use turbonop_android::table::Span;
use turbonop_android::{Table, proto_table};
use turbonop_core::Arch;
use turbonop_java::{ClassFile, Jar};
use turbonop_zip::{Archive, CENTRAL_HEADER_SIZE, Entry, method};

use super::contents::{
    ASSETS_GROUP, Contents, META_INF_GROUP, NATIVE_GROUP, NativeLibrary, Other, Owner, Part,
    RESOURCES_GROUP, ZIP_GROUP,
};
use super::units::{Found, Holder, Packing, Place, Stored, Unit};
use super::{Charge, class, dex};

/// The largest class file read: far more than a compiler writes (a method's
/// code is at most 64 KB), and little enough for every core to hold one.
const LARGEST_CLASS: u64 = 64 << 20;

/// The largest resource table read (whole, but not kept).
const LARGEST_TABLE: u64 = 512 << 20;

/// How deep archives in archives are read: a JAR in a web application in an
/// enterprise application is two deep.
const DEEPEST: u32 = 4;

/// How much is unpacked and kept (DEX files, and archives) of a file of
/// `length` bytes: far more than those that are real hold.
fn most_kept(length: u64) -> u64 {
    (512 << 20) + length.saturating_mul(16)
}

/// What an entry is read as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Read {
    /// A class file, for this release of a multi-release JAR.
    Class(Option<u32>),
    Dex,
    Archive,
    Native,
    /// An Android package's resource table.
    Table,
    /// That of one of an app bundle's modules.
    BundleTable,
    /// Not at all.
    Other,
}

fn ends_with(name: &str, extensions: &[&str]) -> bool {
    let extension = name.rsplit_once('.').map_or("", |(_, e)| e);
    extensions.iter().any(|e| e.eq_ignore_ascii_case(extension))
}

fn read_as(entry: &Entry<'_>, class: Option<Option<u32>>) -> Read {
    let name = entry.name();
    if let Some(release) = class {
        Read::Class(release)
    } else if entry.is_dir() {
        Read::Other
    } else if ends_with(&name, &["dex"]) {
        Read::Dex
    } else if name == "resources.arsc" {
        Read::Table
    } else if name.split('/').skip(1).eq(["resources.pb"]) {
        Read::BundleTable
    } else if ends_with(
        &name,
        &["jar", "war", "ear", "rar", "aar", "apk", "jmod", "hpi"],
    ) {
        Read::Archive
    } else if ends_with(&name, &["so", "dll", "dylib", "jnilib"]) || name.contains(".so.") {
        Read::Native
    } else {
        Read::Other
    }
}

/// Which of `entries` aren't read, and why: no more is than an archive of
/// `length` bytes whose entries each have their own data can hold (many
/// entries of the same data would be inflated again for each), nor more
/// kept than `most` bytes.
fn not_read(
    entries: &[Entry<'_>],
    kinds: &[Read],
    length: u64,
    most: u64,
) -> Vec<Option<&'static str>> {
    let (mut packed, mut kept) = (0u64, 0u64);
    let each = entries.iter().zip(kinds);
    each.map(|(e, kind)| {
        packed = packed.saturating_add(e.compressed_size);
        if packed > length {
            return Some("not read: the archive's entries say they hold more than it does");
        }
        match kind {
            Read::Class(_) if e.uncompressed_size > LARGEST_CLASS => {
                Some("not read: too large for a class file")
            }
            Read::Table | Read::BundleTable if e.uncompressed_size > LARGEST_TABLE => {
                Some("not read: too large for a resource table")
            }
            Read::Dex | Read::Archive if e.method != method::STORED => {
                kept = kept.saturating_add(e.uncompressed_size);
                (kept > most).then_some("not read: the archive holds too much to unpack it all")
            }
            _ => None,
        }
    })
    .collect()
}

/// What the archive `data` holds: its classes, its DEX files' and its
/// archives', and its other files.
pub(super) fn found(data: &[u8], charge: Charge) -> Found {
    read(data, 0, most_kept(data.len() as u64), charge)
}

/// [`contents`], of an archive `depth` deep in others, of which `most` bytes
/// at most are unpacked and kept.
fn read(data: &[u8], depth: u32, most: u64, charge: Charge) -> Found {
    let mut all = Found::default();
    let archive = match Archive::parse(data) {
        Ok(archive) => archive,
        Err(e) => {
            all.contents.unread.push(e.to_string());
            all.contents.settle(data.len() as u64, |start, end| {
                vec![(start, end, zip_part("[not read]"))]
            });
            return all;
        }
    };
    let jar = Jar::from_archive(archive);
    let classes = jar.classes();
    let classes: turbonop_hash::Map<usize, Option<u32>> =
        classes.into_iter().map(|c| (c.index, c.release)).collect();
    let archive = jar.archive();
    let entries = archive.entries();
    let kinds: Vec<Read> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| read_as(e, classes.get(&i).copied()))
        .collect();
    // (Half is this archive's own to keep; the rest, theirs that are in it,
    // each by its size.)
    let why_not = not_read(entries, &kinds, data.len() as u64, most / 2);
    let nested = entries.iter().zip(&kinds);
    let nested: u64 = nested
        .filter(|(_, k)| **k == Read::Archive)
        .fold(0, |sum, (e, _)| sum.saturating_add(e.uncompressed_size));
    let of_entry = |i: usize| {
        let entry = &entries[i];
        let most = super::share(entry.uncompressed_size, most / 2, nested.max(1));
        let reader = EntryReader {
            archive,
            entry,
            kind: kinds[i],
            depth,
            most: most.min(most_kept(0)),
            charge,
        };
        reader.read(why_not[i])
    };
    // Each read on its own, on every core; then all put together, in the
    // archive's order.
    let each = turbonop_par::map_costed(
        entries.len(),
        |i| entries[i].uncompressed_size.max(entries[i].compressed_size) + 64,
        of_entry,
    );
    for one in each {
        for (found, place, holder, origin) in one {
            all.append(found, &place, holder, origin.as_deref());
        }
    }
    let directory = archive.central_directory();
    let block = turbonop_android::signing::range(data, directory.start);
    all.contents.settle(data.len() as u64, |start, end| {
        let mut out = Vec::new();
        let mut at = start;
        // (What is before the directory, of which the signing block is one
        // part; and past the directory's entries, its end's record, and
        // ZIP64's.)
        let first = entries.is_empty() || archive.base() > 0;
        let head = if first { archive.base() } else { 0 };
        for (to, name) in [
            (head, "[before the archive]"),
            (
                block.as_ref().map_or(directory.start, |b| b.start),
                "[between entries]",
            ),
            (directory.start, "[signing block]"),
            (directory.end, "[between entries]"),
            (u64::MAX, "[end of central directory]"),
        ] {
            let to = to.min(end);
            if to > at {
                out.push((at, to, zip_part(name)));
                at = to;
            }
        }
        out
    });
    all
}

fn zip_part(name: &str) -> Other {
    Other {
        name: name.into(),
        group: ZIP_GROUP,
    }
}

/// What an entry, or a part of one, holds; where; and how it is held.
type Piece = (Found, Place, Holder, Option<String>);

/// One entry, to be read.
struct EntryReader<'a, 'd> {
    archive: &'a Archive<'d>,
    entry: &'a Entry<'d>,
    kind: Read,
    depth: u32,
    /// How much of what is in it may be unpacked and kept.
    most: u64,
    charge: Charge,
}

impl EntryReader<'_, '_> {
    fn read(&self, why_not: Option<&'static str>) -> Vec<Piece> {
        let (archive, entry) = (self.archive, self.entry);
        let path = entry.name();
        // What is this archive's own: the headers, and what isn't read.
        let mut own = Found::default();
        let mut pieces = Vec::new();
        let extent = archive.extent(entry);
        let mut owner = None;
        if self.kind != Read::Other
            && let Ok(extent) = &extent
        {
            let place = Place {
                start: extent.data.start,
                packed: extent.data.end - extent.data.start,
                whole: entry.uncompressed_size,
            };
            let read = match why_not {
                Some(why) => Err(why.to_string()),
                None => self.of_kind(&mut own, &place),
            };
            match read {
                Ok(Some((found, holder))) => {
                    let origin = Some(path.to_string());
                    pieces.push((found, place, holder, origin));
                    owner = Some(own.contents.other(ZIP_GROUP, &path));
                }
                Ok(None) => {
                    if !own.contents.classes.is_empty() {
                        owner = Some(Owner::Class(0));
                    } else if matches!(self.kind, Read::Table | Read::BundleTable)
                        && !own.contents.others.is_empty()
                    {
                        // (Its own headers', which are the first.)
                        owner = Some(Owner::Other(0));
                    }
                }
                Err(e) => own.contents.unread.push(format!("{path}: {e}")),
            }
        }
        let c = &mut own.contents;
        let owner = owner.unwrap_or_else(|| {
            let owner = c.other(group_of(&path, entry, self.kind), &path);
            if let Ok(x) = &extent {
                c.part(x.data.start, x.data.end - x.data.start, owner);
            }
            owner
        });
        if let Ok(x) = &extent {
            let header = &x.local_header;
            let padding = archive.local_header(entry);
            let padding = padding.map_or(0, |h| h.alignment_padding() as u64);
            let end = header.end.saturating_sub(padding);
            zip(c, header.start, end.saturating_sub(header.start), owner);
            if padding > 0 {
                let of = c.other(ZIP_GROUP, "[alignment padding]");
                zip(c, end, padding, of);
            }
            if let Some(d) = &x.descriptor {
                zip(c, d.start, d.end - d.start, owner);
            }
        }
        let central = CENTRAL_HEADER_SIZE
            + entry.raw_name.len()
            + entry.extra.len()
            + entry.raw_comment.len();
        zip(c, entry.central_offset, central as u64, owner);
        let here = Place::whole(archive.data().len() as u64);
        pieces.push((own, here, Holder::Within(0), None));
        pieces
    }

    /// Reads the entry as what it is, into `own` (a class, a native
    /// library), or as something that holds others.
    fn of_kind(&self, own: &mut Found, place: &Place) -> Result<Option<(Found, Holder)>, String> {
        let (archive, entry) = (self.archive, self.entry);
        let said = |e: turbonop_core::Error| e.to_string();
        let start = usize::try_from(place.start).unwrap_or(usize::MAX);
        let whole = |found: Found, data: std::borrow::Cow<'_, [u8]>| {
            let holder = match data {
                std::borrow::Cow::Borrowed(_) => Holder::Within(start),
                std::borrow::Cow::Owned(data) => Holder::Unpacked(data),
            };
            Ok(Some((found, holder)))
        };
        match self.kind {
            Read::Class(release) => {
                let data = archive.read(entry).map_err(said)?;
                let file = ClassFile::parse(&data).map_err(said)?;
                let is_packed = entry.method != method::STORED;
                own.units.push(Unit {
                    stored: Stored {
                        blob: 0,
                        start,
                        end: start.saturating_add(usize::try_from(place.packed).unwrap_or(0)),
                        packing: is_packed.then_some(Packing::Zip(
                            entry.method,
                            entry.uncompressed_size,
                            entry.crc32,
                        )),
                    },
                    dex: None,
                    packed: place.packed,
                    whole: place.whole,
                });
                class::add_class(&mut own.contents, &file, place, release, self.charge);
                Ok(None)
            }
            Read::Dex => {
                let data = archive.read(entry).map_err(said)?;
                let found = dex::found(&data, self.charge).map_err(said)?;
                whole(found, data)
            }
            Read::Archive if self.depth >= DEEPEST => {
                Err("not read: too deep in other archives".into())
            }
            Read::Archive => {
                let data = archive.read(entry).map_err(said)?;
                // (What isn't one after all is a file like others.)
                if !turbonop_zip::is_zip(&data) {
                    return Ok(None);
                }
                let found = read(&data, self.depth + 1, self.most, self.charge);
                whole(found, data)
            }
            Read::Native => {
                let head = archive.read_start(entry, 4096).map_err(said)?;
                own.contents.native_libraries.push(NativeLibrary {
                    path: entry.name().into_owned(),
                    addr: place.start,
                    size: place.packed,
                    whole: place.whole,
                    is_stored: entry.method == method::STORED,
                    arch: native_arch(&head),
                });
                Ok(None)
            }
            Read::Table => {
                let data = archive.read(entry).map_err(said)?;
                let table = Table::parse(&data).map_err(said)?;
                add_table(&mut own.contents, table.spans(), &entry.name(), place);
                Ok(None)
            }
            Read::BundleTable => {
                let data = archive.read(entry).map_err(said)?;
                // (What isn't one after all is a file like others.)
                if let Ok(spans) = proto_table::spans(&data) {
                    add_table(&mut own.contents, &spans, &entry.name(), place);
                }
                Ok(None)
            }
            Read::Other => Ok(None),
        }
    }
}

/// Adds the resource table `path`, whose bytes are `spans`: its own headers
/// first, and then each type's values for each configuration, and its strings.
fn add_table(c: &mut Contents, spans: &[Span], path: &str, place: &Place) {
    let group = RESOURCES_GROUP;
    let headers = c.other(group, path);
    let mut known: BTreeMap<String, Owner> = BTreeMap::new();
    let mut at = 0;
    for s in spans {
        let owner = *known
            .entry(s.name.clone())
            .or_insert_with_key(|name| c.other(group, &format!("{path}!/{name}")));
        let (from, size) = place.run(at, s.start.saturating_sub(at));
        c.part(from, size, headers);
        let (from, size) = place.run(s.start, s.size);
        c.part(from, size, owner);
        at = at.max(s.start.saturating_add(s.size));
    }
    let (from, size) = place.run(at, place.whole.saturating_sub(at));
    c.part(from, size, headers);
}

fn zip(c: &mut Contents, at: u64, size: u64, owner: Owner) {
    c.parts.push(Part {
        addr: at,
        size,
        owner,
        is_zip: true,
    });
}

fn group_of(path: &str, entry: &Entry<'_>, kind: Read) -> &'static str {
    if entry.is_dir() {
        ZIP_GROUP
    } else if kind == Read::Native {
        NATIVE_GROUP
    } else if path.starts_with("META-INF/") {
        META_INF_GROUP
    } else if path.starts_with("assets/") || path.contains("/assets/") {
        ASSETS_GROUP
    } else {
        RESOURCES_GROUP
    }
}

/// What a native library is for, by its first bytes: an ELF file's, a PE
/// image's, or a (thin) Mach-O image's.
fn native_arch(head: &[u8]) -> Option<Arch> {
    let two = |at: usize| {
        let bytes = head.get(at..)?.first_chunk::<2>()?;
        Some(u16::from_le_bytes(*bytes))
    };
    let four = |at: usize| {
        let bytes = head.get(at..)?.first_chunk::<4>()?;
        Some(u32::from_le_bytes(*bytes))
    };
    if head.starts_with(b"\x7fELF") {
        use turbonop_elf::identification::{EI_CLASS, EI_DATA};
        let class = turbonop_elf::Class::from_identification(*head.get(EI_CLASS)?)?;
        let is_big = *head.get(EI_DATA)? == 2;
        let machine = two(18).map(|m| if is_big { m.swap_bytes() } else { m })?;
        return Some(turbonop_elf::Machine(machine).arch(class));
    }
    if head.starts_with(b"MZ") {
        let at = usize::try_from(four(0x3C)?).ok()?;
        let is_pe = head.get(at..)?.starts_with(b"PE\0\0");
        return is_pe.then(|| Some(turbonop_coff::Machine(two(at.checked_add(4)?)?).arch()))?;
    }
    let magic = four(0)?;
    if matches!(magic, 0xFEED_FACE | 0xFEED_FACF) {
        return Some(turbonop_macho::CpuType(four(4)?).arch());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Entries that share their data, or are too large for a class, or to
    /// be kept, aren't inflated.
    #[test]
    fn what_is_not_read_of_a_jar() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testdata/java/mr.jar");
        let data = std::fs::read(root).unwrap();
        let archive = Archive::parse(&data).unwrap();
        let mut entries = archive.entries().to_vec();
        let length = data.len() as u64;
        let not_read = |entries: &[Entry<'_>], kind: Read, most: u64| {
            not_read(entries, &vec![kind; entries.len()], length, most)
        };
        let class = Read::Class(None);
        assert!(not_read(&entries, class, 0).iter().all(Option::is_none));
        let kept = not_read(&entries, Read::Dex, 1);
        assert!(kept.last().unwrap().unwrap().contains("too much"));
        let shared = entries[1];
        let packed = shared.compressed_size.max(1);
        let many = usize::try_from(length / packed).unwrap() + 1;
        entries.resize(entries.len() + many, shared);
        let why = not_read(&entries, class, 0);
        assert!(why[0].is_none() && why[why.len() - 1].unwrap().contains("hold more"));
        entries.truncate(1);
        entries[0].uncompressed_size = LARGEST_CLASS + 1;
        assert!(
            not_read(&entries, class, 0)[0]
                .unwrap()
                .contains("too large")
        );
    }

    #[test]
    fn architectures_by_first_bytes() {
        let mut elf = vec![0; 64];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[18] = 183;
        assert_eq!(native_arch(&elf), Some(Arch::Arm64));
        assert_eq!(native_arch(&elf[..18]), None);
        let mut pe = vec![0; 256];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3C] = 0x80;
        pe[0x80..0x86].copy_from_slice(b"PE\0\0\x64\x86");
        assert_eq!(native_arch(&pe), Some(Arch::X64));
        pe[0x3C..0x40].copy_from_slice(&[0xFF; 4]);
        assert_eq!(native_arch(&pe), None);
        assert_eq!(native_arch(b""), None);
    }
}
