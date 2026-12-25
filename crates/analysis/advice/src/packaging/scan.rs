//! The files of an archive, and of the archives in it, and what each is.

use std::borrow::Cow;

use turbonop_core::crc32::checksum;
use turbonop_dex::Dex;
use turbonop_elf::{Class, Elf, SegmentType};
use turbonop_elf_image::ImageFile;
use turbonop_hash::Map as HashMap;
use turbonop_java::attributes::{Attribute, AttributeValue};
use turbonop_java::runtime_image::{Header, Resource, RuntimeImage, is_runtime_image};
use turbonop_java::users::{User, constant_users};
use turbonop_java::{ClassFile, Jar};
use turbonop_zip::{Archive, Entry, method};

use super::DEEPEST;

/// The largest class file read: far more than a compiler writes.
const LARGEST_CLASS: u64 = 64 << 20;

/// A file, in an archive or by itself.
pub(super) struct File {
    /// Its path; in an archive in the archive, after that one's and `!/`.
    pub path: String,
    /// How many archives in the archive it is in.
    pub depth: u32,
    /// What it takes: a share, in an archive that is compressed.
    pub packed: u64,
    /// Its own size.
    pub whole: u64,
    /// Whether `packed` is a share.
    pub is_share: bool,
    /// Whether it is itself compressed.
    is_packed: bool,
    /// Where its data is in the archive it is in.
    pub offset: u64,
    /// The most bytes it needs if each is coded by how often it occurs, if
    /// it is stored uncompressed.
    pub coded: Option<u64>,
    pub what: What,
    crc32: u32,
    /// The archive it is in, and which entry it is.
    archive: usize,
    entry: usize,
}

/// What a file is.
pub(super) enum What {
    Class {
        /// Its internal name.
        name: String,
        /// Whether it is for a later release than others of its name.
        is_versioned: bool,
        debug: ClassDebug,
        unused: Unused,
    },
    Dex {
        /// Its classes' internal names, and sizes.
        classes: Vec<(String, u64)>,
        /// Its debug information's size.
        debug: u64,
    },
    Native(Native),
    Other,
}

/// The constants of a class file that nothing in it refers to.
#[derive(Default)]
pub(super) struct Unused {
    pub count: usize,
    pub size: u64,
}

/// A class file's debug information, in bytes.
#[derive(Default)]
pub(super) struct ClassDebug {
    pub lines: u64,
    pub locals: u64,
    pub source: u64,
}

/// A native library.
pub(super) struct Native {
    /// What stripping it removes.
    pub strippable: u64,
    /// The least its segments are aligned to, if it is a 64-bit ELF file.
    pub segment_alignment: Option<u64>,
}

impl File {
    /// What `size` of its own bytes take.
    pub fn scaled(&self, size: u64) -> u64 {
        scale(size, self.packed, self.whole)
    }

    pub fn is_packed(&self) -> bool {
        self.is_packed
    }
}

/// `size` of `whole` as a share of `packed`.
fn scale(size: u64, packed: u64, whole: u64) -> u64 {
    if packed == whole || whole == 0 {
        return size.min(packed);
    }
    let share = u128::from(size.min(whole)) * u128::from(packed) / u128::from(whole);
    u64::try_from(share).unwrap_or(u64::MAX)
}

/// An archive that is read: the file itself, or one in it.
struct Holder<'d> {
    data: Cow<'d, [u8]>,
    /// What its files' paths start with.
    prefix: String,
    depth: u32,
    /// What it takes, and its own size: different if it is compressed.
    packed: u64,
    is_share: bool,
    /// Which of the files it is, if it is in another.
    file: Option<usize>,
}

impl<'d> Holder<'d> {
    /// The file `data` itself.
    fn whole(data: &'d [u8]) -> Self {
        Self {
            data: Cow::Borrowed(data),
            prefix: String::new(),
            depth: 0,
            packed: data.len() as u64,
            is_share: false,
            file: None,
        }
    }
}

/// The files of a file of bytecode: itself, or an archive's.
pub(super) struct Scan<'d> {
    pub files: Vec<File>,
    holders: Vec<Holder<'d>>,
}

impl<'d> Scan<'d> {
    pub fn of(data: &'d [u8]) -> Self {
        let mut out = Self {
            files: Vec::new(),
            holders: Vec::new(),
        };
        let length = data.len() as u64;
        if is_runtime_image(data) {
            out.files = modules(data);
            out.holders.push(Holder::whole(data));
            return out;
        }
        if !turbonop_zip::is_zip(data) {
            let what = what(data, None);
            let name = match &what {
                What::Class { name, .. } => format!("{name}.class"),
                _ => "the DEX file".to_string(),
            };
            out.files.push(File {
                path: name,
                depth: 0,
                packed: length,
                whole: length,
                is_share: false,
                is_packed: false,
                offset: 0,
                coded: None,
                what,
                crc32: 0,
                archive: usize::MAX,
                entry: 0,
            });
            return out;
        }
        out.holders.push(Holder::whole(data));
        // How much more is unpacked of what must be whole to be read: far
        // more than files that are real hold.
        let mut budget = (256u64 << 20).saturating_add(length.saturating_mul(16));
        let mut next = 0;
        while next < out.holders.len() {
            for (file, nested) in read(&out.holders[next], next, &mut budget) {
                out.files.push(file);
                out.holders.extend(nested.map(|mut holder| {
                    holder.file = Some(out.files.len() - 1);
                    holder
                }));
            }
            next += 1;
        }
        out
    }

    /// The groups of files of the same bytes (but empty ones), each in the
    /// archive's order.
    pub fn identical(&self) -> Vec<Vec<usize>> {
        let mut alike: HashMap<(u32, u64), Vec<usize>> = HashMap::default();
        for (i, f) in self.files.iter().enumerate() {
            if f.whole > 0 && f.archive != usize::MAX {
                alike.entry((f.crc32, f.whole)).or_default().push(i);
            }
        }
        let mut alike: Vec<Vec<usize>> = alike.into_values().filter(|g| g.len() > 1).collect();
        alike.sort_unstable();
        let groups = turbonop_par::map(&alike, 4, |g| self.truly_same(g));
        groups.into_iter().flatten().collect()
    }

    /// `same` (see [`Self::identical`]) without what is only the same because
    /// the archives it is in are: of the files at one place in archives of
    /// the same bytes, the first.
    pub fn distinct(&self, same: &[Vec<usize>]) -> Vec<Vec<usize>> {
        let mut group_of: HashMap<usize, usize> = HashMap::default();
        for (i, group) in same.iter().enumerate() {
            group_of.extend(group.iter().map(|&f| (f, i)));
        }
        let archive_of = |f: usize| {
            let file = self.files.get(f)?;
            let of = self.holders.get(file.archive)?.file;
            let group = of.and_then(|of| group_of.get(&of));
            Some((group.copied().ok_or(file.archive), file.entry))
        };
        let distinct = same.iter().map(|group| {
            let mut seen = turbonop_hash::Set::default();
            let once = group.iter().copied();
            once.filter(|&f| seen.insert(archive_of(f))).collect()
        });
        distinct.filter(|g: &Vec<usize>| g.len() > 1).collect()
    }

    /// `alike`, files of one size and checksum, parted by their bytes.
    fn truly_same(&self, alike: &[usize]) -> Vec<Vec<usize>> {
        let mut groups: Vec<(Cow<'_, [u8]>, Vec<usize>)> = Vec::new();
        for &i in alike {
            let Some(bytes) = self.bytes(i) else { continue };
            match groups.iter_mut().find(|(b, _)| *b == bytes) {
                Some((_, g)) => g.push(i),
                None => groups.push((bytes, vec![i])),
            }
        }
        let groups = groups.into_iter().map(|(_, g)| g);
        groups.filter(|g| g.len() > 1).collect()
    }

    fn bytes(&self, file: usize) -> Option<Cow<'_, [u8]>> {
        let f = self.files.get(file)?;
        let data = &self.holders.get(f.archive)?.data;
        if is_runtime_image(data) {
            let image = Header::parse(data).ok()?;
            let size = f.is_packed.then_some(f.whole);
            return image.read(f.offset, f.packed, size).ok();
        }
        let archive = Archive::parse(data).ok()?;
        archive.read(archive.entries().get(f.entry)?).ok()
    }
}

/// What an entry's name says it is to be read as.
#[derive(Clone, Copy, PartialEq, Eq)]
enum As {
    Class,
    Dex,
    Archive,
    Native,
    Other,
}

fn read_as(name: &str) -> As {
    let extension = name.rsplit_once('.').map_or("", |(_, e)| e);
    match extension.to_ascii_lowercase().as_str() {
        "class" => As::Class,
        "dex" => As::Dex,
        "jar" | "war" | "ear" | "rar" | "aar" | "apk" | "jmod" | "hpi" => As::Archive,
        "so" | "dll" | "dylib" | "jnilib" => As::Native,
        _ if name.contains(".so.") => As::Native,
        _ => As::Other,
    }
}

/// The files of `holder` (archive `index`), each with the archive it is if
/// it is one.
fn read<'d>(
    holder: &Holder<'_>,
    index: usize,
    budget: &mut u64,
) -> Vec<(File, Option<Holder<'d>>)> {
    let Ok(archive) = Archive::parse(&holder.data) else {
        return Vec::new();
    };
    let jar = Jar::from_archive(archive);
    let versioned: turbonop_hash::Set<usize> = jar
        .classes()
        .iter()
        .filter(|c| c.release.is_some())
        .map(|c| c.index)
        .collect();
    let archive = jar.archive();
    let length = holder.data.len() as u64;
    // (No more is read than entries that each have their own data can
    // hold.)
    let mut sum = 0u64;
    let mut wanted: Vec<(usize, &Entry<'_>, As)> = Vec::new();
    for (i, e) in archive.entries().iter().enumerate() {
        sum = sum.saturating_add(e.compressed_size);
        if sum > length {
            break;
        }
        if e.is_dir() {
            continue;
        }
        let mut kind = read_as(&e.name());
        let is_unpacked = matches!(kind, As::Dex | As::Archive | As::Native);
        if is_unpacked && e.method != method::STORED {
            match budget.checked_sub(e.uncompressed_size) {
                Some(rest) => *budget = rest,
                None => kind = As::Other,
            }
        }
        if (kind == As::Class && e.uncompressed_size > LARGEST_CLASS)
            || (kind == As::Archive && holder.depth >= DEEPEST)
        {
            kind = As::Other;
        }
        wanted.push((i, e, kind));
    }
    let one = |&(i, e, kind): &(usize, &Entry<'_>, As)| {
        let is_packed = e.method != method::STORED;
        let packed = scale(e.compressed_size, holder.packed, length);
        let path = format!("{}{}", holder.prefix, e.name());
        let mut nested = None;
        let what = match kind {
            As::Other => What::Other,
            _ => match archive.read(e) {
                Err(_) => What::Other,
                Ok(d) if kind == As::Archive => {
                    if turbonop_zip::is_zip(&d) {
                        nested = Some(Holder {
                            prefix: format!("{path}!/"),
                            depth: holder.depth + 1,
                            packed,
                            is_share: holder.is_share || is_packed,
                            file: None,
                            data: Cow::Owned(d.into_owned()),
                        });
                    }
                    What::Other
                }
                Ok(d) => what(&d, Some((kind, versioned.contains(&i)))),
            },
        };
        let coded = (!is_packed && kind != As::Archive)
            .then(|| archive.raw_data(e).ok().map(coded_size))
            .flatten();
        let file = File {
            path,
            depth: holder.depth,
            packed,
            whole: e.uncompressed_size,
            is_share: holder.is_share,
            is_packed,
            offset: archive.extent(e).map_or(0, |x| x.data.start),
            coded,
            what,
            crc32: e.crc32,
            archive: index,
            entry: i,
        };
        (file, nested)
    };
    let cost = |i: usize| wanted[i].1.uncompressed_size + 64;
    turbonop_par::map_costed(wanted.len(), cost, |i| one(&wanted[i]))
}

/// The files of the runtime image `data`. (No more is read than files that
/// each have their own data can hold.)
fn modules(data: &[u8]) -> Vec<File> {
    let Ok(image) = RuntimeImage::parse(data) else {
        return Vec::new();
    };
    let mut sum = 0u64;
    let files = image.resources.iter().filter(|r| !r.is_directory());
    let files: Vec<&Resource<'_>> = files
        .take_while(|r| {
            sum = sum.saturating_add(r.stored_size);
            sum <= data.len() as u64
        })
        .collect();
    let one = |entry: usize| {
        let r = files[entry];
        let bytes = image.read(r).unwrap_or_default();
        let is_class = r.extension == b"class";
        File {
            path: r.name(),
            depth: 0,
            packed: r.stored_size,
            whole: r.size,
            is_share: false,
            is_packed: r.is_compressed,
            offset: r.offset,
            coded: (!r.is_compressed).then(|| coded_size(&bytes)),
            what: if is_class {
                what(&bytes, Some((As::Class, false)))
            } else {
                What::Other
            },
            crc32: checksum(&bytes),
            archive: 0,
            entry,
        }
    };
    turbonop_par::map_costed(files.len(), |i| files[i].size + 64, one)
}

/// What `data` is: an entry read as `kind` says (and of which release), or
/// a file by itself.
fn what(data: &[u8], entry: Option<(As, bool)>) -> What {
    let is = |a: As| entry.is_none_or(|(kind, _)| kind == a);
    if is(As::Class) && turbonop_java::is_class(data) {
        let Ok(file) = ClassFile::parse(data) else {
            return What::Other;
        };
        return What::Class {
            name: file.name().map_or_else(|_| String::new(), Into::into),
            is_versioned: entry.is_some_and(|(_, versioned)| versioned),
            debug: class_debug(&file),
            unused: unused(&file),
        };
    }
    if is(As::Dex) && turbonop_dex::header::is_dex(data) {
        return dex(data);
    }
    if is(As::Native) {
        return What::Native(native(data));
    }
    What::Other
}

/// (None, if what uses each can't be known.)
fn unused(file: &ClassFile<'_>) -> Unused {
    let users = constant_users(file).unwrap_or_default();
    let all = file.constant_pool.entries().iter().zip(users);
    let unused = all.filter(|(c, user)| *user == User::None && c.size() > 0);
    unused.fold(Unused::default(), |sum, (c, _)| Unused {
        count: sum.count + 1,
        size: sum.size + c.size(),
    })
}

fn class_debug(file: &ClassFile<'_>) -> ClassDebug {
    fn add(sum: &mut ClassDebug, attributes: &[Attribute<'_>]) {
        for a in attributes {
            match &a.value {
                AttributeValue::LineNumberTable(_) => sum.lines += a.size(),
                AttributeValue::LocalVariableTable(_)
                | AttributeValue::LocalVariableTypeTable(_) => sum.locals += a.size(),
                AttributeValue::SourceFile(_) | AttributeValue::SourceDebugExtension(_) => {
                    sum.source += a.size();
                }
                AttributeValue::Code(c) => add(sum, &c.attributes),
                _ => {}
            }
        }
    }
    let mut sum = ClassDebug::default();
    add(&mut sum, &file.attributes);
    for m in &file.methods {
        add(&mut sum, &m.attributes);
    }
    sum
}

fn dex(data: &[u8]) -> What {
    let (mut classes, mut debug) = (Vec::new(), 0u64);
    for d in &Dex::parse_all(data).unwrap_or_default() {
        for size in turbonop_dex::size::class_sizes(d).into_iter().flatten() {
            let of_methods = size.methods.iter().map(|m| u64::from(m.debug_info));
            debug = debug.saturating_add(of_methods.sum());
            if let Ok(name) = d.type_name(size.class_idx) {
                let name = name.trim_start_matches('L').trim_end_matches(';');
                classes.push((name.to_string(), size.total()));
            }
        }
    }
    What::Dex { classes, debug }
}

fn native(data: &[u8]) -> Native {
    let strippable = turbonop_size::strip::ranges(data);
    let elf = Elf::parse(data).ok().filter(|e| e.class() == Class::Elf64);
    let image = elf.and_then(|e| ImageFile::from_elf(e).ok());
    let segment_alignment = image.and_then(|i| {
        let segments = i.segments().iter();
        let loaded = segments.filter(|s| s.kind == SegmentType::LOAD);
        loaded.map(|s| s.align).min()
    });
    Native {
        strippable: strippable.iter().map(|(start, end)| end - start).sum(),
        segment_alignment,
    }
}

/// The most bytes `data` needs as deflate has it, if each of its bytes is
/// coded by how often it occurs in its block (of 64 KB) and nothing else
/// is made of it.
fn coded_size(data: &[u8]) -> u64 {
    /// A block's header, and its codes' lengths: 19 of 3 bits, and 288 of at
    /// most 7 bits and 7 more.
    const HEADER: u64 = (17 + 19 * 3 + 288 * 14) / 8 + 1;
    let blocks = data.chunks(1 << 16);
    blocks
        .map(|b| (huffman_bits(b).div_ceil(8) + HEADER).min(b.len() as u64 + 5))
        .sum()
}

/// The bits `block` takes with a Huffman code of its bytes (and an end
/// mark): the sum of the weights of the code's inner nodes.
fn huffman_bits(block: &[u8]) -> u64 {
    let mut counts = [0u64; 257];
    counts[256] = 1;
    for &b in block {
        counts[usize::from(b)] += 1;
    }
    let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<u64>> = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| std::cmp::Reverse(c))
        .collect();
    let mut bits = 0;
    while let (Some(a), Some(b)) = (heap.pop(), heap.pop()) {
        bits += a.0 + b.0;
        heap.push(std::cmp::Reverse(a.0 + b.0));
    }
    // (Deflate's codes are at most 15 bits long, which a block of this
    // size's can only just pass: a hundredth is more than that costs.)
    bits + bits / 100
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_coding_takes() {
        // Two bytes and the end mark: at most two bits each.
        let two: Vec<u8> = (0..60_000).map(|i| u8::from(i % 2 == 0)).collect();
        let size = coded_size(&two);
        assert!((60_000 / 8..60_000 / 4 + 1000).contains(&size), "{size}");
        // Every byte as often as another: nothing is saved.
        let all: Vec<u8> = (0..=255u8).cycle().take(1 << 16).collect();
        assert_eq!(coded_size(&all), (1 << 16) + 5);
        assert_eq!(coded_size(b""), 0);
    }

    #[test]
    fn shares() {
        assert_eq!(scale(10, 50, 100), 5);
        assert_eq!(scale(10, 100, 100), 10);
        assert_eq!(scale(10, 7, 0), 7);
        assert_eq!(scale(200, 50, 100), 50);
    }
}
