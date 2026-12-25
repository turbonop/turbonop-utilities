//! What wastes space in a file of Java's or Android's bytecode, and in the
//! archive it is shipped in: files that are there more than once, classes
//! defined more than once, debug information, constants no code or
//! declaration refers to, files stored uncompressed,
//! native libraries for processors a device doesn't have, or not stripped;
//! and, though it wastes nothing, native libraries that aren't aligned for
//! devices whose pages are 16 KB.
//!
//! Each is what the file itself shows. Files said to be the same are, byte
//! for byte. A size is the file's own bytes' where those are stored as they
//! are, and a share of the compressed size where they are compressed
//! ([`Item::is_share`]). What would be saved by compressing is at least
//! what coding each byte by how often it occurs saves, which every
//! compressor does better than.
//!
//! Archives in the archive (a web application's JARs) are read as it is, to
//! [`DEEPEST`] deep.

mod scan;

use std::collections::BTreeMap;

use turbonop_core::text::thousands as num;
use turbonop_hash::Map as HashMap;
use turbonop_image::BytecodeKind;

use crate::recommend::Recommendation;
use scan::{File, Scan, What};

/// How deep archives in archives are read.
pub const DEEPEST: u32 = 4;

/// What 64-bit native libraries must be aligned to for a device whose pages
/// are 16 KB.
const LARGE_PAGE: u64 = 0x4000;

/// What is found of a file's packaging.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Files whose bytes are the same.
    IdenticalFiles,
    /// Classes defined more than once, not all alike.
    DuplicateClasses,
    /// Line numbers, local variables' names, and source files' names.
    DebugInformation,
    /// Constants of class files that nothing in the class refers to.
    UnusedConstants,
    /// Files stored uncompressed that compress, or that compressing made
    /// larger.
    Compression,
    /// Native libraries for one more kind of processor.
    ExtraProcessors,
    /// Native libraries with symbols or debug information.
    UnstrippedLibraries,
    /// Native libraries not aligned for 16 KB pages.
    UnalignedLibraries,
}

impl Kind {
    /// Every kind, in the order they are shown.
    pub const ALL: [Self; 8] = [
        Self::IdenticalFiles,
        Self::DuplicateClasses,
        Self::DebugInformation,
        Self::UnusedConstants,
        Self::Compression,
        Self::ExtraProcessors,
        Self::UnstrippedLibraries,
        Self::UnalignedLibraries,
    ];

    /// Its name, as JSON has it.
    pub fn name(self) -> &'static str {
        match self {
            Self::IdenticalFiles => "identical-files",
            Self::DuplicateClasses => "duplicate-classes",
            Self::DebugInformation => "debug-information",
            Self::UnusedConstants => "unused-constants",
            Self::Compression => "compression",
            Self::ExtraProcessors => "extra-processors",
            Self::UnstrippedLibraries => "unstripped-libraries",
            Self::UnalignedLibraries => "unaligned-libraries",
        }
    }

    /// Its name, for people.
    pub fn title(self) -> &'static str {
        match self {
            Self::IdenticalFiles => "Identical files",
            Self::DuplicateClasses => "Classes defined more than once",
            Self::DebugInformation => "Debug information",
            Self::UnusedConstants => "Constants nothing refers to",
            Self::Compression => "Compression",
            Self::ExtraProcessors => "Native libraries for other processors",
            Self::UnstrippedLibraries => "Native libraries not stripped",
            Self::UnalignedLibraries => "Native libraries not aligned for 16 KB pages",
        }
    }

    /// What can be done about it.
    pub fn advice(self) -> &'static str {
        match self {
            Self::IdenticalFiles => {
                "keep one of each group of files that are the same, byte for byte, if what reads them can be told where it is"
            }
            Self::DuplicateClasses => {
                "keep one definition of each class: where one class loader sees them all, it loads only the first it finds"
            }
            Self::DebugInformation => {
                "compile releases without debug information (javac -g:none; or shrink them with R8 or ProGuard): stack traces then have no line numbers, unless a mapping file is kept"
            }
            Self::UnusedConstants => {
                "write these class files again without the constants nothing in them refers to (javac leaves the name of a class whose constant's value it copied, and tools that edit class files may leave more; ProGuard drops them)"
            }
            Self::Compression => {
                "compress files that shrink by it, and store those that grow (what is saved is at least this; a Java runtime's image is as jlink --compress says)"
            }
            Self::ExtraProcessors => {
                "ship an app bundle, or an APK for each kind of processor: a device uses the native libraries for one"
            }
            Self::UnstrippedLibraries => {
                "strip the native libraries (strip --strip-all; keep the originals to symbolize crashes)"
            }
            Self::UnalignedLibraries => {
                "link with -Wl,-z,max-page-size=16384, and align those stored uncompressed to 16 KB (zipalign -P 16): a device with 16 KB pages can't map them as they are"
            }
        }
    }
}

/// One thing found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// The file, class, or kind of processor.
    pub name: String,
    /// What it wastes, in bytes of the file.
    pub size: u64,
    /// Whether that is a share of a compressed size, by the sizes of what
    /// was compressed: an estimate.
    pub is_share: bool,
    /// Each of the files it is in, or that are the same, by path.
    pub places: Vec<String>,
    /// More of it, if there is more to say.
    pub detail: String,
}

/// What was found of one kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub kind: Kind,
    /// Each, the most wasteful first.
    pub items: Vec<Item>,
}

impl Group {
    /// What they waste in all.
    pub fn size(&self) -> u64 {
        self.items.iter().fold(0, |n, i| n.saturating_add(i.size))
    }

    /// Whether that is an estimate, some of it.
    pub fn is_share(&self) -> bool {
        self.items.iter().any(|i| i.is_share)
    }
}

/// What is found of the class file, DEX file, or archive `data`: a group
/// for each kind there is any of.
pub fn find(data: &[u8]) -> Vec<Group> {
    let kind = BytecodeKind::of(data);
    let scan = Scan::of(data);
    let files = &scan.files;
    let same = scan.identical();
    let is_android = kind.is_some_and(BytecodeKind::is_android);
    let found = Kind::ALL.map(|k| Group {
        kind: k,
        items: match k {
            Kind::IdenticalFiles => identical_files(files, &scan.distinct(&same)),
            Kind::DuplicateClasses => duplicate_classes(files, &same),
            Kind::DebugInformation => debug_information(files),
            Kind::UnusedConstants => unused_constants(files),
            Kind::Compression => compression(files, is_android),
            // (A store splits a bundle by itself.)
            Kind::ExtraProcessors if kind == Some(BytecodeKind::Apk) => processors(files),
            Kind::ExtraProcessors => Vec::new(),
            Kind::UnstrippedLibraries => unstripped(files),
            Kind::UnalignedLibraries if is_android => unaligned(files),
            Kind::UnalignedLibraries => Vec::new(),
        },
    });
    let mut out = Vec::from(found);
    out.retain(|g| !g.items.is_empty());
    for g in &mut out {
        g.items
            .sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.name.cmp(&b.name)));
    }
    out
}

/// What `groups` recommend: each that would save something.
pub fn recommendations(groups: &[Group]) -> Vec<Recommendation> {
    let recommended = groups.iter().map(|g| {
        let shares = match g.is_share() {
            true => " (some of these sizes are shares of compressed ones: estimates)",
            false => "",
        };
        Recommendation {
            kind: g.kind.name(),
            advice: format!("{}{shares}", g.kind.advice()),
            saving: g.size(),
            examples: g
                .items
                .iter()
                .filter(|i| i.size > 0)
                .map(|i| (i.name.clone(), i.size))
                .collect(),
        }
    });
    recommended
        .filter(|r| r.saving >= crate::recommend::MIN_SAVING)
        .collect()
}

/// What several copies waste: all but the largest (whichever is kept, at
/// least this is saved).
fn all_but_one(sizes: impl Iterator<Item = u64>) -> u64 {
    let (sum, most) = sizes.fold((0u64, 0u64), |(sum, most), s| {
        (sum.saturating_add(s), most.max(s))
    });
    sum - most
}

fn identical_files(files: &[File], same: &[Vec<usize>]) -> Vec<Item> {
    let group = |g: &Vec<usize>| {
        let all: Vec<&File> = g.iter().filter_map(|&i| files.get(i)).collect();
        let first = all.first()?;
        Some(Item {
            name: first.path.clone(),
            size: all_but_one(all.iter().map(|f| f.packed)),
            is_share: all.iter().any(|f| f.is_share),
            places: all.iter().map(|f| f.path.clone()).collect(),
            detail: format!("{} copies of {} bytes", num(all.len()), num(first.whole)),
        })
    };
    same.iter()
        .filter_map(group)
        .filter(|i| i.size > 0)
        .collect()
}

/// Classes of one name defined in several places, unless each is a class
/// file of the same bytes (which are identical files). A multi-release
/// JAR's classes for later releases are meant to be so.
fn duplicate_classes(files: &[File], same: &[Vec<usize>]) -> Vec<Item> {
    let group_of: HashMap<usize, usize> = same
        .iter()
        .enumerate()
        .flat_map(|(g, all)| all.iter().map(move |&f| (f, g)))
        .collect();
    // Each definition: the file, and its size in the class or DEX file.
    let mut by_name: BTreeMap<&str, Vec<(usize, u64)>> = BTreeMap::new();
    for (i, f) in files.iter().enumerate() {
        match &f.what {
            What::Class {
                name,
                is_versioned: false,
                ..
            } if name != "module-info" => {
                by_name.entry(name).or_default().push((i, f.packed));
            }
            What::Dex { classes, .. } => {
                for (name, size) in classes {
                    by_name.entry(name).or_default().push((i, f.scaled(*size)));
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (name, all) in by_name {
        if all.len() < 2 {
            continue;
        }
        let is_class = |i: usize| matches!(files[i].what, What::Class { .. });
        let group = group_of.get(&all[0].0);
        if group.is_some()
            && all
                .iter()
                .all(|a| is_class(a.0) && group_of.get(&a.0) == group)
        {
            continue;
        }
        out.push(Item {
            name: name.replace('/', "."),
            size: all_but_one(all.iter().map(|a| a.1)),
            is_share: all
                .iter()
                .any(|&(i, _)| files[i].is_share || (!is_class(i) && files[i].is_packed())),
            places: all.iter().map(|&(i, _)| files[i].path.clone()).collect(),
            detail: format!("{} definitions, not all alike", num(all.len())),
        });
    }
    out
}

fn debug_information(files: &[File]) -> Vec<Item> {
    files
        .iter()
        .filter_map(|f| {
            let (size, detail) = match &f.what {
                What::Class { debug, .. } => {
                    let parts = [
                        (debug.lines, "line numbers"),
                        (debug.locals, "local variables"),
                        (debug.source, "source file"),
                    ];
                    let parts = parts.iter().filter(|p| p.0 > 0);
                    let parts: Vec<String> = parts
                        .map(|(n, what)| format!("{what}: {}", num(*n)))
                        .collect();
                    (debug.lines + debug.locals + debug.source, parts.join(", "))
                }
                What::Dex { debug, .. } => (*debug, "line numbers and local variables".into()),
                _ => return None,
            };
            (size > 0).then(|| Item {
                name: f.path.clone(),
                size: f.scaled(size),
                is_share: f.is_share || f.is_packed(),
                places: vec![f.path.clone()],
                detail,
            })
        })
        .collect()
}

fn unused_constants(files: &[File]) -> Vec<Item> {
    files
        .iter()
        .filter_map(|f| {
            let What::Class { unused, .. } = &f.what else {
                return None;
            };
            (unused.size > 0).then(|| Item {
                name: f.path.clone(),
                size: f.scaled(unused.size),
                is_share: f.is_share || f.is_packed(),
                places: vec![f.path.clone()],
                detail: match unused.count {
                    1 => "1 constant".to_string(),
                    n => format!("{} constants", num(n)),
                },
            })
        })
        .collect()
}

fn compression(files: &[File], is_android: bool) -> Vec<Item> {
    files
        .iter()
        .filter_map(|f| {
            let (size, detail) = if f.is_packed() {
                let more = f.packed.checked_sub(f.whole).filter(|&n| n > 0)?;
                (more, "compressing it made it larger".to_string())
            } else {
                // (Android maps these from the package, and since version
                // 11 must be able to the resource table.)
                let is_mapped = matches!(f.what, What::Native(_)) || f.path == "resources.arsc";
                if is_android && is_mapped {
                    return None;
                }
                let coded = f.coded?;
                let less = f.whole.checked_sub(coded).filter(|&n| n > 0)?;
                (less, format!("stored, {} bytes", num(f.whole)))
            };
            Some(Item {
                name: f.path.clone(),
                size,
                is_share: f.is_share,
                places: vec![f.path.clone()],
                detail,
            })
        })
        // (What a few bytes cost is the archive's own granularity.)
        .filter(|i| i.size >= 64 && !i.is_share)
        .collect()
}

/// An APK's native libraries by ABI, but for the one with the most of them.
fn processors(files: &[File]) -> Vec<Item> {
    let mut by_abi: BTreeMap<&str, (u64, Vec<String>)> = BTreeMap::new();
    for f in files.iter().filter(|f| f.depth == 0) {
        let within = f.path.strip_prefix("lib/").and_then(|p| p.split_once('/'));
        if let Some((abi, _)) = within {
            let all = by_abi.entry(abi).or_default();
            all.0 = all.0.saturating_add(f.packed);
            all.1.push(f.path.clone());
        }
    }
    let most = by_abi.iter().max_by_key(|(_, all)| all.0);
    let most = most.map(|(abi, _)| *abi);
    by_abi
        .into_iter()
        .filter(|(abi, _)| Some(*abi) != most)
        .map(|(abi, (size, places))| Item {
            name: abi.to_string(),
            size,
            is_share: false,
            detail: match places.len() {
                1 => "1 file".to_string(),
                n => format!("{} files", num(n)),
            },
            places,
        })
        .collect()
}

fn unstripped(files: &[File]) -> Vec<Item> {
    files
        .iter()
        .filter_map(|f| {
            let What::Native(library) = &f.what else {
                return None;
            };
            (library.strippable > 0).then(|| Item {
                name: f.path.clone(),
                size: f.scaled(library.strippable),
                is_share: f.is_share || f.is_packed(),
                places: vec![f.path.clone()],
                detail: format!(
                    "{} of its {} bytes are symbols and debug information",
                    num(library.strippable),
                    num(f.whole)
                ),
            })
        })
        .collect()
}

/// 64-bit native libraries whose segments, or whose places in the package
/// if they are mapped from it, aren't aligned to 16 KB.
fn unaligned(files: &[File]) -> Vec<Item> {
    files
        .iter()
        .filter_map(|f| {
            let What::Native(library) = &f.what else {
                return None;
            };
            let align = library.segment_alignment?;
            let mut why = Vec::new();
            if align % LARGE_PAGE != 0 {
                why.push(format!("its segments are aligned to {} bytes", num(align)));
            }
            if f.depth == 0 && !f.is_packed() && f.offset % LARGE_PAGE != 0 {
                why.push(format!("it is stored at {:#x}", f.offset));
            }
            (!why.is_empty()).then(|| Item {
                name: f.path.clone(),
                size: 0,
                is_share: false,
                places: vec![f.path.clone()],
                detail: why.join("; "),
            })
        })
        .collect()
}
