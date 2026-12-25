//! The sections of a file of bytecode: its own parts, every byte in one.

use alloc::vec::Vec;

use turbonop_dex::{Dex, MapItemType};
use turbonop_java::runtime_image::RuntimeImage;
use turbonop_java::{ClassFile, Jar};
use turbonop_zip::Archive;

use super::{BytecodeKind, JMOD_MAGIC};
use crate::{Section, SectionFlags};

const DATA: u32 = SectionFlags::READ | SectionFlags::DATA;
const CODE: u32 = SectionFlags::READ | SectionFlags::EXECUTE | SectionFlags::CODE;

/// Each part's start, name, and flags.
type Starts<'data> = Vec<(u64, &'data [u8], u32)>;

pub(super) fn sections<'data>(data: &'data [u8], kind: BytecodeKind) -> Vec<Section<'data>> {
    let mut starts = match kind {
        BytecodeKind::Dex => dex(data),
        BytecodeKind::Class => class(data),
        BytecodeKind::Jar => jar(data),
        BytecodeKind::RuntimeImage => runtime_image(data),
        _ => package(data, kind),
    };
    let len = data.len() as u64;
    starts.retain(|s| s.0 < len);
    starts.sort_by_key(|s| s.0);
    // (Two parts at one place: only an empty or a damaged one's.)
    starts.dedup_by_key(|s| s.0);
    if starts.first().is_none_or(|s| s.0 > 0) {
        starts.insert(0, (0, b"unknown", DATA));
    }
    let ends: Vec<u64> = starts.iter().skip(1).map(|s| s.0).chain([len]).collect();
    starts
        .into_iter()
        .zip(ends)
        .enumerate()
        .map(|(index, ((start, name, flags), end))| Section {
            index,
            name,
            segment: b"",
            address: start,
            vm_size: end - start,
            file_offset: start,
            file_size: end - start,
            flags: SectionFlags(flags),
            raw_flags: flags,
        })
        .collect()
}

/// A DEX file's parts, as its map lists them (each of a container's).
fn dex(data: &[u8]) -> Starts<'static> {
    let mut out = Starts::new();
    for d in Dex::parse_all(data).unwrap_or_default() {
        out.push((d.offset() as u64, b"header_item", DATA));
        for i in d.map().unwrap_or_default() {
            let flags = if i.kind == MapItemType::CodeItem {
                CODE
            } else {
                DATA
            };
            out.push((u64::from(i.offset), dex_section(i.kind), flags));
        }
        let h = d.header();
        if h.link_size > 0 {
            out.push((u64::from(h.link_off), b"link_data", DATA));
        }
    }
    out
}

/// A part of a DEX file's name, as the format's document has it.
fn dex_section(kind: MapItemType) -> &'static [u8] {
    use MapItemType as I;
    match kind {
        I::HeaderItem => b"header_item",
        I::StringIdItem => b"string_id_item",
        I::TypeIdItem => b"type_id_item",
        I::ProtoIdItem => b"proto_id_item",
        I::FieldIdItem => b"field_id_item",
        I::MethodIdItem => b"method_id_item",
        I::ClassDefItem => b"class_def_item",
        I::CallSiteIdItem => b"call_site_id_item",
        I::MethodHandleItem => b"method_handle_item",
        I::MapList => b"map_list",
        I::TypeList => b"type_list",
        I::AnnotationSetRefList => b"annotation_set_ref_list",
        I::AnnotationSetItem => b"annotation_set_item",
        I::ClassDataItem => b"class_data_item",
        I::CodeItem => b"code_item",
        I::StringDataItem => b"string_data_item",
        I::DebugInfoItem => b"debug_info_item",
        I::AnnotationItem => b"annotation_item",
        I::EncodedArrayItem => b"encoded_array_item",
        I::AnnotationsDirectoryItem => b"annotations_directory_item",
        I::HiddenapiClassDataItem => b"hiddenapi_class_data_item",
        I::Unknown(_) => b"unknown",
    }
}

/// A class file's parts, in its format's order.
fn class(data: &[u8]) -> Starts<'static> {
    let Ok(file) = ClassFile::parse(data) else {
        return Starts::new();
    };
    let l = file.layout();
    [
        (&l.header, &b"header"[..], DATA),
        (&l.constant_pool, b"constant_pool", DATA),
        (&l.declaration, b"declaration", DATA),
        (&l.fields, b"fields", DATA),
        (&l.methods, b"methods", CODE),
        (&l.attributes, b"attributes", DATA),
    ]
    .into_iter()
    .filter(|(r, ..)| r.start < r.end)
    .map(|(r, name, flags)| (r.start, name, flags))
    .collect()
}

/// A JAR's: its entries, and its central directory (with what ends it).
fn jar(data: &[u8]) -> Starts<'static> {
    let Ok(jar) = Jar::parse(data) else {
        return Starts::new();
    };
    let directory = jar.archive().central_directory();
    let mut out: Starts<'static> = alloc::vec![(0, b"entries", CODE)];
    out.retain(|_| directory.start > 0);
    out.push((directory.start, b"central directory", DATA));
    out
}

/// A runtime image's: its tables; its modules', each with its files; and its
/// directories.
fn runtime_image(data: &[u8]) -> Starts<'_> {
    let Ok(image) = RuntimeImage::parse(data) else {
        return Starts::new();
    };
    let h = &image.header;
    let mut out: Starts<'_> = alloc::vec![
        (0, b"header", DATA),
        (h.displacements.start, b"hash table", DATA),
        (h.offsets.start, b"offsets", DATA),
        (h.locations.start, b"locations", DATA),
        (h.names.start, b"names", DATA),
    ];
    let first = out.len();
    for r in &image.resources {
        let part = if r.is_directory() {
            (r.offset, &b"directories"[..], DATA)
        } else {
            (r.offset, r.module, CODE)
        };
        if out.len() == first || out.last().is_some_and(|l| l.1 != part.1) {
            out.push(part);
        }
    }
    out
}

/// A package's: its entries, each run of those in one directory together,
/// each with what comes before the next; its signing block; and its central
/// directory (with what ends it).
fn package(data: &[u8], kind: BytecodeKind) -> Starts<'_> {
    let Ok(archive) = Archive::parse(data) else {
        return Starts::new();
    };
    let directory = archive.central_directory();
    let mut entries: Vec<(u64, &[u8])> = archive
        .entries()
        .iter()
        .filter_map(|e| {
            let start = e.local_header_offset.checked_add(archive.base())?;
            Some((start, directory_of(e.raw_name, kind)))
        })
        .filter(|e| e.0 < directory.start)
        .collect();
    entries.sort_by_key(|e| e.0);
    entries.dedup_by_key(|e| e.1);
    let mut out: Starts<'_> = entries
        .into_iter()
        .map(|(start, name)| (start, name, if is_code(name) { CODE } else { DATA }))
        .collect();
    if kind == BytecodeKind::Jmod && data.starts_with(JMOD_MAGIC) {
        out.push((0, b"header", DATA));
    }
    if let Some(block) = turbonop_android::signing::range(data, directory.start) {
        out.retain(|s| s.0 < block.start);
        out.push((block.start, b"signing block", DATA));
    }
    out.push((directory.start, b"central directory", DATA));
    out
}

/// The directory that says what the entry `name` is (`res/`,
/// `lib/arm64-v8a/`, `base/dex/`), or its name, if it is in none.
fn directory_of(name: &[u8], kind: BytecodeKind) -> &[u8] {
    let after = |from: usize| {
        let rest = name.get(from..).unwrap_or_default();
        rest.iter().position(|&b| b == b'/').map(|at| from + at + 1)
    };
    // (A bundle's are each in a module.)
    let module = match kind {
        BytecodeKind::AppBundle => after(0).unwrap_or(0),
        _ => 0,
    };
    let Some(end) = after(module) else {
        return name;
    };
    // (These have others, each to be told from the rest.)
    let end = match &name[module..end] {
        b"lib/" | b"jni/" | b"WEB-INF/" => after(end).unwrap_or(end),
        _ => end,
    };
    &name[..end]
}

/// Whether what is in the directory `name` (or the file it is) is code.
fn is_code(name: &[u8]) -> bool {
    let has = |part: &[u8]| name.windows(part.len()).any(|w| w == part);
    name.ends_with(b".dex")
        || name.ends_with(b".jar")
        || name.ends_with(b"dex/")
        || name.ends_with(b"classes/")
        || has(b"lib/")
        || has(b"jni/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directories() {
        for (kind, name, directory) in [
            (BytecodeKind::Apk, "classes.dex", "classes.dex"),
            (BytecodeKind::Apk, "res/layout/main.xml", "res/"),
            (BytecodeKind::Apk, "lib/x86_64/libc.so", "lib/x86_64/"),
            (BytecodeKind::Apk, "lib/", "lib/"),
            (
                BytecodeKind::AppBundle,
                "BundleConfig.pb",
                "BundleConfig.pb",
            ),
            (BytecodeKind::AppBundle, "base/dex/classes.dex", "base/dex/"),
            (
                BytecodeKind::AppBundle,
                "base/lib/x86/a.so",
                "base/lib/x86/",
            ),
            (
                BytecodeKind::AppBundle,
                "base/resources.pb",
                "base/resources.pb",
            ),
            (BytecodeKind::War, "WEB-INF/lib/a.jar", "WEB-INF/lib/"),
            (BytecodeKind::War, "WEB-INF/web.xml", "WEB-INF/"),
        ] {
            let found = directory_of(name.as_bytes(), kind);
            assert_eq!(found, directory.as_bytes(), "{name}");
        }
    }
}
