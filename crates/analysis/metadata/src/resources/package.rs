//! What a package (a JAR, an APK, an app bundle) holds besides its code:
//! its manifest, the values in its resource table, and its other files.

use std::borrow::Cow;
use std::collections::BTreeMap;

use turbonop_android::table::Listed;
use turbonop_android::{Document, Table, xml};
use turbonop_core::Result;
use turbonop_image::BytecodeKind;
use turbonop_zip::{Archive, Entry};

use super::*;

/// How much of each file is read to list it.
const START: usize = 4096;

/// A package whose files are items.
pub(super) struct Package<'d> {
    archive: Archive<'d>,
    /// The names of the resources in its table, by their ids.
    names: BTreeMap<u32, String>,
}

impl<'d> Package<'d> {
    /// All of the file `entry`.
    pub(super) fn read(&self, entry: &Entry<'d>) -> Result<Cow<'d, [u8]>> {
        self.archive.read(entry)
    }

    /// Compiled XML (either kind) as XML.
    pub(super) fn xml(&self, data: &[u8]) -> Result<String> {
        Ok(document(data)?.to_xml(|id| self.names.get(&id).cloned()))
    }
}

/// Compiled XML, of an APK or of a bundle.
pub(super) fn document(data: &[u8]) -> Result<Document> {
    if xml::is_compiled(data) {
        Document::parse(data)
    } else {
        Document::parse_proto(data)
    }
}

/// What a file is in a package, by its place there.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Group {
    Manifest,
    Table,
    Resource,
    Other,
}

impl Group {
    /// The group of the file `path`, but of code and packages, which aren't
    /// resources.
    fn of(path: &str) -> Option<Self> {
        /// The extensions of what is code, or a package of its own.
        const CODE: [&str; 11] = [
            "class", "dex", "jar", "war", "apk", "aar", "so", "dll", "exe", "dylib", "jnilib",
        ];
        let name = path.rsplit('/').next().unwrap_or(path);
        if let Some((_, extension)) = name.rsplit_once('.')
            && CODE.iter().any(|c| c.eq_ignore_ascii_case(extension))
        {
            return None;
        }
        Some(match name {
            "AndroidManifest.xml" => Self::Manifest,
            _ if path.eq_ignore_ascii_case(turbonop_java::jar::MANIFEST_NAME) => Self::Manifest,
            "resources.arsc" | "resources.pb" => Self::Table,
            // (A bundle's are in each of its modules.)
            _ if path.split('/').take(2).any(|d| d == "res") => Self::Resource,
            _ => Self::Other,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::Manifest => "Manifest",
            Self::Table => "Resource table",
            Self::Resource => "Resources",
            Self::Other => "Other files",
        }
    }
}

/// What `archive`, a package of the kind `kind`, holds; `size` is its own.
pub(super) fn package_items(
    archive: Archive<'_>,
    kind: BytecodeKind,
    size: usize,
) -> Resources<'_> {
    let read = archive.par_map(|e| {
        let name = e.name();
        let group = Group::of(&name).filter(|_| !e.is_dir())?;
        if name == "resources.arsc" {
            return Some((group, archive.read(e).unwrap_or_default()));
        }
        // (What doesn't read is listed all the same, and said to be so when
        // it is asked for.)
        Some((group, archive.read_start(e, START).unwrap_or_default()))
    });
    let mut left = most_bytes(size);
    let mut cut = false;
    let mut names = BTreeMap::new();
    let mut found: Vec<(Group, Item<'_>)> = Vec::new();
    for (entry, read) in archive.entries().iter().zip(read) {
        let Some((group, start)) = read else { continue };
        let name = entry.name().into_owned();
        if name == "resources.arsc"
            && let Ok(table) = Table::parse(&start)
        {
            let items = table_items(&table, &mut left, &mut names, &mut cut);
            found.extend(items.into_iter().map(|i| (group, i)));
            continue;
        }
        let size = usize::try_from(entry.uncompressed_size).unwrap_or(usize::MAX);
        let bytes = size.saturating_add(3 * name.len());
        left = match left.checked_sub(bytes) {
            Some(left) if found.len() < MAX_ITEMS => left,
            _ => {
                cut = true;
                break;
            }
        };
        let compiled = xml::is_compiled(&start)
            || kind == BytecodeKind::AppBundle
                && name.ends_with(".xml")
                && !looks_like_text(&start);
        let view = if compiled {
            View::Xml
        } else if picture(&start).is_some() {
            View::Picture
        } else if looks_like_text(&start) {
            View::Text
        } else {
            View::Hex
        };
        let mut item = Item::new(name.clone(), group.name(), &name, &[], view);
        item.data = start;
        item.size = size;
        item.file = Some(*entry);
        found.push((group, item));
    }
    found.sort_by_key(|f| f.0);
    // (The system's table has several types of one name, and an archive can
    // have several entries of one.)
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for (_, item) in &mut found {
        let count = seen.entry(item.id.clone()).or_default();
        *count += 1;
        if *count > 1 {
            item.id = format!("{} [{count}]", item.id);
        }
    }
    Resources {
        items: found.into_iter().map(|f| f.1).collect(),
        cut,
        package: Some(Package { archive, names }),
    }
}

/// The values of `table`, an item for each type (`string`), as long as
/// there are bytes `left`.
fn table_items<'d>(
    table: &Table<'_>,
    left: &mut usize,
    names: &mut BTreeMap<u32, String>,
    cut: &mut bool,
) -> Vec<Item<'d>> {
    let mut items = Vec::new();
    let several = table.packages.len() > 1;
    for p in &table.packages {
        for of in p.type_ids() {
            let kind = p.type_name(of).unwrap_or_else(|| format!("{of:#04x}"));
            let name = match several {
                true => format!("{}:{kind}", p.name),
                false => kind.clone(),
            };
            let mut pairs = Vec::new();
            for l in table.listed(p, of) {
                let Listed {
                    id,
                    name,
                    config,
                    value,
                } = l;
                let shown = match config.is_empty() {
                    true => name.clone(),
                    false => format!("{name} ({config})"),
                };
                let bytes = shown.len() + value.len() + name.len() + 64;
                let Some(rest) = left.checked_sub(bytes) else {
                    *cut = true;
                    break;
                };
                *left = rest;
                names.entry(id).or_insert_with(|| format!("{kind}/{name}"));
                pairs.push((shown, value));
            }
            let id = format!("resources.arsc/{name}");
            let mut item = Item::new(id, Group::Table.name(), &name, &[], View::Table);
            item.pairs = pairs;
            items.push(item);
        }
    }
    items
}

/// Which kind of picture `data` starts as: its name, and its media type.
pub(super) fn picture(data: &[u8]) -> Option<(&'static str, &'static str)> {
    match data {
        [0x89, b'P', b'N', b'G', ..] => Some(("PNG", "image/png")),
        [0xFF, 0xD8, 0xFF, ..] => Some(("JPEG", "image/jpeg")),
        [b'G', b'I', b'F', b'8', ..] => Some(("GIF", "image/gif")),
        [
            b'R',
            b'I',
            b'F',
            b'F',
            _,
            _,
            _,
            _,
            b'W',
            b'E',
            b'B',
            b'P',
            ..,
        ] => Some(("WebP", "image/webp")),
        _ => None,
    }
}

/// A picture in a line: its size, where that is easily known, and kind.
pub(super) fn picture_summary(data: &[u8]) -> String {
    let Some((kind, _)) = picture(data) else {
        return String::new();
    };
    let size = match kind {
        "PNG" => image_size(data).map(|(w, h, _)| (w, h)),
        "GIF" => data.get(6..10).map(|b| {
            let two = |i: usize| u32::from(u16::from_le_bytes([b[i], b[i + 1]]));
            (two(0), two(2))
        }),
        _ => None,
    };
    size.map_or(kind.into(), |(w, h)| format!("{w}×{h}, {kind}"))
}

/// Compiled XML in a line: its outermost element, and how many it has.
pub(super) fn xml_summary(data: &[u8]) -> String {
    let Ok(document) = document(data) else {
        return "(damaged: not compiled XML)".into();
    };
    let count = document.elements().count();
    let root = document.elements().next().map_or("", |(_, e)| &e.name);
    let s = if count == 1 { "" } else { "s" };
    format!("<{root}>, {count} element{s}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn archive(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = turbonop_zip::write::Writer::new(std::io::Cursor::new(Vec::new()));
        for (name, data) in files {
            let mut entry = out.entry(name).unwrap();
            entry.write(data).unwrap();
            entry.finish().unwrap();
        }
        out.finish().unwrap().into_inner()
    }

    /// Pictures, by their first bytes; what isn't code; two files of one
    /// name.
    #[test]
    fn files_of_a_package() {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x20\0\0\0\x10\x08\x06".to_vec();
        // (Longer than what is read to list it.)
        png.resize(3 * START, 7);
        let data = archive(&[
            ("META-INF/MANIFEST.MF", b"A: 1\r\nB: 2\r\n\r\nName: x\r\n"),
            ("a/B.class", b"\xCA\xFE\xBA\xBE"),
            ("a/picture", &png),
            ("a/x.gif", b"GIF89a\x03\0\x02\0"),
            ("a/bytes", &[0, 1, 2]),
            ("a/bytes", &[3]),
            ("lib/a.jar", b"PK"),
        ]);
        let held = Resources::read(&data, turbonop_macho::SliceChoice::default()).unwrap();
        let shown: Vec<(&str, &str, String)> = held
            .items
            .iter()
            .map(|i| (&*i.id, i.view.name(), held.summary(i)))
            .collect();
        let expected = [
            ("META-INF/MANIFEST.MF", "text", "A: 1; B: 2"),
            ("a/picture", "picture", "32×16, PNG"),
            ("a/x.gif", "picture", "3×2, GIF"),
            ("a/bytes", "hex", ""),
            ("a/bytes [2]", "hex", ""),
        ];
        assert_eq!(shown, expected.map(|(a, b, c)| (a, b, c.to_string())));

        let picture = held.find("a/picture").unwrap();
        assert_eq!((picture.size, picture.data.len()), (3 * START, START));
        assert_eq!(held.file(picture).unwrap(), png);
        let Decoded::Image { file: Some(file) } = held.decode(picture, 16) else {
            panic!("not a picture");
        };
        assert_eq!((file.file, file.mime), (png, "image/png"));
        let second = held.find("a/bytes [2]").unwrap();
        assert_eq!(held.file(second).unwrap(), [3]);
    }
}
