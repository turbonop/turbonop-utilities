//! What a binary holds besides its code and data, and what it says of
//! itself: a PE image's resources (version information, manifests, string
//! and message tables, dialogs, menus, accelerators, icons, cursors,
//! bitmaps); a Mach-O image's Info.plist, entitlements, and versions; an
//! ELF image's notes and `.comment`; a WebAssembly module's producers and
//! custom sections; a 16-bit (NE) image's resources.

pub mod decoded;
mod elf;
mod macho;
mod ne;
mod pe;
mod summary;
mod wasm;

use serde::{Serialize, Serializer};
use turbonop_pe_image::resource_data as rd;

pub use decoded::Decoded;
pub use wasm::producers;

/// How an item is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Version,
    Text,
    Strings,
    Messages,
    Dialog,
    Menu,
    Accelerators,
    /// An icon or cursor group (of `RT_ICON`s or `RT_CURSOR`s).
    Group,
    /// One icon or cursor image.
    Image {
        cursor: bool,
    },
    Bitmap,
    /// Name and value pairs.
    Table,
    Hex,
}

impl View {
    /// Its name, as it is serialized.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            View::Version => "version",
            View::Text => "text",
            View::Strings => "strings",
            View::Messages => "messages",
            View::Dialog => "dialog",
            View::Menu => "menu",
            View::Accelerators => "accelerators",
            View::Group => "group",
            View::Image { .. } => "image",
            View::Bitmap => "bitmap",
            View::Table => "table",
            View::Hex => "hex",
        }
    }
}

impl Serialize for View {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

/// What a binary holds: one resource, note, or section.
pub struct Item<'d> {
    /// How it's named on the command line (`TYPE/NAME/LANGUAGE`, or a
    /// name).
    pub id: String,
    /// Its group (a resource's type, or what it is).
    pub group: String,
    pub name: String,
    pub language: Option<u16>,
    pub data: &'d [u8],
    pub view: View,
    /// A resource's type and name, if they're IDs.
    pub type_id: Option<u16>,
    pub name_id: Option<u16>,
    /// What it holds, if it's made rather than stored (versions, notes).
    pub pairs: Vec<(String, String)>,
}

impl<'d> Item<'d> {
    fn new(id: String, group: &str, name: &str, data: &'d [u8], view: View) -> Self {
        Item {
            id,
            group: group.to_string(),
            name: name.to_string(),
            language: None,
            data,
            view,
            type_id: None,
            name_id: None,
            pairs: Vec::new(),
        }
    }
}

/// A file is no image of a kind that holds resources.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotAnImage;

impl std::fmt::Display for NotAnImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not a PE, Mach-O, ELF, WebAssembly, or NE image")
    }
}

impl std::error::Error for NotAnImage {}

/// What an image holds.
pub struct Resources<'d> {
    pub items: Vec<Item<'d>>,
    /// Whether there are more than are listed: only in a damaged image (see
    /// [`MAX_ITEMS`] and [`most_bytes`]).
    pub cut: bool,
}

impl<'d> From<Vec<Item<'d>>> for Resources<'d> {
    fn from(items: Vec<Item<'d>>) -> Self {
        Resources { items, cut: false }
    }
}

impl<'d> Resources<'d> {
    /// What `data`, an image, holds.
    ///
    /// # Errors
    ///
    /// If it is no image of a kind that holds any.
    pub fn read(data: &'d [u8], slice: turbonop_macho::SliceChoice) -> Result<Self, NotAnImage> {
        items(data, slice)
    }

    /// The item with this `id` (any case, if none has it exactly).
    #[must_use]
    pub fn find(&self, id: &str) -> Option<&Item<'d>> {
        let exact = self.items.iter().find(|i| i.id == id);
        exact.or_else(|| self.items.iter().find(|i| i.id.eq_ignore_ascii_case(id)))
    }

    /// What `item` holds, in a line.
    #[must_use]
    pub fn summary(&self, item: &Item<'d>) -> String {
        summary::summary(item, &self.items)
    }

    /// `item` as a file of its own: a group's icon or cursor file, a
    /// bitmap's, else its bytes as stored.
    #[must_use]
    pub fn file(&self, item: &Item<'d>) -> Vec<u8> {
        saved(item, &self.items)
    }

    /// The images of `item`, an icon or cursor group, with their
    /// resources' bytes, and whether they are cursors.
    #[must_use]
    pub fn images(&self, item: &Item<'d>) -> Option<(bool, Vec<Image<'_>>)> {
        group_images(item, &self.items)
    }
}

/// The most items listed: many times what any image has, but a damaged
/// one's directories can name the same ones over and over.
const MAX_ITEMS: usize = 1 << 18;

/// The most bytes the items of a file of `size` bytes have in all: many
/// times the file's own (a damaged one's can overlap).
const fn most_bytes(size: usize) -> usize {
    size.saturating_mul(16).saturating_add(1 << 24)
}

/// A language's name.
#[must_use]
pub fn language(lcid: u16) -> String {
    turbonop_program_model::lcid::language_name(lcid).to_string()
}

/// What `data` holds.
fn items(data: &[u8], slice: turbonop_macho::SliceChoice) -> Result<Resources<'_>, NotAnImage> {
    if let Ok(pe) = turbonop_pe_image::ImageFile::parse(data) {
        return Ok(pe::pe_items(&pe, data.len()));
    }
    if let Ok(image) = turbonop_image::AnyImage::parse_with(data, slice) {
        if let Some(m) = image.macho() {
            return Ok(macho::macho_items(m, image.macho_image()).into());
        }
        if let Some(e) = image.elf() {
            return Ok(elf::elf_items(e).into());
        }
        if let Some(w) = image.wasm() {
            return Ok(wasm::wasm_items(w).into());
        }
    }
    if let Ok(ne) = turbonop_ne::NeFile::parse(data) {
        return Ok(ne::ne_items(&ne, data.len()));
    }
    Err(NotAnImage)
}

/// Whether `data` reads as text (UTF-8, or UTF-16 with its mark).
fn looks_like_text(data: &[u8]) -> bool {
    if data.starts_with(&[0xFF, 0xFE]) || data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return true;
    }
    let head = &data[..data.len().min(512)];
    !head.is_empty()
        && std::str::from_utf8(head)
            .is_ok_and(|s| s.chars().all(|c| !c.is_control() || c.is_whitespace()))
}

/// `data` as text: UTF-16 (with its mark), else UTF-8.
#[must_use]
pub fn text_of(data: &[u8]) -> String {
    match data {
        [0xFF, 0xFE, rest @ ..] => String::from_utf16_lossy(
            &rest
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect::<Vec<_>>(),
        ),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(data)
            .trim_end_matches('\0')
            .to_string(),
    }
}

/// An icon or cursor image: its group's entry, and its resource's bytes.
pub type Image<'a> = (rd::GroupImage, &'a [u8]);

/// The images of an icon or cursor group, with their resources' bytes.
fn group_images<'a>(item: &Item<'a>, items: &'a [Item<'a>]) -> Option<(bool, Vec<Image<'a>>)> {
    let (cursor, images) = rd::group(item.data)?;
    let kind = if cursor { 1 } else { 3 };
    let found = images
        .into_iter()
        .filter_map(|g| {
            let data = items
                .iter()
                .find(|i| {
                    i.type_id == Some(kind)
                        && i.name_id == Some(g.id)
                        && i.language == item.language
                })
                .or_else(|| {
                    items
                        .iter()
                        .find(|i| i.type_id == Some(kind) && i.name_id == Some(g.id))
                })?
                .data;
            Some((g, data))
        })
        .collect();
    Some((cursor, found))
}

/// One icon or cursor image's size and bits per pixel: a PNG's, or its
/// bitmap's (whose height is the image's and its mask's).
fn image_size(data: &[u8]) -> Option<(u32, u32, u16)> {
    if data.starts_with(b"\x89PNG") {
        let be = |i: usize| u32::from_be_bytes(data.get(i..i + 4)?.try_into().ok()?).into();
        let be: &dyn Fn(usize) -> Option<u32> = &be;
        return Some((be(16)?, be(20)?, u16::from(*data.get(24)?) * 4));
    }
    let le = |i: usize| -> Option<u32> {
        Some(u32::from_le_bytes(data.get(i..i + 4)?.try_into().ok()?))
    };
    let bits = u16::from_le_bytes(data.get(14..16)?.try_into().ok()?);
    Some((le(4)?, le(8)? / 2, bits))
}

/// An item as a file: a group's file, a bitmap's, else as stored.
fn saved(item: &Item<'_>, items: &[Item<'_>]) -> Vec<u8> {
    match item.view {
        View::Group => match group_images(item, items) {
            Some((cursor, images)) => rd::icon_file(cursor, &images),
            None => item.data.to_vec(),
        },
        View::Image { cursor } => single_image(item.data, cursor),
        View::Bitmap => rd::bmp_file(item.data).unwrap_or_else(|| item.data.to_vec()),
        View::Table => item
            .pairs
            .iter()
            .map(|(k, v)| format!("{k}: {v}\n"))
            .collect::<String>()
            .into_bytes(),
        _ => item.data.to_vec(),
    }
}

/// One icon or cursor image as an `.ico` or `.cur` file of its own.
#[must_use]
pub fn single_image(data: &[u8], cursor: bool) -> Vec<u8> {
    let bits = if cursor && data.len() >= 4 {
        &data[4..]
    } else {
        data
    };
    let (w, h, bpp) = image_size(bits).unwrap_or((0, 0, 0));
    let g = rd::GroupImage {
        width: u16::try_from(w).unwrap_or(0),
        height: u16::try_from(h).unwrap_or(0),
        colors: 0,
        planes: 1,
        bits: bpp,
        bytes: u32::try_from(bits.len()).unwrap_or(0),
        id: 0,
    };
    rd::icon_file(cursor, &[(g, data)])
}
