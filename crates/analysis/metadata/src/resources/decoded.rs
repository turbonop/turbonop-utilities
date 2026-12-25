//! What an item holds, decoded; and as it is serialized: bytes in base64,
//! pairs as objects.

use serde::{Serialize, Serializer};
use turbonop_pe_image::resource_data::{self as rd, MenuItem, NameOrId};
use turbonop_pe_image::version::{VersionInfo, dotted};

use super::package::picture;
use super::{Item, Resources, View, language, single_image, text_of};

/// What an item holds, by its [`View`].
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum Decoded {
    /// Version information (`None`: it isn't any).
    Version {
        /// It.
        #[serde(flatten)]
        version: Option<Version>,
    },
    /// Text.
    Text {
        /// It.
        text: String,
    },
    /// A block of a string table.
    Strings {
        /// Each string's ID, and the string.
        #[serde(serialize_with = "ids_and_texts")]
        strings: Vec<(u32, String)>,
    },
    /// A message table.
    Messages {
        /// Each message's ID, and the message.
        #[serde(serialize_with = "ids_and_texts")]
        messages: Vec<(u32, String)>,
    },
    /// A dialog.
    Dialog {
        /// It (`None`: it isn't one).
        #[serde(skip_serializing_if = "Option::is_none")]
        dialog: Option<Dialog>,
    },
    /// A menu.
    Menu {
        /// Its items (`None`: it isn't one).
        menu: Option<Vec<MenuEntry>>,
    },
    /// An accelerator table.
    Accelerators {
        /// Its keys.
        accelerators: Vec<Accelerator>,
    },
    /// An icon or cursor group.
    Group {
        /// It (`None`: it isn't one).
        #[serde(flatten)]
        group: Option<Group>,
    },
    /// An icon's or cursor's one image, a bitmap, or a picture.
    Image {
        /// It, as a file (`None`: it isn't one).
        #[serde(flatten)]
        file: Option<ImageFile>,
    },
    /// Names and values.
    Table {
        /// Them.
        #[serde(serialize_with = "names_and_values")]
        pairs: Vec<(String, String)>,
    },
    /// What can't be read.
    Damaged {
        /// Why.
        damaged: String,
    },
    /// What isn't decoded.
    Hex {
        /// Its bytes, or the first of them.
        #[serde(rename = "base64", serialize_with = "as_base64")]
        bytes: Vec<u8>,
        /// Whether there are more.
        truncated: bool,
    },
}

/// Version information.
#[derive(Clone, Debug, Serialize)]
pub struct Version {
    /// What it says in numbers.
    pub fixed: Option<FixedVersion>,
    /// Its strings, in each language.
    pub tables: Vec<Strings>,
    /// The languages it says it is in.
    pub translations: Vec<Translation>,
}

/// What version information says in numbers.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FixedVersion {
    /// The file's version: `1.2.3.4`.
    pub file_version: String,
    /// The product's.
    pub product_version: String,
    /// Its flags, by name.
    pub flags: Vec<&'static str>,
    /// What kind of file it is.
    #[serde(rename = "type")]
    pub file_type: &'static str,
}

/// Version information's strings in one language.
#[derive(Clone, Debug, Serialize)]
pub struct Strings {
    /// The language and code page: `040904B0`.
    pub key: String,
    /// The strings: names and values.
    #[serde(serialize_with = "names_and_values")]
    pub strings: Vec<(String, String)>,
}

/// A language version information says it is in.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Translation {
    /// The language's name.
    pub language: String,
    /// The code page.
    pub code_page: u16,
}

/// A dialog.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Dialog {
    /// Its title.
    pub title: String,
    /// Its place and size, in dialog units.
    pub rect: [i16; 4],
    /// Its style, in hexadecimal.
    pub style: String,
    /// Its extended style, in hexadecimal.
    pub ex_style: String,
    /// Its font, if it says.
    pub font: Option<Font>,
    /// Its menu's name, or `#` and its ID.
    pub menu: Option<String>,
    /// Its window class's, if not the usual one.
    pub class: Option<String>,
    /// Its controls.
    pub controls: Vec<Control>,
}

/// A dialog's font.
#[derive(Clone, Debug, Serialize)]
pub struct Font {
    /// Its size, in points.
    pub size: u16,
    /// Its weight.
    pub weight: u16,
    /// Whether it is italic.
    pub italic: bool,
    /// Its name.
    pub face: String,
}

/// A dialog's control.
#[derive(Clone, Debug, Serialize)]
pub struct Control {
    /// Its ID: -1 for one that has none of its own.
    pub id: i64,
    /// Its window class.
    pub class: Option<String>,
    /// Its text, or `#` and the ID of the resource it shows.
    pub text: Option<String>,
    /// Its place and size, in dialog units.
    pub rect: [i16; 4],
    /// Its style, in hexadecimal.
    pub style: String,
}

/// An item of a menu.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum MenuEntry {
    /// A command.
    Command {
        /// Its text.
        text: String,
        /// Its ID.
        id: u32,
    },
    /// A submenu.
    Popup {
        /// Its text.
        text: String,
        /// Its items.
        items: Vec<MenuEntry>,
    },
    /// A line between items.
    Separator {
        /// True.
        separator: bool,
    },
}

/// An accelerator.
#[derive(Clone, Debug, Serialize)]
pub struct Accelerator {
    /// Its keys: `Ctrl+Shift+F1`.
    pub keys: String,
    /// Its command's ID.
    pub id: u16,
}

/// An icon or cursor group.
#[derive(Clone, Debug, Serialize)]
pub struct Group {
    /// Whether it is a cursor's.
    pub cursor: bool,
    /// Its images.
    pub images: Vec<GroupImage>,
    /// All of them, as a file.
    #[serde(flatten)]
    pub file: ImageFile,
}

/// One image of an icon or cursor group.
#[derive(Clone, Debug, Serialize)]
pub struct GroupImage {
    /// Its width in pixels (0: 256).
    pub width: u16,
    /// Its height in pixels (0: 256).
    pub height: u16,
    /// Its bits per pixel.
    pub bits: u16,
    /// Its size, in bytes.
    pub size: usize,
    /// Its resource's ID.
    pub id: u16,
    /// Whether it is a PNG.
    pub png: bool,
    /// It, as an `.ico` or `.cur` file.
    #[serde(rename = "base64", serialize_with = "as_base64")]
    pub file: Vec<u8>,
}

/// An image, as a file of its own.
#[derive(Clone, Debug, Serialize)]
pub struct ImageFile {
    /// The file.
    #[serde(rename = "base64", serialize_with = "as_base64")]
    pub file: Vec<u8>,
    /// Its media type.
    pub mime: &'static str,
}

impl<'d> Resources<'d> {
    /// What `item` holds, decoded; `most` bytes of it, if it isn't.
    #[must_use]
    pub fn decode(&self, item: &Item<'d>, most: usize) -> Decoded {
        let damaged = |e: turbonop_core::Error| Decoded::Damaged {
            damaged: e.to_string(),
        };
        let data = match self.bytes(item) {
            Ok(data) => data,
            Err(e) => return damaged(e),
        };
        let data = &*data;
        match item.view {
            View::Xml => match self.xml(item) {
                Ok(text) => Decoded::Text { text },
                Err(e) => damaged(e),
            },
            View::Picture => Decoded::Image {
                file: picture(data).map(|(_, mime)| ImageFile {
                    file: data.to_vec(),
                    mime,
                }),
            },
            View::Version => Decoded::Version {
                version: VersionInfo::parse(data).map(version),
            },
            View::Text => Decoded::Text {
                text: text_of(data),
            },
            View::Strings => Decoded::Strings {
                strings: rd::string_table(data, item.name_id.unwrap_or(1))
                    .into_iter()
                    .map(|(id, s)| (id, s.trim_end_matches('\0').to_string()))
                    .collect(),
            },
            View::Messages => Decoded::Messages {
                messages: rd::message_table(data)
                    .into_iter()
                    .map(|m| {
                        let text = m.text.trim_end_matches(['\0', '\r', '\n']);
                        (m.id, text.to_string())
                    })
                    .collect(),
            },
            View::Dialog => Decoded::Dialog {
                dialog: rd::dialog(data).map(dialog),
            },
            View::Menu => Decoded::Menu {
                menu: rd::menu(data).map(menu),
            },
            View::Accelerators => Decoded::Accelerators {
                accelerators: rd::accelerators(data).iter().map(accelerator).collect(),
            },
            View::Group => Decoded::Group {
                group: self.images(item).map(|(cursor, images)| Group {
                    cursor,
                    file: icon(rd::icon_file(cursor, &images)),
                    images: images
                        .iter()
                        .map(|(image, data)| group_image(cursor, image, data))
                        .collect(),
                }),
            },
            View::Image { cursor } => Decoded::Image {
                file: Some(icon(single_image(data, cursor))),
            },
            View::Bitmap => Decoded::Image {
                file: rd::bmp_file(data).map(|file| ImageFile {
                    file,
                    mime: "image/bmp",
                }),
            },
            View::Table => Decoded::Table {
                pairs: item.pairs.clone(),
            },
            View::Hex => Decoded::Hex {
                bytes: data[..data.len().min(most)].to_vec(),
                truncated: data.len() > most,
            },
        }
    }
}

fn icon(file: Vec<u8>) -> ImageFile {
    ImageFile {
        file,
        mime: "image/x-icon",
    }
}

fn version(info: VersionInfo) -> Version {
    Version {
        fixed: info.fixed.as_ref().map(|f| FixedVersion {
            file_version: dotted(f.file_version),
            product_version: dotted(f.product_version),
            flags: f.flag_names(),
            file_type: f.type_name(),
        }),
        tables: info
            .tables
            .into_iter()
            .map(|t| Strings {
                key: t.key,
                strings: t.strings,
            })
            .collect(),
        translations: info
            .translations
            .iter()
            .map(|&(lcid, code_page)| Translation {
                language: language(lcid),
                code_page,
            })
            .collect(),
    }
}

/// A name, or `#` and an ID.
fn name_or_id(name: NameOrId) -> Option<String> {
    match name {
        NameOrId::None => None,
        NameOrId::Id(id) => Some(format!("#{id}")),
        NameOrId::Name(name) => Some(name),
    }
}

fn dialog(d: rd::Dialog) -> Dialog {
    let control = |c: rd::Control| Control {
        id: if c.id == 0xFFFF || c.id == u32::MAX {
            -1
        } else {
            i64::from(c.id)
        },
        class: match c.class {
            NameOrId::Id(atom) if let Some(name) = rd::control_class(atom) => {
                Some(name.to_string())
            }
            other => name_or_id(other),
        },
        text: name_or_id(c.text),
        rect: c.rect.into(),
        style: format!("{:#010x}", c.style),
    };
    Dialog {
        title: d.title,
        rect: d.rect.into(),
        style: format!("{:#010x}", d.style),
        ex_style: format!("{:#010x}", d.ex_style),
        font: d.font.map(|(size, weight, italic, face)| Font {
            size,
            weight,
            italic,
            face,
        }),
        menu: name_or_id(d.menu),
        class: name_or_id(d.class),
        controls: d.controls.into_iter().map(control).collect(),
    }
}

fn menu(items: Vec<MenuItem>) -> Vec<MenuEntry> {
    items
        .into_iter()
        .map(|i| match i {
            MenuItem::Command { text, id, .. } => MenuEntry::Command { text, id },
            MenuItem::Popup { text, items, .. } => MenuEntry::Popup {
                text,
                items: menu(items),
            },
            MenuItem::Separator => MenuEntry::Separator { separator: true },
        })
        .collect()
}

fn accelerator(a: &rd::Accelerator) -> Accelerator {
    let mut keys: Vec<String> = [(8, "Ctrl"), (0x10, "Alt"), (4, "Shift")]
        .into_iter()
        .filter(|(bit, _)| a.flags & bit != 0)
        .map(|(_, name)| name.to_string())
        .collect();
    keys.push(key_name(a.key, a.flags & 1 != 0));
    Accelerator {
        keys: keys.join("+"),
        id: a.id,
    }
}

fn group_image(cursor: bool, image: &rd::GroupImage, data: &[u8]) -> GroupImage {
    // (A cursor's begins with its hot spot.)
    let bits = if cursor && data.len() >= 4 {
        &data[4..]
    } else {
        data
    };
    GroupImage {
        width: image.width,
        height: image.height,
        bits: image.bits,
        size: data.len(),
        id: image.id,
        png: bits.starts_with(b"\x89PNG"),
        file: single_image(data, cursor),
    }
}

/// A virtual key's name (for accelerators).
fn key_name(key: u16, virtual_key: bool) -> String {
    if !virtual_key {
        return match char::from_u32(u32::from(key)) {
            Some(c) if !c.is_control() => format!("'{c}'"),
            _ => format!("{key:#x}"),
        };
    }
    match key {
        0x08 => "Backspace".into(),
        0x09 => "Tab".into(),
        0x0D => "Enter".into(),
        0x1B => "Esc".into(),
        0x20 => "Space".into(),
        0x21 => "PageUp".into(),
        0x22 => "PageDown".into(),
        0x23 => "End".into(),
        0x24 => "Home".into(),
        0x25 => "Left".into(),
        0x26 => "Up".into(),
        0x27 => "Right".into(),
        0x28 => "Down".into(),
        0x2D => "Insert".into(),
        0x2E => "Delete".into(),
        0x30..=0x39 | 0x41..=0x5A => {
            char::from_u32(u32::from(key)).map_or_else(String::new, String::from)
        }
        0x70..=0x87 => format!("F{}", key - 0x6F),
        _ => format!("VK {key:#04x}"),
    }
}

/// Base64 (RFC 4648).
fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// IDs and texts, each pair an object.
fn ids_and_texts<S: Serializer>(all: &[(u32, String)], serializer: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Entry<'a> {
        id: u32,
        text: &'a str,
    }
    serializer.collect_seq(all.iter().map(|(id, text)| Entry { id: *id, text }))
}

/// Names and values, each pair an object.
fn names_and_values<S: Serializer>(
    all: &[(String, String)],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Entry<'a> {
        name: &'a str,
        value: &'a str,
    }
    serializer.collect_seq(all.iter().map(|(name, value)| Entry { name, value }))
}

fn as_base64<S: Serializer>(data: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&base64(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encodes() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn keys_named() {
        assert_eq!(key_name(0x70, true), "F1");
        assert_eq!(key_name(u16::from(b'O'), true), "O");
        assert_eq!(key_name(u16::from(b'o'), false), "'o'");
        assert_eq!(key_name(0xFF, true), "VK 0xff");
    }

    #[test]
    fn bytes_given_and_left_out() {
        let data = [0u8; 10_000];
        let mut module = b"\0asm\x01\0\0\0\0\x92\x4e\x01x".to_vec();
        module.extend(data);
        let held = Resources::read(&module, turbonop_macho::SliceChoice::Host).unwrap();
        let item = held.find("x").unwrap();
        for (most, given) in [(usize::MAX, 10_000), (10_000, 10_000), (16, 16)] {
            let Decoded::Hex { bytes, truncated } = held.decode(item, most) else {
                panic!("another view");
            };
            assert_eq!((bytes.len(), truncated), (given, given < 10_000));
        }
    }
}
