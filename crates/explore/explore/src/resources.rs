//! What a binary holds besides its code and data, and what it says of
//! itself: a PE image's resources, a Mach-O image's Info.plist, an ELF
//! image's notes, a WebAssembly module's custom sections, a package's files
//! (see [`turbonop_metadata::resources`]).

use std::path::Path;

use serde::Serialize;
use turbonop_metadata::resources::{self, Decoded, Resources, View, language};

use crate::{Error, Session};

/// What is asked of a binary.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The binary.
    pub image: &'a Path,
    /// What of it.
    pub question: Question<'a>,
}

/// What of a binary's resources is asked.
#[derive(Clone, Copy, Debug)]
pub enum Question<'a> {
    /// What they are.
    List,
    /// One, by its ID, decoded.
    Item {
        /// Its ID.
        id: &'a str,
        /// The most bytes to give of what isn't decoded.
        most: usize,
    },
    /// All of them, decoded.
    All {
        /// The most bytes to give of each that isn't decoded.
        most: usize,
    },
    /// One, by its ID, as a file of its own: an icon or cursor group's, a
    /// bitmap's; else as it is stored.
    File(&'a str),
}

/// The answer to each [`Question`]. It serializes as what it holds.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum Response {
    /// To [`Question::List`].
    List(List<Entry>),
    /// To [`Question::Item`].
    Item(Box<Item>),
    /// To [`Question::All`].
    All(List<Item>),
    /// To [`Question::File`].
    File(File),
}

/// What a binary holds.
#[derive(Clone, Debug, Serialize)]
pub struct List<T> {
    /// The binary's name.
    pub path: String,
    /// What it holds.
    pub items: Vec<T>,
    /// Whether there is more: only of a damaged one.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// One resource, note, or section.
#[derive(Clone, Debug, Serialize)]
pub struct Entry {
    /// What names it: its type, name, and language, or a name.
    pub id: String,
    /// Its type, or what it is.
    pub group: String,
    /// Its name.
    pub name: String,
    /// Its language, if it has one.
    pub language: Option<String>,
    /// Its size (0 of what is gathered, not stored).
    pub size: usize,
    /// What it holds, in a line.
    pub summary: String,
    /// Whether it is a file, in a package: its ID is its path.
    #[serde(rename = "isFile", skip_serializing_if = "std::ops::Not::not")]
    pub is_file: bool,
    /// How it is decoded.
    pub view: View,
}

/// One resource, note, or section, decoded.
#[derive(Clone, Debug, Serialize)]
pub struct Item {
    /// What it is.
    #[serde(flatten)]
    pub entry: Entry,
    /// What it holds.
    #[serde(flatten)]
    pub content: Decoded,
}

/// One resource, note, or section as a file. (It serializes without its
/// bytes.)
#[derive(Clone, Debug, Serialize)]
pub struct File {
    /// Its ID.
    pub id: String,
    /// The file's size.
    pub size: usize,
    /// The file.
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

/// Answers `request`.
///
/// # Errors
///
/// A binary that can't be read; [`Error::NotFound`], if it is of no kind
/// that holds any, or has none with the ID asked for.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    session.check()?;
    let path = request.image;
    let data = turbonop_member::open(path).map_err(turbonop_program::Error::io(path))?;
    let held = Resources::read(&data, session.slice())
        .map_err(|why| Error::NotFound(format!("{}: {why}", path.display())))?;
    let file = path.file_name().unwrap_or(path.as_os_str());
    let file = file.to_string_lossy().into_owned();
    let find = |id: &str| {
        held.find(id).ok_or_else(|| {
            Error::NotFound(format!(
                "{file} has no resource '{id}' (hexcavator resources {} lists them)",
                path.display()
            ))
        })
    };
    let decoded = |item: &resources::Item<'_>, most: usize| Item {
        entry: entry(&held, item),
        content: held.decode(item, most),
    };
    Ok(match request.question {
        Question::Item { id, most } => Response::Item(Box::new(decoded(find(id)?, most))),
        Question::File(id) => {
            let item = find(id)?;
            let bytes = held
                .file(item)
                .map_err(|e| Error::NotFound(format!("{file}: {id}: {e}")))?;
            Response::File(File {
                id: item.id.clone(),
                size: bytes.len(),
                bytes,
            })
        }
        Question::List => Response::List(List {
            items: held.items.iter().map(|i| entry(&held, i)).collect(),
            truncated: held.cut,
            path: file,
        }),
        Question::All { most } => {
            let items = held.items.iter().map(|i| {
                session.check()?;
                Ok(decoded(i, most))
            });
            Response::All(List {
                items: items.collect::<Result<_, Error>>()?,
                truncated: held.cut,
                path: file,
            })
        }
    })
}

fn entry(held: &Resources<'_>, item: &resources::Item<'_>) -> Entry {
    Entry {
        id: item.id.clone(),
        group: item.group.clone(),
        name: item.name.clone(),
        language: item.language.map(language),
        size: item.size,
        summary: held.summary(item),
        is_file: item.is_file(),
        view: item.view,
    }
}
