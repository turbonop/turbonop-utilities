//! The resource table (`resources.arsc`): every resource by its id, and its
//! value for each configuration.
//!
//! A resource's id is its package's, its type's, and its own place in the
//! type: `0x7f0c0004` is package 0x7f's type 0x0c's entry 4.

use turbonop_core::Result;

use crate::chunk::{Chunk, kind, malformed};
use crate::config::Config;
use crate::strings::StringPool;
use crate::value::{self, Value};

/// A type's entries are listed by their places, not all of them.
const SPARSE: u8 = 1;
/// Their offsets are two bytes each.
const OFFSET16: u8 = 2;

/// An entry has several values.
const COMPLEX: u16 = 1;
/// Other packages may use it.
const PUBLIC: u16 = 2;
/// An entry is eight bytes, its value within it.
const COMPACT: u16 = 8;

/// The names that a resource of several values gives them, which are no
/// resources: what an attribute's own are (`0x0100_0000` and up).
pub mod names {
    /// An attribute's: the types it may have.
    pub const ATTRIBUTE_TYPE: u32 = 0x0100_0000;
    /// Its least value.
    pub const ATTRIBUTE_MINIMUM: u32 = 0x0100_0001;
    /// Its greatest.
    pub const ATTRIBUTE_MAXIMUM: u32 = 0x0100_0002;
    /// Whether it is to be translated.
    pub const ATTRIBUTE_LOCALIZATION: u32 = 0x0100_0003;
    /// Plurals: `other`, `zero`, `one`, `two`, `few`, `many`, from here.
    pub const PLURAL_OTHER: u32 = 0x0100_0004;
    /// Arrays': their first.
    pub const ARRAY: u32 = 0x0200_0000;
}

/// A resource table.
#[derive(Clone, Debug)]
pub struct Table<'d> {
    /// Its values' strings.
    pub strings: StringPool<'d>,
    /// Its packages (an application's has one).
    pub packages: Vec<Package<'d>>,
    spans: Vec<Span>,
}

/// A package of a table.
#[derive(Clone, Debug)]
pub struct Package<'d> {
    /// Its id: 0x7f for an application's, 0x01 for the system's; 0 for a
    /// shared library's own.
    pub id: u8,
    /// Its name.
    pub name: String,
    /// Its types' names.
    pub type_names: StringPool<'d>,
    /// Its resources' names.
    pub keys: StringPool<'d>,
    /// Each type's resources of one configuration.
    pub types: Vec<Type<'d>>,
    /// The shared libraries it uses: the id each has here, and its name.
    pub libraries: Vec<(u32, String)>,
    /// Resources that have a second id: that, and the final one.
    pub aliases: Vec<(u32, u32)>,
    /// Each type's flags for all its resources.
    specs: Vec<(u8, Chunk<'d>)>,
    /// How far its types' ids are from their names' places.
    type_offset: u32,
    /// Its size.
    pub size: u64,
}

/// The resources of a type that have a value for one configuration.
#[derive(Clone, Copy, Debug)]
pub struct Type<'d> {
    /// The type's id, from 1.
    pub id: u8,
    /// The configuration.
    pub config: Config,
    chunk: Chunk<'d>,
    flags: u8,
    entry_count: u32,
    entries_start: usize,
}

/// A resource's value for one configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Its place in its type.
    pub index: u16,
    /// Its name's place among its package's keys.
    pub key: u32,
    /// Whether other packages may use it.
    pub is_public: bool,
    /// What it is.
    pub content: Content,
}

/// A resource's value for one configuration, as text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    /// The resource's id.
    pub id: u32,
    /// Its name, without its type's: `app_name`.
    pub name: String,
    /// The configuration, as `aapt2` names it (nothing: by default).
    pub config: String,
    /// The value, in a line.
    pub value: String,
}

/// A run of a table's bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    /// What it is: a type's values for one configuration (`string (de)`),
    /// or in brackets what the table has besides (`[strings]`).
    pub name: String,
    /// Where it is in the table.
    pub start: u64,
    /// Its size.
    pub size: u64,
}

/// What a resource is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    /// One value.
    Simple(Value),
    /// Several, by name: a style's, an array's, an attribute's own.
    Bag {
        /// What it adds to (a style's), or 0.
        parent: u32,
        /// The values: each one's name (a resource's id, or one of
        /// [`names`]), and it.
        values: Vec<(u32, Value)>,
    },
}

impl<'d> Table<'d> {
    /// Reads a table.
    ///
    /// # Errors
    ///
    /// If `data` isn't one, or is damaged. (An entry that is, is only
    /// found so when it is read.)
    pub fn parse(data: &'d [u8]) -> Result<Self> {
        let whole = Chunk::read(data, 0, 0)?;
        if whole.kind != kind::TABLE {
            return Err(malformed(0, "resource table"));
        }
        let mut strings = None;
        let mut packages = Vec::new();
        let mut spans = Vec::new();
        for c in whole.children() {
            let c = c?;
            match c.kind {
                kind::STRING_POOL if strings.is_none() => {
                    strings = Some(StringPool::of(&c)?);
                    spans.push(span("[strings]", &c));
                }
                kind::PACKAGE => {
                    let p = Package::of(&c)?;
                    p.spans(&c, &mut spans);
                    packages.push(p);
                }
                _ => {}
            }
        }
        Ok(Self {
            strings: strings.unwrap_or_default(),
            packages,
            spans,
        })
    }

    /// What each byte of the table is for, in order; what no run has is the
    /// headers of what holds the others.
    pub fn spans(&self) -> &[Span] {
        &self.spans
    }

    /// The packages whose id is the resource `id`'s (the system's table has
    /// several, each with types of its own).
    fn packages_of(&self, id: u32) -> impl Iterator<Item = &Package<'d>> {
        let of = id.to_be_bytes()[0];
        self.packages.iter().filter(move |p| p.id == of)
    }

    /// The values of the resource `id`, each for a configuration.
    pub fn values(&self, id: u32) -> Vec<(Config, Entry)> {
        let [_, of, high, low] = id.to_be_bytes();
        let index = u16::from_be_bytes([high, low]);
        let types = self.packages_of(id).flat_map(|p| &p.types);
        types
            .filter(|t| t.id == of)
            .filter_map(|t| Some((t.config, t.entry(index)?.ok()?)))
            .collect()
    }

    /// The name of the resource `id`: `string/app_name`.
    pub fn name(&self, id: u32) -> Option<String> {
        let [_, of, high, low] = id.to_be_bytes();
        let index = u16::from_be_bytes([high, low]);
        self.packages_of(id).find_map(|p| {
            let mut types = p.types.iter().filter(|t| t.id == of);
            let entry = types.find_map(|t| t.entry(index)?.ok())?;
            Some(format!("{}/{}", p.type_name(of)?, p.keys.get(entry.key)?))
        })
    }

    /// What `value` comes to on a device that asks for nothing: the
    /// references followed to their default values (else to the first
    /// there is).
    pub fn resolve(&self, value: Value) -> Value {
        /// How many references are followed (a hostile table's go around).
        const MOST: usize = 16;
        let mut value = value;
        for _ in 0..MOST {
            let Some(id) = value.reference() else { break };
            let all = self.values(id);
            let of_default = all.iter().find(|(c, _)| c.is_default());
            match of_default.or(all.first()).map(|(_, e)| &e.content) {
                Some(Content::Simple(v)) => value = *v,
                _ => break,
            }
        }
        value
    }

    /// `value`, [`resolve`](Self::resolve)d, if that is a string of the
    /// table's.
    pub fn string(&self, value: Value) -> Option<String> {
        match self.resolve(value) {
            Value::String(at) => self.strings.get(at),
            _ => None,
        }
    }
}

fn span(name: impl Into<String>, chunk: &Chunk<'_>) -> Span {
    Span {
        name: name.into(),
        start: chunk.offset as u64,
        size: chunk.data.len() as u64,
    }
}

impl<'d> Package<'d> {
    /// What each of the package's own chunks (`chunk` is all of it) is for.
    fn spans(&self, chunk: &Chunk<'_>, out: &mut Vec<Span>) {
        let type_name = |id: u8| self.type_name(id).unwrap_or_else(|| format!("{id:#04x}"));
        // (Those that didn't read ended the package's reading before this.)
        for c in chunk.children().flatten() {
            let name = match c.kind {
                kind::STRING_POOL => "[names]".into(),
                kind::TYPE_SPEC => match c.u8(8, "") {
                    Ok(id) => format!("{} [flags]", type_name(id)),
                    Err(_) => continue,
                },
                kind::TYPE => match Type::of(&c) {
                    Ok(t) if t.config.is_default() => type_name(t.id),
                    Ok(t) => format!("{} ({})", type_name(t.id), t.config),
                    Err(_) => continue,
                },
                _ => continue,
            };
            out.push(span(name, &c));
        }
    }

    fn of(chunk: &Chunk<'d>) -> Result<Self> {
        let what = "package";
        /// Where the fields after its name are.
        const AFTER_NAME: usize = 12 + 2 * 128;
        let name = (0..128)
            .map(|i| chunk.u16(12 + 2 * i, what))
            .take_while(|u| *u != Ok(0))
            .collect::<Result<Vec<u16>>>()?;
        let pool = |at: usize| -> Result<StringPool<'d>> {
            match chunk.u32(at, what)? as usize {
                0 => Ok(StringPool::default()),
                at => StringPool::of(&Chunk::read(chunk.data, at, chunk.offset)?),
            }
        };
        let mut out = Self {
            id: chunk.u32(8, what)?.to_le_bytes()[0],
            name: String::from_utf16_lossy(&name),
            type_names: pool(AFTER_NAME)?,
            keys: pool(AFTER_NAME + 8)?,
            types: Vec::new(),
            libraries: Vec::new(),
            aliases: Vec::new(),
            specs: Vec::new(),
            // (Older tools' headers end before it.)
            type_offset: match chunk.header_size >= AFTER_NAME + 20 {
                true => chunk.u32(AFTER_NAME + 16, what)?,
                false => 0,
            },
            size: chunk.data.len() as u64,
        };
        for c in chunk.children() {
            let c = c?;
            match c.kind {
                kind::TYPE => out.types.push(Type::of(&c)?),
                kind::LIBRARY => {
                    let count = c.u32(8, what)? as usize;
                    let size = 4 + 2 * 128;
                    for i in 0..count.min(c.data.len() / size) {
                        let at = c.header_size + i * size;
                        let name = (0..128)
                            .map(|k| c.u16(at + 4 + 2 * k, what))
                            .take_while(|u| *u != Ok(0))
                            .collect::<Result<Vec<u16>>>()?;
                        let name = String::from_utf16_lossy(&name);
                        out.libraries.push((c.u32(at, what)?, name));
                    }
                }
                kind::STAGED_ALIAS => {
                    let count = c.u32(8, what)? as usize;
                    for i in 0..count.min(c.data.len() / 8) {
                        let at = c.header_size + 8 * i;
                        out.aliases.push((c.u32(at, what)?, c.u32(at + 4, what)?));
                    }
                }
                kind::TYPE_SPEC => out.specs.push((c.u8(8, what)?, c)),
                _ => {}
            }
        }
        Ok(out)
    }

    /// The name of the type `id`: `string`.
    pub fn type_name(&self, id: u8) -> Option<String> {
        let at = u32::from(id).checked_sub(1)?;
        self.type_names.get(at.checked_sub(self.type_offset)?)
    }

    /// Whether the resource `index` of the type `id` is one whose id isn't
    /// final yet: a preview's.
    pub fn is_staged(&self, id: u8, index: u16) -> bool {
        const STAGED: u32 = 0x2000_0000;
        self.specs.iter().filter(|s| s.0 == id).any(|(_, c)| {
            let count = c.u32(12, "").unwrap_or(0);
            let at = c.header_size + 4 * usize::from(index);
            u32::from(index) < count && c.u32(at, "").is_ok_and(|flags| flags & STAGED != 0)
        })
    }

    /// The ids of its types, in order.
    pub fn type_ids(&self) -> Vec<u8> {
        let mut ids: Vec<u8> = self.types.iter().map(|t| t.id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }
}

impl<'d> Type<'d> {
    fn of(chunk: &Chunk<'d>) -> Result<Self> {
        let what = "resource type";
        let config = Config::read(chunk, 20)?;
        let flags = chunk.u8(9, what)?;
        let count = chunk.u32(12, what)?;
        let each = if flags & OFFSET16 != 0 && flags & SPARSE == 0 {
            2
        } else {
            4
        };
        let table = (count as usize)
            .checked_mul(each)
            .and_then(|n| n.checked_add(chunk.header_size));
        if table.is_none_or(|end| end > chunk.data.len()) {
            return Err(chunk.truncated(chunk.header_size, what));
        }
        Ok(Self {
            id: chunk.u8(8, what)?,
            config,
            chunk: *chunk,
            flags,
            entry_count: count,
            entries_start: chunk.u32(16, what)? as usize,
        })
    }

    /// Its size in the table.
    pub fn size(&self) -> u64 {
        self.chunk.data.len() as u64
    }

    /// How many entries it lists.
    pub(crate) fn listed_count(&self) -> u32 {
        self.entry_count
    }

    /// The place of the listed entry `i`, and where it is among the entries.
    pub(crate) fn listed(&self, i: u32) -> Option<(u16, usize)> {
        let table = self.chunk.header_size;
        let two = |at: usize| self.chunk.u16(at, "").ok();
        if self.flags & SPARSE != 0 {
            let at = table + 4 * i as usize;
            return Some((two(at)?, 4 * usize::from(two(at + 2)?)));
        }
        let index = u16::try_from(i).ok()?;
        if self.flags & OFFSET16 != 0 {
            let at = two(table + 2 * i as usize)?;
            return (at != 0xFFFF).then_some((index, 4 * usize::from(at)));
        }
        let at = self.chunk.u32(table + 4 * i as usize, "").ok()?;
        (at != 0xFFFF_FFFF).then_some((index, at as usize))
    }

    /// Its entries, by their places.
    pub fn entries(&self) -> impl Iterator<Item = Result<Entry>> + '_ {
        let all = (0..self.entry_count).filter_map(|i| self.listed(i));
        all.map(|(index, at)| self.read(index, at))
    }

    /// The entry of place `index`, if it has a value here.
    fn entry(&self, index: u16) -> Option<Result<Entry>> {
        let found = if self.flags & SPARSE == 0 {
            let i = u32::from(index);
            (i < self.entry_count).then(|| self.listed(i))??
        } else {
            let mut all = (0..self.entry_count).filter_map(|i| self.listed(i));
            all.find(|e| e.0 == index)?
        };
        Some(self.read(index, found.1))
    }

    pub(crate) fn read(&self, index: u16, at: usize) -> Result<Entry> {
        let what = "resource";
        let c = &self.chunk;
        let at = self.entries_start.saturating_add(at);
        let flags = c.u16(at.saturating_add(2), what)?;
        if flags & COMPACT != 0 {
            let kind = flags.to_le_bytes()[1];
            let value = Value::of(kind, c.u32(at + 4, what)?);
            return Ok(Entry {
                index,
                key: u32::from(c.u16(at, what)?),
                is_public: flags & PUBLIC != 0,
                content: Content::Simple(value),
            });
        }
        let key = c.u32(at + 4, what)?;
        let size = usize::from(c.u16(at, what)?);
        let content = if flags & COMPLEX == 0 {
            Content::Simple(Value::read(c, at + size)?)
        } else {
            let count = c.u32(at + 12, what)? as usize;
            let each = 4 + value::SIZE;
            let first = at + size;
            // (No more than the chunk has room for.)
            let room = c.data.len().saturating_sub(first) / each;
            if count > room {
                return Err(c.truncated(first, what));
            }
            let values = (0..count).map(|i| {
                let at = first + i * each;
                Ok((c.u32(at, what)?, Value::read(c, at + 4)?))
            });
            Content::Bag {
                parent: c.u32(at + 8, what)?,
                values: values.collect::<Result<_>>()?,
            }
        };
        Ok(Entry {
            index,
            key,
            is_public: flags & PUBLIC != 0,
            content,
        })
    }
}
