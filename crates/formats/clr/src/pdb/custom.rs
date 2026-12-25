//! Custom debug information: what a compiler says for debuggers besides
//! source lines and scopes, each kind of it named by a GUID (the Portable
//! PDB format's "CustomDebugInformation Table", and the kinds that Roslyn
//! adds).

use turbonop_core::{ErrorKind, Result};

use crate::heaps::Guid;
use crate::metadata::Metadata;
use crate::reader::Cursor;
use crate::tables::{CodedIndex, CustomDebugInformationRow, Token};

/// What custom debug information says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Kind {
    /// Of an async method's `MoveNext`: where it awaits.
    AsyncStepping,
    /// Of a state machine's `MoveNext`: the scopes of the locals that are
    /// its type's fields.
    HoistedLocalScopes,
    /// Of a local: which of its type's `object`s are `dynamic`.
    DynamicLocal,
    /// Of a local: the names of its tuple type's elements.
    TupleElementNames,
    /// Of a module: Visual Basic's default namespace.
    DefaultNamespace,
    /// Of a method: which local is in which slot, for Edit and Continue.
    LocalSlots,
    /// Of a method: its lambdas and their closures, for Edit and Continue.
    Lambdas,
    /// Of a method: its state machine's states, for Edit and Continue.
    StateMachineStates,
    /// Of a document: its text.
    EmbeddedSource,
    /// Of a module: where its source files are on the Web.
    SourceLink,
    /// Of a module: what it was compiled against.
    CompilationReferences,
    /// Of a module: the options it was compiled with.
    CompilationOptions,
    /// Of a type with no method that has lines: the documents it is in.
    TypeDocuments,
    /// Of a constructor: it is its type's primary one.
    PrimaryConstructor,
}

/// The kinds, by their GUIDs.
const KINDS: [(&str, Kind, &str); 14] = [
    (
        "54fd2ac5-e925-401a-9c2a-f94f171072f8",
        Kind::AsyncStepping,
        "async method stepping",
    ),
    (
        "6da9a61e-f8c7-4874-be62-68bc5630df71",
        Kind::HoistedLocalScopes,
        "hoisted local scopes",
    ),
    (
        "83c563c4-b4f3-47d5-b824-ba5441477ea8",
        Kind::DynamicLocal,
        "dynamic local",
    ),
    (
        "ed9fdf71-8879-4747-8ed3-fe5ede3ce710",
        Kind::TupleElementNames,
        "tuple element names",
    ),
    (
        "58b2eab6-209f-4e4e-a22c-b2d0f910c782",
        Kind::DefaultNamespace,
        "default namespace",
    ),
    (
        "755f52a8-91c5-45be-b4b8-209571e552bd",
        Kind::LocalSlots,
        "local slot map",
    ),
    (
        "a643004c-0240-496f-a783-30d64f4979de",
        Kind::Lambdas,
        "lambda map",
    ),
    (
        "8b78cd68-2ede-420b-980b-e15884b8aaa3",
        Kind::StateMachineStates,
        "state machine state map",
    ),
    (
        "0e8a571b-6926-466e-b4ad-8ab04611f5fe",
        Kind::EmbeddedSource,
        "embedded source",
    ),
    (
        "cc110556-a091-4d38-9fec-25ab9a351a6a",
        Kind::SourceLink,
        "source link",
    ),
    (
        "7e4d4708-096e-4c5c-aeda-cb10ba6a740d",
        Kind::CompilationReferences,
        "compilation references",
    ),
    (
        "b5feec05-8cd0-4a83-96da-466284bb4bd8",
        Kind::CompilationOptions,
        "compilation options",
    ),
    (
        "932e74bc-dba9-4478-8d46-0f32a7bab3d3",
        Kind::TypeDocuments,
        "type documents",
    ),
    (
        "9d40ace1-c703-4d0e-bf41-7243060a8fb5",
        Kind::PrimaryConstructor,
        "primary constructor",
    ),
];

impl Kind {
    /// The kind `guid` is, if it is one known.
    pub fn of(guid: Guid) -> Option<Self> {
        let text = guid.to_string();
        let mut kinds = KINDS.iter();
        kinds.find(|(g, ..)| *g == text).map(|&(_, kind, _)| kind)
    }

    /// Its name.
    pub fn name(self) -> &'static str {
        let mut kinds = KINDS.iter();
        kinds.find(|k| k.1 == self).map_or("", |k| k.2)
    }
}

/// An `await` of an async method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Await {
    /// Where it gives up its thread, if what it awaits isn't done.
    pub yields: u32,
    /// Where it goes on after.
    pub resumes: u32,
    /// The method that is in: a MethodDef row.
    pub method: u32,
}

/// A source file's text, as it is embedded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmbeddedSource<'d> {
    /// Its bytes.
    Raw(&'d [u8]),
    /// Its bytes, deflated.
    Deflated {
        /// How many there are.
        size: u32,
        /// They, deflated.
        data: &'d [u8],
    },
}

/// An assembly or module that was given to the compiler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompilationReference {
    /// Its file's name.
    pub name: String,
    /// The aliases it was given: `extern alias`.
    pub aliases: Vec<String>,
    /// Whether it is an assembly, and no module of one.
    pub is_assembly: bool,
    /// Whether its interop types are embedded.
    pub embeds_interop_types: bool,
    /// Its image's time stamp.
    pub timestamp: u32,
    /// Its image's size in memory.
    pub image_size: u32,
    /// Its module's version ID.
    pub module_version_id: Guid,
}

/// A local's slot, for Edit and Continue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalSlot {
    /// It outlives no statement.
    Temporary,
    /// It is a local's, or one the compiler made for a statement.
    Local {
        /// What for: 0 is a local the source declares.
        kind: u8,
        /// Where in the method's syntax it is from.
        syntax_offset: i64,
        /// Which of those from there it is.
        ordinal: u32,
    },
}

/// A method's lambdas, for Edit and Continue.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lambdas {
    /// The method's number among its type's that have lambdas; none, if it
    /// has none.
    pub method: Option<u32>,
    /// Where in its syntax each scope is that has a closure.
    pub closures: Vec<i64>,
    /// Where in its syntax each lambda is, and its closure's number (-1: it
    /// has none; -2: only `this`).
    pub lambdas: Vec<(i64, i64)>,
}

/// What custom debug information says.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Value<'d> {
    /// See [`Kind::AsyncStepping`].
    AsyncStepping {
        /// Where the handler is that the compiler wrote, of an `async void`
        /// method: what it catches, nothing awaits.
        catches: Option<u32>,
        /// Its awaits.
        awaits: Vec<Await>,
    },
    /// See [`Kind::HoistedLocalScopes`]: each's IL offset and length.
    HoistedLocalScopes(Vec<(u32, u32)>),
    /// See [`Kind::DynamicLocal`]: of each type in its type, in the order of
    /// its signature.
    DynamicLocal(Vec<bool>),
    /// See [`Kind::TupleElementNames`]: empty, of one without a name.
    TupleElementNames(Vec<String>),
    /// See [`Kind::DefaultNamespace`].
    DefaultNamespace(String),
    /// See [`Kind::LocalSlots`].
    LocalSlots(Vec<LocalSlot>),
    /// See [`Kind::Lambdas`].
    Lambdas(Lambdas),
    /// See [`Kind::StateMachineStates`]: each's number, and where in the
    /// method's syntax it is from.
    StateMachineStates(Vec<(i32, i64)>),
    /// See [`Kind::EmbeddedSource`].
    EmbeddedSource(EmbeddedSource<'d>),
    /// See [`Kind::SourceLink`]: JSON.
    SourceLink(&'d [u8]),
    /// See [`Kind::CompilationReferences`].
    CompilationReferences(Vec<CompilationReference>),
    /// See [`Kind::CompilationOptions`].
    CompilationOptions(Vec<(String, String)>),
    /// See [`Kind::TypeDocuments`]: Document rows.
    TypeDocuments(Vec<u32>),
    /// See [`Kind::PrimaryConstructor`].
    PrimaryConstructor,
}

impl<'d> Value<'d> {
    /// Decodes `blob`, of kind `kind`.
    ///
    /// # Errors
    ///
    /// If it is damaged.
    pub fn parse(kind: Kind, blob: &'d [u8]) -> Result<Self> {
        let mut c = Cursor::new(blob);
        Ok(match kind {
            Kind::AsyncStepping => async_stepping(&mut c)?,
            Kind::HoistedLocalScopes => {
                let mut scopes = Vec::new();
                while !c.is_empty() {
                    let what = "hoisted local scope";
                    scopes.push((c.u32(what)?, c.u32(what)?));
                }
                Self::HoistedLocalScopes(scopes)
            }
            Kind::DynamicLocal => {
                let bits = blob
                    .iter()
                    .flat_map(|&b| (0..8).map(move |i| b >> i & 1 != 0));
                let mut bits: Vec<bool> = bits.collect();
                // (Padded to a byte.)
                let used = bits.iter().rposition(|&b| b).map_or(0, |i| i + 1);
                bits.truncate(used);
                Self::DynamicLocal(bits)
            }
            Kind::TupleElementNames => {
                let mut names = Vec::new();
                while !c.is_empty() {
                    names.push(terminated(&mut c, "tuple element name")?);
                }
                Self::TupleElementNames(names)
            }
            Kind::DefaultNamespace => {
                Self::DefaultNamespace(String::from_utf8_lossy(blob).into_owned())
            }
            Kind::LocalSlots => Self::LocalSlots(local_slots(&mut c)?),
            Kind::Lambdas => Self::Lambdas(lambdas(&mut c)?),
            Kind::StateMachineStates => Self::StateMachineStates(states(&mut c)?),
            Kind::EmbeddedSource => {
                let size = c.i32("embedded source")?;
                let data = &blob[c.pos()..];
                Self::EmbeddedSource(match u32::try_from(size) {
                    Ok(0) => EmbeddedSource::Raw(data),
                    Ok(size) => EmbeddedSource::Deflated { size, data },
                    Err(_) => return Err(c.error(ErrorKind::Malformed, "embedded source")),
                })
            }
            Kind::SourceLink => Self::SourceLink(blob),
            Kind::CompilationReferences => Self::CompilationReferences(references(&mut c)?),
            Kind::CompilationOptions => {
                let mut options = Vec::new();
                while !c.is_empty() {
                    let what = "compilation option";
                    options.push((terminated(&mut c, what)?, terminated(&mut c, what)?));
                }
                Self::CompilationOptions(options)
            }
            Kind::TypeDocuments => {
                let mut documents = Vec::new();
                while !c.is_empty() {
                    documents.push(c.compressed_u32("type's document")?);
                }
                Self::TypeDocuments(documents)
            }
            Kind::PrimaryConstructor => Self::PrimaryConstructor,
        })
    }
}

fn async_stepping<'d>(c: &mut Cursor<'d>) -> Result<Value<'d>> {
    let what = "async method stepping";
    // (One more than it is; 0, if there is none.)
    let catches = c.u32(what)?.checked_sub(1);
    let mut awaits = Vec::new();
    while !c.is_empty() {
        awaits.push(Await {
            yields: c.u32(what)?,
            resumes: c.u32(what)?,
            method: c.compressed_u32(what)?,
        });
    }
    Ok(Value::AsyncStepping { catches, awaits })
}

/// UTF-8, to a NUL.
fn terminated(c: &mut Cursor<'_>, what: &'static str) -> Result<String> {
    let rest = &c.data()[c.pos()..];
    let end = rest.iter().position(|&b| b == 0);
    let end = end.ok_or_else(|| c.error(ErrorKind::Truncated, what))?;
    let text = c.bytes(end, what)?;
    c.u8(what)?;
    Ok(String::from_utf8_lossy(text).into_owned())
}

/// The least syntax offset, which the others are from: it is negative.
fn baseline(c: &mut Cursor<'_>, what: &'static str) -> Result<i64> {
    Ok(-i64::from(c.compressed_u32(what)?))
}

fn local_slots(c: &mut Cursor<'_>) -> Result<Vec<LocalSlot>> {
    /// What the baseline follows, if it isn't -1.
    const BASELINE: u8 = 0xFF;
    const HAS_ORDINAL: u8 = 0x80;
    let what = "local slot map";
    let mut base = -1;
    let mut slots = Vec::new();
    while !c.is_empty() {
        slots.push(match c.u8(what)? {
            BASELINE => {
                base = baseline(c, what)?;
                continue;
            }
            0 => LocalSlot::Temporary,
            b => LocalSlot::Local {
                kind: (b & !HAS_ORDINAL).wrapping_sub(1),
                syntax_offset: base + i64::from(c.compressed_u32(what)?),
                ordinal: match b & HAS_ORDINAL {
                    0 => 0,
                    _ => c.compressed_u32(what)?,
                },
            },
        });
    }
    Ok(slots)
}

fn lambdas(c: &mut Cursor<'_>) -> Result<Lambdas> {
    /// The least closure number.
    const LEAST: i64 = -2;
    let what = "lambda map";
    if c.is_empty() {
        return Ok(Lambdas::default());
    }
    let method = c.compressed_u32(what)?.checked_sub(1);
    let base = baseline(c, what)?;
    let count = c.compressed_u32(what)?;
    let count = c.check_count(count as usize, 1, what)?;
    let mut out = Lambdas {
        method,
        ..Lambdas::default()
    };
    for _ in 0..count {
        out.closures.push(base + i64::from(c.compressed_u32(what)?));
    }
    while !c.is_empty() {
        let offset = base + i64::from(c.compressed_u32(what)?);
        let closure = LEAST + i64::from(c.compressed_u32(what)?);
        out.lambdas.push((offset, closure));
    }
    Ok(out)
}

fn states(c: &mut Cursor<'_>) -> Result<Vec<(i32, i64)>> {
    let what = "state machine state map";
    if c.is_empty() {
        return Ok(Vec::new());
    }
    let count = c.compressed_u32(what)?;
    let count = c.check_count(count as usize, 2, what)?;
    if count == 0 {
        return Ok(Vec::new());
    }
    let base = baseline(c, what)?;
    let mut states = Vec::new();
    for _ in 0..count {
        let number = c.compressed_i32(what)?;
        states.push((number, base + i64::from(c.compressed_u32(what)?)));
    }
    Ok(states)
}

fn references(c: &mut Cursor<'_>) -> Result<Vec<CompilationReference>> {
    const ASSEMBLY: u8 = 1;
    const EMBEDS_INTEROP_TYPES: u8 = 2;
    let what = "compilation reference";
    let mut references = Vec::new();
    while !c.is_empty() {
        let name = terminated(c, what)?;
        let aliases = terminated(c, what)?;
        let flags = c.u8(what)?;
        references.push(CompilationReference {
            name,
            aliases: match aliases.as_str() {
                "" => Vec::new(),
                all => all.split(',').map(Into::into).collect(),
            },
            is_assembly: flags & ASSEMBLY != 0,
            embeds_interop_types: flags & EMBEDS_INTEROP_TYPES != 0,
            timestamp: c.u32(what)?,
            image_size: c.u32(what)?,
            module_version_id: Guid(c.array(what)?),
        });
    }
    Ok(references)
}

/// Custom debug information: a row of its table.
#[derive(Clone, Copy, Debug)]
pub struct Custom<'d> {
    /// What it is of.
    pub parent: CodedIndex,
    /// What it says, if that is a kind known.
    pub kind: Option<Kind>,
    /// Its bytes.
    pub blob: &'d [u8],
}

impl<'d> Custom<'d> {
    /// Row `rid`'s, if there is one that can be read.
    pub fn of_row(md: &Metadata<'d>, rid: u32) -> Option<Self> {
        let row: CustomDebugInformationRow = md.row(rid)?;
        Some(Self {
            parent: row.parent,
            kind: md.guids().get(row.kind).ok()?.and_then(Kind::of),
            blob: md.blob(row.value).ok()?,
        })
    }

    /// What a portable PDB says of kind `kind` of `parent`: none, if it says
    /// nothing, or that is damaged.
    pub fn find(md: &Metadata<'d>, parent: Token, kind: Kind) -> Option<Value<'d>> {
        let rows = md.custom_debug_information(parent).into_iter();
        let mut all = rows.filter_map(|rid| Self::of_row(md, rid));
        let its = all.find(|c| c.kind == Some(kind))?;
        Value::parse(kind, its.blob).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        for (guid, kind, name) in KINDS {
            assert_eq!(kind.name(), name);
            assert_eq!(guid.len(), 36);
        }
        assert_eq!(Kind::of(Guid([0; 16])), None);
    }

    #[test]
    fn edit_and_continue_maps() {
        // A baseline of -3; a temporary; a local 5 after it; the second of
        // kind 6 from 2 after it.
        let blob = [0xFF, 3, 0, 1, 5, 0x87, 2, 1];
        let local = |kind, syntax_offset, ordinal| LocalSlot::Local {
            kind,
            syntax_offset,
            ordinal,
        };
        assert_eq!(
            Value::parse(Kind::LocalSlots, &blob).unwrap(),
            Value::LocalSlots(vec![LocalSlot::Temporary, local(0, 2, 0), local(6, -1, 1)])
        );
        // The first method, one closure at 0, and a lambda in it, and one
        // that has none.
        let blob = [1, 1, 1, 1, 9, 2, 12, 1];
        assert_eq!(
            Value::parse(Kind::Lambdas, &blob).unwrap(),
            Value::Lambdas(Lambdas {
                method: Some(0),
                closures: vec![0],
                lambdas: vec![(8, 0), (11, -1)],
            })
        );
        // States 0 and -3.
        let blob = [2, 1, 0, 4, 0x7B, 6];
        assert_eq!(
            Value::parse(Kind::StateMachineStates, &blob).unwrap(),
            Value::StateMachineStates(vec![(0, 3), (-3, 5)])
        );
    }

    #[test]
    fn damaged() {
        let blobs: [&[u8]; 4] = [
            &[0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 65, 0, 66],
            &[3, 1, 0xC0, 0, 0, 1],
            &[0xFF, 0xFF, 0xFF, 0xFF, 1],
            b"a\0b\0\x03\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
        ];
        for blob in blobs {
            for (_, kind, _) in KINDS {
                for n in 0..=blob.len() {
                    let _ = Value::parse(kind, &blob[..n]);
                }
            }
        }
        assert!(Value::parse(Kind::EmbeddedSource, &[0xFF; 4]).is_err());
    }
}
