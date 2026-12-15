//! `.cil$sy`: each function's scopes and local symbols. A stream per IL
//! unit ([`super::IlUnits`]), in the units' order, each ending with tag
//! 0x06; a function's record ([`super::FunctionIl::symbols_offset`]) gives
//! where its stream starts. The records are those of `.cil$gl` (a local
//! variable's is a global's, its scope's number where a global has 0),
//! and three of their own: a scope (0x03), a scope's start (0x0D), and a
//! local static (0x07). See docs/ltcg-il.md.

use alloc::vec::Vec;
use turbonop_core::Result;

use super::Reader;
use super::globals::{Constant, NamedType, Traits, attribute_list, tag, traits, value_type};

/// A scope's record's tag (`.cil$sy`'s own).
const SCOPE: u8 = 0x03;

/// A scope: the function's own (kind 0x1F), a block's (0x1E), a label
/// (0, named), and others (`try`, `__try`, a coroutine's: 0x08 to 0x48
/// seen).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope<'data> {
    /// The record's offset in `.cil$sy`.
    pub offset: usize,
    /// Its depth, it seems (1 the function's).
    pub level: u8,
    /// Its id.
    pub id: u32,
    /// What it is (see [`Scope`]).
    pub kind: u8,
    /// A label's name (none for others).
    pub name: &'data [u8],
    /// Two bytes (what they count is not known: 1 and 1 for most).
    pub counts: [u8; 2],
}

/// What a local symbol is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalKind<'data> {
    /// A parameter or automatic variable (tag 0x01, or 0x02 an aggregate).
    Variable {
        /// 3 a parameter, 1 an automatic variable (as seen).
        class: u8,
        /// Its size.
        size: u32,
        /// Its type's index in `.cil$db` (or a CodeView primitive's).
        type_index: u32,
        /// Its value's type (as [`IlSymbol::machine_type`](super::IlSymbol::machine_type)).
        machine_type: u8,
        /// The class of its type (as [`IlSymbol::type_class`](super::IlSymbol::type_class)).
        type_class: u8,
        /// An aggregate's alignment.
        alignment: Option<u8>,
        /// The common fields.
        traits: Traits<'data>,
    },
    /// A temporary the compiler made (tag 0x1A), with no name.
    Unnamed {
        /// Its size.
        size: u32,
        /// Its type's index in `.cil$db` (or a CodeView primitive's).
        type_index: u32,
        /// Its value's type.
        machine_type: u8,
        /// The class of its type.
        type_class: u8,
        /// The common fields.
        traits: Traits<'data>,
    },
    /// A local static (tag 0x07): the global variable it is (by its id;
    /// its record in `.cil$gl`, if anything refers to it).
    Static {
        /// Its size.
        size: u32,
        /// Its type's index in `.cil$db` (or a CodeView primitive's).
        type_index: u32,
        /// Its value's type.
        machine_type: u8,
        /// The global variable's id.
        global: u32,
    },
}

/// A local symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Local<'data> {
    /// The record's offset in `.cil$sy`.
    pub offset: usize,
    /// The number of the scope it is in (its [`LocalItem::Begin`]).
    pub scope: u8,
    /// Its id.
    pub id: u32,
    /// The byte before its name (as [`IlSymbol::flags`](super::IlSymbol::flags); 0 for
    /// records without one).
    pub flags: u8,
    /// Its name: undecorated for parameters and automatic variables,
    /// decorated for a local static.
    pub name: &'data [u8],
    /// What it is.
    pub kind: LocalKind<'data>,
}

/// One of a function's records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalItem<'data> {
    /// A scope.
    Scope(Scope<'data>),
    /// A scope's start: its number (1 the parameters', 2 the function
    /// body's, and on in order).
    Begin(u8),
    /// A local symbol.
    Local(Local<'data>),
    /// A named type the function declares.
    Type(NamedType<'data>),
    /// A constant the function declares.
    Constant(Constant<'data>),
}

/// One function's stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionLocals<'data> {
    /// Where it starts in `.cil$sy`.
    pub offset: usize,
    /// Where it ends (past its end tag) in `.cil$sy`.
    pub end: usize,
    /// Its records, in order.
    pub items: Vec<LocalItem<'data>>,
}

impl<'data> FunctionLocals<'data> {
    /// Its local symbols.
    pub fn locals(&self) -> impl Iterator<Item = &Local<'data>> + '_ {
        self.items.iter().filter_map(|item| match item {
            LocalItem::Local(local) => Some(local),
            _ => None,
        })
    }

    /// Its function scope's id (the first scope).
    pub fn scope_id(&self) -> Option<u32> {
        self.items.iter().find_map(|item| match item {
            LocalItem::Scope(scope) => Some(scope.id),
            _ => None,
        })
    }
}

/// `.cil$sy`, read.
#[derive(Clone, Debug)]
pub struct Locals<'data> {
    /// Each function's stream, in order.
    pub functions: Vec<FunctionLocals<'data>>,
    /// Whether every stream was walked to the section's end; else where
    /// the first record not understood starts (the streams before it are
    /// read).
    pub walked: core::result::Result<(), usize>,
}

impl Default for Locals<'_> {
    fn default() -> Self {
        Self {
            functions: Vec::new(),
            walked: Ok(()),
        }
    }
}

impl<'data> Locals<'data> {
    /// Reads `.cil$sy`, as far as it is understood ([`Locals::walked`]).
    pub fn parse(section: &'data [u8]) -> Result<Self> {
        let mut out = Self::default();
        let mut reader = Reader::new(section, 0);
        while reader.position < section.len() {
            let start = reader.position;
            match function(&mut reader) {
                Some(items) => out.functions.push(FunctionLocals {
                    offset: start,
                    end: reader.position,
                    items,
                }),
                None => {
                    out.walked = Err(reader.position.max(start));
                    break;
                }
            }
        }
        Ok(out)
    }

    /// The stream that starts at `offset`.
    pub fn at(&self, offset: u32) -> Option<&FunctionLocals<'data>> {
        let index = self
            .functions
            .binary_search_by_key(&(offset as usize), |function| function.offset)
            .ok()?;
        self.functions.get(index)
    }
}

/// A function's stream, from `reader.position` to past its end tag.
fn function<'d>(reader: &mut Reader<'d>) -> Option<Vec<LocalItem<'d>>> {
    let mut items = Vec::new();
    loop {
        let at = reader.position;
        let item_tag = *reader.data.get(at)?;
        let item = match item_tag {
            tag::END => {
                reader.position += 1;
                return Some(items);
            }
            SCOPE => {
                reader.position += 1;
                let level = reader.u8()?;
                let id = reader.id()?;
                let kind = reader.u8()?;
                let name = reader.c_string()?;
                let counts = [reader.u8()?, reader.u8()?];
                LocalItem::Scope(Scope {
                    offset: at,
                    level,
                    id,
                    kind,
                    name,
                    counts,
                })
            }
            tag::BEGIN => {
                reader.position += 1;
                LocalItem::Begin(reader.u8()?)
            }
            tag::SCALAR | tag::AGGREGATE => {
                reader.position += 1;
                let scope = reader.u8()?;
                let id = reader.id()?;
                let flags = reader.u8()?;
                let name = reader.c_string()?;
                let (machine_type, type_class) = value_type(reader)?;
                let _zero = reader.u8()?;
                let class = reader.u8()?;
                let _storage = reader.u8()?;
                let size = reader.compressed_u32()?;
                let mut traits = traits(reader, false)?;
                let type_index = reader.compressed_u32()?;
                let alignment = if item_tag == tag::AGGREGATE {
                    Some(reader.u8()?)
                } else {
                    None
                };
                attribute_list(reader, &mut traits)?;
                LocalItem::Local(Local {
                    offset: at,
                    scope,
                    id,
                    flags,
                    name,
                    kind: LocalKind::Variable {
                        class,
                        size,
                        type_index,
                        machine_type,
                        type_class,
                        alignment,
                        traits,
                    },
                })
            }
            tag::UNNAMED => {
                reader.position += 1;
                let scope = reader.u8()?;
                let id = reader.id()?;
                let (machine_type, type_class) = value_type(reader)?;
                let size = reader.compressed_u32()?;
                let mut traits = traits(reader, false)?;
                let type_index = reader.compressed_u32()?;
                attribute_list(reader, &mut traits)?;
                LocalItem::Local(Local {
                    offset: at,
                    scope,
                    id,
                    flags: 0,
                    name: &[],
                    kind: LocalKind::Unnamed {
                        size,
                        type_index,
                        machine_type,
                        type_class,
                        traits,
                    },
                })
            }
            tag::LOCAL_STATIC => {
                reader.position += 1;
                let scope = reader.u8()?;
                let id = reader.id()?;
                let name = reader.c_string()?;
                let (machine_type, _class) = value_type(reader)?;
                let _zero = reader.u8()?;
                let size = reader.compressed_u32()?;
                let _storage = reader.take(2)?;
                let type_index = reader.compressed_u32()?;
                let global = reader.id()?;
                let _unknown = reader.u8()?;
                LocalItem::Local(Local {
                    offset: at,
                    scope,
                    id,
                    flags: 0,
                    name,
                    kind: LocalKind::Static {
                        size,
                        type_index,
                        machine_type,
                        global,
                    },
                })
            }
            tag::TYPE => LocalItem::Type(super::globals::named_type_at(reader, at)?),
            tag::CONSTANT => LocalItem::Constant(super::globals::constant_at(reader, at)?),
            _ => return None,
        };
        items.push(item);
    }
}
