//! A file of LLVM bitcode as debug information: its functions and variables
//! are its symbols, and its debug metadata (`-g`) its source files, lines,
//! inlined functions, and types.
//!
//! An address is an offset into the file (see
//! [`turbonop_image::BitcodeFile`]), and a size is what the IR of something
//! takes there: not its machine code's, which no compiler has made yet.
//! Every byte is a [`Part`]'s, once: a global object's (a function's,
//! variable's, alias's, or ifunc's), or a table's
//! ([`turbonop_llvm_module::layout`]).
//!
//! A function's part is its block: its instructions, its constants, and what
//! debug information is only its own. Of a variable's initializer, what no
//! other object uses is its.
//!
//! A module is one compiland, named as its source file is; one that several
//! were linked into (LTO's, llvm-link's) has several compile units if it has
//! debug information, each of which is one, with its functions, and the
//! module another, with the rest. Of a static library, a module is named as
//! the library's object is.
//!
//! `tests/it/bitcode.rs` checks that each function refers to what llvm-dis's
//! text of it names, and that each instruction's line is its location's
//! there; and that a module's layouts, classes, enumerators, and variables'
//! types are those the DWARF says of the object LLVM's llc makes of it (C++
//! by clang, Rust by rustc).

mod constructors;
mod layouts;
mod references;
mod scopes;
mod types;
mod variables;

pub use constructors::Constructor;
pub use references::Reference;

use std::sync::OnceLock;

use turbonop_core::Result;
use turbonop_hash::Map as HashMap;
use turbonop_llvm_module::layout::{self, Table, What};
use turbonop_llvm_module::{
    AliasKind, Bitcode, ConstantKind, File, FunctionBody, Linkage, Module, ValueRef,
};

use crate::{
    Compiland, Contribution, Frame, FunctionVariables, InlineSites, Recorded, SourceLines, Symbol,
    SymbolKind,
};

/// The library of what is no one object's: the file's tables.
pub const TABLES: &str = "[LLVM]";

/// What a global object is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    /// A function.
    Function,
    /// A global variable.
    Variable,
    /// Another name for one of those.
    Alias,
    /// A function chosen as the program is loaded.
    IFunc,
}

/// A global object of a module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object {
    /// What it is.
    pub kind: ObjectKind,
    /// Its name as its source has it: demangled (`Circle::area() const`); a
    /// nameless one's is its place, as LLVM's assembly has it (`@3`).
    pub name: String,
    /// Its name as linkers see it, but for what the target puts before each
    /// (Mach-O's `_`); empty if it has none.
    pub linkage_name: String,
    /// Its module: an index into [`Bitcode::modules`].
    pub module: u32,
    /// Its value ID in the module.
    pub value: u32,
    /// Its compiland.
    pub compiland: u32,
    /// Whether the module defines it.
    pub is_defined: bool,
    /// Whether other modules can't see it.
    pub is_local: bool,
    /// Where it is: a function's block, a variable's initializer (where it
    /// alone uses it), or else its record.
    pub addr: u64,
    /// The size of that.
    pub size: u64,
    /// The characters of a string literal: a constant that has only an
    /// array of them.
    pub text: Option<Vec<u8>>,
}

/// Whose a part of the file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Owner {
    /// A global object's: where it is ([`Object::addr`]).
    Object(u32),
    /// What else is only that object's: its record, name, attachments, and
    /// the rest of its initializer.
    Rest(u32),
    /// No one object's.
    Table(Table),
}

/// A run of the file's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    /// Where it is.
    pub addr: u64,
    /// Its size.
    pub size: u64,
    /// Whose it is.
    pub owner: Owner,
}

/// What a bitcode file holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Contents {
    /// Its global objects, by address.
    pub objects: Vec<Object>,
    /// Every byte of the file, by address, each once.
    pub parts: Vec<Part>,
    /// The compilands that are modules or compile units.
    units: Vec<Compiland>,
    /// The tables that have a part.
    tables: Vec<Table>,
    /// What didn't read, and why.
    pub unread: Vec<String>,
}

/// A bitcode file, as debug information.
pub struct BitcodeInfo<'data> {
    bitcode: Bitcode<'data>,
    contents: OnceLock<Contents>,
    by_value: OnceLock<HashMap<(u32, u32), u32>>,
    spaces: OnceLock<types::Spaces>,
}

impl<'data> BitcodeInfo<'data> {
    /// Reads `data`, if it is a bitcode file, or a static library whose
    /// objects all are.
    ///
    /// # Errors
    ///
    /// If it isn't, or is damaged past reading.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        Ok(Self {
            bitcode: turbonop_image::BitcodeFile::read(data)?,
            contents: OnceLock::new(),
            by_value: OnceLock::new(),
            spaces: OnceLock::new(),
        })
    }

    /// Its modules.
    pub fn bitcode(&self) -> &Bitcode<'data> {
        &self.bitcode
    }

    /// What it holds.
    pub fn contents(&self) -> &Contents {
        self.contents.get_or_init(|| contents(&self.bitcode))
    }

    /// Whether any module has debug information of its functions.
    pub fn has_debug_information(&self) -> bool {
        let mut bodies = self.bitcode.modules.iter().flat_map(|m| {
            let of = m.bodies.iter();
            of.map(move |b| b.subprogram_id(m).is_some())
        });
        bodies.any(|has| has)
    }

    /// The object that is value `value` of module `module`.
    pub fn object(&self, module: u32, value: u32) -> Option<&Object> {
        let objects = &self.contents().objects;
        let by_value = self.by_value.get_or_init(|| {
            let all = (0u32..).zip(objects);
            all.map(|(i, o)| ((o.module, o.value), i)).collect()
        });
        objects.get(*by_value.get(&(module, value))? as usize)
    }

    /// The object whose part ([`Object::addr`]) `addr` is in.
    pub fn object_at(&self, addr: u64) -> Option<&Object> {
        let all = &self.contents().objects;
        let i = all.partition_point(|o| o.addr <= addr);
        let o = all.get(i.checked_sub(1)?)?;
        (addr - o.addr < o.size).then_some(o)
    }

    /// The module and body of `object`, if it is a function with one.
    pub fn body(&self, object: &Object) -> Option<(&Module<'data>, &FunctionBody<'data>)> {
        let m = self.bitcode.modules.get(object.module as usize)?;
        let ValueRef::Function(f) = m.value(object.value)? else {
            return None;
        };
        Some((m, m.bodies.get(m.functions.get(f)?.body?)?))
    }

    /// The compiland of a part that is `owner`'s.
    pub fn compiland(&self, owner: Owner) -> Option<u32> {
        let contents = self.contents();
        match owner {
            Owner::Object(o) | Owner::Rest(o) => {
                contents.objects.get(o as usize).map(|o| o.compiland)
            }
            Owner::Table(t) => {
                let i = contents.tables.iter().position(|&known| known == t)?;
                Some(index(contents.units.len() + i))
            }
        }
    }

    /// Where each instruction of `body`, a function of `m`, is from: its
    /// source file and line, if it has one.
    pub fn places(&self, m: &Module<'_>, body: &FunctionBody<'_>) -> Vec<Option<(String, u32)>> {
        scopes::places(m, body)
    }

    /// What its objects refer to: the functions they call, and those and the
    /// variables and aliases they use otherwise. One that a module only
    /// declares is the one another defines, if one does.
    pub fn references(&self) -> Vec<Reference> {
        references::references(self)
    }

    /// The parameters and locals of the function at `addr`.
    pub(crate) fn variables(&self, addr: u64) -> Option<FunctionVariables> {
        variables::variables(self, addr)
    }

    pub(crate) fn recorded(&self) -> Recorded {
        Recorded {
            functions: true,
            lines: self.has_debug_information(),
            types: self.has_types(),
            overriding: false,
        }
    }

    /// Its modules (or their compile units), then its tables.
    pub(crate) fn compilands(&self) -> Vec<Compiland> {
        let contents = self.contents();
        let tables = contents.tables.iter().map(|t| Compiland {
            name: t.name().into(),
            library: TABLES.into(),
        });
        contents.units.iter().cloned().chain(tables).collect()
    }

    /// Every byte, by whose it is.
    pub(crate) fn contributions(&self) -> Vec<Contribution> {
        let parts = self.contents().parts.iter();
        parts
            .filter_map(|p| {
                Some(Contribution {
                    addr: p.addr,
                    size: p.size,
                    compiland: self.compiland(p.owner)?,
                    characteristics: 0,
                })
            })
            .collect()
    }

    /// The functions and variables defined.
    pub(crate) fn symbols(&self) -> Vec<Symbol> {
        let defined = self.contents().objects.iter().filter(|o| o.is_defined);
        defined
            .filter_map(|o| {
                let kind = match o.kind {
                    ObjectKind::Function => SymbolKind::Function,
                    ObjectKind::Variable => SymbolKind::Data,
                    ObjectKind::Alias | ObjectKind::IFunc => return None,
                };
                Some(Symbol {
                    kind,
                    addr: o.addr,
                    size: Some(o.size),
                    name: o.name.clone(),
                    compiland: Some(o.compiland),
                    global: !o.is_local,
                    thread_local: false,
                    parent: None,
                    function: None,
                    type_index: self.object_type(o).map_or(0, |ty| ty.0),
                    flags: 0,
                })
            })
            .collect()
    }

    /// Where each instruction of `body`, which is `object`'s, is: its
    /// record, and what follows it up to the next's (its source location,
    /// its debug records).
    pub fn instruction_ranges(
        &self,
        object: &Object,
        body: &FunctionBody<'_>,
    ) -> Vec<core::ops::Range<u64>> {
        let Some(file) = self.bitcode.file_of(object.module as usize) else {
            return Vec::new();
        };
        let of = |bit: u64| body.bit_offset.saturating_add(bit);
        let all = &body.instructions;
        all.iter()
            .enumerate()
            .map(|(i, instruction)| {
                let own = u64::from(instruction.offset) + u64::from(instruction.bits);
                let end = all.get(i + 1).map_or(own, |n| u64::from(n.offset));
                file.bytes(of(u64::from(instruction.offset)), of(end))
            })
            .collect()
    }

    pub(crate) fn source_lines(&self) -> SourceLines {
        scopes::source_lines(self)
    }

    pub(crate) fn frames(&self, addr: u64) -> Vec<Frame> {
        scopes::frames(self, addr)
    }

    pub(crate) fn inline_sites(&self, function: Option<u64>) -> InlineSites {
        scopes::inline_sites(self, function)
    }
}

fn index(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Demangles linkers' names, as functions are named elsewhere: without what
/// a function returns, its calling convention, and its access.
pub(crate) struct Namer(turbonop_demangle::Demangler);

impl Namer {
    pub(crate) fn new() -> Self {
        Self(turbonop_demangle::Demangler::new())
    }

    pub(crate) fn name(&mut self, linkage_name: &str) -> String {
        use turbonop_demangle::msvc::flags::*;
        const FLAGS: u32 = NO_ACCESS_SPECIFIERS
            | NO_MEMBER_TYPE
            | NO_FUNCTION_RETURNS
            | NO_MS_KEYWORDS
            | NO_THISTYPE
            | NO_ECSU
            | NO_PTR64;
        self.0.source_name(linkage_name, FLAGS, "")
    }
}

/// Which compiland each object of a module is of.
struct Units {
    /// The module's.
    module: u32,
    /// Its compile units' by their metadata IDs, if it has several.
    of: HashMap<u32, u32>,
}

impl Units {
    /// The compilands of `m`, added to `all`.
    fn new(bitcode: &Bitcode<'_>, module: usize, all: &mut Vec<Compiland>) -> Self {
        let m = &bitcode.modules[module];
        let file = bitcode.file_of(module);
        let member = file.and_then(|f| f.name.as_deref().filter(|_| f.modules.len() == 1));
        let name = match member {
            Some(member) => text(member),
            None if m.source_filename.is_empty() => format!("[module {}]", module + 1),
            None => text(&m.source_filename),
        };
        let units = m.metadata.compile_units();
        let mut of = HashMap::default();
        if units.len() > 1 {
            for u in units {
                of.insert(u.id, index(all.len()));
                let file = u.file.as_ref().map(scopes::path);
                all.push(Compiland {
                    name: file.unwrap_or_else(|| name.clone()),
                    library: name.clone(),
                });
            }
        }
        let module = index(all.len());
        all.push(Compiland {
            name: name.clone(),
            library: name,
        });
        Self { module, of }
    }
}

fn contents(bitcode: &Bitcode<'_>) -> Contents {
    let parts = layout::layout(bitcode);
    let regions = layout::regions(bitcode);
    let all_starts: Vec<u64> = regions.iter().map(|r| r.start).collect();
    let is_start = |at: u64| all_starts.binary_search(&at).is_ok();
    let mut starts = &all_starts[..];
    let mut out = Contents::default();
    let units: Vec<Units> = (0..bitcode.modules.len())
        .map(|module| Units::new(bitcode, module, &mut out.units))
        .collect();
    let mut namer = Namer::new();
    // Each object, and the part that is it.
    let mut of_part: HashMap<u32, u32> = HashMap::default();
    let mut of_value: HashMap<(u32, u32), u32> = HashMap::default();
    for o in layout::objects(bitcode, &parts) {
        let (Some(m), Some(part)) = (
            bitcode.modules.get(o.module as usize),
            parts.get(o.part as usize),
        ) else {
            continue;
        };
        let Some(mut object) = object(m, o.value, &mut namer) else {
            continue;
        };
        object.module = o.module;
        object.addr = part.start;
        object.size = part.end - part.start;
        object.compiland = units
            .get(o.module as usize)
            .map_or(0, |units| compiland(m, o.value, units));
        let i = index(out.objects.len());
        of_part.insert(o.part, i);
        of_value.insert((o.module, o.value), i);
        out.objects.push(object);
    }
    let owners: Vec<Vec<Option<u32>>> = bitcode.modules.iter().map(layout::owners).collect();
    let rest = |module: u32, value: u32| of_value.get(&(module, value)).map(|&o| Owner::Rest(o));
    for (i, p) in (0u32..).zip(&parts) {
        let owner = match of_part.get(&i) {
            Some(&o) => Some(Owner::Object(o)),
            None => match p.what {
                What::Record(v) | What::Detail(v) => rest(p.module, v),
                What::Constant(c) => {
                    let of = owners.get(p.module as usize);
                    let owner = of.and_then(|of| of.get(c as usize)).copied().flatten();
                    Some(
                        owner
                            .and_then(|v| rest(p.module, v))
                            .unwrap_or(Owner::Table(Table::Constants)),
                    )
                }
                What::Body(_) => None,
                What::Table(t) => Some(Owner::Table(t)),
            },
        };
        let owner = owner.unwrap_or(Owner::Table(Table::Unknown));
        if let Owner::Table(t) = owner
            && !out.tables.contains(&t)
        {
            out.tables.push(t);
        }
        // (What one owns side by side is one part, but not across blocks,
        // the file's sections.)
        let mut start = p.start;
        while start < p.end {
            while starts.first().is_some_and(|&s| s <= start) {
                starts = &starts[1..];
            }
            let end = starts.first().map_or(p.end, |&s| s.min(p.end));
            match out.parts.last_mut() {
                Some(last) if last.owner == owner && !is_start(start) => last.size += end - start,
                _ => out.parts.push(Part {
                    addr: start,
                    size: end - start,
                    owner,
                }),
            }
            start = end;
        }
    }
    out.tables.sort_unstable();
    out.unread = unread(bitcode);
    out
}

/// What of `bitcode` didn't read, and why.
fn unread(bitcode: &Bitcode<'_>) -> Vec<String> {
    let mut out = Vec::new();
    // (Of a library: in which of its objects.)
    let within = |f: &File<'_>, e: String| match &f.name {
        Some(name) => format!("{}: {e}", text(name)),
        None => e,
    };
    for f in &bitcode.files {
        out.extend(f.rest.iter().map(|e| within(f, e.to_string())));
    }
    for (number, m) in (1..).zip(&bitcode.modules) {
        let file = bitcode.file_of(number - 1);
        let of = m.errors.iter().map(ToString::to_string);
        let bodies = m.bodies.iter().filter_map(|b| b.error.as_ref());
        for e in of.chain(bodies.map(|e| format!("a function: {e}"))) {
            out.push(match file {
                Some(f) if f.name.is_some() => within(f, e),
                _ if bitcode.modules.len() > 1 => format!("module {number}: {e}"),
                _ => e,
            });
        }
    }
    out
}

/// Value `value` of `m`, if it is a global object, but for where it is.
fn object(m: &Module<'_>, value: u32, namer: &mut Namer) -> Option<Object> {
    let (kind, name, is_defined, is_local, text) = match m.value(value)? {
        ValueRef::Function(f) => {
            let f = m.functions.get(f)?;
            let is_local = f.linkage.is_local();
            (
                ObjectKind::Function,
                &f.name,
                !f.is_declaration,
                is_local,
                None,
            )
        }
        ValueRef::Global(g) => {
            let g = m.globals.get(g)?;
            let text =
                g.initializer
                    .filter(|_| g.constant)
                    .and_then(|v| match &m.constant(v)?.kind {
                        ConstantKind::CString(text) => Some(text.clone()),
                        _ => None,
                    });
            // (A constant with a name of its own in the source is internal,
            // not private.)
            let is_literal = g.linkage == Linkage::Private || g.name.starts_with(b"??_C@_");
            (
                ObjectKind::Variable,
                &g.name,
                g.initializer.is_some(),
                g.linkage.is_local(),
                text.filter(|_| is_literal),
            )
        }
        ValueRef::Alias(a) => {
            let a = m.aliases.get(a)?;
            let kind = match a.kind {
                AliasKind::Alias => ObjectKind::Alias,
                AliasKind::IFunc => ObjectKind::IFunc,
            };
            (kind, &a.name, true, a.linkage.is_local(), None)
        }
        ValueRef::Constant(_) => return None,
    };
    // (A name that starts with this byte is not to be mangled further.)
    let linkage_name = String::from_utf8_lossy(name.strip_prefix(b"\x01").unwrap_or(name));
    let name = if linkage_name.is_empty() {
        m.ir_name(value).unwrap_or_default()
    } else {
        namer.name(&linkage_name)
    };
    Some(Object {
        kind,
        name,
        linkage_name: linkage_name.into_owned(),
        module: 0,
        value,
        compiland: 0,
        is_defined,
        is_local,
        addr: 0,
        size: 0,
        text,
    })
}

/// The compiland of value `value` of `m`: a function's compile unit's, if
/// the module has several.
fn compiland(m: &Module<'_>, value: u32, units: &Units) -> u32 {
    let unit = || {
        let ValueRef::Function(f) = m.value(value)? else {
            return None;
        };
        let body = m.bodies.get(m.functions.get(f)?.body?)?;
        units.of.get(&body.subprogram(m)?.unit?).copied()
    };
    let unit = if units.of.is_empty() { None } else { unit() };
    unit.unwrap_or(units.module)
}
